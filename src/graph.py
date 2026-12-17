"""Orquestación de una investigación con LangGraph.

Flujo:  n1 -> route -> (n2 | n1 | finalize) ... -> finalize -> fin

- n1 / n2: ejecutan un turno del agente, aplican las reglas sobre su salida y guardan todo en SQLite.
- route: único punto de decisión. Es código puro: cuenta pasos, aplica los límites y elige el siguiente.
- finalize: aplica las reglas finales, genera el informe y cierra el caso.

Los agentes nunca se llaman entre sí: solo route decide quién sigue.
"""
import time
from contextlib import closing
from pathlib import Path
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

import agents
import catalog
import report
import rules
import store
from catalog import Tool
from models import AgentOutput, N2Output, Settings


class CaseState(TypedDict):
    case_id: str
    raw_input: str
    nonce: str
    dynamic_authorized: bool
    started_at: float
    steps: int
    round: int                         # número de veces que el caso pasó al N2
    tool_calls_used: int
    rounds_without_progress: int
    fingerprints: list[str]            # huellas de las evidencias ya registradas
    seen_requests: list[str]           # huellas de los mensajes entre agentes
    hypotheses: list[dict]             # últimas hipótesis, para medir progreso
    outputs: list[dict]                # [{"agent": "n1", "output": {...}}] en orden
    duplicate_request: bool
    pending: str                       # siguiente nodo: n1, n2 o finalize
    stop_reason: str | None


def _history(conn, case_id: str, entities: list[dict], limit: int = 10) -> list[dict]:
    """Casos anteriores que comparten alguna entidad con este."""
    found: dict[str, dict] = {}
    for entity in entities:
        for past in store.search_cases(conn, entity=entity["value"], exclude_case=case_id, limit=5):
            found.setdefault(past["id"], past)
    return list(found.values())[:limit]


def build_graph(settings: Settings, runner, tools: list[Tool], data_dir: Path, checkpointer=None):
    """Construye el grafo. tools debe venir de catalog.check_availability."""
    limits = settings.limits
    db_path = data_dir / "soc.db"
    notes = catalog.load_notes()

    def turn_budget(used: int) -> int:
        """Cada turno usa como máximo la mitad de lo que queda, para que el N2 (y las rondas siguientes) no
        se queden sin consultas porque el N1 gastó todo el presupuesto del caso."""
        remaining = max(0, limits.max_tool_calls_per_case - used)
        return (remaining + 1) // 2

    def run_turn(agent: str, state: CaseState) -> dict:
        case_id = state["case_id"]
        other = "n2" if agent == "n1" else "n1"
        used = state["tool_calls_used"]
        budget = turn_budget(used)
        trusted = catalog.trust_tools(tools, agent, state["dynamic_authorized"]) if budget > 0 else []

        with closing(store.connect(db_path)) as conn:
            case = store.get_case(conn, case_id)
            prompt = agents.build_prompt(
                agent, state["raw_input"], state["nonce"], case["entities"],
                [t for t in tools if t.trust_id in trusted], budget,
                round_=max(state["round"], 1),
                evidence=[e for e in case["evidence"] if e["discarded_reason"] is None],
                tool_calls=[c for run in case["agent_runs"] for c in run["tool_calls"]],
                messages=case["messages"],
                history=_history(conn, case_id, case["entities"]),
                dynamic_authorized=state["dynamic_authorized"],
                notes=notes,
                own_networks=settings.privacy.own_public_networks,
            )

        # Ejecución con reintentos solo para errores técnicos (timeout o fallo de kiro-cli).
        output, error, last_status = None, "no se ejecutó", None
        for attempt in range(1, limits.max_agent_retries + 2):
            remaining_time = limits.case_timeout_s - (time.time() - state["started_at"])
            if remaining_time <= 0:
                error, last_status = "Se agotó el tiempo máximo del caso.", "case_timeout"
                break
            agent_limit = limits.n2_agent_timeout_s if agent == "n2" else limits.agent_timeout_s
            timeout = int(max(1, min(agent_limit, remaining_time)))
            budget = turn_budget(used)
            output, runs, error = agents.run_agent(runner, agent, prompt, trusted if budget else [],
                                                   timeout, budget, data_dir / "runs" / case_id)
            with closing(store.connect(db_path)) as conn:
                for run in runs:
                    store.add_agent_run(conn, case_id, agent, state["round"], attempt, run.status,
                                        session_id=run.session_id, duration_ms=run.duration_ms,
                                        credits=run.credits, exit_code=run.exit_code, stream_path=run.stream_path,
                                        tool_calls=[c.model_dump() for c in run.tool_calls])
                if runs[0].status == "budget_exceeded":
                    store.add_limitation(conn, case_id, "system",
                                         f"{agent.upper()} agotó su presupuesto de {budget} llamadas en este turno"
                                         + ("; se le pidió concluir con lo obtenido." if len(runs) > 1 else "."))
                if runs[0].status == "timeout" and len(runs) > 1:
                    store.add_limitation(conn, case_id, "system",
                                         f"{agent.upper()} agotó el tiempo del turno ({timeout} s); se le pidió "
                                         "concluir con lo obtenido y la consulta en curso quedó sin resultado.")
                for run in runs:
                    for call in run.tool_calls:
                        if call.status != "completed":
                            text = "fue denegada (no autorizada)" if call.status == "denied" else "falló"
                            store.add_limitation(conn, case_id, "system",
                                                 f"La consulta a {call.tool_id} de {agent.upper()} {text}.")
            used += sum(len(run.tool_calls) for run in runs)
            last_status = runs[-1].status
            # Un turno que agotó el presupuesto no se repite: volver a empezar gastaría lo mismo otra vez.
            if output is not None or last_status not in ("timeout", "error") or runs[0].status == "budget_exceeded":
                break

        if output is None:
            with closing(store.connect(db_path)) as conn:
                store.add_limitation(conn, case_id, "system",
                                     f"{agent.upper()} no entregó un resultado válido: {error}")
            reason = {"auth_error": "auth_error", "case_timeout": "case_timeout"}.get(last_status, "agent_failed")
            return {"tool_calls_used": used, "stop_reason": reason}

        # Reglas sobre la salida y guardado.
        fingerprints = list(state["fingerprints"])
        with closing(store.connect(db_path)) as conn:
            completed = [c["tool_id"] for run in store.get_case(conn, case_id)["agent_runs"]
                         for c in run["tool_calls"] if c["status"] == "completed"]
            output, dropped = rules.drop_unbacked_evidence(output, completed)
            for item in dropped:
                store.add_evidence(conn, case_id, agent, state["round"], item["evidence"],
                                   rules.fingerprint(item["evidence"]), discarded_reason=item["reason"])

            new_evidence = [e.model_dump() for e in output.evidence]
            for evidence in new_evidence:
                fp = rules.fingerprint(evidence)
                if fp not in fingerprints:            # el N2 puede repetir evidencias del N1
                    store.add_evidence(conn, case_id, agent, state["round"], evidence, fp)
            for h in output.hypotheses:
                store.add_hypothesis(conn, case_id, agent, state["round"], h.statement, h.status)
            store.add_entities(conn, case_id, [e.model_dump() for e in output.entities], agent)
            for text in output.limitations:
                store.add_limitation(conn, case_id, agent, text)

            seen = list(state["seen_requests"])
            duplicate = False
            if output.message:
                message = output.message.model_dump()
                duplicate = rules.is_duplicate_request(message, set(seen))
                fp = rules.request_fingerprint(message)
                seen.append(fp)
                store.add_message(conn, case_id, state["round"], agent, other,
                                  message["type"], message["content"], fp)

        new_hypotheses = [h.model_dump() for h in output.hypotheses]
        progress = rules.has_progress(set(fingerprints), new_evidence, state["hypotheses"], new_hypotheses)
        fingerprints += [fp for fp in map(rules.fingerprint, new_evidence) if fp not in fingerprints]
        return {
            "tool_calls_used": used,
            "rounds_without_progress": 0 if progress else state["rounds_without_progress"] + 1,
            "fingerprints": fingerprints,
            "seen_requests": seen,
            "hypotheses": new_hypotheses,
            "outputs": state["outputs"] + [{"agent": agent, "output": output.model_dump()}],
            "duplicate_request": duplicate,
        }

    def n1(state: CaseState) -> dict:
        return run_turn("n1", state)

    def n2(state: CaseState) -> dict:
        return run_turn("n2", state)

    def route(state: CaseState) -> dict:
        steps = state["steps"] + 1

        def stop(reason: str) -> dict:
            return {"steps": steps, "pending": "finalize", "stop_reason": reason}

        if state["stop_reason"]:
            return stop(state["stop_reason"])
        last = state["outputs"][-1]
        agent, decision = last["agent"], last["output"]["decision"]
        pending = last["output"].get("pending_analysis") or []
        benign = last["output"]["classification"] in rules.BENIGN_CLASSIFICATIONS
        if decision == "resolve" and agent == "n1" and benign and pending:
            # El N1 quiere cerrar como benigno con elementos sin analizar: se envía al N2 si quedan rondas.
            if rules.check_limits({**state, "steps": steps}, limits, time.time(), starting_new_round=True):
                return stop("resolved")          # sin rondas: finalize lo dejará INCONCLUSIVE
            if all(rules.needs_collection(item) for item in pending):
                # Nada que el N2 pueda analizar con sus herramientas: escalar solo gastaría créditos.
                with closing(store.connect(db_path)) as conn:
                    store.add_limitation(conn, state["case_id"], "system",
                                         "Los elementos sin analizar requieren recolección por una persona; "
                                         "no se envió al N2 porque sus herramientas no pueden obtenerlos.")
                return stop("resolved")          # finalize lo dejará INCONCLUSIVE
            with closing(store.connect(db_path)) as conn:
                store.add_message(conn, state["case_id"], state["round"] + 1, "sistema", "n2", "analysis_request",
                                  agents.PENDING_TO_N2.format(items="; ".join(pending)))
                store.add_limitation(conn, state["case_id"], "system",
                                     "N1 propuso un cierre benigno con elementos sin analizar; el caso pasó al N2.")
            return {"steps": steps, "pending": "n2", "round": state["round"] + 1}
        if decision == "resolve":
            return stop("resolved")
        if state["duplicate_request"]:
            return stop("repeated_request")
        if agent == "n1" and decision in ("consult_n2", "escalate_n2"):
            next_node = "n2"
        elif agent == "n2" and decision == "request_n1":
            next_node = "n1"
        else:
            with closing(store.connect(db_path)) as conn:
                store.add_limitation(conn, state["case_id"], "system",
                                     f"{agent.upper()} tomó la decisión '{decision}', que no le corresponde.")
            return stop("invalid_decision")

        reason = rules.check_limits({**state, "steps": steps}, limits, time.time(),
                                    starting_new_round=next_node == "n2")
        if reason:
            return stop(reason)
        update = {"steps": steps, "pending": next_node}
        if next_node == "n2":
            update["round"] = state["round"] + 1
        return update

    def finalize(state: CaseState) -> dict:
        case_id = state["case_id"]
        stop_reason = state["stop_reason"] or "resolved"
        final = None
        if state["outputs"]:
            last = state["outputs"][-1]
            final = (N2Output if last["agent"] == "n2" else AgentOutput).model_validate(last["output"])

        with closing(store.connect(db_path)) as conn:
            if final is None:
                classification, severity, confidence = "INCONCLUSIVE", "informational", "low"
                rationale = "Ningún agente entregó un resultado válido."
            else:
                for rule in (rules.enforce_refutations, rules.enforce_reputation_rule, rules.enforce_min_hypotheses,
                             rules.enforce_pending_analysis):
                    final, reason = rule(final)
                    if reason:
                        store.add_limitation(conn, case_id, "system", reason)
                classification, severity = final.classification, final.severity
                confidence, rationale = final.confidence, final.confidence_rationale
            if stop_reason != "resolved":
                store.add_limitation(conn, case_id, "system",
                                     f"La investigación se detuvo antes de resolverse "
                                     f"({report.STOP_REASONS.get(stop_reason, stop_reason)}); la conclusión es parcial.")
            markdown = report.build_report(store.get_case(conn, case_id), final, state["outputs"], stop_reason,
                                           classification, severity, confidence, rationale)
            store.save_verdict(conn, case_id, classification, severity, confidence, rationale, markdown)
            store.close_case(conn, case_id, "closed", stop_reason)
        return {"stop_reason": stop_reason}

    graph = StateGraph(CaseState)
    graph.add_node("n1", n1)
    graph.add_node("n2", n2)
    graph.add_node("route", route)
    graph.add_node("finalize", finalize)
    graph.add_edge(START, "n1")
    graph.add_edge("n1", "route")
    graph.add_edge("n2", "route")
    graph.add_conditional_edges("route", lambda state: state["pending"],
                                {"n1": "n1", "n2": "n2", "finalize": "finalize"})
    graph.add_edge("finalize", END)
    return graph.compile(checkpointer=checkpointer)


# ---------------------------------------------------------------- Uso


def start_case(raw_input: str, settings: Settings, data_dir: Path, dynamic_authorized: bool = False,
               parent_case_id: str | None = None) -> str:
    """Valida la entrada, crea el caso y guarda las entidades. Lanza ValueError si la entrada no es válida."""
    rules.validate_input(raw_input, settings.limits.max_input_bytes)
    with closing(store.connect(data_dir / "soc.db")) as conn:
        case_id = store.create_case(conn, raw_input, dynamic_authorized=dynamic_authorized,
                                    parent_case_id=parent_case_id)
        indicators = rules.mark_internal(rules.extract_indicators(raw_input), settings.privacy.internal_networks)
        store.add_entities(conn, case_id, indicators, "extractor")
        for kind in rules.detect_injection(raw_input):
            store.add_limitation(conn, case_id, "system",
                                 f"La entrada contiene un posible intento de inyección de instrucciones "
                                 f"({kind}). Se trató como datos.")
    return case_id


def run_case(case_id: str, settings: Settings, runner, tools: list[Tool], data_dir: Path,
             checkpointer=None) -> str:
    """Ejecuta la investigación de un caso ya creado. Devuelve el motivo de cierre."""
    with closing(store.connect(data_dir / "soc.db")) as conn:
        case = store.get_case(conn, case_id)["case"]
    initial: CaseState = {
        "case_id": case_id, "raw_input": case["input_raw"], "nonce": agents.make_nonce(),
        "dynamic_authorized": bool(case["dynamic_authorized"]), "started_at": time.time(),
        "steps": 0, "round": 0, "tool_calls_used": 0, "rounds_without_progress": 0,
        "fingerprints": [], "seen_requests": [], "hypotheses": [], "outputs": [],
        "duplicate_request": False, "pending": "n1", "stop_reason": None,
    }
    # Cada paso del contador propio son dos nodos (agente + route); el límite de LangGraph es una red extra.
    config = {"configurable": {"thread_id": case_id},
              "recursion_limit": 2 * settings.limits.max_graph_steps + 10}
    try:
        app = build_graph(settings, runner, tools, data_dir, checkpointer)
        return app.invoke(initial, config)["stop_reason"]
    except Exception as exc:   # un error interno no puede dejar el caso "running" para siempre
        with closing(store.connect(data_dir / "soc.db")) as conn:
            store.add_limitation(conn, case_id, "system", f"Error interno: {type(exc).__name__}: {exc}")
            store.close_case(conn, case_id, "failed", "internal_error")
        return "internal_error"
