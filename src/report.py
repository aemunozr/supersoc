"""Informe final de una investigación, en Markdown y en español."""
from models import AgentOutput

STOP_REASONS = {
    "resolved": "investigación terminada por los agentes",
    "max_rounds": "se alcanzó el máximo de rondas N1/N2",
    "max_graph_steps": "se alcanzó el máximo de pasos",
    "case_timeout": "se agotó el tiempo máximo del caso",
    "tool_budget_exhausted": "se agotó el presupuesto de consultas a herramientas",
    "no_progress": "rondas consecutivas sin evidencia nueva",
    "repeated_request": "un agente repitió una solicitud ya hecha",
    "invalid_decision": "un agente tomó una decisión no permitida",
    "agent_failed": "un agente no entregó un resultado válido",
    "auth_error": "Kiro CLI no tiene sesión iniciada",
    "internal_error": "error interno",
    "interrupted": "la investigación se interrumpió",
}

EVIDENCE_LABELS = {"observed": "[HECHO]", "inferred": "[INFERENCIA]", "unavailable": "[NO DISPONIBLE]"}

SECTIONS = [
    "Resumen ejecutivo", "Contexto de la alerta", "Entidades identificadas", "Hipótesis evaluadas",
    "Evidencias relevantes", "Línea temporal", "Hallazgos N1", "Hallazgos N2", "Técnicas MITRE ATT&CK",
    "Alcance e impacto", "Limitaciones", "Recomendaciones", "Herramientas utilizadas", "Estado final",
]


def _list(lines: list[str], empty: str) -> str:
    return "\n".join(lines) if lines else empty


def _quote_untrusted(text: str, max_chars: int = 3000) -> str:
    """La entrada original va en un bloque de código para que no se interprete como Markdown."""
    cut = text[:max_chars] + ("\n[... recortado ...]" if len(text) > max_chars else "")
    return "~~~~text\n" + cut.replace("~~~~", "~ ~ ~ ~") + "\n~~~~"


def _findings(outputs: list[dict], agent: str) -> list[str]:
    lines = []
    final = outputs[-1] if outputs else None
    for number, item in enumerate((o for o in outputs if o["agent"] == agent), start=1):
        out = item["output"]
        line = (f"- Turno {number}: propuso **{out['classification']}** (confianza {out['confidence']}), "
                f"decisión `{out['decision']}`. {out['confidence_rationale']}")
        if out.get("message"):
            line += f"\n  - Mensaje ({out['message']['type']}): {out['message']['content']}"
        # Las recomendaciones de la conclusión final van en su sección; las de turnos anteriores, aquí.
        if item is not final:
            line += "".join(f"\n  - Recomendó: {r}" for r in out.get("recommendations", []))
        lines.append(line)
    return lines


def build_report(case: dict, final: AgentOutput | None, outputs: list[dict], stop_reason: str,
                 classification: str, severity: str, confidence: str, rationale: str) -> str:
    """Arma el informe. case es el resultado de store.get_case."""
    info = case["case"]
    stop_text = STOP_REASONS.get(stop_reason, stop_reason)
    # Un caso inconcluso o con hipótesis abiertas no está "resuelto": necesita a una persona (auditoría de 16 casos).
    open_hypotheses = [h for h in (final.hypotheses if final else []) if h.status == "open"]
    if classification == "INCONCLUSIVE" or open_hypotheses:
        stop_text += "; requiere revisión humana"
    evidence = final.evidence if final else []
    hypotheses = final.hypotheses if final else []

    entity_lines = []
    for e in case["entities"]:
        flags = []
        if e["is_public"] is not None:
            flags.append("pública" if e["is_public"] else "privada")
        if e["ambiguous"]:
            flags.append("ambiguo: dominio o archivo")
        extra = f" ({', '.join(flags)})" if flags else ""
        entity_lines.append(f"- {e['type']}: `{e['value']}`{extra}. Origen: {e['source']}")

    hypothesis_lines = [
        f"- **{h.statement}**: {h.status}. A favor: {h.supporting or 'ninguna'}; en contra: {h.contradicting or 'ninguna'}"
        for h in hypotheses]

    evidence_lines = [f"{i}. {EVIDENCE_LABELS[e.kind]} {e.summary} (origen: {e.source})"
                      for i, e in enumerate(evidence)]
    # Evidencias de turnos anteriores que la conclusión final no repite (por ejemplo, las del N1).
    final_keys = {(e.source.lower(), " ".join(e.summary.lower().split())) for e in evidence}
    earlier = [e for e in case["evidence"] if not e["discarded_reason"]
               and (e["source"].lower(), " ".join(e["summary"].lower().split())) not in final_keys]
    if earlier:
        evidence_lines.append("\nEvidencias de turnos anteriores:")
        evidence_lines += [f"- {EVIDENCE_LABELS[e['kind']]} {e['summary']} (origen: {e['source']}, {e['agent'].upper()})"
                           for e in earlier]
    discarded = [e for e in case["evidence"] if e["discarded_reason"]]
    if discarded:
        evidence_lines.append("\nEvidencias descartadas por no tener respaldo:")
        evidence_lines += [f"- {e['summary']}: {e['discarded_reason']}" for e in discarded]

    timeline_lines = [f"- {t.time}: {t.description}" for t in (final.timeline if final else [])]
    technique_lines = [f"- {t.id} {t.name}: {t.rationale}" for t in (final.attack_techniques if final else [])]

    n2_outputs = [o["output"] for o in outputs if o["agent"] == "n2"]
    if n2_outputs:
        last_n2 = n2_outputs[-1]
        scope = f"- Alcance: {last_n2['scope']}\n- Impacto: {last_n2['impact']}"
        if last_n2.get("attack_chain"):
            scope += "\n- Posible cadena de ataque: " + " → ".join(last_n2["attack_chain"])
    else:
        scope = "No determinados: el caso no llegó al N2."

    limitation_texts = list(dict.fromkeys(f"- ({l['source']}) {l['text']}" for l in case["limitations"]))

    # Solo las de la conclusión final: mezclar turnos daba recomendaciones repetidas o contradictorias
    # (caso real 16b45d: N1 "mantener en 'new'" y N2 "cerrar como benignas").
    last = outputs[-1]["output"] if outputs else {}
    recommendations = list(dict.fromkeys(last.get("recommendations", []) + last.get("response_actions", [])))
    recommendation_lines = [f"- {r}" for r in recommendations]
    if classification == "INCONCLUSIVE":
        recommendation_lines.append("- Revisar el caso manualmente: la evidencia no fue suficiente para concluir.")
    recommendation_lines.append("- Validar la clasificación con `add_feedback` antes de usarla como precedente.")

    tool_counts: dict[str, dict[str, int]] = {}
    for run in case["agent_runs"]:
        for call in run["tool_calls"]:
            counts = tool_counts.setdefault(call["tool_id"], {})
            counts[call["status"]] = counts.get(call["status"], 0) + 1
    tool_lines = [f"- `{tool}`: " + ", ".join(f"{n} {status}" for status, n in counts.items())
                  for tool, counts in tool_counts.items()]
    credits = sum(r["credits"] or 0 for r in case["agent_runs"])
    duration = sum(r["duration_ms"] or 0 for r in case["agent_runs"]) / 1000
    tool_lines.append(f"\nEjecuciones de agentes: {len(case['agent_runs'])}. "
                      f"Créditos: {credits:.3f}. Tiempo de modelo: {duration:.1f} s.")

    parts = [
        f"# Informe de investigación {info['id']}",
        "## Resumen ejecutivo\n"
        "| Campo | Valor |\n|---|---|\n"
        f"| Clasificación | **{classification}** (propuesta, sin validar) |\n"
        f"| Severidad | {severity} |\n"
        f"| Confianza | {confidence} |\n"
        f"| Cierre | {stop_text} |\n\n"
        f"Justificación de la confianza: {rationale}",
        "## Contexto de la alerta\n"
        + (f"Reinvestigación del caso {info['parent_case_id']}.\n\n" if info.get("parent_case_id") else "")
        + "Entrada original, tratada como datos no confiables:\n\n"
        + _quote_untrusted(info["input_raw"]),
        "## Entidades identificadas\n" + _list(entity_lines, "No se identificaron entidades."),
        "## Hipótesis evaluadas\n" + _list(hypothesis_lines, "No se evaluaron hipótesis."),
        "## Evidencias relevantes\n" + _list(evidence_lines, "No hay evidencias."),
        "## Línea temporal\n" + _list(timeline_lines, "No corresponde o no se pudo reconstruir."),
        "## Hallazgos N1\n" + _list(_findings(outputs, "n1"), "El N1 no entregó un resultado válido."),
        "## Hallazgos N2\n" + _list(_findings(outputs, "n2"), "El N2 no participó."),
        "## Técnicas MITRE ATT&CK\n" + _list(technique_lines, "No se identificaron técnicas."),
        "## Alcance e impacto\n" + scope,
        "## Limitaciones\n" + _list(limitation_texts, "Sin limitaciones registradas."),
        "## Recomendaciones\n" + "\n".join(recommendation_lines),
        "## Herramientas utilizadas\n" + _list(tool_lines, "No se usaron herramientas."),
        f"## Estado final\nCaso cerrado: {stop_text}. Código de cierre: `{stop_reason}`.",
    ]
    return "\n\n".join(parts) + "\n"
