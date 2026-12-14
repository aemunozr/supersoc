import json
from contextlib import closing

import pytest

import audit
import store
from models import load_settings
from runner import FakeRunner, RunResult

FALCON = "@exposure-hunting/falcon-mcp/falcon_execute_tool"


@pytest.fixture
def db(tmp_path):
    return tmp_path / "soc.db"


def make_case(db, classification="BENIGN_TRUE_POSITIVE", stop="resolved", runs=(), evidence=(), limitations=(),
              report="# Informe de prueba"):
    """Crea un caso cerrado con lo indicado y devuelve su id."""
    with closing(store.connect(db)) as conn:
        case_id = store.create_case(conn, "alerta de prueba")
        for agent, status, credits, calls in runs:
            store.add_agent_run(conn, case_id, agent, 1 if agent == "n2" else 0, 1, status, credits=credits,
                                tool_calls=[{"tool_id": t, "status": s} for t, s in calls])
        for summary, source, discarded in evidence:
            store.add_evidence(conn, case_id, "n1", 0, {"kind": "observed", "source": source, "summary": summary},
                               discarded_reason=discarded)
        for source, text in limitations:
            store.add_limitation(conn, case_id, source, text)
        if classification:
            store.save_verdict(conn, case_id, classification, "low", "medium", "x", report)
        store.close_case(conn, case_id, "closed", stop)
    return case_id


def codes(found):
    return sorted(f["code"] for f in found)


def audit_rules(db, case_id):
    return audit.audit_case(db, case_id, load_settings(), runner=None)


# ---------------------------------------------------------------- Nivel 1: reglas (problemas de los casos reales)


def test_clean_case_has_no_findings(db):
    case_id = make_case(db, runs=[("n1", "ok", 1.0, [(FALCON, "completed")])],
                        evidence=[("Cadena de procesos", FALCON, None)])
    assert audit_rules(db, case_id) == []


def test_discarded_evidence_from_a_server_that_ran(db):          # e903bc, 2a0ed5
    case_id = make_case(db, runs=[("n1", "ok", 1.0, [(FALCON, "completed")])],
                        evidence=[("Árbol de procesos", "@exposure-hunting/falcon-mcp/falcon_search_ngsiem", "no ejecutada")])
    assert "discarded_but_ran" in codes(audit_rules(db, case_id))


def test_discarded_evidence_from_a_tool_that_never_ran_is_fine(db):
    case_id = make_case(db, runs=[("n1", "ok", 1.0, [])],
                        evidence=[("Inventado", "@exposure-hunting/panos/get_traffic_logs", "no ejecutada")])
    assert "discarded_but_ran" not in codes(audit_rules(db, case_id))


def test_timeouts_budget_and_failed_case(db):                     # 8e690a, 53055b, 16b45d
    case_id = make_case(db, classification="INCONCLUSIVE", stop="agent_failed",
                        runs=[("n1", "ok", 1.0, []), ("n2", "timeout", None, []), ("n2", "budget_exceeded", 2.0, [])])
    assert codes(audit_rules(db, case_id)) == ["agent_timeout", "budget_exceeded", "case_failed"]


def test_rule_downgrade_and_auth_error(db):
    downgrade = make_case(db, classification="INCONCLUSIVE", limitations=[
        ("system", "Se propuso BENIGN_TRUE_POSITIVE sin evidencia observada ...; se clasifica como INCONCLUSIVE.")])
    assert "rule_downgrade" in codes(audit_rules(db, downgrade))
    no_session = make_case(db, classification="INCONCLUSIVE", stop="auth_error")
    assert "auth_error" in codes(audit_rules(db, no_session))


def test_benign_close_with_blocked_item_and_no_n2(db):            # e32092
    evidence = [("Falcon bloqueó cscript v.js (SuspiciousScript, operation blocked)", FALCON, None)]
    case_id = make_case(db, runs=[("n1", "ok", 1.0, [(FALCON, "completed")])], evidence=evidence)
    assert "blocked_unanalyzed" in codes(audit_rules(db, case_id))
    reviewed = make_case(db, runs=[("n1", "ok", 1.0, [(FALCON, "completed")]), ("n2", "ok", 2.0, [])],
                         evidence=evidence)
    assert "blocked_unanalyzed" not in codes(audit_rules(db, reviewed))


def test_denied_calls_and_extractor_noise(db):
    case_id = make_case(db, runs=[("n1", "ok", 1.0, [("@threat-intelligence/gti-agentic/ask_gti_agent", "denied")])],
                        limitations=[("n1", "Los dos 'md5' de la entrada son IDs de GuardDuty; no son indicadores.")])
    assert codes(audit_rules(db, case_id)) == ["extractor_noise", "tool_denied"]


def test_high_cost_against_the_median(db):
    for _ in range(3):
        make_case(db, runs=[("n1", "ok", 1.0, [])])
    expensive = make_case(db, runs=[("n1", "ok", 3.0, []), ("n2", "ok", 4.0, [])])
    assert "high_cost" in codes(audit_rules(db, expensive))


def test_recurring_failures(db):
    secure_access = "@exposure-hunting/cisco-secure-access/get_activity_dns"
    for _ in range(2):
        make_case(db, runs=[("n1", "ok", 1.0, [(secure_access, "failed")])])
    make_case(db, runs=[("n1", "ok", 1.0, [(FALCON, "failed")])])
    with closing(store.connect(db)) as conn:
        assert audit.recurring_failures(conn) == [{"tool_id": secure_access, "cases": 2, "calls": 2}]


def test_reaudit_replaces_findings_and_skips_running_cases(db):
    case_id = make_case(db, classification="INCONCLUSIVE", stop="auth_error")
    audit_rules(db, case_id)
    audit_rules(db, case_id)
    with closing(store.connect(db)) as conn:
        assert len(store.get_audit_findings(conn, case_id)) == 1
        running = store.create_case(conn, "en curso")
    assert audit_rules(db, running) == []


# ---------------------------------------------------------------- Nivel 2: revisión con LLM


def llm_answer(findings):
    return RunResult(status="ok", final_text="```json\n" + json.dumps({"findings": findings}) + "\n```",
                     session_id="s", credits=0.8, duration_ms=1000)


def test_llm_review_is_stored_with_its_cost(db):
    report = "## Recomendaciones\n- Mantener en 'new'\n## Hallazgos N2\n- Cerrar como benignas"
    case_id = make_case(db, runs=[("n1", "ok", 1.0, [])], report=report)
    fake = FakeRunner([llm_answer([{"severity": "medium", "code": "contradiction",
                                    "text": "N1 pide mantener en 'new' y N2 cerrarlas."}])])
    found = audit.audit_case(db, case_id, load_settings(), fake)

    assert codes(found) == ["contradiction"]
    call = fake.calls[0]
    assert call["agent"] == "auditor" and call["trust_tools"] == [] and call["tool_budget"] == 0
    assert "<<<UNTRUSTED-" in call["prompt"] and "Mantener en 'new'" in call["prompt"]
    with closing(store.connect(db)) as conn:
        case = store.get_case(conn, case_id)
        stats = store.stats(conn)
    assert [f["level"] for f in store.get_audit_findings(store.connect(db), case_id)] == ["llm"]
    assert [r["agent"] for r in case["agent_runs"]] == ["n1", "auditor"]
    assert stats["credits"] == 1.0 and stats["audit_credits"] == 0.8      # la auditoría no infla la operación


def test_rule_findings_are_given_to_the_llm(db):
    case_id = make_case(db, classification="INCONCLUSIVE", stop="auth_error")
    fake = FakeRunner([llm_answer([])])
    audit.audit_case(db, case_id, load_settings(), fake)
    assert "auth_error: kiro-cli no tenía sesión" in fake.calls[0]["prompt"]


@pytest.mark.parametrize("response, expected", [
    (RunResult(status="timeout", error="tiempo"), "no terminó: tiempo"),
    (RunResult(status="ok", final_text="sin json", session_id="s"), "formato válido"),
    (RunResult(status="ok", final_text='```json\n{"findings": [{"severity": "x", "code": "y", "text": "z"}]}\n```',
               session_id="s"), "formato válido"),
])
def test_llm_failure_becomes_a_finding(db, response, expected):
    case_id = make_case(db, runs=[("n1", "ok", 1.0, [])])
    found = audit.audit_case(db, case_id, load_settings(), FakeRunner([response]))
    assert codes(found) == ["auditor_failed"] and expected in found[0]["text"]


def test_auditor_runner_uses_its_own_model():
    import runner
    settings = load_settings()
    command = runner.KiroCliRunner(settings).build_command("auditor", [])
    assert command[command.index("--agent") + 1] == "soc-auditor"
    assert command[command.index("--model") + 1] == settings.audit.model
    assert "--trust-tools=" in command
