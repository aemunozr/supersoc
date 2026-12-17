import asyncio
import json
import time
from contextlib import closing

import pytest

import server
import store
from models import load_settings
from runner import DemoRunner, FakeRunner, RunResult

ANSWER = {
    "evidence": [{"kind": "observed", "source": "input", "summary": "Alerta recibida"}],
    "hypotheses": [{"statement": "A", "supporting": [0], "status": "supported"}, {"statement": "B", "status": "refuted"}],
    "classification": "TRUE_POSITIVE", "severity": "high", "confidence": "medium",
    "confidence_rationale": "Prueba", "decision": "resolve",
}


def ok():
    return RunResult(status="ok", final_text="```json\n" + json.dumps(ANSWER) + "\n```", session_id="s")


def settings(tmp_path, sync_wait_s=30, authorized=()):
    base = load_settings()
    return base.model_copy(update={
        "server": base.server.model_copy(update={"sync_wait_s": sync_wait_s}),
        "paths": base.paths.model_copy(update={"authorized_file_dirs": [str(tmp_path / d) for d in authorized]}),
    })


def call(srv, tool, **arguments):
    """Llama a una herramienta del servidor en memoria y devuelve (es_error, texto)."""
    from mcp import Client

    async def go():
        async with Client(srv) as client:
            result = await client.call_tool(tool, arguments)
            return result.is_error, result.content[0].text

    return asyncio.run(go())


def make(tmp_path, runner=None, **kwargs):
    data_dir = tmp_path / "data"
    return server.create_server(settings(tmp_path, **kwargs), runner or FakeRunner([ok()]), data_dir, []), data_dir


def test_tools_are_listed(tmp_path):
    from mcp import Client
    srv, _ = make(tmp_path)

    async def go():
        async with Client(srv) as client:
            return sorted(t.name for t in (await client.list_tools()).tools)

    assert asyncio.run(go()) == ["add_feedback", "audit_cases", "get_case", "get_metrics", "investigate",
                                 "reinvestigate", "search_cases"]


def test_cases_are_audited_on_close_and_listed(tmp_path):
    srv, data_dir = make(tmp_path, FakeRunner([RunResult(status="auth_error", error="sin sesión")]))
    _, report = call(srv, "investigate", input="alerta sin sesión")
    case_id = report.split()[4]
    for _ in range(40):                                  # la auditoría corre justo después del cierre
        _, text = call(srv, "audit_cases")
        if case_id in text:
            break
        time.sleep(0.1)
    assert f"| {case_id} | medium | reglas | auth_error |" in text
    _, text = call(srv, "get_case", case_id=case_id)
    assert "## Auditoría del proceso\n- [medium] (reglas) auth_error" in text
    _, text = call(srv, "get_metrics")
    assert "Hallazgos: 0 graves" in text and "1 medios" in text
    is_error, text = call(srv, "audit_cases", severity="crítica")
    assert is_error and "high, medium o low" in text


def test_investigate_returns_the_report(tmp_path):
    srv, _ = make(tmp_path)
    is_error, text = call(srv, "investigate", input="Conexión a 185.220.101.4 desde HOST-22")
    assert not is_error
    assert text.startswith("# Informe de investigación SOC-")
    assert "TRUE_POSITIVE" in text


def test_slow_investigation_returns_the_case_id_and_finishes_later(tmp_path):
    class SlowRunner(FakeRunner):
        def run(self, *args, **kwargs):
            time.sleep(2)
            return super().run(*args, **kwargs)

    srv, data_dir = make(tmp_path, SlowRunner([ok()]), sync_wait_s=1)
    is_error, text = call(srv, "investigate", input="alerta lenta")
    assert not is_error and "sigue en curso" in text
    case_id = text.split()[1]
    for _ in range(40):
        time.sleep(0.25)
        _, text = call(srv, "get_case", case_id=case_id)
        if text.startswith("# Informe"):
            break
    assert text.startswith(f"# Informe de investigación {case_id}")


def test_child_process_cannot_investigate(tmp_path, monkeypatch):
    monkeypatch.setenv("SOC_WORKFORCE_CHILD", "1")
    srv, data_dir = make(tmp_path)
    is_error, text = call(srv, "investigate", input="alerta")
    assert is_error and "agentes internos" in text
    with closing(store.connect(data_dir / "soc.db")) as conn:
        assert store.search_cases(conn) == []


def test_empty_input_is_an_error(tmp_path):
    srv, _ = make(tmp_path)
    is_error, text = call(srv, "investigate", input="   ")
    assert is_error and "vacía" in text


def test_file_outside_authorized_folders_is_rejected(tmp_path):
    secret = tmp_path / "otro" / "secreto.txt"
    secret.parent.mkdir()
    secret.write_text("no leer", encoding="utf-8")
    srv, _ = make(tmp_path, authorized=["muestras"])
    is_error, text = call(srv, "investigate", input="analiza", file_path=str(secret))
    assert is_error and "carpeta autorizada" in text


def test_path_traversal_is_rejected(tmp_path):
    (tmp_path / "muestras").mkdir()
    (tmp_path / "fuera.txt").write_text("x", encoding="utf-8")
    srv, _ = make(tmp_path, authorized=["muestras"])
    is_error, _ = call(srv, "investigate", input="analiza", file_path=str(tmp_path / "muestras" / ".." / "fuera.txt"))
    assert is_error


def test_disguised_executable_is_flagged(tmp_path):
    folder = tmp_path / "muestras"
    folder.mkdir()
    sample = folder / "factura.pdf"
    sample.write_bytes(b"MZ\x90\x00" + b"\x00" * 100)
    srv, data_dir = make(tmp_path, authorized=["muestras"])
    is_error, text = call(srv, "investigate", input="Adjunto sospechoso", file_path=str(sample))
    assert not is_error
    assert "ejecutable de Windows (PE)" in text and "Posible archivo disfrazado" in text
    with closing(store.connect(data_dir / "soc.db")) as conn:
        entities = store.get_case(conn, text.split()[4])["entities"]
    assert any(e["type"] == "sha256" for e in entities)                # el hash se extrae como indicador


def test_matching_file_type_is_not_flagged(tmp_path):
    folder = tmp_path / "muestras"
    folder.mkdir()
    (folder / "doc.pdf").write_bytes(b"%PDF-1.7\n...")
    srv, _ = make(tmp_path, authorized=["muestras"])
    _, text = call(srv, "investigate", input="PDF", file_path=str(folder / "doc.pdf"))
    assert "documento PDF" in text and "disfrazado" not in text


def test_feedback_and_search(tmp_path):
    srv, _ = make(tmp_path, FakeRunner([ok()]))
    _, report = call(srv, "investigate", input="Conexión a evil.com")
    case_id = report.split()[4]

    _, text = call(srv, "search_cases", entity="evil.com")
    assert case_id in text and "sin validar" in text

    is_error, text = call(srv, "add_feedback", case_id=case_id, validated_classification="FALSE_POSITIVE",
                          comment="Era el escáner interno")
    assert not is_error
    _, text = call(srv, "search_cases", entity="evil.com", validated_only=True)
    assert case_id in text and "FALSE_POSITIVE" in text
    _, text = call(srv, "get_case", case_id=case_id)
    assert "## Validación humana\nFALSE_POSITIVE" in text


@pytest.mark.parametrize("tool, arguments, message", [
    ("add_feedback", {"case_id": "SOC-NO", "validated_classification": "TRUE_POSITIVE"}, "No existe"),
    ("add_feedback", {"case_id": "SOC-NO", "validated_classification": "MALO"}, "no válida"),
    ("search_cases", {"classification": "MALO"}, "no válida"),
    ("get_case", {"case_id": "SOC-NO"}, "No existe"),
])
def test_errors_are_clear(tmp_path, tool, arguments, message):
    srv, _ = make(tmp_path)
    is_error, text = call(srv, tool, **arguments)
    assert is_error and message in text


def test_demo_runner_gives_an_inconclusive_report(tmp_path):
    srv, _ = make(tmp_path, DemoRunner())
    _, text = call(srv, "investigate", input="8.8.8.8")
    assert "INCONCLUSIVE" in text and "Modo demostración" in text


# ---------------------------------------------------------------- reinvestigate


def test_reinvestigate_creates_a_linked_case_with_previous_evidence(tmp_path):
    fake = FakeRunner([ok(), ok()])
    srv, data_dir = make(tmp_path, fake)
    _, report = call(srv, "investigate", input="Conexión a evil.com")
    first = report.split()[4]
    call(srv, "add_feedback", case_id=first, validated_classification="FALSE_POSITIVE", comment="era el escáner")

    is_error, text = call(srv, "reinvestigate", case_id=first, reason="El escáner no estaba activo ese día")
    assert not is_error
    second = text.split()[4]
    assert second != first and f"Reinvestigación del caso {first}." in text

    prompt = fake.calls[1]["prompt"]
    assert "Motivo: El escáner no estaba activo ese día" in prompt
    assert "Validación humana: FALSE_POSITIVE. era el escáner" in prompt
    assert "[observed] Alerta recibida (origen: input)" in prompt
    with closing(store.connect(data_dir / "soc.db")) as conn:
        assert store.get_case(conn, second)["case"]["parent_case_id"] == first
        assert store.get_case(conn, first)["verdict"]["classification"] == "TRUE_POSITIVE"   # el anterior no cambia


def test_reinvestigate_errors(tmp_path, monkeypatch):
    srv, data_dir = make(tmp_path)
    is_error, text = call(srv, "reinvestigate", case_id="SOC-NO")
    assert is_error and "No existe" in text

    with closing(store.connect(data_dir / "soc.db")) as conn:
        running = store.create_case(conn, "en curso")
    is_error, text = call(srv, "reinvestigate", case_id=running)
    assert is_error and "sigue en curso" in text

    monkeypatch.setenv("SOC_WORKFORCE_CHILD", "1")
    is_error, text = call(srv, "reinvestigate", case_id=running)
    assert is_error and "agentes internos" in text


def test_reinvestigation_context_is_cut_to_the_input_limit(tmp_path):
    base = settings(tmp_path)
    small = base.model_copy(update={"limits": base.limits.model_copy(update={"max_input_bytes": 400})})
    data_dir = tmp_path / "data"
    with closing(store.connect(data_dir / "soc.db")) as conn:
        case_id = store.create_case(conn, "alerta corta")
        for i in range(30):
            store.add_evidence(conn, case_id, "n1", 1, {"kind": "observed", "source": "input", "summary": f"evidencia {i} " * 5})
        store.close_case(conn, case_id, "closed", "resolved")
    fake = FakeRunner([ok()])
    srv = server.create_server(small, fake, data_dir, [])
    is_error, _ = call(srv, "reinvestigate", case_id=case_id)
    assert not is_error and "[... recortado ...]" in fake.calls[0]["prompt"]


# ---------------------------------------------------------------- get_metrics


def test_get_metrics_without_validated_cases(tmp_path):
    srv, _ = make(tmp_path)
    call(srv, "investigate", input="Conexión a evil.com")
    _, text = call(srv, "get_metrics")
    assert "Sin casos validados todavía" in text
    assert "| closed | 1 |" in text and "| TRUE_POSITIVE | 1 |" in text
    assert "(catálogo vacío)" in text


def test_get_metrics_with_validation_and_catalog(tmp_path):
    from catalog import Tool
    tool = Tool(power="threat-intelligence", server="gti-agentic", tool="ask_gti_agent", capability="x",
                permission="read_only", agents=["n1", "n2"], external=True, available=True)
    data_dir = tmp_path / "data"
    srv = server.create_server(settings(tmp_path), FakeRunner([ok()]), data_dir, [tool])
    _, report = call(srv, "investigate", input="Conexión a evil.com")
    call(srv, "add_feedback", case_id=report.split()[4], validated_classification="FALSE_POSITIVE")
    _, text = call(srv, "get_metrics")
    assert "| Falsos positivos (dijo TP y no lo era) | 1 |" in text
    assert "| threat-intelligence/gti-agentic | N1, N2 | 1 | 0 | 1/1 |" in text


def test_concurrent_cases_are_capped(tmp_path):
    import threading

    class SlowRunner:
        """Cuenta cuántos agentes corren a la vez."""
        def __init__(self):
            self.lock, self.running, self.peak = threading.Lock(), 0, 0

        def run(self, *args, **kwargs):
            with self.lock:
                self.running += 1
                self.peak = max(self.peak, self.running)
            time.sleep(0.5)
            with self.lock:
                self.running -= 1
            return ok()

    base = settings(tmp_path, sync_wait_s=0)
    capped = base.model_copy(update={"limits": base.limits.model_copy(update={"max_concurrent_cases": 2})})
    runner, data_dir = SlowRunner(), tmp_path / "data"
    srv = server.create_server(capped, runner, data_dir, [])
    for i in range(5):
        assert not call(srv, "investigate", input=f"alerta {i} 8.8.8.{i}")[0]

    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        with closing(store.connect(data_dir / "soc.db")) as conn:
            statuses = [c["status"] for c in store.search_cases(conn, limit=10)]
        if len(statuses) == 5 and "running" not in statuses:
            break
        time.sleep(0.2)
    assert statuses == ["closed"] * 5
    assert runner.peak == 2
