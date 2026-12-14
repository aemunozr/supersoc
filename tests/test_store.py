import sqlite3
from contextlib import closing

import pytest

import store


@pytest.fixture
def conn(tmp_path):
    connection = store.connect(tmp_path / "soc.db")
    yield connection
    connection.close()


def new_case_with_entity(conn, value, verdict=None, feedback=None):
    case_id = store.create_case(conn, f"alerta sobre {value}")
    store.add_entities(conn, case_id, [{"type": "domain", "value": value}], "extractor")
    if verdict:
        store.save_verdict(conn, case_id, verdict, "low", "medium", "motivo", "# informe")
    if feedback:
        store.add_feedback(conn, case_id, feedback, "revisado")
    return case_id


def test_create_and_get_case(conn):
    case_id = store.create_case(conn, "8.8.8.8 en alerta", "ip")
    assert case_id.startswith("SOC-")
    case = store.get_case(conn, case_id)
    assert case["case"]["status"] == "running"
    assert case["case"]["input_raw"] == "8.8.8.8 en alerta"
    assert case["verdict"] is None and case["feedback"] == []


def test_missing_case_returns_none(conn):
    assert store.get_case(conn, "SOC-NO-EXISTE") is None


def test_original_input_is_stored_unchanged(conn):
    raw = "hxxps://evil[.]com\n\t'; DROP TABLE cases; --"
    case_id = store.create_case(conn, raw)
    assert store.get_case(conn, case_id)["case"]["input_raw"] == raw
    assert conn.execute("SELECT count(*) FROM cases").fetchone()[0] == 1   # la tabla sigue ahí


def test_entities_keep_flags_and_ignore_duplicates(conn):
    case_id = store.create_case(conn, "x")
    entities = [
        {"type": "ip", "value": "10.0.0.1", "is_public": False},
        {"type": "domain", "value": "evil.zip", "is_public": None, "ambiguous": True},
        {"type": "ip", "value": "10.0.0.1", "is_public": False},
    ]
    store.add_entities(conn, case_id, entities, "extractor")
    saved = store.get_case(conn, case_id)["entities"]
    assert [(e["value"], e["is_public"], e["ambiguous"]) for e in saved] == [
        ("10.0.0.1", 0, 0),
        ("evil.zip", None, 1),
    ]


def test_agent_run_with_tool_calls(conn):
    case_id = store.create_case(conn, "x")
    store.add_agent_run(conn, case_id, "n1", 1, 1, "ok", session_id="sess_1", credits=0.03,
                        tool_calls=[{"tool_id": "@power-a-b/c", "status": "completed"},
                                    {"tool_id": "@power-a-b/d", "status": "denied"}])
    run = store.get_case(conn, case_id)["agent_runs"][0]
    assert run["credits"] == 0.03
    assert [c["status"] for c in run["tool_calls"]] == ["completed", "denied"]


def test_invalid_values_are_rejected_by_the_database(conn):
    case_id = store.create_case(conn, "x")
    with pytest.raises(sqlite3.IntegrityError):
        store.add_evidence(conn, case_id, "n1", 1, {"kind": "guess", "source": "input", "summary": "x"})
    with pytest.raises(sqlite3.IntegrityError):
        store.add_evidence(conn, "SOC-NO-EXISTE", "n1", 1, {"kind": "observed", "source": "input", "summary": "x"})


def test_proposed_and_validated_classifications_are_separate(conn):
    case_id = new_case_with_entity(conn, "evil.com", verdict="FALSE_POSITIVE", feedback="TRUE_POSITIVE")
    case = store.get_case(conn, case_id)
    assert case["verdict"]["classification"] == "FALSE_POSITIVE"
    assert case["feedback"][0]["validated_classification"] == "TRUE_POSITIVE"


def test_invalid_classification_is_rejected(conn):
    case_id = store.create_case(conn, "x")
    with pytest.raises(ValueError):
        store.save_verdict(conn, case_id, "MALICIOUS", "low", "low", "x", "x")
    with pytest.raises(ValueError):
        store.add_feedback(conn, case_id, "MALICIOUS")


def test_feedback_for_missing_case_is_rejected(conn):
    with pytest.raises(ValueError, match="No existe"):
        store.add_feedback(conn, "SOC-NO-EXISTE", "TRUE_POSITIVE")


def test_latest_feedback_wins(conn):
    case_id = new_case_with_entity(conn, "evil.com", verdict="INCONCLUSIVE", feedback="FALSE_POSITIVE")
    store.add_feedback(conn, case_id, "TRUE_POSITIVE", "corrección")
    found = store.search_cases(conn, entity="evil.com")[0]
    assert found["validated_classification"] == "TRUE_POSITIVE"


def test_history_marks_validated_and_unvalidated_cases(conn):
    validated = new_case_with_entity(conn, "evil.com", verdict="FALSE_POSITIVE", feedback="FALSE_POSITIVE")
    proposed = new_case_with_entity(conn, "evil.com", verdict="FALSE_POSITIVE")
    new_case_with_entity(conn, "other.com", verdict="TRUE_POSITIVE")

    found = {c["id"]: c for c in store.search_cases(conn, entity="EVIL.COM")}
    assert set(found) == {validated, proposed}
    assert found[validated]["validated"] is True
    assert found[proposed]["validated"] is False
    assert found[proposed]["validated_classification"] is None


def test_history_filters(conn):
    validated = new_case_with_entity(conn, "evil.com", verdict="FALSE_POSITIVE", feedback="TRUE_POSITIVE")
    proposed = new_case_with_entity(conn, "evil.com", verdict="FALSE_POSITIVE")
    current = new_case_with_entity(conn, "evil.com")

    assert [c["id"] for c in store.search_cases(conn, entity="evil.com", validated_only=True)] == [validated]
    # El filtro usa la clasificación validada cuando existe: el caso validado como TP ya no cuenta como FP.
    assert [c["id"] for c in store.search_cases(conn, classification="FALSE_POSITIVE")] == [proposed]
    assert current not in [c["id"] for c in store.search_cases(conn, entity="evil.com", exclude_case=current)]


def test_limit_applies_after_filters(conn):
    validated = new_case_with_entity(conn, "evil.com", verdict="FALSE_POSITIVE", feedback="FALSE_POSITIVE")
    for _ in range(3):
        new_case_with_entity(conn, "evil.com", verdict="FALSE_POSITIVE")   # más recientes, sin validar
    found = store.search_cases(conn, entity="evil.com", validated_only=True, limit=1)
    assert [c["id"] for c in found] == [validated]


def test_old_database_gets_the_new_column_without_losing_data(tmp_path):
    old = tmp_path / "old.db"
    with closing(sqlite3.connect(old)) as raw:
        raw.executescript("""
            CREATE TABLE cases (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, status TEXT NOT NULL, stop_reason TEXT,
                                input_raw TEXT NOT NULL, input_type TEXT, dynamic_authorized INTEGER NOT NULL DEFAULT 0);
            INSERT INTO cases VALUES ('SOC-OLD', '2026-12-01', 'closed', 'resolved', 'alerta antigua', NULL, 0);
        """)
    connection = store.connect(old)
    case = store.get_case(connection, "SOC-OLD")["case"]
    assert case["input_raw"] == "alerta antigua" and case["parent_case_id"] is None
    connection.close()


def test_stale_running_cases_are_closed(conn):
    old = store.create_case(conn, "cortado")
    with conn:
        conn.execute("UPDATE cases SET created_at = '2026-01-01T00:00:00+00:00' WHERE id = ?", (old,))
    recent = store.create_case(conn, "en curso de verdad")
    finished = store.create_case(conn, "terminado")
    store.close_case(conn, finished, "closed", "resolved")
    with conn:
        conn.execute("UPDATE cases SET created_at = '2026-01-01T00:00:00+00:00' WHERE id = ?", (finished,))

    assert store.close_stale_cases(conn, 1500) == [old]
    case = store.get_case(conn, old)
    assert (case["case"]["status"], case["case"]["stop_reason"]) == ("failed", "interrupted")
    assert "se interrumpió" in case["limitations"][0]["text"]
    assert store.get_case(conn, recent)["case"]["status"] == "running"
    assert store.get_case(conn, finished)["case"]["stop_reason"] == "resolved"


def test_stats(conn):
    case_id = new_case_with_entity(conn, "evil.com", verdict="TRUE_POSITIVE", feedback="TRUE_POSITIVE")
    store.close_case(conn, case_id, "closed", "resolved")
    store.add_agent_run(conn, case_id, "n1", 0, 1, "ok", credits=0.2, duration_ms=1500,
                        tool_calls=[{"tool_id": "@a/b/c", "status": "completed"}])
    numbers = store.stats(conn)
    assert numbers["cases_by_status"] == {"closed": 1}
    assert numbers["proposed_classifications"] == {"TRUE_POSITIVE": 1}
    assert (numbers["validated_cases"], numbers["credits"], numbers["model_seconds"]) == (1, 0.2, 1.5)
    assert numbers["tool_calls"] == {"completed": 1}


def test_close_case(conn):
    case_id = store.create_case(conn, "x")
    store.close_case(conn, case_id, "closed", "max_rounds")
    case = store.get_case(conn, case_id)["case"]
    assert (case["status"], case["stop_reason"]) == ("closed", "max_rounds")
