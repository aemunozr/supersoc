"""Almacenamiento de casos en SQLite.

Cada función recibe una conexión abierta con connect(). Todas las consultas son parametrizadas
(los valores van con "?", nunca pegados al texto SQL) para evitar inyección SQL.

La clasificación propuesta por el sistema se guarda en "verdicts" y la validada por una persona
en "feedback". Nunca se mezclan.
"""
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id                 TEXT PRIMARY KEY,
    created_at         TEXT NOT NULL,
    status             TEXT NOT NULL CHECK (status IN ('running', 'closed', 'failed')),
    stop_reason        TEXT,
    input_raw          TEXT NOT NULL,
    input_type         TEXT,
    dynamic_authorized INTEGER NOT NULL DEFAULT 0,
    parent_case_id     TEXT REFERENCES cases(id)   -- caso reinvestigado, si lo hay
);

CREATE TABLE IF NOT EXISTS entities (
    id         INTEGER PRIMARY KEY,
    case_id    TEXT NOT NULL REFERENCES cases(id),
    type       TEXT NOT NULL,
    value      TEXT NOT NULL,
    source     TEXT NOT NULL,            -- extractor, n1 o n2
    is_public  INTEGER,                  -- solo IPs: 1 pública, 0 privada
    ambiguous  INTEGER NOT NULL DEFAULT 0,
    UNIQUE (case_id, type, value)
);
CREATE INDEX IF NOT EXISTS idx_entities_value ON entities(value);

CREATE TABLE IF NOT EXISTS evidence (
    id               INTEGER PRIMARY KEY,
    case_id          TEXT NOT NULL REFERENCES cases(id),
    agent            TEXT NOT NULL,
    round            INTEGER NOT NULL,
    kind             TEXT NOT NULL CHECK (kind IN ('observed', 'inferred', 'unavailable')),
    source           TEXT NOT NULL,
    summary          TEXT NOT NULL,
    data             TEXT,
    is_reputation    INTEGER NOT NULL DEFAULT 0,
    fingerprint      TEXT,
    discarded_reason TEXT                -- si no es NULL, la evidencia se descartó y por qué
);

CREATE TABLE IF NOT EXISTS hypotheses (
    id        INTEGER PRIMARY KEY,
    case_id   TEXT NOT NULL REFERENCES cases(id),
    agent     TEXT NOT NULL,
    round     INTEGER NOT NULL,
    statement TEXT NOT NULL,
    status    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
    id          INTEGER PRIMARY KEY,
    case_id     TEXT NOT NULL REFERENCES cases(id),
    round       INTEGER NOT NULL,
    sender      TEXT NOT NULL,
    receiver    TEXT NOT NULL,
    type        TEXT NOT NULL,
    content     TEXT NOT NULL,
    fingerprint TEXT
);

CREATE TABLE IF NOT EXISTS agent_runs (
    id          INTEGER PRIMARY KEY,
    case_id     TEXT NOT NULL REFERENCES cases(id),
    agent       TEXT NOT NULL,
    round       INTEGER NOT NULL,
    attempt     INTEGER NOT NULL,
    session_id  TEXT,
    started_at  TEXT NOT NULL,
    duration_ms INTEGER,
    credits     REAL,
    exit_code   INTEGER,
    status      TEXT NOT NULL,
    stream_path TEXT
);

CREATE TABLE IF NOT EXISTS tool_calls (
    id            INTEGER PRIMARY KEY,
    run_id        INTEGER NOT NULL REFERENCES agent_runs(id),
    tool_id       TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('completed', 'failed', 'denied')),
    input_excerpt TEXT
);

CREATE TABLE IF NOT EXISTS limitations (
    id      INTEGER PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id),
    source  TEXT NOT NULL,               -- system, n1 o n2
    text    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS verdicts (
    case_id        TEXT PRIMARY KEY REFERENCES cases(id),
    classification TEXT NOT NULL,
    severity       TEXT NOT NULL,
    confidence     TEXT NOT NULL,
    rationale      TEXT NOT NULL,
    report_md      TEXT NOT NULL,
    created_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS feedback (
    id                       INTEGER PRIMARY KEY,
    case_id                  TEXT NOT NULL REFERENCES cases(id),
    validated_classification TEXT NOT NULL,
    comment                  TEXT,
    analyst                  TEXT,
    created_at               TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_findings (
    id         INTEGER PRIMARY KEY,
    case_id    TEXT NOT NULL REFERENCES cases(id),
    level      TEXT NOT NULL CHECK (level IN ('rules', 'llm')),
    severity   TEXT NOT NULL CHECK (severity IN ('high', 'medium', 'low')),
    code       TEXT NOT NULL,            -- tipo de problema: agent_timeout, contradiction...
    text       TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""

CLASSIFICATIONS = {"TRUE_POSITIVE", "FALSE_POSITIVE", "BENIGN_TRUE_POSITIVE", "INCONCLUSIVE"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(db_path: Path) -> sqlite3.Connection:
    """Abre la base (la crea si no existe) y deja el esquema listo.

    Cada hilo debe abrir su propia conexión.
    """
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=10)
    conn.row_factory = sqlite3.Row          # permite leer columnas por nombre: row["status"]
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    # Bases creadas antes de reinvestigate: se añade la columna sin tocar los datos.
    columns = {row[1] for row in conn.execute("PRAGMA table_info(cases)")}
    if "parent_case_id" not in columns:
        with conn:
            conn.execute("ALTER TABLE cases ADD COLUMN parent_case_id TEXT REFERENCES cases(id)")
    return conn


# ---------------------------------------------------------------- Escritura


def create_case(conn, input_raw: str, input_type: str | None = None, dynamic_authorized: bool = False,
                parent_case_id: str | None = None) -> str:
    """Crea un caso en estado "running" y devuelve su identificador (SOC-AAAAMMDD-xxxxxx)."""
    case_id = f"SOC-{datetime.now(timezone.utc):%Y%m%d}-{secrets.token_hex(3)}"
    with conn:
        conn.execute(
            "INSERT INTO cases (id, created_at, status, input_raw, input_type, dynamic_authorized, parent_case_id) "
            "VALUES (?, ?, 'running', ?, ?, ?, ?)",
            (case_id, _now(), input_raw, input_type, int(dynamic_authorized), parent_case_id),
        )
    return case_id


def close_stale_cases(conn, older_than_s: int) -> list[str]:
    """Cierra como "failed" los casos "running" creados hace más de older_than_s segundos.

    Un caso nunca dura más que case_timeout_s; si sigue "running" pasado ese tiempo, el proceso que lo
    investigaba se cortó (reinicio del servidor o de Kiro) y nadie lo va a cerrar.
    """
    limit = datetime.fromtimestamp(datetime.now(timezone.utc).timestamp() - older_than_s, timezone.utc)
    stale = [row["id"] for row in conn.execute(
        "SELECT id FROM cases WHERE status = 'running' AND created_at < ?", (limit.isoformat(timespec="seconds"),))]
    with conn:
        for case_id in stale:
            conn.execute("INSERT INTO limitations (case_id, source, text) VALUES (?, 'system', ?)",
                         (case_id, "La investigación se interrumpió (el proceso se detuvo antes de terminar) "
                                   "y el caso se cerró sin resultado. Repetirla con reinvestigate."))
            conn.execute("UPDATE cases SET status = 'failed', stop_reason = 'interrupted' WHERE id = ?", (case_id,))
    return stale


def close_case(conn, case_id: str, status: str, stop_reason: str | None) -> None:
    with conn:
        conn.execute("UPDATE cases SET status = ?, stop_reason = ? WHERE id = ?", (status, stop_reason, case_id))


def add_entities(conn, case_id: str, entities: list[dict], source: str) -> None:
    """Guarda entidades. Una entidad repetida en el mismo caso se ignora."""
    with conn:
        for e in entities:
            is_public = e.get("is_public")
            conn.execute(
                "INSERT OR IGNORE INTO entities (case_id, type, value, source, is_public, ambiguous) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (case_id, e["type"], e["value"], source,
                 None if is_public is None else int(is_public), int(e.get("ambiguous", False))),
            )


def add_evidence(conn, case_id: str, agent: str, round_: int, evidence: dict,
                 fingerprint: str | None = None, discarded_reason: str | None = None) -> int:
    with conn:
        cur = conn.execute(
            "INSERT INTO evidence (case_id, agent, round, kind, source, summary, data, is_reputation, "
            "fingerprint, discarded_reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (case_id, agent, round_, evidence["kind"], evidence["source"], evidence["summary"],
             evidence.get("data"), int(evidence.get("is_reputation", False)), fingerprint, discarded_reason),
        )
    return cur.lastrowid


def add_hypothesis(conn, case_id: str, agent: str, round_: int, statement: str, status: str) -> None:
    with conn:
        conn.execute(
            "INSERT INTO hypotheses (case_id, agent, round, statement, status) VALUES (?, ?, ?, ?, ?)",
            (case_id, agent, round_, statement, status),
        )


def add_message(conn, case_id: str, round_: int, sender: str, receiver: str,
                type_: str, content: str, fingerprint: str | None = None) -> None:
    with conn:
        conn.execute(
            "INSERT INTO messages (case_id, round, sender, receiver, type, content, fingerprint) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (case_id, round_, sender, receiver, type_, content, fingerprint),
        )


def add_agent_run(conn, case_id: str, agent: str, round_: int, attempt: int, status: str,
                  session_id: str | None = None, duration_ms: int | None = None, credits: float | None = None,
                  exit_code: int | None = None, stream_path: str | None = None,
                  tool_calls: list[dict] = ()) -> int:
    """Guarda una ejecución de agente y sus llamadas a herramientas. Devuelve el id de la ejecución."""
    with conn:
        cur = conn.execute(
            "INSERT INTO agent_runs (case_id, agent, round, attempt, session_id, started_at, duration_ms, "
            "credits, exit_code, status, stream_path) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (case_id, agent, round_, attempt, session_id, _now(), duration_ms, credits, exit_code, status, stream_path),
        )
        run_id = cur.lastrowid
        for call in tool_calls:
            conn.execute(
                "INSERT INTO tool_calls (run_id, tool_id, status, input_excerpt) VALUES (?, ?, ?, ?)",
                (run_id, call["tool_id"], call["status"], call.get("input_excerpt")),
            )
    return run_id


def add_limitation(conn, case_id: str, source: str, text: str) -> None:
    with conn:
        conn.execute("INSERT INTO limitations (case_id, source, text) VALUES (?, ?, ?)", (case_id, source, text))


def save_verdict(conn, case_id: str, classification: str, severity: str, confidence: str,
                 rationale: str, report_md: str) -> None:
    """Guarda la clasificación propuesta por el sistema (una por caso)."""
    if classification not in CLASSIFICATIONS:
        raise ValueError(f"Clasificación no válida: {classification}")
    with conn:
        conn.execute(
            "INSERT INTO verdicts (case_id, classification, severity, confidence, rationale, report_md, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (case_id, classification, severity, confidence, rationale, report_md, _now()),
        )


def add_feedback(conn, case_id: str, validated_classification: str,
                 comment: str | None = None, analyst: str | None = None) -> None:
    """Guarda la clasificación validada por una persona. Si hay varias, vale la más reciente."""
    if validated_classification not in CLASSIFICATIONS:
        raise ValueError(f"Clasificación no válida: {validated_classification}")
    if conn.execute("SELECT 1 FROM cases WHERE id = ?", (case_id,)).fetchone() is None:
        raise ValueError(f"No existe el caso {case_id}")
    with conn:
        conn.execute(
            "INSERT INTO feedback (case_id, validated_classification, comment, analyst, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (case_id, validated_classification, comment, analyst, _now()),
        )


# ---------------------------------------------------------------- Lectura


def _rows(conn, sql: str, params: tuple) -> list[dict]:
    return [dict(row) for row in conn.execute(sql, params)]


def get_case(conn, case_id: str) -> dict | None:
    """Devuelve el caso con todo lo asociado, o None si no existe."""
    case = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if case is None:
        return None
    runs = _rows(conn, "SELECT * FROM agent_runs WHERE case_id = ? ORDER BY id", (case_id,))
    for run in runs:
        run["tool_calls"] = _rows(conn, "SELECT tool_id, status, input_excerpt FROM tool_calls WHERE run_id = ?",
                                  (run["id"],))
    verdict = conn.execute("SELECT * FROM verdicts WHERE case_id = ?", (case_id,)).fetchone()
    return {
        "case": dict(case),
        "entities": _rows(conn, "SELECT * FROM entities WHERE case_id = ? ORDER BY id", (case_id,)),
        "evidence": _rows(conn, "SELECT * FROM evidence WHERE case_id = ? ORDER BY id", (case_id,)),
        "hypotheses": _rows(conn, "SELECT * FROM hypotheses WHERE case_id = ? ORDER BY id", (case_id,)),
        "messages": _rows(conn, "SELECT * FROM messages WHERE case_id = ? ORDER BY id", (case_id,)),
        "agent_runs": runs,
        "limitations": _rows(conn, "SELECT * FROM limitations WHERE case_id = ? ORDER BY id", (case_id,)),
        "verdict": dict(verdict) if verdict else None,
        "feedback": _rows(conn, "SELECT * FROM feedback WHERE case_id = ? ORDER BY id", (case_id,)),
    }


# Última clasificación validada de cada caso (NULL si nadie lo validó).
_LATEST_FEEDBACK = """
    (SELECT f.validated_classification FROM feedback f
     WHERE f.case_id = c.id ORDER BY f.id DESC LIMIT 1)
"""


def search_cases(conn, entity: str | None = None, classification: str | None = None,
                 validated_only: bool = False, exclude_case: str | None = None, limit: int = 20) -> list[dict]:
    """Busca casos anteriores. Cada resultado indica si su clasificación está validada por una persona.

    - entity: valor exacto de una entidad (IP, dominio, hash...), sin distinguir mayúsculas.
    - classification: filtra por la clasificación validada si existe; si no, por la propuesta.
    - validated_only: solo casos con feedback humano.
    - exclude_case: no devolver este caso (sirve para buscar el historial de un caso nuevo).
    """
    sql = f"""
        SELECT c.id, c.created_at, c.status,
               v.classification AS proposed_classification,
               {_LATEST_FEEDBACK} AS validated_classification
        FROM cases c LEFT JOIN verdicts v ON v.case_id = c.id
        WHERE 1 = 1
    """
    params: list = []
    if entity:
        sql += " AND c.id IN (SELECT case_id FROM entities WHERE value = ? COLLATE NOCASE)"
        params.append(entity)
    if exclude_case:
        sql += " AND c.id != ?"
        params.append(exclude_case)
    sql += " ORDER BY c.created_at DESC, c.rowid DESC"

    # shortcut: los filtros de clasificación se aplican en Python sobre todos los casos que coinciden;
    # basta para miles de casos. Pasarlos a SQL si la base crece mucho.
    results = []
    for row in _rows(conn, sql, tuple(params)):
        row["validated"] = row["validated_classification"] is not None
        effective = row["validated_classification"] or row["proposed_classification"]
        if validated_only and not row["validated"]:
            continue
        if classification and effective != classification:
            continue
        results.append(row)
        if len(results) == limit:
            break
    return results


def stats(conn) -> dict:
    """Cifras de operación de todos los casos (no de calidad: esas solo salen de los casos validados)."""
    def grouped(sql: str) -> dict:
        return {row[0] or "-": row[1] for row in conn.execute(sql)}

    runs = conn.execute("SELECT count(DISTINCT case_id), count(*), sum(credits), sum(duration_ms) "
                        "FROM agent_runs WHERE agent IN ('n1', 'n2')").fetchone()
    audit_credits = conn.execute("SELECT sum(credits) FROM agent_runs WHERE agent = 'auditor'").fetchone()[0]
    return {
        "cases_by_status": grouped("SELECT status, count(*) FROM cases GROUP BY status"),
        "stop_reasons": grouped("SELECT stop_reason, count(*) FROM cases GROUP BY stop_reason"),
        "proposed_classifications": grouped("SELECT classification, count(*) FROM verdicts GROUP BY classification"),
        "validated_cases": conn.execute("SELECT count(DISTINCT case_id) FROM feedback").fetchone()[0],
        "cases_with_runs": runs[0],
        "agent_runs": runs[1],
        "credits": round(runs[2] or 0, 3),
        "audit_credits": round(audit_credits or 0, 3),
        "model_seconds": round((runs[3] or 0) / 1000, 1),
        "tool_calls": grouped("SELECT status, count(*) FROM tool_calls GROUP BY status"),
    }


# ---------------------------------------------------------------- Auditoría


def replace_audit_findings(conn, case_id: str, level: str, findings: list[dict]) -> None:
    """Sustituye los hallazgos de un nivel ("rules" o "llm") de un caso: volver a auditar no duplica."""
    with conn:
        conn.execute("DELETE FROM audit_findings WHERE case_id = ? AND level = ?", (case_id, level))
        for f in findings:
            conn.execute(
                "INSERT INTO audit_findings (case_id, level, severity, code, text, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (case_id, level, f["severity"], f["code"], f["text"], _now()),
            )


def get_audit_findings(conn, case_id: str | None = None, limit: int = 200) -> list[dict]:
    """Hallazgos de auditoría, los más graves y recientes primero."""
    sql = ("SELECT * FROM audit_findings" + (" WHERE case_id = ?" if case_id else "")
           + " ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, id DESC LIMIT ?")
    return _rows(conn, sql, ((case_id, limit) if case_id else (limit,)))
