"""Servidor MCP soc-workforce (transporte STDIO) para el chat de Kiro IDE.

Herramientas: investigate, reinvestigate, get_case, search_cases, add_feedback, get_metrics.

Se ejecuta con:  .venv\\Scripts\\python.exe src\\server.py
stdout está reservado al protocolo MCP: los mensajes de log van a stderr y a data/server.log.
"""
import asyncio
import hashlib
import logging
import os
import sqlite3
import sys
import threading
from contextlib import closing
from pathlib import Path

from langgraph.checkpoint.sqlite import SqliteSaver
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

import audit
import catalog
import evaluate
import graph
import rules
import store
from models import PROJECT_DIR, Settings, load_settings
from runner import DemoRunner, KiroCliRunner

log = logging.getLogger("soc-workforce")

CLASSIFICATIONS = sorted(store.CLASSIFICATIONS)

# ---------------------------------------------------------------- Archivos autorizados

# Primeros bytes de cada tipo de archivo (magic number) y las extensiones que le corresponden.
MAGIC_NUMBERS = [
    (b"MZ", "ejecutable de Windows (PE)", {"exe", "dll", "sys", "scr", "com", "cpl", "ocx", "drv"}),
    (b"\x7fELF", "ejecutable de Linux (ELF)", {"elf", "so", "bin", "o"}),
    (b"%PDF", "documento PDF", {"pdf"}),
    (b"PK\x03\x04", "ZIP u Office moderno", {"zip", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "jar", "apk"}),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "Office antiguo (OLE)", {"doc", "xls", "ppt", "msg", "msi"}),
    (b"7z\xbc\xaf\x27\x1c", "archivo 7z", {"7z"}),
    (b"Rar!", "archivo RAR", {"rar"}),
    (b"\x1f\x8b", "archivo GZIP", {"gz", "tgz"}),
    (b"{\\rtf", "documento RTF", {"rtf", "doc"}),
]


def _authorized_dirs(settings: Settings) -> list[Path]:
    dirs = []
    for raw in settings.paths.authorized_file_dirs:
        path = Path(os.path.expandvars(raw))       # permite %USERPROFILE%\...
        dirs.append((path if path.is_absolute() else PROJECT_DIR / path).resolve())
    return dirs


def describe_file(file_path: str, settings: Settings) -> str:
    """Comprueba que el archivo está autorizado y devuelve su descripción para la investigación.

    El archivo nunca se ejecuta: solo se leen sus bytes para el hash y el tipo real.
    """
    path = Path(os.path.expandvars(file_path)).resolve()
    allowed = _authorized_dirs(settings)
    if not any(path.is_relative_to(folder) for folder in allowed):
        raise ToolError(f"El archivo no está en una carpeta autorizada (paths.authorized_file_dirs). "
                        f"Carpetas autorizadas: {[str(d) for d in allowed] or 'ninguna'}.")
    if not path.is_file():
        raise ToolError(f"No existe el archivo {path}.")

    sha256 = hashlib.sha256()
    with open(path, "rb") as f:
        header = f.read(16)
        sha256.update(header)
        for block in iter(lambda: f.read(1024 * 1024), b""):
            sha256.update(block)

    extension = path.suffix.lower().lstrip(".")
    real_type, expected = "desconocido (no coincide con ningún tipo conocido)", None
    for magic, name, extensions in MAGIC_NUMBERS:
        if header.startswith(magic):
            real_type, expected = name, extensions
            break
    lines = [
        "[Archivo autorizado para análisis]",
        f"Nombre: {path.name}",
        f"Tamaño: {path.stat().st_size} bytes",
        f"SHA256: {sha256.hexdigest()}",
        f"Tipo real según sus primeros bytes: {real_type}",
    ]
    if expected is not None and extension not in expected:
        lines.append(f"ATENCIÓN: la extensión .{extension or '(sin extensión)'} no corresponde al tipo real "
                     f"({real_type}). Posible archivo disfrazado.")
    return "\n".join(lines)


# ---------------------------------------------------------------- Servidor


_tld_lock = threading.Lock()


def refresh_tlds_in_background() -> None:
    """Comprueba en segundo plano si la lista de TLD tiene más de un día y la actualiza. No bloquea casos."""
    def work():
        if _tld_lock.acquire(blocking=False):          # una sola actualización a la vez
            try:
                log.info("Lista de TLD de IANA: %s", rules.refresh_tlds())
            finally:
                _tld_lock.release()
    threading.Thread(target=work, daemon=True, name="tld-refresh").start()


def create_server(settings: Settings, runner, data_dir: Path, tools: list, refresh_tlds: bool = False) -> MCPServer:
    """Crea el servidor con sus herramientas. Las pruebas lo usan con un runner simulado.

    refresh_tlds: actualizar a diario la lista de TLD de IANA (solo el servidor real; las pruebas no usan red).
    """
    db_path = data_dir / "soc.db"
    server = MCPServer(
        "soc-workforce",
        instructions=("SOC agéntico: usa investigate para analizar alertas, IOC, logs o correos; "
                      "reinvestigate para repetir un caso cerrado con nueva información; "
                      "get_case para ver un caso; search_cases para buscar casos anteriores; "
                      "add_feedback para validar una clasificación; get_metrics para calidad, costo y catálogo."),
    )

    # Las fuentes (NG-SIEM sobre todo) se vuelven lentas con muchos casos a la vez: el resto espera turno.
    # El tiempo del caso empieza a contar en run_case, así que la espera no le resta tiempo.
    slots = threading.Semaphore(settings.limits.max_concurrent_cases)

    def run_in_background(case_id: str) -> None:
        if not slots.acquire(blocking=False):
            log.info("Caso %s en espera: hay %d casos en curso", case_id, settings.limits.max_concurrent_cases)
            slots.acquire()
        try:
            with closing(sqlite3.connect(data_dir / "checkpoints.db", check_same_thread=False)) as conn:
                reason = graph.run_case(case_id, settings, runner, tools, data_dir, checkpointer=SqliteSaver(conn))
        finally:
            slots.release()
        log.info("Caso %s cerrado: %s", case_id, reason)
        # La auditoría nunca debe romper ni retrasar el resultado del caso: va después y con sus propios errores.
        try:
            reviewer = runner if settings.audit.llm_review and isinstance(runner, KiroCliRunner) else None
            found = audit.audit_case(db_path, case_id, settings, reviewer)
            log.info("Auditoría de %s: %d hallazgos", case_id, len(found))
        except Exception:
            log.exception("Falló la auditoría de %s", case_id)

    def case_text(case_id: str) -> str:
        with closing(store.connect(db_path)) as conn:
            case = store.get_case(conn, case_id)
        if case is None:
            raise ToolError(f"No existe el caso {case_id}.")
        if case["verdict"]:
            text = case["verdict"]["report_md"]
            if case["feedback"]:
                last = case["feedback"][-1]
                text += (f"\n## Validación humana\n{last['validated_classification']} "
                         f"({last['created_at']}). {last['comment'] or ''}\n")
            with closing(store.connect(db_path)) as conn:
                findings = store.get_audit_findings(conn, case_id)
            if findings:
                text += "\n## Auditoría del proceso\n" + "\n".join(
                    f"- [{f['severity']}] ({'reglas' if f['level'] == 'rules' else 'LLM'}) {f['code']}: {f['text']}"
                    for f in findings) + "\n"
            return text
        info = case["case"]
        if info["status"] == "running":
            return (f"El caso {case_id} sigue en curso ({len(case['agent_runs'])} ejecuciones de agente hasta ahora). "
                    f"Vuelve a consultarlo con get_case en unos minutos.")
        limits = "\n".join(f"- {l['text']}" for l in case["limitations"])
        return f"El caso {case_id} terminó con estado {info['status']} ({info['stop_reason']}).\n{limits}"

    @server.tool()
    async def investigate(input: str, file_path: str | None = None, dynamic_authorized: bool = False) -> str:
        """Investiga una alerta, IOC (IP, dominio, URL, hash), log, evento, correo sospechoso o pregunta.

        input: el texto a investigar, tal cual.
        file_path: ruta de un archivo a analizar; solo se acepta dentro de las carpetas autorizadas.
        dynamic_authorized: true solo si autorizas explícitamente análisis dinámico en entorno aislado.
        Devuelve el informe. Si tarda más que la espera configurada, devuelve el identificador del caso
        para consultarlo después con get_case.
        """
        reject_child_process()
        text = input
        if file_path:
            text += "\n\n" + describe_file(file_path, settings)
        return await launch(text, dynamic_authorized)

    @server.tool()
    async def reinvestigate(case_id: str, reason: str | None = None, dynamic_authorized: bool = False) -> str:
        """Abre un caso nuevo sobre la misma entrada que un caso cerrado, con sus evidencias como históricas.

        reason: qué cambió o qué hay que revisar (por ejemplo, nueva información o una validación en desacuerdo).
        El caso anterior no se modifica.
        """
        reject_child_process()
        with closing(store.connect(db_path)) as conn:
            previous = store.get_case(conn, case_id)
        if previous is None:
            raise ToolError(f"No existe el caso {case_id}.")
        if previous["case"]["status"] == "running":
            raise ToolError(f"El caso {case_id} sigue en curso. Espera a que termine para reinvestigarlo.")
        text = previous["case"]["input_raw"] + "\n\n" + reinvestigation_context(previous, reason)
        return await launch(text, dynamic_authorized, parent_case_id=case_id)

    def reject_child_process() -> None:
        if os.environ.get("SOC_WORKFORCE_CHILD"):
            raise ToolError("Llamada rechazada: los agentes internos no pueden abrir investigaciones.")

    def reinvestigation_context(previous: dict, reason: str | None) -> str:
        """Resumen del caso anterior. Va dentro de la entrada, así que el agente lo trata como datos."""
        info = previous["case"]
        verdict = previous["verdict"]
        lines = [f"[Reinvestigación del caso {info['id']}]", f"Motivo: {reason or 'no indicado'}"]
        if verdict:
            lines.append(f"Clasificación propuesta antes: {verdict['classification']} "
                         f"(confianza {verdict['confidence']}, sin validar salvo que se indique abajo).")
        if previous["feedback"]:
            last = previous["feedback"][-1]
            lines.append(f"Validación humana: {last['validated_classification']}. {last['comment'] or ''}".strip())
        lines.append("Evidencias del caso anterior (históricas: vuelve a comprobarlas, no son prueba actual):")
        for e in [e for e in previous["evidence"] if not e["discarded_reason"]][:50]:
            lines.append(f"- [{e['kind']}] {e['summary']} (origen: {e['source']})")
        if previous["limitations"]:
            lines.append("Limitaciones del caso anterior:")
            lines += [f"- {l['text']}" for l in previous["limitations"][:20]]
        text = "\n".join(lines)
        # El resumen se recorta si la entrada completa superaría el tamaño máximo permitido.
        room = settings.limits.max_input_bytes - len(info["input_raw"].encode("utf-8")) - 100
        if len(text.encode("utf-8")) > room:
            text = text.encode("utf-8")[:max(0, room)].decode("utf-8", errors="ignore") + "\n[... recortado ...]"
        return text

    async def launch(text: str, dynamic_authorized: bool, parent_case_id: str | None = None) -> str:
        """Crea el caso, lo investiga en segundo plano y espera hasta sync_wait_s."""
        if refresh_tlds:
            refresh_tlds_in_background()    # solo descarga si la lista tiene más de un día
        try:
            case_id = graph.start_case(text, settings, data_dir, dynamic_authorized, parent_case_id)
        except ValueError as exc:
            raise ToolError(str(exc)) from exc
        log.info("Caso %s creado%s", case_id, f" (reinvestiga {parent_case_id})" if parent_case_id else "")

        worker = threading.Thread(target=run_in_background, args=(case_id,), daemon=True, name=case_id)
        worker.start()
        waited = 0.0
        while worker.is_alive() and waited < settings.server.sync_wait_s:
            await asyncio.sleep(0.5)
            waited += 0.5
        if worker.is_alive():
            return (f"Caso {case_id} creado. La investigación sigue en curso: consúltala con "
                    f"get_case(\"{case_id}\") en unos minutos.")
        return case_text(case_id)

    @server.tool()
    def audit_cases(case_id: str | None = None, severity: str | None = None, limit: int = 50) -> str:
        """Problemas del propio sistema detectados en casos cerrados (reglas y revisión con LLM).

        case_id: solo ese caso. severity: high, medium o low. Sirve para decidir qué mejorar.
        """
        if severity and severity not in ("high", "medium", "low"):
            raise ToolError("severity debe ser high, medium o low.")
        with closing(store.connect(db_path)) as conn:
            findings = store.get_audit_findings(conn, case_id, limit=max(1, min(limit, 500)))
            recurring = audit.recurring_failures(conn)
        if severity:
            findings = [f for f in findings if f["severity"] == severity]
        lines = ["| Caso | Gravedad | Nivel | Tipo | Detalle |", "|---|---|---|---|---|"]
        for f in findings:
            detail = f["text"].replace("|", "/").replace("\n", " ")
            lines.append(f"| {f['case_id']} | {f['severity']} | {'reglas' if f['level'] == 'rules' else 'LLM'} "
                         f"| {f['code']} | {detail} |")
        text = "\n".join(lines) if findings else "Sin hallazgos de auditoría."
        if recurring:
            text += "\n\n**Herramientas que fallan en varios casos**\n\n" + "\n".join(
                f"- `{r['tool_id']}`: {r['cases']} casos, {r['calls']} llamadas fallidas" for r in recurring)
        return text

    @server.tool()
    def get_metrics() -> str:
        """Métricas de calidad (solo casos validados por una persona), de operación y estado del catálogo."""
        with closing(store.connect(db_path)) as conn:
            numbers = store.stats(conn)
        rows = evaluate.validated_rows(db_path)
        parts = ["# Métricas de SOC Workforce", "## Calidad (contra la validación humana)"]
        if rows:
            parts.append(evaluate.format_report(evaluate.compute_metrics(rows)))
        else:
            parts.append("Sin casos validados todavía: valida casos con add_feedback para medir la calidad.")

        def table(title: str, values: dict) -> str:
            lines = [f"**{title}**", "", "| Valor | Casos |", "|---|---|"]
            lines += [f"| {key} | {count} |" for key, count in values.items()] or ["| - | 0 |"]
            return "\n".join(lines)

        with_runs = numbers["cases_with_runs"]
        per_case = f" ({numbers['credits'] / with_runs:.3f} por caso)" if with_runs else ""
        parts += [
            "## Operación (todos los casos)",
            table("Estado", numbers["cases_by_status"]),
            table("Motivo de cierre", numbers["stop_reasons"]),
            table("Clasificación propuesta por los agentes", numbers["proposed_classifications"]),
            table("Llamadas a herramientas", numbers["tool_calls"]),
            f"Casos validados: {numbers['validated_cases']}. Ejecuciones de agentes: {numbers['agent_runs']}. "
            f"Créditos: {numbers['credits']}{per_case}. Tiempo de modelo: {numbers['model_seconds']} s.",
            "## Catálogo de herramientas",
        ]

        servers: dict[str, list] = {}
        for t in tools:
            servers.setdefault(f"{t.power}/{t.server}", []).append(t)
        catalog_lines = ["| Servidor | Agentes | read_only | write | Disponibles |", "|---|---|---|---|---|"]
        for name, group in servers.items():
            agents_text = ", ".join(sorted({a.upper() for t in group for a in t.agents}))
            read_only = sum(t.permission == "read_only" for t in group)
            write = sum(t.permission == "write" for t in group)
            available = sum(t.available for t in group)
            catalog_lines.append(f"| {name} | {agents_text} | {read_only} | {write} | {available}/{len(group)} |")
        if not servers:
            catalog_lines.append("| (catálogo vacío) | - | 0 | 0 | 0 |")
        parts.append("\n".join(catalog_lines))

        with closing(store.connect(db_path)) as conn:
            counts = conn.execute("SELECT severity, count(*) FROM audit_findings GROUP BY severity").fetchall()
            audited = conn.execute("SELECT count(DISTINCT case_id) FROM audit_findings").fetchone()[0]
        by_severity = {row[0]: row[1] for row in counts}
        parts += ["## Auditoría del proceso",
                  f"Hallazgos: {by_severity.get('high', 0)} graves, {by_severity.get('medium', 0)} medios, "
                  f"{by_severity.get('low', 0)} leves, en {audited} casos. Créditos de la revisión con LLM: "
                  f"{numbers['audit_credits']}. Detalle con audit_cases."]
        return "\n\n".join(parts)

    @server.tool()
    def get_case(case_id: str) -> str:
        """Devuelve el informe de un caso, o su estado si aún está en curso."""
        return case_text(case_id)

    @server.tool()
    def search_cases(entity: str | None = None, classification: str | None = None,
                     validated_only: bool = False, limit: int = 20) -> str:
        """Busca casos anteriores.

        entity: valor exacto de una IP, dominio, hash, URL, correo o archivo.
        classification: TRUE_POSITIVE, FALSE_POSITIVE, BENIGN_TRUE_POSITIVE o INCONCLUSIVE.
        validated_only: solo casos con clasificación validada por una persona.
        """
        if classification and classification not in store.CLASSIFICATIONS:
            raise ToolError(f"Clasificación no válida. Usa una de: {CLASSIFICATIONS}.")
        with closing(store.connect(db_path)) as conn:
            found = store.search_cases(conn, entity=entity, classification=classification,
                                       validated_only=validated_only, limit=max(1, min(limit, 100)))
        if not found:
            return "No se encontraron casos."
        lines = ["| Caso | Fecha | Estado | Propuesta (agentes) | Validada (persona) |", "|---|---|---|---|---|"]
        for c in found:
            lines.append(f"| {c['id']} | {c['created_at']} | {c['status']} | "
                         f"{c['proposed_classification'] or '-'} | {c['validated_classification'] or 'sin validar'} |")
        return "\n".join(lines)

    @server.tool()
    def add_feedback(case_id: str, validated_classification: str, comment: str | None = None,
                     analyst: str | None = None) -> str:
        """Registra la clasificación validada por una persona para un caso.

        validated_classification: TRUE_POSITIVE, FALSE_POSITIVE, BENIGN_TRUE_POSITIVE o INCONCLUSIVE.
        """
        if validated_classification not in store.CLASSIFICATIONS:
            raise ToolError(f"Clasificación no válida. Usa una de: {CLASSIFICATIONS}.")
        with closing(store.connect(db_path)) as conn:
            try:
                store.add_feedback(conn, case_id, validated_classification, comment, analyst)
            except ValueError as exc:
                raise ToolError(str(exc)) from exc
        return f"Validación registrada: {case_id} = {validated_classification}."

    return server


def main() -> None:
    settings = load_settings()
    data_dir = PROJECT_DIR / settings.paths.data_dir
    data_dir.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=[logging.StreamHandler(sys.stderr), logging.FileHandler(data_dir / "server.log", encoding="utf-8")],
    )
    tools = catalog.check_availability(catalog.load_catalog())
    external = {t.trust_id for t in tools if t.external}
    runner = DemoRunner() if settings.agents.runner == "demo" else KiroCliRunner(settings, external)
    log.info("Iniciando soc-workforce (runner=%s, herramientas autorizables=%d)", settings.agents.runner,
             sum(1 for t in tools if t.available and t.permission == "read_only"))
    refresh_tlds_in_background()
    with closing(store.connect(data_dir / "soc.db")) as conn:
        # Margen de 5 minutos sobre el máximo de un caso, por si otro proceso sigue investigando.
        for case_id in store.close_stale_cases(conn, settings.limits.case_timeout_s + 300):
            log.warning("Caso %s interrumpido: cerrado como failed", case_id)
    create_server(settings, runner, data_dir, tools, refresh_tlds=True).run(transport="stdio")


if __name__ == "__main__":
    main()
