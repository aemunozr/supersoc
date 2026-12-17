"""Ejecución de los agentes N1 y N2 como subprocesos de kiro-cli.

KiroCliRunner lanza:
    kiro-cli chat --v3 --no-interactive --agent soc-n1 --model ... --output-format stream-json --trust-tools=<lista>
con el prompt por stdin, lee los eventos JSON línea a línea, guarda el stream en un archivo,
cuenta las llamadas a herramientas y corta el proceso (con todos sus hijos) si se pasa del
tiempo o del presupuesto.

FakeRunner devuelve respuestas preparadas: lo usan las pruebas y la evaluación sin gastar créditos.
"""
import json
import os
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

from models import PROJECT_DIR, Settings

RunStatus = Literal["ok", "timeout", "budget_exceeded", "auth_error", "error"]

# Mensajes con los que kiro-cli indica que no hay sesión iniciada.
AUTH_ERROR_MARKERS = ("not logged in", "kiro-cli login", "no valid credentials")
# Mensajes con los que se rechaza una herramienta: kiro-cli (no está en --trust-tools) o el hook tool_guard.py.
DENIED_MARKERS = ("rejected this tool call", "does not allow this call", "intercepted by pretooluse hooks")
# El hook tool_guard.py dice qué herramienta bloqueó: "[soc-guard] bloqueada @power/servidor/herramienta: ...".
GUARD_RE = re.compile(r"\[soc-guard\] bloqueada (\S+?):")
# Título con el que aparece en el stream una llamada a un Power bloqueada antes de ejecutarse.
POWERS_TITLE = "Kiro Powers"


class ToolCall(BaseModel):
    tool_id: str                       # tal como aparece en el stream: @power/servidor/herramienta
    status: Literal["completed", "failed", "denied"]
    input_excerpt: str | None = None


class RunResult(BaseModel):
    status: RunStatus
    final_text: str = ""
    session_id: str | None = None
    duration_ms: int | None = None
    credits: float | None = None
    exit_code: int | None = None
    error: str | None = None
    tool_calls: list[ToolCall] = []
    stream_path: str | None = None

    @property
    def completed_tools(self) -> list[str]:
        return [c.tool_id for c in self.tool_calls if c.status == "completed"]


# ---------------------------------------------------------------- Lectura del stream


def _tool_update(event: dict) -> dict | None:
    """Devuelve el evento de herramienta si lo es (tool_call o tool_call_update), o None."""
    if event.get("type") != "sessionUpdate":
        return None
    update = event.get("data", {}).get("update", {})
    if update.get("sessionUpdate") not in ("tool_call", "tool_call_update"):
        return None
    return update


def _is_real_tool(title: str | None) -> bool:
    # "Tool Load" y "Load Resource" son pasos internos de Kiro; las herramientas MCP empiezan por "@".
    # "Kiro Powers" es una llamada a un Power que se bloqueó antes de ejecutarse: también cuenta.
    return bool(title) and (title.startswith("@") or title == POWERS_TITLE)


def parse_stream(lines: list[str], stderr: str = "", exit_code: int | None = 0) -> RunResult:
    """Convierte las líneas JSON de stream-json en un RunResult."""
    calls: dict[str, dict] = {}        # toolCallId -> {tool_id, status, input}
    result = {"status": "error", "final_text": "", "session_id": None, "duration_ms": None,
              "credits": None, "error": None}

    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            continue                   # línea que no es JSON: se ignora
        kind = event.get("type")
        data = event.get("data", {})
        # Casi todos los eventos llevan sessionId: así se conoce aunque el proceso se corte antes de terminar.
        if isinstance(data, dict) and data.get("sessionId") and not result["session_id"]:
            result["session_id"] = data["sessionId"]

        update = _tool_update(event)
        if update:
            call_id = update.get("toolCallId")
            title = update.get("title")
            if call_id and _is_real_tool(title):
                call = calls.setdefault(call_id, {"tool_id": title, "status": "failed", "input": None})
                if update.get("rawInput") is not None:
                    call["input"] = json.dumps(update["rawInput"], ensure_ascii=False)[:300]
                status = update.get("status")
                if status == "completed":
                    call["status"] = "completed"
                elif status == "failed":
                    output = json.dumps(update.get("rawOutput"), ensure_ascii=False)
                    call["status"] = "denied" if any(m in output.lower() for m in DENIED_MARKERS) else "failed"
                    blocked = GUARD_RE.search(output)
                    if blocked:
                        call["tool_id"] = blocked.group(1)
                    elif call["tool_id"] == POWERS_TITLE:
                        call["tool_id"] = "kiro_powers (herramienta no identificada)"
        elif kind == "metadata":
            usage = data.get("meteringUsage") or []
            result["credits"] = sum(u.get("value", 0) for u in usage if u.get("unit") == "credit")
            result["duration_ms"] = data.get("turnDurationMs")
            result["session_id"] = data.get("sessionId") or result["session_id"]
        elif kind == "runFinished":
            result["final_text"] = data.get("finalText") or ""
            result["session_id"] = data.get("sessionId") or result["session_id"]
            result["status"] = "ok" if data.get("status") == "success" else "error"
            if result["status"] == "error":
                result["error"] = f"runFinished con estado {data.get('status')}"
        elif kind == "runError":
            result["status"] = "error"
            result["error"] = data.get("message") or "runError sin mensaje"
            result["session_id"] = data.get("sessionId") or result["session_id"]

    text_to_check = (stderr + " " + (result["error"] or "")).lower()
    if result["status"] != "ok" and any(m in text_to_check for m in AUTH_ERROR_MARKERS):
        result["status"] = "auth_error"
        result["error"] = "Kiro CLI no tiene sesión iniciada. Ejecuta: kiro-cli login"
    elif result["status"] == "error" and not result["error"]:
        result["error"] = f"kiro-cli terminó sin resultado (código {exit_code}). {stderr.strip()[:300]}"

    tool_calls = [ToolCall(tool_id=c["tool_id"], status=c["status"], input_excerpt=c["input"])
                  for c in calls.values()]
    return RunResult(exit_code=exit_code, tool_calls=tool_calls, **result)


# ---------------------------------------------------------------- Procesos


def kill_tree(process: subprocess.Popen) -> None:
    """Termina el proceso y todos sus hijos (los MCP stdio que lanzó kiro-cli, por ejemplo)."""
    if process.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"], capture_output=True)
    else:
        process.kill()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()


def execute(command: list[str], prompt: str, timeout_s: int, tool_budget: int,
            stream_path: Path, env: dict | None = None, cwd: Path = PROJECT_DIR) -> RunResult:
    """Ejecuta el comando, le pasa el prompt por stdin y vigila tiempo y presupuesto."""
    stream_path.parent.mkdir(parents=True, exist_ok=True)
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    try:
        process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            cwd=cwd, env=env, creationflags=flags, encoding="utf-8", errors="replace",
        )
    except OSError as exc:
        return RunResult(status="error", error=f"No se pudo lanzar {command[0]}: {exc}")

    lines: list[str] = []
    stderr_parts: list[str] = []
    seen_calls: set[str] = set()
    over_budget = threading.Event()

    def write_prompt():
        try:
            process.stdin.write(prompt)
            process.stdin.close()
        except OSError:
            pass                       # el proceso terminó antes de leer todo

    def read_stdout():
        with open(stream_path, "w", encoding="utf-8") as stream_file:
            for line in process.stdout:
                lines.append(line)
                try:
                    event = json.loads(line)
                except ValueError:
                    stream_file.write(line)
                    continue
                # kiro-cli no pone hora en los eventos: sin ella no se puede medir cuánto tarda cada consulta.
                if isinstance(event, dict):
                    event["soc_ts"] = round(time.time(), 3)
                    stream_file.write(json.dumps(event, ensure_ascii=False) + "\n")
                else:
                    stream_file.write(line)
                update = _tool_update(event) if isinstance(event, dict) else None
                if update and _is_real_tool(update.get("title")) and update.get("toolCallId"):
                    seen_calls.add(update["toolCallId"])
                    if len(seen_calls) > tool_budget:
                        over_budget.set()

    def read_stderr():
        for line in process.stderr:
            if sum(len(p) for p in stderr_parts) < 20000:   # se guarda solo el principio
                stderr_parts.append(line)

    threads = [threading.Thread(target=f, daemon=True) for f in (write_prompt, read_stdout, read_stderr)]
    for t in threads:
        t.start()

    deadline = time.monotonic() + timeout_s
    stop_reason: RunStatus | None = None
    while process.poll() is None:
        if over_budget.is_set():
            stop_reason = "budget_exceeded"
            break
        if time.monotonic() >= deadline:
            stop_reason = "timeout"
            break
        time.sleep(0.2)

    if stop_reason:
        kill_tree(process)
    for t in threads:
        t.join(timeout=5)

    result = parse_stream(lines, "".join(stderr_parts), process.returncode)
    result.stream_path = str(stream_path)
    if stop_reason:
        result.status = stop_reason
        result.error = ("Se superó el tiempo máximo de la ejecución." if stop_reason == "timeout"
                        else f"Se superó el presupuesto de {tool_budget} llamadas a herramientas.")
    return result


class KiroCliRunner:
    """Ejecuta los agentes reales con kiro-cli.

    external_tools: IDs del catálogo que envían datos fuera de la organización. El hook tool_guard.py
    bloquea las llamadas a esas herramientas que lleven IP o nombres internos.
    """

    def __init__(self, settings: Settings, external_tools: set[str] = frozenset()):
        self.settings = settings
        self.external_tools = set(external_tools)

    def build_command(self, agent: str, trust_tools: list[str], resume_session: str | None = None) -> list[str]:
        models = {"n1": self.settings.agents.n1_model, "n2": self.settings.agents.n2_model,
                  "auditor": self.settings.audit.model}
        model = models[agent]
        executable = shutil.which(self.settings.agents.kiro_cli) or self.settings.agents.kiro_cli
        # kiro-cli 3.10.1 solo autoriza herramientas de Powers con kiro_powers (todas a la vez). La lista
        # concreta la aplica el hook tool_guard.py de soc-n1/soc-n2 con SOC_ALLOWED_TOOLS (ver run).
        command = [
            executable, "chat", "--v3", "--no-interactive",
            "--agent", f"soc-{agent}",
            "--model", model,
            "--output-format", "stream-json",
            "--trust-tools=" + ("kiro_powers" if trust_tools else ""),   # vacío = ninguna herramienta
        ]
        if resume_session:
            command += ["--resume-id", resume_session]
        return command

    def run(self, agent: str, prompt: str, trust_tools: list[str], timeout_s: int, tool_budget: int,
            stream_path: Path, resume_session: str | None = None) -> RunResult:
        env = dict(os.environ)
        env.update({
            "SOC_WORKFORCE_CHILD": "1",        # el servidor rechaza investigaciones desde un proceso hijo
            "SOC_ALLOWED_TOOLS": ",".join(trust_tools),   # lista blanca que aplica tool_guard.py
            "SOC_EXTERNAL_TOOLS": ",".join(sorted(self.external_tools & set(trust_tools))),
            "SOC_INTERNAL_DOMAINS": ",".join(self.settings.privacy.internal_domains),
            "SOC_INTERNAL_NETWORKS": ",".join(self.settings.privacy.internal_networks),
            "LANGSMITH_TRACING": "false",      # sin telemetría de LangChain/LangSmith
            "LANGCHAIN_TRACING_V2": "false",
        })
        command = self.build_command(agent, trust_tools, resume_session)
        return execute(command, prompt, timeout_s, tool_budget, stream_path, env=env)


class FakeRunner:
    """Devuelve, en orden, las respuestas preparadas. Guarda cada llamada para revisarla en las pruebas."""

    def __init__(self, responses: list[RunResult]):
        self.responses = list(responses)
        self.calls: list[dict] = []

    def run(self, agent: str, prompt: str, trust_tools: list[str], timeout_s: int, tool_budget: int,
            stream_path: Path, resume_session: str | None = None) -> RunResult:
        self.calls.append({"agent": agent, "prompt": prompt, "trust_tools": trust_tools, "timeout_s": timeout_s,
                           "tool_budget": tool_budget, "resume_session": resume_session})
        if not self.responses:
            return RunResult(status="error", error="FakeRunner sin más respuestas preparadas")
        return self.responses.pop(0)


class DemoRunner:
    """Respuesta fija sin LLM: sirve para comprobar que el servidor funciona en Kiro sin gastar créditos."""

    def run(self, agent: str, prompt: str, trust_tools: list[str], timeout_s: int, tool_budget: int,
            stream_path: Path, resume_session: str | None = None) -> RunResult:
        data = {
            "evidence": [{"kind": "unavailable", "source": "input",
                          "summary": "Modo demostración: no se consultó ningún agente ni herramienta."}],
            "classification": "INCONCLUSIVE", "severity": "informational", "confidence": "low",
            "confidence_rationale": "Respuesta fija del modo demostración (agents.runner = \"demo\").",
            "limitations": ["Modo demostración activo: cambia agents.runner a \"kiro\" en config/settings.toml."],
            "decision": "resolve",
        }
        if agent == "n2":
            data.update({"scope": "No evaluado", "impact": "No evaluado"})
        return RunResult(status="ok", final_text="```json\n" + json.dumps(data, ensure_ascii=False) + "\n```",
                         session_id="demo")
