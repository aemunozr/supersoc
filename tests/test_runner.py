import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

import runner
from models import load_settings

FIXTURES = Path(__file__).parent / "fixtures"


def sample_lines():
    return (FIXTURES / "stream_sample.jsonl").read_text(encoding="utf-8").splitlines(keepends=True)


# ---------------------------------------------------------------- Lectura del stream


def test_parse_real_shaped_stream():
    result = runner.parse_stream(sample_lines())
    assert result.status == "ok"
    assert result.final_text == "Resultado final"
    assert result.session_id == "sess_test"
    assert result.credits == pytest.approx(0.0426)
    assert result.duration_ms == 9621
    # "Tool Load" es interno de Kiro y no cuenta como herramienta.
    assert [(c.tool_id, c.status) for c in result.tool_calls] == [
        ("@static-analysis/remnux-docs/searchDocumentation", "completed"),
        ("@threat-intelligence/gti-agentic/ask_gti_agent", "denied"),
        ("@static-analysis/remnux-docs/getPage", "failed"),
    ]
    assert result.completed_tools == ["@static-analysis/remnux-docs/searchDocumentation"]
    assert result.tool_calls[0].input_excerpt == '{"query": "pdfid"}'


def test_run_error_event():
    lines = ['{"type":"runError","data":{"sessionId":null,"stage":"init","message":"MCP servers were still connecting"}}']
    result = runner.parse_stream(lines, exit_code=3)
    assert result.status == "error" and "MCP servers" in result.error


@pytest.mark.parametrize("stderr", ["error: You are not logged in, please log in with kiro-cli login",
                                    "Not logged in. Set the KIRO_API_KEY environment variable"])
def test_missing_login_is_auth_error(stderr):
    result = runner.parse_stream([], stderr=stderr, exit_code=1)
    assert result.status == "auth_error" and "kiro-cli login" in result.error


def test_session_id_is_known_even_if_the_run_is_cut():
    result = runner.parse_stream(sample_lines()[:5])     # sin metadata ni runFinished
    assert result.session_id == "sess_test"


def test_empty_output_is_error_with_stderr():
    result = runner.parse_stream([], stderr="algo falló", exit_code=2)
    assert result.status == "error" and "algo falló" in result.error


# ---------------------------------------------------------------- Comando


def test_command_uses_own_agent_and_trusts_powers_only_when_there_are_tools():
    settings = load_settings()
    command = runner.KiroCliRunner(settings).build_command("n1", ["@power-a-b/c", "@power-a-b/d"])
    assert command[1:] == ["chat", "--v3", "--no-interactive", "--agent", "soc-n1", "--model", settings.agents.n1_model,
                           "--output-format", "stream-json", "--trust-tools=kiro_powers"]
    assert not any("trust-all" in part for part in command)


def test_child_receives_the_allow_list_for_the_guard(tmp_path, monkeypatch):
    body = ("import os, json\n"
            "print(json.dumps({'type': 'runFinished', 'data': {'status': 'success',"
            " 'finalText': os.environ.get('SOC_ALLOWED_TOOLS', 'falta')}}))\n")
    command = fake_cli(tmp_path, body)
    kiro = runner.KiroCliRunner(load_settings())
    monkeypatch.setattr(kiro, "build_command", lambda *args, **kwargs: command)
    result = kiro.run("n1", "", ["@power-a-b/c", "@power-a-b/d"], 30, 5, tmp_path / "run.jsonl")
    assert result.final_text == "@power-a-b/c,@power-a-b/d"


def test_command_without_tools_trusts_nothing_and_can_resume():
    command = runner.KiroCliRunner(load_settings()).build_command("n2", [], resume_session="sess_1")
    assert "--trust-tools=" in command and "soc-n2" in command
    assert command[-2:] == ["--resume-id", "sess_1"]


# ---------------------------------------------------------------- Ejecución con procesos falsos (sin kiro-cli)


def fake_cli(tmp_path, body: str) -> list[str]:
    """Crea un script Python que hace de kiro-cli."""
    script = tmp_path / "fake_cli.py"
    script.write_text(body, encoding="utf-8")
    return [sys.executable, str(script)]


def pid_alive(pid: int) -> bool:
    if os.name == "nt":
        out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True).stdout
        return str(pid) in out
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def test_prompt_goes_by_stdin_and_stream_is_saved(tmp_path):
    body = (
        "import sys, json\n"
        "sys.stdin.reconfigure(encoding='utf-8'); sys.stdout.reconfigure(encoding='utf-8')\n"
        "prompt = sys.stdin.read()\n"
        "print(json.dumps({'type': 'runFinished', 'data': {'sessionId': 's', 'status': 'success',"
        " 'finalText': 'recibido: ' + prompt}}))\n"
    )
    stream = tmp_path / "runs" / "run.jsonl"
    result = runner.execute(fake_cli(tmp_path, body), "hola ñandú", 30, 5, stream)
    assert result.status == "ok"
    assert result.final_text == "recibido: hola ñandú"
    assert "runFinished" in stream.read_text(encoding="utf-8")


def test_timeout_kills_the_process_and_its_children(tmp_path):
    child_pid_file = tmp_path / "child.pid"
    body = (
        "import subprocess, sys, time\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])\n"
        f"open(r'{child_pid_file}', 'w').write(str(child.pid))\n"
        "time.sleep(120)\n"
    )
    start = time.monotonic()
    result = runner.execute(fake_cli(tmp_path, body), "", 3, 5, tmp_path / "run.jsonl")
    assert result.status == "timeout"
    assert time.monotonic() - start < 30
    time.sleep(1)
    assert not pid_alive(int(child_pid_file.read_text()))


def test_tool_budget_stops_the_run(tmp_path):
    body = (
        "import json, time\n"
        "for i in range(50):\n"
        "    event = {'type': 'sessionUpdate', 'data': {'update': {'sessionUpdate': 'tool_call',"
        " 'toolCallId': f'c{i}', 'title': '@p/s/t'}}}\n"
        "    print(json.dumps(event), flush=True)\n"
        "    time.sleep(0.05)\n"
        "time.sleep(120)\n"
    )
    result = runner.execute(fake_cli(tmp_path, body), "", 60, 3, tmp_path / "run.jsonl")
    assert result.status == "budget_exceeded"
    assert "3 llamadas" in result.error


def test_stream_file_gets_a_timestamp_per_event(tmp_path):
    body = (
        "import json\n"
        "print(json.dumps({'type': 'sessionUpdate', 'data': {'sessionId': 's1'}}), flush=True)\n"
        "print('no es json', flush=True)\n"
    )
    runner.execute(fake_cli(tmp_path, body), "", 60, 3, tmp_path / "run.jsonl")
    first, second = (tmp_path / "run.jsonl").read_text(encoding="utf-8").splitlines()
    assert json.loads(first)["soc_ts"] > 0 and json.loads(first)["data"]["sessionId"] == "s1"
    assert second == "no es json"


def test_missing_executable_is_an_error(tmp_path):
    result = runner.execute(["no-existe-este-programa-xyz"], "", 5, 5, tmp_path / "run.jsonl")
    assert result.status == "error" and "No se pudo lanzar" in result.error


def test_child_receives_the_recursion_guard_variable(tmp_path, monkeypatch):
    body = ("import os, json\n"
            "print(json.dumps({'type': 'runFinished', 'data': {'status': 'success',"
            " 'finalText': os.environ.get('SOC_WORKFORCE_CHILD', 'falta')}}))\n")
    command = fake_cli(tmp_path, body)
    kiro = runner.KiroCliRunner(load_settings())
    monkeypatch.setattr(kiro, "build_command", lambda *args, **kwargs: command)
    result = kiro.run("n1", "", [], 30, 5, tmp_path / "run.jsonl")
    assert result.final_text == "1"


# ---------------------------------------------------------------- FakeRunner


def test_fake_runner_returns_responses_in_order_and_records_calls(tmp_path):
    fake = runner.FakeRunner([runner.RunResult(status="ok", final_text="uno")])
    assert fake.run("n1", "p", ["@x"], 10, 5, tmp_path / "r").final_text == "uno"
    assert fake.run("n2", "p", [], 10, 5, tmp_path / "r").status == "error"
    assert [c["agent"] for c in fake.calls] == ["n1", "n2"]
