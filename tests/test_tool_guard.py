import json
import subprocess
import sys
from pathlib import Path

import pytest

import runner
import tool_guard

GUARD = Path(__file__).resolve().parent.parent / "src" / "tool_guard.py"
ALLOWED = {"@power-static-analysis-remnux-docs/searchDocumentation"}


def power_call(power="static-analysis", server="remnux-docs", tool="searchDocumentation", action="use"):
    return {"hook_event_name": "PreToolUse", "tool_name": "kiro_powers",
            "tool_input": {"action": action, "powerName": power, "serverName": server, "toolName": tool,
                           "arguments": {"query": "pdfid"}}}


# ---------------------------------------------------------------- Decisión


def test_allowed_tool_passes():
    assert tool_guard.decide(power_call(), ALLOWED)[0] is True


@pytest.mark.parametrize("event", [
    power_call(tool="getPage"),                                     # mismo servidor, otra herramienta
    power_call(power="threat-intelligence", server="gti-agentic", tool="ask_gti_agent"),
    power_call(power="exposure-hunting", server="panos", tool="searchDocumentation"),   # mismo nombre, otro servidor
    power_call(action="install"),
    {"tool_name": "execute_bash", "tool_input": {"command": "whoami"}},
    {"tool_name": "fs_write", "tool_input": {"path": "x"}},
    {"tool_name": "mcp_soc-workforce_investigate", "tool_input": {"input": "x"}},
    {},
])
def test_everything_else_is_blocked(event):
    ok, reason = tool_guard.decide(event, ALLOWED)
    assert ok is False and reason.startswith("[soc-guard] bloqueada ")


@pytest.mark.parametrize("event", [
    {"tool_name": "tool_load", "tool_input": {"tool_ids": ["static-analysis::remnux-docs::searchDocumentation"]}},
    power_call(action="activate"),
    power_call(action="readSkill"),
])
def test_loading_definitions_and_docs_is_allowed(event):
    assert tool_guard.decide(event, set())[0] is True


def test_empty_allow_list_blocks_every_use():
    assert tool_guard.decide(power_call(), set())[0] is False


# ---------------------------------------------------------------- Como proceso (tal como lo lanza Kiro)


def run_guard(stdin: str, allowed: str) -> subprocess.CompletedProcess:
    env = {"SOC_ALLOWED_TOOLS": allowed, "SYSTEMROOT": __import__("os").environ.get("SYSTEMROOT", "")}
    return subprocess.run([sys.executable, str(GUARD)], input=stdin, capture_output=True, text=True,
                          encoding="utf-8", env=env)


def test_process_exit_codes():
    allowed = ",".join(ALLOWED)
    assert run_guard(json.dumps(power_call()), allowed).returncode == 0
    blocked = run_guard(json.dumps(power_call(tool="getPage")), allowed)
    assert blocked.returncode == 2 and "@static-analysis/remnux-docs/getPage" in blocked.stderr


def test_process_fails_closed_on_bad_input():
    result = run_guard("esto no es json", ",".join(ALLOWED))
    assert result.returncode == 2 and "No se pudo validar" in result.stderr


def test_process_without_allow_list_blocks():
    assert run_guard(json.dumps(power_call()), "").returncode == 2


# ---------------------------------------------------------------- El ejecutor reconoce lo que bloquea el hook


def test_runner_records_the_tool_blocked_by_the_guard():
    _, reason = tool_guard.decide(power_call(tool="getPage"), ALLOWED)
    lines = [
        json.dumps({"type": "sessionUpdate", "data": {"update": {
            "sessionUpdate": "tool_call_update", "toolCallId": "c1", "title": "Kiro Powers", "status": "failed",
            "rawInput": {"url": "https://docs.remnux.org/x"},
            "rawOutput": {"message": f"Tool \"kiro_powers\" was intercepted by PreToolUse hooks before execution. {reason}"}}}}),
        json.dumps({"type": "runFinished", "data": {"status": "success", "finalText": "x"}}),
    ]
    result = runner.parse_stream(lines)
    assert [(c.tool_id, c.status) for c in result.tool_calls] == [("@static-analysis/remnux-docs/getPage", "denied")]
