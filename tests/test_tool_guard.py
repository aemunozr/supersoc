import ipaddress
import json
import os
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


# ---------------------------------------------------------------- Datos internos hacia herramientas externas

GTI_ID = "@power-threat-intelligence-gti-agentic/ask_gti_agent"
NETWORKS = [ipaddress.ip_network("203.0.114.0/24")]


def gti_call(message):
    event = power_call("threat-intelligence", "gti-agentic", "ask_gti_agent")
    event["tool_input"]["arguments"] = {"message": message}
    return event


@pytest.mark.parametrize("message, found", [
    ("Reputación de la IP 10.1.2.3", "IP interna 10.1.2.3"),
    ("Analyze the public IP address 203.0.114.120", "IP interna 203.0.114.120"),   # rango público usado dentro
    ("¿Es malicioso PC-SIM-01.empresa-sim.cl?", "dominio interno empresa-sim.cl"),
])
def test_internal_data_to_external_tool_is_blocked(message, found):
    ok, reason = tool_guard.decide(gti_call(message), {GTI_ID}, {GTI_ID}, ["empresa-sim.cl"], NETWORKS)
    assert ok is False and found in reason and reason.startswith("[soc-guard] bloqueada ")


@pytest.mark.parametrize("message", [
    "Reputación de 8.8.8.8 y del hash 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
    "Contexto de 8.8.4.4 (ASN 13774)",        # IP pública de salida, no está en las redes internas
    "Dominio noempresa-sim.cl",                      # parecido, pero no es el dominio interno
])
def test_public_indicators_to_external_tool_pass(message):
    assert tool_guard.decide(gti_call(message), {GTI_ID}, {GTI_ID}, ["empresa-sim.cl"], NETWORKS)[0] is True


def test_internal_data_to_internal_tool_passes():
    falcon = "@power-exposure-hunting-falcon-mcp/falcon_execute_tool"
    event = power_call("exposure-hunting", "falcon-mcp", "falcon_execute_tool")
    event["tool_input"]["arguments"] = {"query": "aid=x ComputerName=PC-SIM-01 LocalIP=10.1.2.3"}
    assert tool_guard.decide(event, {falcon}, {GTI_ID}, ["empresa-sim.cl"], NETWORKS)[0] is True


def test_process_blocks_internal_ip_with_environment_settings():
    env = {"SOC_ALLOWED_TOOLS": GTI_ID, "SOC_EXTERNAL_TOOLS": GTI_ID, "SOC_INTERNAL_NETWORKS": "203.0.114.0/24"}
    result = run_guard(json.dumps(gti_call("IP 203.0.114.120")), "", env)
    assert result.returncode == 2 and "IP interna 203.0.114.120" in result.stderr


def test_project_privacy_settings_are_applied():
    """Con la configuración real: cada red interna queda fuera de GTI y las IP propias de salida pasan."""
    from models import load_settings
    privacy = load_settings().privacy
    if not (privacy.internal_networks and privacy.own_public_networks):
        pytest.skip("sin config/settings.local.toml con redes de la organización")
    networks = [ipaddress.ip_network(n) for n in privacy.internal_networks]
    for network in networks:
        ok, _ = tool_guard.decide(gti_call(f"IP {network[1]}"), {GTI_ID}, {GTI_ID}, [], networks)
        assert ok is False, network
    for network in privacy.own_public_networks:
        own_ip = ipaddress.ip_network(network)[1]
        assert tool_guard.decide(gti_call(f"IP {own_ip}"), {GTI_ID}, {GTI_ID}, [], networks)[0] is True


def test_prompt_marks_own_public_ips():
    import agents
    entities = [{"type": "ip", "value": "203.0.114.9", "is_public": True},
                {"type": "ip", "value": "8.8.8.8", "is_public": True}]
    prompt = agents.build_prompt("n1", "x", "n", entities, [], 0, own_networks=["203.0.114.0/24"])
    assert "203.0.114.9 (pública de la propia organización" in prompt
    assert "8.8.8.8 (pública)" in prompt


# ---------------------------------------------------------------- Como proceso (tal como lo lanza Kiro)


def run_guard(stdin: str, allowed: str, extra_env: dict | None = None) -> subprocess.CompletedProcess:
    env = {"SOC_ALLOWED_TOOLS": allowed, "SYSTEMROOT": os.environ.get("SYSTEMROOT", "")}
    env.update(extra_env or {})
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
