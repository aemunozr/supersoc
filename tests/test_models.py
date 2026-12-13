import pytest
from pydantic import ValidationError

from models import SETTINGS_PATH, AgentOutput, N2Output, load_settings


def base_output(**changes):
    """Salida mínima válida de un agente; cada prueba cambia solo lo que necesita."""
    data = {
        "evidence": [{"kind": "observed", "source": "input", "summary": "Alerta de login fallido"}],
        "hypotheses": [{"statement": "Fuerza bruta", "supporting": [0], "status": "open"}],
        "classification": "INCONCLUSIVE",
        "severity": "low",
        "confidence": "low",
        "confidence_rationale": "Solo hay una evidencia",
        "decision": "resolve",
    }
    data.update(changes)
    return data


def test_project_settings_load():
    settings = load_settings()
    assert settings.limits.max_rounds == 3
    assert settings.limits.max_graph_steps == 40


def test_invalid_setting_value_fails(tmp_path):
    text = SETTINGS_PATH.read_text(encoding="utf-8")
    bad = tmp_path / "settings.toml"
    bad.write_text(text.replace("max_rounds = 3", "max_rounds = 0"), encoding="utf-8")
    with pytest.raises(ValidationError):
        load_settings(bad)


def test_invalid_internal_network_fails(tmp_path):
    text = SETTINGS_PATH.read_text(encoding="utf-8")
    bad = tmp_path / "settings.toml"
    bad.write_text(text.replace("internal_networks = [", 'internal_networks = ["no-es-un-cidr", '), encoding="utf-8")
    with pytest.raises(ValidationError):
        load_settings(bad)


def test_internal_networks_mark_ips_as_not_public():
    import rules
    found = rules.mark_internal(rules.extract_indicators("de 203.0.114.7 a 8.8.8.8"), ["203.0.114.0/24"])
    assert [(i["value"], i["is_public"]) for i in found] == [("203.0.114.7", False), ("8.8.8.8", True)]


def test_local_settings_override_by_section(tmp_path):
    base = tmp_path / "settings.toml"
    base.write_text(SETTINGS_PATH.read_text(encoding="utf-8"), encoding="utf-8")
    (tmp_path / "settings.local.toml").write_text(
        '[privacy]\ninternal_networks = ["203.0.114.0/24"]\n', encoding="utf-8")
    settings = load_settings(base)
    assert settings.privacy.internal_networks == ["203.0.114.0/24"]
    assert settings.privacy.own_public_networks == []          # lo no indicado sigue de settings.toml
    assert settings.limits.max_rounds == load_settings(base, tmp_path / "no-existe.toml").limits.max_rounds


def test_versioned_settings_have_no_organization_networks():
    import tomllib
    privacy = tomllib.loads(SETTINGS_PATH.read_text(encoding="utf-8"))["privacy"]
    assert privacy == {"internal_domains": [], "internal_networks": [], "own_public_networks": []}


def test_unknown_setting_key_fails(tmp_path):
    text = SETTINGS_PATH.read_text(encoding="utf-8")
    bad = tmp_path / "settings.toml"
    bad.write_text(text.replace("[server]", "[server]\ntypo_key = 1"), encoding="utf-8")
    with pytest.raises(ValidationError):
        load_settings(bad)


def test_valid_agent_output():
    output = AgentOutput.model_validate(base_output())
    assert output.decision == "resolve"


def test_escalation_without_message_is_rejected():
    with pytest.raises(ValidationError, match="message es obligatorio"):
        AgentOutput.model_validate(base_output(decision="escalate_n2"))


def test_escalation_with_message_is_accepted():
    message = {"type": "escalation", "content": "Revisar proceso hijo", "evidence_refs": [0]}
    output = AgentOutput.model_validate(base_output(decision="escalate_n2", message=message))
    assert output.message.type == "escalation"


def test_reference_to_missing_evidence_is_rejected():
    hypotheses = [{"statement": "Fuerza bruta", "supporting": [5], "status": "open"}]
    with pytest.raises(ValidationError, match="inexistentes"):
        AgentOutput.model_validate(base_output(hypotheses=hypotheses))


@pytest.mark.parametrize("technique_id", ["T1566", "T1566.001"])
def test_valid_attack_technique(technique_id):
    techniques = [{"id": technique_id, "name": "Phishing", "rationale": "Correo con enlace"}]
    AgentOutput.model_validate(base_output(attack_techniques=techniques))


@pytest.mark.parametrize("technique_id", ["1566", "T15", "T1566.1", "TA0001"])
def test_invalid_attack_technique(technique_id):
    techniques = [{"id": technique_id, "name": "x", "rationale": "x"}]
    with pytest.raises(ValidationError):
        AgentOutput.model_validate(base_output(attack_techniques=techniques))


def test_unknown_classification_is_rejected():
    with pytest.raises(ValidationError):
        AgentOutput.model_validate(base_output(classification="MALICIOUS"))


def test_n2_output_requires_scope_and_impact():
    with pytest.raises(ValidationError):
        N2Output.model_validate(base_output())
    output = N2Output.model_validate(base_output(scope="Un equipo", impact="Bajo"))
    assert output.response_actions == []
