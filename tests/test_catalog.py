import json

import pytest
from pydantic import ValidationError

import catalog
from catalog import Tool


def tool(**changes):
    data = {"power": "static-analysis", "server": "remnux-docs", "tool": "searchDocumentation",
            "capability": "x", "permission": "read_only", "agents": ["n1", "n2"], "external": True,
            "available": True}
    data.update(changes)
    return Tool.model_validate(data)


@pytest.fixture
def powers_dir(tmp_path):
    """Directorio de Powers falso, con la misma forma que ~/.kiro/powers."""
    installed = {"installedPowers": [{"name": "static-analysis"}, {"name": "power-builder"},
                                     {"name": "dynamic-analysis"}]}
    (tmp_path / "installed.json").write_text(json.dumps(installed), encoding="utf-8")
    servers = {
        "static-analysis": {"remnux-docs": {"url": "https://docs.example"},
                            "remnux": {"url": "https://x", "headers": {"Authorization": "SECRETO"}}},
        "dynamic-analysis": {"x64dbg": {"url": "https://y"}},
    }
    for power, config in servers.items():
        folder = tmp_path / "installed" / power
        folder.mkdir(parents=True)
        (folder / "mcp.json").write_text(json.dumps({"mcpServers": config}), encoding="utf-8")
    (tmp_path / "installed" / "power-builder").mkdir(parents=True)     # Power sin mcp.json
    return tmp_path


def test_project_catalog_loads():
    tools = catalog.load_catalog()
    assert {t.tool for t in tools} >= {"searchDocumentation", "ask_gti_agent"}


def test_project_catalog_has_no_unknown_and_blocks_containment():
    tools = {(t.server, t.tool): t for t in catalog.load_catalog()}
    assert all(t.permission != "unknown" for t in tools.values())
    for key in [("panos", "commit"), ("panos", "add_security_rule"), ("panos", "run_op_command"),
                ("cisco-secure-access", "add_destinations_to_list"), ("cisco-secure-access", "create_access_rule"),
                ("gti-agentic", "delete_session"), ("remnux", "download_from_url")]:
        assert tools[key].permission == "write", key
    for key in [("panos", "get_traffic_logs"), ("cisco-secure-access", "get_activity_dns"),
                ("falcon-mcp", "falcon_execute_tool"), ("gti-agentic", "ask_gti_agent"), ("cisco-email", "search_message_tracking")]:
        assert tools[key].permission == "read_only", key
    assert tools[("remnux", "analyze_file")].agents == ["n2"]
    assert all(t.agents == ["n2"] for t in tools.values() if t.server == "x64dbg")


def test_trust_id_format():
    assert tool().trust_id == "@power-static-analysis-remnux-docs/searchDocumentation"


def test_installed_servers_reads_only_names(powers_dir):
    servers = catalog.installed_servers(powers_dir)
    assert servers == {"static-analysis": {"remnux-docs", "remnux"}, "power-builder": set(),
                       "dynamic-analysis": {"x64dbg"}}
    assert "SECRETO" not in repr(servers)


def test_missing_powers_dir_means_nothing_installed(tmp_path):
    assert catalog.installed_servers(tmp_path / "no-existe") == {}


def test_availability(powers_dir):
    tools = catalog.check_availability(
        [tool(available=False), tool(power="threat-intelligence", server="gti-agentic", tool="ask_gti_agent")],
        powers_dir)
    assert [t.available for t in tools] == [True, False]


@pytest.mark.parametrize("changes", [
    {"permission": "unknown"},
    {"permission": "write"},
    {"available": False},
    {"agents": ["n2"]},
    {"server": "soc-workforce"},
])
def test_tool_is_not_trusted(changes):
    assert catalog.trust_tools([tool(**changes)], "n1") == []


def test_read_only_available_tool_is_trusted():
    assert catalog.trust_tools([tool()], "n1") == ["@power-static-analysis-remnux-docs/searchDocumentation"]


def test_dynamic_analysis_only_for_n2_with_authorization():
    x64dbg = tool(power="dynamic-analysis", server="x64dbg", tool="run")
    assert catalog.trust_tools([x64dbg], "n2") == []
    assert catalog.trust_tools([x64dbg], "n1", dynamic_authorized=True) == []
    assert catalog.trust_tools([x64dbg], "n2", dynamic_authorized=True) == ["@power-dynamic-analysis-x64dbg/run"]


def test_invalid_catalog_entry_is_rejected():
    with pytest.raises(ValidationError):
        tool(permission="maybe")
    with pytest.raises(ValidationError):
        tool(agents=["n3"])


def test_repeated_entries_are_rejected(tmp_path):
    entry = ('[[tool]]\npower = "p"\nserver = "s"\ntool = "t"\ncapability = "c"\n'
             'permission = "read_only"\nagents = ["n1"]\nexternal = false\n')
    path = tmp_path / "catalog.toml"
    path.write_text(entry + entry, encoding="utf-8")
    with pytest.raises(ValueError, match="repetidas"):
        catalog.load_catalog(path)


def test_available_cannot_be_forced_from_the_catalog_file(tmp_path, powers_dir):
    """Aunque alguien escriba available = true en el TOML, la disponibilidad se recalcula."""
    path = tmp_path / "catalog.toml"
    path.write_text('[[tool]]\npower = "p"\nserver = "s"\ntool = "t"\ncapability = "c"\n'
                    'permission = "read_only"\nagents = ["n1"]\nexternal = false\navailable = true\n',
                    encoding="utf-8")
    tools = catalog.check_availability(catalog.load_catalog(path), powers_dir)
    assert catalog.trust_tools(tools, "n1") == []
