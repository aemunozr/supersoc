"""Catálogo de herramientas y lista de permisos (--trust-tools) de cada agente.

Reglas que se aplican siempre, sin importar lo que diga el catálogo:
- Solo se autorizan herramientas read_only cuyo Power y servidor están instalados.
- Nunca se autoriza el propio servidor soc-workforce (evita que un agente abra otra investigación).
- Las herramientas de análisis dinámico solo se autorizan al N2 y solo si el caso lo autoriza.

Para saber si un Power está instalado solo se leen NOMBRES (de Powers y de servidores).
Nunca se leen "env", "headers" ni ningún otro campo que pueda contener credenciales.
"""
import json
import tomllib
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from models import PROJECT_DIR

CATALOG_PATH = PROJECT_DIR / "config" / "catalog.toml"
POWERS_DIR = Path.home() / ".kiro" / "powers"

OWN_SERVER = "soc-workforce"
DYNAMIC_POWERS = {"dynamic-analysis"}


class Tool(BaseModel):
    model_config = ConfigDict(extra="forbid")
    power: str = Field(min_length=1)
    server: str = Field(min_length=1)
    tool: str = Field(min_length=1)
    capability: str = Field(min_length=1)
    permission: Literal["read_only", "write", "unknown"]
    agents: list[Literal["n1", "n2"]]
    external: bool
    available: bool = False            # lo calcula check_availability, no se escribe en el TOML

    @property
    def trust_id(self) -> str:
        """ID que acepta kiro-cli en --trust-tools (formato verificado en el discovery)."""
        return f"@power-{self.power}-{self.server}/{self.tool}"


def load_catalog(path: Path = CATALOG_PATH) -> list[Tool]:
    """Lee y valida el catálogo. Lanza ValueError si hay entradas repetidas."""
    with open(path, "rb") as f:
        data = tomllib.load(f)
    tools = [Tool.model_validate(entry) for entry in data.get("tool", [])]
    ids = [t.trust_id for t in tools]
    repeated = sorted({i for i in ids if ids.count(i) > 1})
    if repeated:
        raise ValueError(f"Herramientas repetidas en el catálogo: {repeated}")
    return tools


def load_notes(path: Path = CATALOG_PATH) -> dict[str, str]:
    """Notas de uso por servidor ("power/servidor" -> texto) de la tabla [notes] del catálogo."""
    with open(path, "rb") as f:
        notes = tomllib.load(f).get("notes", {})
    if not all(isinstance(k, str) and isinstance(v, str) for k, v in notes.items()):
        raise ValueError("La tabla [notes] del catálogo debe tener textos: \"power/servidor\" = \"nota\"")
    return notes


def installed_servers(powers_dir: Path = POWERS_DIR) -> dict[str, set[str]]:
    """Devuelve {power: {servidores}} de los Powers instalados. Solo lee nombres."""
    try:
        installed = json.loads((powers_dir / "installed.json").read_text(encoding="utf-8"))
        names = [p["name"] for p in installed.get("installedPowers", [])]
    except (OSError, ValueError, KeyError, TypeError):
        return {}

    result: dict[str, set[str]] = {}
    for name in names:
        try:
            config = json.loads((powers_dir / "installed" / name / "mcp.json").read_text(encoding="utf-8"))
            result[name] = set(config.get("mcpServers", {}).keys())
        except (OSError, ValueError, AttributeError):
            result[name] = set()       # Power sin MCP o con configuración ilegible
    return result


def check_availability(tools: list[Tool], powers_dir: Path = POWERS_DIR) -> list[Tool]:
    """Marca cada herramienta como disponible si su Power y su servidor están instalados."""
    servers = installed_servers(powers_dir)
    return [t.model_copy(update={"available": t.server in servers.get(t.power, set())}) for t in tools]


def trust_tools(tools: list[Tool], agent: str, dynamic_authorized: bool = False) -> list[str]:
    """IDs que se pasan a kiro-cli --trust-tools para este agente. Lista vacía = ninguna herramienta."""
    allowed = []
    for t in tools:
        if t.server == OWN_SERVER or t.permission != "read_only" or not t.available:
            continue
        if agent not in t.agents:
            continue
        if t.power in DYNAMIC_POWERS and (agent != "n2" or not dynamic_authorized):
            continue
        allowed.append(t.trust_id)
    return allowed
