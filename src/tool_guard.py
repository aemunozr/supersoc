"""Hook PreToolUse de los agentes soc-n1 y soc-n2: lista blanca de herramientas aplicada en código.

Por qué existe: en kiro-cli 3.10.1, --trust-tools con el ID de una herramienta de Power ya no la
autoriza; solo funciona --trust-tools=kiro_powers, que autoriza TODAS las herramientas de TODOS los
Powers. Este hook se ejecuta antes de cada llamada y bloquea las que no están en la lista del turno.

También impide que salgan datos internos hacia herramientas externas (GTI, robin, REMnux...): si los
argumentos contienen una IP privada, una IP de las redes internas configuradas o un nombre de un
dominio interno, la llamada se bloquea.

Kiro le pasa por stdin un JSON con "tool_name" y "tool_input". runner.py le pasa por variables de entorno:
- SOC_ALLOWED_TOOLS: IDs del catálogo autorizados en el turno, separados por comas.
- SOC_EXTERNAL_TOOLS: cuáles de ellos envían datos fuera de la organización.
- SOC_INTERNAL_DOMAINS y SOC_INTERNAL_NETWORKS: dominios y redes (CIDR) internos, separados por comas.

Códigos de salida: 0 permite la llamada; 2 la bloquea y el texto de stderr le llega al agente.
Si algo falla al leer la llamada, se bloquea (falla cerrado).
"""
import ipaddress
import json
import os
import re
import sys

# Herramientas internas de Kiro que solo cargan definiciones o leen documentación del Power, sin ejecutar nada.
HARMLESS_TOOLS = {"tool_load"}
HARMLESS_POWER_ACTIONS = {"activate", "list", "readSteering", "readSkill"}
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


def internal_data(arguments, internal_domains: list[str], internal_networks: list) -> str | None:
    """Devuelve el primer dato interno encontrado en los argumentos (IP o nombre), o None."""
    text = json.dumps(arguments, ensure_ascii=False).lower()
    for match in IPV4_RE.finditer(text):
        try:
            ip = ipaddress.ip_address(match.group())
        except ValueError:
            continue
        if not ip.is_global or any(ip in network for network in internal_networks):
            return f"IP interna {ip}"
    for domain in internal_domains:
        # El dominio o cualquier subdominio, como nombre completo (no "empresa.cl" dentro de "noempresa.cl").
        if re.search(r"(?<![a-z0-9-])(?:[a-z0-9-]+\.)*" + re.escape(domain) + r"(?![a-z0-9-])", text):
            return f"nombre del dominio interno {domain}"
    return None


def decide(event: dict, allowed: set[str], external: set[str] = frozenset(),
           internal_domains: list[str] = (), internal_networks: list = ()) -> tuple[bool, str]:
    """Devuelve (permitido, motivo)."""
    tool = event.get("tool_name")
    if tool in HARMLESS_TOOLS:
        return True, "carga de definiciones"
    if tool != "kiro_powers":
        return False, f"[soc-guard] bloqueada {tool}: no está autorizada para los agentes de SOC Workforce."

    data = event.get("tool_input") or {}
    action = data.get("action")
    if action in HARMLESS_POWER_ACTIONS:
        return True, "lectura de documentación del Power"
    if action != "use":
        return False, f"[soc-guard] bloqueada kiro_powers/{action}: acción no autorizada."

    power, server, name = data.get("powerName"), data.get("serverName"), data.get("toolName")
    tool_id = f"@power-{power}-{server}/{name}"
    # runner.py busca la marca [soc-guard] para registrar qué herramienta se bloqueó.
    if tool_id not in allowed:
        return False, (f"[soc-guard] bloqueada @{power}/{server}/{name}: no está autorizada en este turno. "
                       f"Continúa con las herramientas autorizadas y registra la limitación.")
    if tool_id in external:
        found = internal_data(data.get("arguments"), internal_domains, internal_networks)
        if found:
            return False, (f"[soc-guard] bloqueada @{power}/{server}/{name}: es una herramienta externa y la "
                           f"consulta incluye {found}. Envía solo indicadores públicos (hash, dominio, URL o IP "
                           f"pública), sin nombres de equipos, usuarios ni redes internas.")
    return True, "autorizada"


def env_list(name: str) -> list[str]:
    """Lista separada por comas de una variable de entorno (sin cambiar mayúsculas: los IDs las distinguen)."""
    return [item.strip() for item in os.environ.get(name, "").split(",") if item.strip()]


def main() -> int:
    # En Windows la consola usa cp1252 por defecto; Kiro intercambia JSON en UTF-8.
    sys.stdin.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    try:
        allowed = set(env_list("SOC_ALLOWED_TOOLS"))
        external = set(env_list("SOC_EXTERNAL_TOOLS"))
        domains = [d.lower() for d in env_list("SOC_INTERNAL_DOMAINS")]
        networks = [ipaddress.ip_network(n, strict=False) for n in env_list("SOC_INTERNAL_NETWORKS")]
        event = json.loads(sys.stdin.read() or "{}")
        ok, reason = decide(event, allowed, external, domains, networks)
    except Exception as exc:            # falla cerrado: ante cualquier duda, se bloquea
        ok, reason = False, f"No se pudo validar la llamada ({type(exc).__name__})."
    if ok:
        return 0
    print(reason, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
