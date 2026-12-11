"""Hook PreToolUse de los agentes soc-n1 y soc-n2: lista blanca de herramientas aplicada en código.

Por qué existe: en kiro-cli 3.10.1, --trust-tools con el ID de una herramienta de Power ya no la
autoriza; solo funciona --trust-tools=kiro_powers, que autoriza TODAS las herramientas de TODOS los
Powers. Este hook se ejecuta antes de cada llamada y bloquea las que no están en la lista del turno.

Kiro le pasa por stdin un JSON con "tool_name" y "tool_input". La lista blanca llega en la variable
de entorno SOC_ALLOWED_TOOLS (IDs del catálogo separados por comas), que define runner.py.

Códigos de salida: 0 permite la llamada; 2 la bloquea y el texto de stderr le llega al agente.
Si algo falla al leer la llamada, se bloquea (falla cerrado).
"""
import json
import os
import sys

# Herramientas internas de Kiro que solo cargan definiciones o leen documentación del Power, sin ejecutar nada.
HARMLESS_TOOLS = {"tool_load"}
HARMLESS_POWER_ACTIONS = {"activate", "list", "readSteering", "readSkill"}


def decide(event: dict, allowed: set[str]) -> tuple[bool, str]:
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
    if f"@power-{power}-{server}/{name}" in allowed:
        return True, "autorizada"
    # runner.py busca la marca [soc-guard] para registrar qué herramienta se bloqueó.
    return False, (f"[soc-guard] bloqueada @{power}/{server}/{name}: no está autorizada en este turno. "
                   f"Continúa con las herramientas autorizadas y registra la limitación.")


def main() -> int:
    # En Windows la consola usa cp1252 por defecto; Kiro intercambia JSON en UTF-8.
    sys.stdin.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    allowed = {t.strip() for t in os.environ.get("SOC_ALLOWED_TOOLS", "").split(",") if t.strip()}
    try:
        event = json.loads(sys.stdin.read() or "{}")
        ok, reason = decide(event, allowed)
    except Exception as exc:            # falla cerrado: ante cualquier duda, se bloquea
        ok, reason = False, f"No se pudo validar la llamada ({type(exc).__name__})."
    if ok:
        return 0
    print(reason, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
