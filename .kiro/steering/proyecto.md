# Contexto del proyecto

## Objetivo
SOC agéntico local: Kiro IDE envía alertas e indicadores al MCP `soc-workforce`, que investiga con dos agentes (N1, N2) orquestados por LangGraph, usando MCP de solo lectura, y guarda los casos en SQLite. Detalle en `.kiro/specs/soc-workforce/`.

## Stack
Python 3.14, LangGraph, langgraph-checkpoint-sqlite, SDK oficial `mcp` 2.x (`mcp.server.MCPServer`, no `FastMCP`), Pydantic 2, sqlite3, pytest. Los agentes son subprocesos `kiro-cli chat --v3 --no-interactive --output-format stream-json`.

## Convenciones
- Código e identificadores en inglés; comentarios, mensajes, informes y documentación en español.
- Código simple para alguien con poca experiencia en Python: archivos planos en `src/` (sin paquetes ni `__init__.py`), funciones antes que clases cuando alcance, sin trucos del lenguaje.
- Pruebas en `tests/`, configuración en `config/`, datos en `data/` (no versionado). Dependencias fijadas en `requirements.txt`.
- Las reglas de seguridad y límites se implementan en código (`rules.py`), no solo en prompts.
- Nunca `--trust-all-tools`. `--trust-tools=kiro_powers` solo junto con el hook `src/tool_guard.py` de los agentes `soc-n1`/`soc-n2`, que aplica la lista blanca del catálogo (`SOC_ALLOWED_TOOLS`). Tras actualizar kiro-cli, repetir la prueba real de permisos.

## Cómo probar
```
.venv\Scripts\python -m pytest
```
Las pruebas usan `FakeRunner`; no llaman a `kiro-cli` ni a MCP reales.

## Reglas
- No subir secretos ni rutas absolutas de la máquina.
- Los MCP se declaran en REQUISITOS.md.
- No ejecutar consultas contra infraestructura productiva sin autorización del usuario.
