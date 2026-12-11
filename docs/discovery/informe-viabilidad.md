# SOC Workforce: informe de viabilidad (Discovery)

Fecha: 2026-12-10. Fase: solo lectura. No se modificó ninguna configuración, no se instaló nada y no se consultó infraestructura productiva. No se leyeron ni se muestran valores de secretos (solo nombres de variables y cabeceras).

## 1. Resumen ejecutivo

| Pregunta | Veredicto |
|---|---|
| ¿Es viable el MCP local por STDIO como entrada desde Kiro IDE? | Sí (soportado por la documentación de Kiro; falta prueba práctica). |
| ¿Es viable LangGraph + SQLite + Pydantic en este equipo? | Sí, con una reserva: LangGraph no declara soporte oficial para Python 3.14. |
| ¿Se puede ejecutar Kiro CLI de forma programática? | Sí (`--no-interactive`, `--output-format stream-json`), pero requiere autenticación por `KIRO_API_KEY`. En esta máquina Kiro CLI no tiene sesión iniciada. |
| ¿Se pueden reutilizar los MCP y Powers existentes desde agentes headless? | Sí: en la prueba headless con el agente por defecto se vieron los 11 servidores de los Powers. Falta probar un agente propio con permisos restringidos. |
| Bloqueo real | Resuelto: el login guardado (IAM Identity Center) funciona en headless sin API key. Ver sección 3.1. |

## 2. Entorno (hechos observados)

| Elemento | Valor |
|---|---|
| SO | Windows 11 Enterprise, build 26100 |
| Python | 3.14.2 global; sin venv del proyecto todavía |
| pip / uv | 26.3 / 0.13.7 |
| Node / git | 24.0.2 / 2.55 |
| SQLite (módulo `sqlite3`) | 3.50.4 |
| Kiro CLI | 3.10.0 (binario único) |
| Sesión de Kiro CLI | No iniciada (`agent list`, `mcp list`, `--list-models` devuelven "not logged in") |
| Red | `pip index` funciona. `uv` falla con `UnknownIssuer` y necesita `--system-certs` (inspección TLS corporativa). Aplica a `pip` y `uv` al instalar. |

## 3. Kiro CLI: ejecución programática

Hechos verificados con `--help`:

- `kiro-cli chat --no-interactive "<prompt>"` o prompt por stdin.
- `--output-format stream-json`: eventos JSON Lines en stdout (exige V2 o V3).
- `--agent <nombre>`, `--model`, `--effort`, `--mode default|spec`.
- `--trust-tools=<lista>` acepta `@servidor` y `@servidor/herramienta`, además de `--trust-all-tools` (que NO se usará).
- `--require-mcp-startup`: sale con código 3 si un MCP no arranca.
- `kiro-cli agent create|edit|validate|list|set-default`.

Hechos tomados de la [documentación de headless](https://kiro.dev/docs/cli/headless/) (no probados aquí):

- La autenticación headless usa `KIRO_API_KEY`. Si hay un login guardado, tiene prioridad sobre la clave.
- Sin `--v3`, una ejecución headless usa el motor V2. Hay que indicar `--v3` explícitamente.
- Un sub-agente en V3 solo ejecuta herramientas sin aprobación si la política del padre también las permite. Si no, se deniega. En SOC Workforce los sub-agentes no se usan: LangGraph orquesta N1 y N2.
- Las variables `KIRO_HEADLESS_JOB_TIMEOUT_SECS` y `KIRO_HEADLESS_WORKFLOW_TIMEOUT_SECS` acotan esperas, pero no sustituyen el timeout propio del orquestador.

Configuración de agentes (V3, según la [referencia](https://kiro.dev/docs/custom-agents/configuration-reference/)): JSON o Markdown con `name`, `prompt`, `tools`, `excludedTools`, `mcpServers`, `permissions.rules`, `includeMcpJson`, `includePowers`, `resources`. En `~/.kiro/agents` solo existe `agent_config.json.example`; no hay agentes definidos.

Conclusión: el enfoque "cada nodo de LangGraph lanza `kiro-cli chat --v3 --no-interactive --agent n1|n2`" es técnicamente posible. Depende de contar con `KIRO_API_KEY` (disponible según la documentación solo en ciertos planes de pago; confirmar en la cuenta).

No se asume que el login de Kiro dé acceso a una API LLM directa. Alternativa no verificada: *MCP sampling* (el servidor MCP pide al cliente, Kiro IDE, que ejecute el LLM). No hay evidencia de que Kiro lo soporte; no se recomienda basar el diseño en ello.

### 3.1 Prueba headless realizada (2026-12-10)

Tras autenticarse con IAM Identity Center, `kiro-cli whoami` confirma la sesión y `chat --list-models` lista los modelos (entre ellos `claude-haiku-5.5`, `claude-sonnet-5.5`, `claude-opus-5.5`, `auto`).

Comando: `kiro-cli chat --v3 --no-interactive --trust-tools= --model claude-haiku-5.5 --output-format stream-json "<prompt de prueba, sin herramientas>"` desde la carpeta del proyecto.

| Resultado | Valor |
|---|---|
| Código de salida | 0 |
| Duración | 5,5 s (`turnDurationMs`) |
| Consumo | 0,032 créditos (modelo haiku) |
| Servidores MCP visibles para el agente | Los 11 de los Powers: x64dbg, cisco-email, cisco-secure-access, falcon-mcp, panos, ghidra, radare2, remnux-docs, remnux, gti-agentic, robin |
| Contexto cargado | También se cargaron los steering globales de `~/.kiro/steering` (unos 2.300 tokens de archivos de contexto) |

Formato de `stream-json`: una línea JSON por evento, con `type` = `runStarted`, `sandboxStatus`, `sessionUpdate`, `metadata`, `runFinished`. El resultado final está en `runFinished.data.finalText` junto con `status` y `stopReason`. El consumo y la duración están en `metadata.data` (`meteringUsage`, `turnDurationMs`). Sirve para registrar costo y tiempo por ejecución en SQLite.

Implicaciones:

- No hace falta `KIRO_API_KEY` mientras la sesión de `kiro-cli login` siga vigente. Si caduca, el nodo debe fallar de forma controlada y marcar el caso como inconcluso con la limitación registrada.
- Los steering globales se inyectan en cada ejecución. Para los agentes N1/N2 conviene un agente propio que fije el prompt y limite el contexto, para que reglas ajenas (por ejemplo las de programación) no influyan en la investigación.
- Sin `--require-mcp-startup` no se sabe si los servidores conectaron realmente; solo que están configurados y expuestos. El orquestador debe usar esa bandera o comprobar el estado.

### 3.2 Prueba de permisos con agente propio (2026-12-10)

Agente temporal `soc-probe` en `.kiro/agents/` (borrado después) con `tools: ["@remnux-docs"]`, `includeMcpJson: false`, `includePowers: true`. Herramienta de prueba: `searchDocumentation` de remnux-docs (documentación pública, sin datos corporativos).

| Prueba | Resultado |
|---|---|
| `--require-mcp-startup` | Falla con `runError` en `init`: los MCP siguen conectando a los 30 s. Se puede ampliar con `KIRO_REQUIRE_MCP_STARTUP_TIMEOUT_SECS`. No se usará por defecto: con 11 servidores, uno lento bloquea todo |
| Reglas `permissions.rules` en el agente (capacidades `power` y `mcp`, varios patrones) | **No autorizan** la llamada en headless. Siguen denegadas |
| `--trust-tools=kiro_powers` | Funciona, pero autoriza todas las herramientas de todos los Powers. Descartado por exceso de privilegio |
| `--trust-tools=@power-static-analysis-remnux-docs/searchDocumentation` | **Funciona** y autoriza solo esa herramienta |
| Misma lista, otra herramienta del mismo servidor (`getPage`) | Denegada |
| Misma lista, herramienta de otro Power (`gti-agentic/ask_gti_agent`) | Denegada, aunque el agente la ve |

Conclusiones:

- El control de permisos efectivo en headless es `--trust-tools` con IDs del formato `@power-<power>-<servidor>/<herramienta>`. El propio mensaje de denegación (stderr `[denied] ... Use --trust-tools=<id>`) da el ID exacto, lo que permite construir el catálogo.
- `tools` en el agente **no limita** la visibilidad de los Powers: con `includePowers: true` el agente ve todos. La lista blanca debe estar en `--trust-tools`, que el orquestador genera desde el catálogo por agente (N1 y N2 distintos).
- Una llamada denegada no rompe la ejecución: el agente recibe el rechazo y sigue (código de salida 0). El orquestador debe leer los `tool_call_update` con estado `failed` y el stderr `[denied]` para registrar la limitación.
- Costo observado por ejecución corta con haiku: 0,03 a 0,04 créditos, 5 a 10 s.

Sin probar: comportamiento al caducar la sesión de `kiro-cli login`; herramientas de los MCP con credenciales (Falcon, Secure Access, etc.).

## 4. Inventario de herramientas

Los MCP no están en `~/.kiro/settings/mcp.json` (0 servidores propios). Están en el `mcp.json` de cada Power instalado, en `~/.kiro/powers/installed/<power>/`. Todos con `disabled: false` y `autoApprove` vacío.

| Power | Servidor | Transporte | Destino | Credencial (solo nombre) | Uso previsto |
|---|---|---|---|---|---|
| threat-intelligence | gti-agentic | HTTP | www.virustotal.com | cabecera `x-apikey` | Reputación de IOC (externo) |
| threat-intelligence | robin | HTTP | servidor compartido del equipo | cabecera `Authorization` | Correlación CTI |
| exposure-hunting | falcon-mcp | stdio (`uv`) | local, API CrowdStrike | env `FALCON_MCP_DYNAMIC`, `FALCON_MCP_MODULES`, `FALCON_MCP_READ_ONLY` (más credenciales que Falcon requiera, no inspeccionadas) | Detecciones, NG-SIEM, exposición interna |
| exposure-hunting | cisco-secure-access | HTTP | 127.0.0.1:8000 (proceso local aparte) | cabecera `Authorization` | Actividad DNS/proxy |
| exposure-hunting | panos | stdio (`node`) | local | env `PANOS_FIREWALLS_CONFIG` | Logs de firewall |
| exposure-hunting | cisco-email | stdio (`uv`) | local | env `CISCO_ENV_FILE` | Correo |
| static-analysis | remnux | HTTP | servidor compartido del equipo | `Authorization` | Análisis estático |
| static-analysis | remnux-docs | HTTP | docs.remnux.org | ninguna | Documentación |
| reverse-engineering | ghidra, radare2 | HTTP | servidor compartido del equipo | `Authorization` | Ingeniería inversa (N2) |
| dynamic-analysis | x64dbg | HTTP | servidor compartido del equipo | `Authorization` | Análisis dinámico en entorno aislado (N2) |
| power-builder | (ninguno) | n/a | n/a | n/a | No aplica |

Observaciones:

- **Procmon**: no está configurado (lo indica el propio Power dynamic-analysis).
- **panos-firewall**: existe la carpeta `powers/installed/panos-firewall` pero no figura en `installed.json`. Es posible que sea un duplicado de `panos` o un Power a medio instalar. Confirmar con el usuario antes de usarlo.
- **Disponibilidad real**: no se comprobó conectividad ni validez de credenciales (evita tráfico a producción). El catálogo debe tener un estado `disponible` calculado en tiempo de ejecución, no declarado a mano.
- **cisco-secure-access** depende de un servicio local en el puerto 8000 que debe estar levantado.
- **gti-agentic** envía datos a un servicio externo. Hay que definir qué tipos de indicador se pueden enviar (hash, dominio e IP públicos sí; contenido de correos o logs no).
- **Skills globales**: `find-skills`, `stack-diagram` (no relevantes para el SOC).

## 5. Reutilización de herramientas desde agentes headless

| Opción | Descripción | Evaluación |
|---|---|---|
| A (preferida) | Agentes `n1`/`n2` con `includePowers: true` e `includeMcpJson: false`, `tools` y `permissions` explícitos por servidor y herramienta de solo lectura | Reutiliza las integraciones sin duplicar credenciales. Hay que verificar que el CLI cargue los MCP de los Powers instalados por el IDE. |
| B | Declarar `mcpServers` en el agente con `${VARIABLE}` de entorno | Funciona sin depender de Powers, pero duplica la configuración. Sin secretos en el repositorio. |
| C | Que el servidor SOC Workforce hable MCP directamente con cada servidor (cliente MCP en Python) | Evita depender de Kiro CLI para las herramientas, pero necesita un LLM aparte para decidir. Sobrediseño para v1. |

Prueba pendiente (requiere sesión o API key): `kiro-cli chat --v3 --no-interactive --require-mcp-startup --agent <prueba> "lista las herramientas disponibles"` y comprobar si aparecen los servidores de los Powers.

## 6. Stack Python

Resolución de dependencias simulada (`uv pip compile --python-version 3.14`, sin instalar): 64 paquetes resueltos sin conflictos.

| Paquete | Versión | Observación |
|---|---|---|
| langgraph | 1.3.1 | requiere Python >= 3.11. Clasificadores PyPI hasta 3.13: **3.14 sin soporte declarado** |
| langgraph-checkpoint-sqlite | 3.1.3 | Checkpoints en SQLite; arrastra `aiosqlite` y `sqlite-vec` |
| mcp | 2.3.0 | Clasificadores 3.12 a 3.14. Es versión mayor 2.x: usar su API actual, no ejemplos de 1.x |
| pydantic | 2.14.4 | Soporta 3.14 |
| pytest | 9.2.0 | |

`langgraph` arrastra `langchain-core` y `langsmith` (telemetría opcional; desactivar por configuración para no enviar trazas fuera). Que resuelva no prueba que todas las ruedas binarias (`orjson`, `ormsgpack`, `cryptography`, `cffi`) existan para 3.14 en Windows.

Plan: crear el venv con Python 3.14 y ejecutar una prueba de humo (grafo mínimo + checkpoint SQLite + servidor MCP "ping"). Si falla, usar Python 3.13 con `uv` (implica descargar un intérprete, decisión del usuario).

## 7. Riesgos de recursividad y permisos

| Riesgo | Control determinista propuesto |
|---|---|
| El agente interno (CLI) vuelve a llamar al MCP SOC Workforce y abre otra investigación | Agentes N1/N2 con `includeMcpJson: false` y sin el servidor `soc-workforce` en `tools`; el servidor define `SOC_WORKFORCE_CHILD=1` en el entorno del subproceso y rechaza `investigate` si la variable existe |
| Un agente invoca sub-agentes por su cuenta | `excludedTools` sin `delegate`/subagentes; el padre no concede permisos para ellos |
| Permisos excesivos | Nunca `--trust-all-tools` ni `--trust-tools=kiro_powers`. Usar `--trust-tools=@power-<power>-<servidor>/<herramienta>` con lista explícita de solo lectura por agente, generada desde el catálogo (verificado en 3.2) |
| Herramientas de escritura o contención (panos, falcon, secure-access) | El catálogo marca cada herramienta `read_only` o `write`; las `write` no entran en la lista de confianza. Con `FALCON_MCP_READ_ONLY` activo como defensa adicional (verificar su valor sin exponerlo) |
| Procesos huérfanos tras el timeout | Lanzar con `subprocess` en un grupo de procesos propio y terminar el árbol con `taskkill /T /F` al vencer el timeout; registrar el PID en SQLite |
| Prompt injection desde alertas, correos o resultados MCP | Delimitar el contenido no confiable en el prompt, instrucción de sistema que lo declare "datos", salida validada con Pydantic, y listas de herramientas fijas por nodo (el contenido no puede ampliar permisos) |
| Salida del LLM no estructurada | Exigir JSON final, validarlo con Pydantic y permitir un reintento acotado |
| Credenciales en `mcp.json` / repositorio | Nada de lo del usuario se copia al repositorio. El catálogo guarda solo nombres y estado |
| Análisis dinámico en el equipo anfitrión | N2 solo propone o ejecuta dinámico si el catálogo marca `x64dbg` como remoto aislado y hay autorización explícita en la solicitud |
| Ejecución en equipo con PowerShell no autorizado | Scripts y comandos del proyecto en `cmd` (regla del equipo), aunque el enunciado cita PowerShell |

## 8. Diseño mínimo viable propuesto

```
Kiro IDE chat
  -> MCP "soc-workforce" (STDIO, Python, SDK mcp)       tool: investigate (luego get_case, search_cases, ...)
      -> LangGraph (estado del caso, límites, checkpoints en SQLite)
          nodos: intake -> n1 -> [n2 <-> n1, máx. 3 rondas] -> report
          nodo agente = subproceso: kiro-cli chat --v3 --no-interactive --output-format stream-json --agent n1|n2
              -> MCP/Powers de solo lectura (según catálogo)
      -> SQLite (casos, entidades, evidencias, mensajes, ejecuciones, veredictos, feedback)
```

Estructura de carpetas (se crea al implementar): `src/soc_workforce/{mcp_server,graph,agents,catalog,store,limits,models}`, `tests/`, `docs/`, `.kiro/{agents,steering,specs}`.

Decisiones menores asumidas (documentadas):

1. Un solo proceso Python; sin colas ni servicios.
2. SQLite con WAL en `data/` (ignorado por git). Checkpoints de LangGraph en la misma base.
3. Límites (rondas, pasos, reintentos, timeouts, presupuesto) en un archivo de configuración con valores por defecto del enunciado, aplicados en código por un contador en el estado del grafo, no por prompt.
4. Catálogo de herramientas generado leyendo los `mcp.json` de los Powers (solo nombre, transporte, host, nombres de credenciales). Sin valores.
5. Clasificación propuesta (`proposed_*`) separada de la validada (`validated_*`) en la tabla de veredictos.
6. Pruebas: pytest con un "LLM falso" (subproceso simulado) para verificar límites, deduplicación y cierre controlado sin gastar créditos.

## 9. Decisiones y bloqueos

Decisiones del usuario (2026-12-10):

1. **Python**: se usa 3.14 con venv. Si la prueba de humo falla, se vuelve a decidir.
2. **Power `panos-firewall`**: era un residuo. Se respaldó en `%USERPROFILE%\.kiro-backups\panos-firewall-20261210` y se borró de `powers\installed`. Queda una entrada en `powers\registries\user-added.json` que apunta a otro proyecto; no se tocó porque la gestiona Kiro (se quita desde la interfaz de Powers). La fuente de PAN-OS es `panos` de exposure-hunting.
3. **VirusTotal / GTI**: `gti-agentic` y VirusTotal comparten cuenta. Se mantiene la política de enviar solo indicadores públicos (hash, dominio, IP pública), nunca contenido de correos ni logs.
4. **Sin `KIRO_API_KEY`**: el usuario no dispone de clave de API.

Bloqueo resuelto: el usuario no tiene API key, pero se autenticó con IAM Identity Center y la prueba headless de la sección 3.1 funciona con el login guardado. Se mantiene el diseño con LangGraph y subprocesos de `kiro-cli`. Las vías descartadas (Kiro IDE como único LLM, MCP sampling) quedan como alternativa si el login deja de servir.

## 10. Qué no se verificó

- Ninguna ejecución real de Kiro CLI (sin sesión), por lo que `includePowers` en headless, el formato exacto de `stream-json` y el comportamiento de `--trust-tools=@servidor/herramienta` quedan por probar.
- Conectividad y credenciales de los MCP.
- Que Kiro IDE cargue un MCP STDIO propio del workspace (documentado, no probado).
- Compatibilidad real de las ruedas binarias con Python 3.14.

## Fuentes

- [Kiro CLI headless mode](https://kiro.dev/docs/cli/headless/)
- [Kiro custom agents: configuration reference](https://kiro.dev/docs/custom-agents/configuration-reference/)
- PyPI: langgraph, langgraph-checkpoint-sqlite, mcp, pydantic, pytest (metadatos JSON)

## Anexo: prueba de humo del stack (tarea 1, 2026-12-10)

Venv `.venv` con Python 3.14.2. Versiones instaladas y fijadas en `requirements.txt`: langgraph 1.3.2, langgraph-checkpoint-sqlite 3.2.0, mcp 2.3.0, pydantic 2.14.4, pytest 9.2.0. La instalación con `pip` funcionó sin ajustes de certificados.

`tests/test_smoke.py` (2 pruebas, en verde):

- Grafo LangGraph de 2 nodos con `SqliteSaver` sobre un archivo temporal; el checkpoint se relee con `get_state`.
- `MCPServer` con una herramienta `ping`, llamada en memoria con `mcp.Client(server)` (sin subprocesos).

API confirmada de `mcp` 2.3.0: `MCPServer(name, ...)`, decorador `@server.tool()`, `server.run(transport="stdio")`; `Client` acepta un `MCPServer` directamente y se usa con `async with`. Esto permite probar el servidor sin Kiro.

Cambio de estructura respecto a la sección 8: por decisión del usuario el código es plano, sin paquete ni `pyproject.toml` (`src/*.py`, `requirements.txt`, `pytest.ini`). Ver `design.md` sección 2.

## Anexo: formato real de stream-json y permisos sin agente propio (tarea 7, 2026-12-10)

Ejecución real con haiku (0,043 créditos, 9,6 s), **sin** `--agent`, con `--trust-tools=@power-static-analysis-remnux-docs/searchDocumentation`.

Resultado: la llamada a `searchDocumentation` fue **denegada**, aunque con el agente propio `soc-probe` (sección 3.2) la misma lista funcionó. El mensaje de stderr sugirió `--trust-tools=kiro_powers` en lugar del ID concreto. Conclusión: el control granular por `--trust-tools` solo funciona con un agente propio que tenga `includePowers: true`. `KiroCliRunner` siempre pasa `--agent soc-n1` o `--agent soc-n2`.

Estructura observada de los eventos de herramienta (`type = sessionUpdate`, `data.update`):

- `sessionUpdate`: `tool_call` (inicio) o `tool_call_update` (cambio de estado).
- `toolCallId`: identificador estable de la llamada.
- `title`: `@<power>/<servidor>/<herramienta>` para herramientas MCP; `Tool Load` para pasos internos de Kiro (no cuentan como llamadas).
- `status`: `in_progress`, `completed` o `failed`.
- `rawInput`: argumentos de la llamada. `rawOutput`: resultado; en una denegación, `{"message": "The user rejected this tool call: this non-interactive run does not allow this call."}`.

`tests/fixtures/stream_sample.jsonl` reproduce esta estructura con datos de ejemplo (sin identificadores reales).

## Anexo: cambio de comportamiento en kiro-cli 3.10.1 y lista blanca por hook (tarea 13, 2026-12-10)

kiro-cli se actualizó solo de 3.10.0 a 3.10.1 durante el desarrollo. Con la misma configuración que funcionó en la sección 3.2, `--trust-tools=@power-<power>-<servidor>/<herramienta>` dejó de autorizar herramientas de Powers. También fallan `@<power>/<servidor>/<herramienta>` y `@power-<power>-<servidor>`. Lo único que autoriza herramientas de Powers es `--trust-tools=kiro_powers`, que las autoriza todas.

Solución adoptada: **hook PreToolUse en los agentes `soc-n1` y `soc-n2`** (`src/tool_guard.py`).

- `kiro-cli` se lanza con `--trust-tools=kiro_powers` solo si el turno tiene herramientas autorizadas; si no, con `--trust-tools=`.
- El hook recibe por stdin cada llamada antes de ejecutarse. Las llamadas a Powers llegan como `{"tool_name": "kiro_powers", "tool_input": {"action": "use", "powerName", "serverName", "toolName", "arguments"}}`.
- La lista blanca del turno llega al hook por la variable de entorno `SOC_ALLOWED_TOOLS`. El hook sale con código 0 si la herramienta está en la lista y con 2 si no; ante cualquier error, bloquea (falla cerrado).
- Se permiten sin lista `tool_load` (carga de definiciones) y las acciones de documentación de `kiro_powers` (`activate`, `list`, `readSteering`, `readSkill`). Todo lo demás (shell, escritura, otros MCP, otras herramientas de Powers) se bloquea.
- El hook está declarado dentro de cada agente, no en `.kiro/hooks/`, para que no afecte al chat del IDE.

Prueba real (haiku, unos 0,03 créditos por ejecución), con `searchDocumentation` en la lista:

| Llamada | Resultado |
|---|---|
| `remnux-docs/searchDocumentation` | ejecutada |
| `remnux-docs/getPage` (mismo servidor, fuera de la lista) | bloqueada por el hook |
| `gti-agentic/ask_gti_agent` (otro Power) | bloqueada por el hook |
| Comando de shell | no disponible (el agente solo tiene `kiro_powers`) |

En el stream, una llamada bloqueada aparece con título `Kiro Powers`, estado `failed` y el mensaje del hook. El hook incluye la marca `[soc-guard] bloqueada @power/servidor/herramienta` para que `runner.py` registre qué herramienta se bloqueó.

Otros hallazgos:

- Los agentes en Markdown (`.md`) se cargan en ejecución, aunque `kiro-cli agent list` no los muestra y `kiro-cli agent validate` solo acepta JSON.
- El campo `tools` del agente sí limita las herramientas visibles: con `tools: ["kiro_powers"]` el agente no tiene shell ni escritura de archivos.
- Riesgo: si una futura versión de kiro-cli deja de ejecutar hooks en modo no interactivo, `kiro_powers` quedaría sin filtro. Mitigación: la prueba de humo de la tarea 15 debe repetirse tras cada actualización de kiro-cli.

## Anexo: catálogo real de herramientas (tarea 14, 2026-12-10)

En kiro-cli V3 los Powers se exponen como plugins: IDs `plugin::<power>::tool::<servidor>::<herramienta>`, cargados con la herramienta interna `tool_load` (un ID por llamada). Cargar las 335 definiciones costó 1,92 créditos con haiku.

| Servidor | Herramientas | write | Agentes |
|---|---|---|---|
| gti-agentic | 7 | 3 | N1, N2 |
| robin | 9 | 2 | N2 |
| falcon-mcp | 3 | 0 (`FALCON_MCP_READ_ONLY=true` en el servidor) | N1, N2 |
| cisco-secure-access | 75 | 6 | N1, N2 |
| panos | 117 | 47 | N1, N2 |
| cisco-email | 7 | 0 | N1, N2 |
| remnux-docs | 3 | 1 | N1, N2 |
| remnux | 19 | 2 | N2 |
| ghidra | 20 | 7 | N2 |
| radare2 | 27 | 0 | N2 |
| x64dbg | 48 | 0 (solo con autorización de análisis dinámico) | N2 |

Resultado: N1 tiene 155 herramientas autorizables, N2 219 (267 con análisis dinámico autorizado).

Prueba real de GTI: `ask_gti_agent` con el SHA256 de EICAR devolvió `VERDICT_MALICIOUS`, 65 motores, firma `EICAR-AV-TEST-FILE`, e indicó que es un archivo de prueba inofensivo. 49 s y 0,028 créditos.

Observación: `falcon_execute_tool` despacha cualquier herramienta de Falcon. Su seguridad depende de que el servidor mantenga `FALCON_MCP_READ_ONLY=true`; si se cambia, este catálogo debe revisarse.

## Anexo: NG-SIEM (2026-12-11)

- `falcon-mcp` con `FALCON_MCP_READ_ONLY=true` expone 10 herramientas (detections, hosts, intel, ngsiem) y ninguna de contención. `falcon_search_ngsiem` está disponible: el servidor la marca `read_only: true, destructive: false`.
- La API de CrowdStrike exige los scopes NGSIEM: READ y NGSIEM: WRITE (crear el trabajo de búsqueda). El usuario confirma que su API client los tiene.
- Prueba real autorizada: `#event_simpleName=DnsRequest | head(1)` sobre la última hora devolvió 1 fila tras escanear más de un millón de eventos (23 s, 0,036 créditos). No se copió el contenido.
- Primer intento fallido: el agente usó `now-1h` y la herramienta exige ISO 8601. Corrección: el prompt de cada turno incluye la fecha y hora actual en UTC.
- Observación: `job.parsed_query` devolvió `#event_simpleName=DnsRequest` sin el `head(1)`, aunque el resultado vino limitado a 1 fila. La propia herramienta advierte que comprobar `parsed_query` es necesario; el prompt del agente no lo exige todavía.

## Anexo: REMnux (2026-12-11)

Prueba real con N2 usando solo `get_server_info`, `check_tools` y `list_files` (sin subir ni analizar archivos). 17 s, 0,063 créditos.

- remnux-mcp-server 0.1.84, modo `docker`, transporte `http`; REMnux 2026.42.1, amd64.
- 87 de 89 herramientas instaladas (faltan `cilantro` y `tracesc`).
- El directorio de muestras `/opt/samples` ya contiene 62 archivos y 5 carpetas que no subió SOC Workforce: el servidor es compartido. Lo que se suba ahí puede quedar visible para otros usuarios del servidor y ver muestras ajenas. Pendiente de decisión del usuario antes de analizar archivos propios.

## Anexo: prueba de conexión del resto de MCP (2026-12-11)

Una llamada inocua por servidor, autorizada por el usuario, sin copiar datos internos. Total 0,055 créditos.

| Servidor | Llamada | Resultado |
|---|---|---|
| cisco-secure-access | `get_total_requests` (última hora) | OK (devolvió el total de peticiones) |
| panos | `list_firewalls` | OK (1 destino configurado) |
| cisco-email | `get_cluster_health` | OK: SMA y 1/1 ESA accesibles. Cuatro sondas de estado del ESA devuelven HTTP 404 (rutas no presentes en esa versión), sin efecto en Message Tracking |
| ghidra | `list_project_binaries` | OK (4 binarios ya presentes: servidor compartido, como REMnux) |
| radare2 | `list_decompilers`, `calculate`, `list_files`, `show_info` | Error en todas: "Use the open_file method before calling any other method". Falla incluso `calculate`, que no usa archivos. El servidor es remoto (servidor compartido del equipo) y no expone `open_file` entre sus 27 herramientas, así que no se puede abrir ninguna sesión. **radare2 no es utilizable** hasta que se corrija la configuración del servidor |
| robin | `robin_health` | OK. En la primera llamada Tor estaba arrancando (`tor_bootstrapping`); robin lo levanta solo y minutos después respondió `tor: up`. Un caso que use robin justo tras arrancar el servidor puede encontrar Tor aún no disponible |
| x64dbg | `get_debugger_status` | "Not connected": esperado sin sesión de depuración. Requiere `start_session` o `connect_to_session`, solo con análisis dinámico autorizado |

Con esto, todas las fuentes tienen al menos una llamada real: GTI, NG-SIEM y Falcon, Secure Access, PAN-OS, Cisco Email, remnux-docs, REMnux, Ghidra, robin, x64dbg (sin sesión) y radare2 (bloqueado).
