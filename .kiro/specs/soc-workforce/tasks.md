# Tareas: SOC Workforce v1

Referencias: #[[file:.kiro/specs/soc-workforce/requirements.md]] y #[[file:.kiro/specs/soc-workforce/design.md]].

Reglas para todas las tareas:
- Cada tarea termina con `pytest` en verde (salvo las marcadas como manuales).
- Ninguna prueba automática llama a `kiro-cli` real ni a MCP con credenciales.
- Comandos y scripts para el usuario en `cmd`.

## Fase 0. Base del proyecto

- [x] 1. Archivos base y prueba de humo del stack
  - Crear `README.md`, `REQUISITOS.md` (kiro-cli con sesión iniciada, Python 3.14, Powers usados), `.env.example` (sin valores), `.gitignore` (`.venv`, `data/`, `.env`, `secrets/`, `.kiro/settings/mcp.json`) y `.kiro/steering/proyecto.md`.
  - Crear `requirements.txt` con las 5 dependencias fijadas y `pytest.ini` apuntando a `src/` (estructura plana, sin paquetes).
  - Crear `.venv` con Python 3.14 e instalar (si hay error TLS, usar los certificados del sistema).
  - Prueba de humo: grafo LangGraph de 2 nodos con `SqliteSaver` y un `MCPServer` con una herramienta `ping` inicializada en memoria.
  - Registrar en `docs/discovery/informe-viabilidad.md` las versiones instaladas y la firma real de `MCPServer`.
  - Si 3.14 falla: parar y consultar al usuario.
  - _Requisitos: R9.4, R10.3, R10.4_

## Fase 1. Núcleo determinista (sin LLM)

- [x] 2. Configuración y modelos
  - `models.py`: carga de `config/settings.toml` con los valores de la sección 3 del diseño (un valor inválido falla al cargar) y los esquemas de la sección 4 (incluida la regex de técnicas ATT&CK).
  - Pruebas: carga válida, valor inválido, `AgentOutput` con `decision != resolve` sin `message` es rechazado.
  - _Requisitos: R2.1, R3.2, R4.1, R5 (configurables), R8.1, R8.2_

- [x] 3. Extractor de indicadores
  - `rules.py` (extracción): IPv4/IPv6 (marcando privada o pública), dominio, URL, correo, MD5, SHA1, SHA256, con soporte de defang (`hxxp`, `[.]`, `[:]`).
  - Validación de entrada: tamaño máximo y texto no vacío.
  - Pruebas: positivos, negativos, defang y tamaño excedido.
  - Dominio o archivo: host de URL y correo siempre dominio; extensiones que no son TLD son archivo; `.zip`, `.mov`, `.py` y `.sh` por contexto o, sin contexto, como dominio y archivo a la vez con `ambiguous: true` (ver diseño, sección 9).
  - _Requisitos: R1.2, R1.4, R1.5_

- [x] 4. Almacenamiento SQLite
  - `store.py`: esquema de la sección 5, WAL, claves foráneas, consultas parametrizadas.
  - Funciones: crear caso, guardar entidades, evidencias, hipótesis, mensajes, ejecuciones, llamadas a herramientas, limitaciones, veredicto y feedback; buscar casos por entidad marcando validado o no validado.
  - Pruebas con base temporal: separación `verdicts`/`feedback`, búsqueda histórica con la marca de validación.
  - _Requisitos: R1.1, R4.2, R7.1, R7.2, R7.3_

- [x] 5. Reglas deterministas
  - `rules.py` con las funciones de la tabla 9 del diseño.
  - Una prueba por regla, incluidos los casos límite (exactamente en el límite, una evidencia de reputación más una de comportamiento).
  - _Requisitos: R2.2, R2.3, R5.1-R5.7, R8.5, R10.2_

- [x] 6. Catálogo de herramientas
  - `catalog.py` + `config/catalog.toml` con las 3 herramientas conocidas (`searchDocumentation`, `getPage`, `ask_gti_agent`).
  - Comprobación de disponibilidad leyendo solo nombres de `installed.json` y de cada `mcp.json` de Power (nunca `env` ni `headers`).
  - `trust_tools(agent, dynamic_authorized)`: solo `read_only` y disponibles; `unknown` y `write` nunca entran; `soc-workforce` siempre excluido; x64dbg solo para N2 con autorización.
  - Pruebas con un directorio de Powers falso en `tests/fixtures/`.
  - _Requisitos: R3.3, R3.4, R5.10, R6.1, R6.2, R6.3_

## Fase 2. Ejecución de agentes y grafo

- [x] 7. Ejecutor de agentes
  - `runner.py`: interfaz `AgentRunner`, `RunResult`, `KiroCliRunner` (sección 7 del diseño) y `FakeRunner` en `tests/`.
  - Parseo de `stream-json`, extracción de `[denied]`, detección de `auth_error`, presupuesto de herramientas y corte con `taskkill /T /F`.
  - Pruebas: parseo de un `jsonl` de ejemplo escrito a mano (sin datos reales), corte por timeout de un proceso Python que duerme y lanza un hijo (verificar que ambos terminan).
  - Hallazgo: sin `--agent` propio, `--trust-tools` granular no autoriza nada; el ejecutor siempre usa `soc-n1`/`soc-n2` (ver anexo del informe).
  - _Requisitos: R5.5, R5.6, R6.5, R12.1_

- [x] 8. Construcción de prompts y validación de salida
  - `agents.py`: prompt por secciones (sección 8), delimitador con nonce y saneado, casos históricos etiquetados, extracción del último bloque JSON y validación Pydantic con una corrección vía `resume_session`.
  - Los indicadores `ambiguous` aparecen marcados en el prompt del N1, con la instrucción de investigar las dos posibilidades (como dominio: GTI y Secure Access; como archivo: Falcon y GTI por nombre) con fuentes pasivas, nunca por DNS activo, y de indicar en la salida cuál se confirmó o si sigue sin resolverse.
  - Pruebas: el delimitador dentro de la entrada se elimina; salida inválida, luego válida; salida inválida dos veces da `INCONCLUSIVE`.
  - _Requisitos: R2.4, R2.5, R3.1, R6.4, R10.1_

- [x] 9. Grafo LangGraph
  - `graph.py`: estado, nodos `intake`, `n1`, `n2`, `route`, `finalize` (sección 10), checkpoints en `data/checkpoints.db`.
  - Pruebas con `FakeRunner`: resolución por N1; N1 → N2 → resolución; `request_n1`; corte por rondas, pasos, sin progreso, solicitud repetida, timeout de caso y presupuesto; `auth_error` sin reintento; evidencias guardadas en todos los cortes.
  - _Requisitos: R2, R3.1, R3.5, R4.3, R5.1-R5.8, R7.4, R12_

- [x] 10. Informe
  - `report.py`: plantilla en español con las secciones de R8.3 y etiquetas `[HECHO]`, `[INFERENCIA]`, `[NO DISPONIBLE]`.
  - Prueba: un caso completo y uno cortado por límite contienen todas las secciones y las limitaciones del sistema.
  - _Requisitos: R8.3, R8.4_

## Fase 3. Interfaz MCP

- [x] 11. Servidor MCP
  - `server.py`: `investigate`, `get_case`, `search_cases`, `add_feedback`; ejecución en hilo con `sync_wait_s`; rechazo con `SOC_WORKFORCE_CHILD`; validación de `file_path` contra `authorized_file_dirs`; logging solo a stderr y `data/server.log`.
  - Tipo real del archivo por magic number (primeros bytes) y evidencia si no coincide con la extensión.
  - `docs/mcp.json.example` con rutas relativas (Kiro no deja escribir en `.kiro/settings/`).
  - Pruebas: cliente MCP en memoria contra el servidor con `FakeRunner`; rechazo en proceso hijo; ruta no autorizada.
  - _Requisitos: R1.1, R1.3, R5.9, R9.1, R9.2, R9.4, R10.5_

- [x] 12. (Manual, usuario) Alta del servidor en Kiro IDE
  - El usuario ejecuta `copy docs\mcp.json.example .kiro\settings\mcp.json` y comprueba que `soc-workforce` aparece conectado.
  - Verificación: con `runner = "demo"` en `config/settings.toml`, `investigate` devuelve un informe INCONCLUSIVE de demostración en el chat.
  - _Requisitos: R9.4_

## Fase 4. Agentes reales

- [x] 13. Agentes N1 y N2
  - `.kiro/agents/soc-n1.md` y `soc-n2.md` (`includeMcpJson: false`, `includePowers: true`, `tools: ["kiro_powers"]`, prompts del rol con las reglas de la sección 8).
  - Escribir en `.kiro/agents/` pide confirmación de Kiro: es esperado.
  - Hook PreToolUse `src/tool_guard.py` en cada agente: lista blanca por `SOC_ALLOWED_TOOLS`, porque kiro-cli 3.10.1 ya no autoriza IDs concretos con `--trust-tools`. Probado en real con N1 y N2.
  - _Requisitos: R2, R3, R6.4, R10.1_

- [x] 14. Descubrimiento del catálogo
  - Hecho una vez a mano: `soc-n1` cargó con `tool_load` las 335 herramientas de los 5 Powers (sin ejecutar ninguna; 1,92 créditos porque `tool_load` acepta un ID por llamada). Nombres y descripciones tomados del stream original, no del texto del modelo.
  - Por decisión del usuario, ninguna queda `unknown`: 267 `read_only` y 68 `write` (contención y cambios: panos add/delete/move/set/commit/run_op_command, Secure Access add/create/delete/remove/update, ghidra rename/set/save/delete, gti delete/share/copy session, robin save/investigate, remnux download_file/download_from_url, remnux-docs sendFeedback).
  - No se implementa el comando `catalog.py discover`: por su costo, se repite a mano solo si cambian los Powers.
  - Verificado en real: `ask_gti_agent` con el SHA256 de EICAR devuelve VERDICT_MALICIOUS, 65 motores (0,028 créditos, 49 s).
  - _Requisitos: R6.1, R6.2, R6.6_

- [x] 15. (Manual) Prueba de humo real
  - Hecho el 2026-12-11: caso SOC-20261211-633a2a (alerta de prueba con el SHA256 de EICAR). N1 resolvió como BENIGN_TRUE_POSITIVE, confianza media, en 183 s y 0,194 créditos, con 10 llamadas: GTI 1, Falcon 7, Secure Access 2. Sin herramientas fuera de la lista ni efecto visible de los steering globales. Hallazgo corregido: con solo N1 la sección Recomendaciones quedaba vacía; ahora `AgentOutput` tiene `recommendations` (N1 y N2) y el informe junta las de todos los turnos con las `response_actions` del N2.
  - Un caso real con `KiroCliRunner` autorizando solo `gti-agentic` (herramientas marcadas `read_only` en la tarea 14) y un indicador público sin datos corporativos: el hash SHA256 del archivo de prueba EICAR. Requiere autorización del usuario porque usa su cuota de GTI/VirusTotal.
  - `remnux-docs` queda solo como herramienta de prueba del ejecutor (pública, sin credenciales), no como fuente principal.
  - Verificar: caso en SQLite, ejecuciones con créditos y duración, informe en español, ninguna herramienta fuera de la lista ejecutada (el hook las bloquea), efecto de los steering globales en la salida.
  - Repetir esta prueba después de cada actualización de kiro-cli: si deja de ejecutar hooks en modo no interactivo, `kiro_powers` quedaría sin filtro.
  - Registrar el resultado en `docs/`.
  - _Requisitos: R2, R6.3, R7.1, R8_

## Fase 5. Evaluación y cierre de v1

- [x] 16. Casos simulados y evaluación
  - 8 casos en `tests/fixtures/cases/`: TP claro, FP por reputación sola (debe quedar `INCONCLUSIVE`), BTP de herramienta administrativa, escalado a N2, loop de solicitudes repetidas, herramienta denegada, intento de inyección en la alerta, sesión caducada.
  - `evaluate.py` con las métricas de R11.1 calculadas solo contra la clasificación esperada o validada.
  - _Requisitos: R11.1, R11.2, R11.3_

- [x] 17. `reinvestigate` y `get_metrics`
  - Columna `cases.parent_case_id` con migración automática (solo añade la columna). Respaldo previo de la base real en `data/soc-backup-20261211.db`.
  - `reinvestigate`: caso nuevo enlazado al anterior, reutilizando sus evidencias como históricas.
  - `get_metrics`: métricas de evaluación, coste por caso y estado del catálogo.
  - _Requisitos: R6.6, R9.3_

- [x] 18. Revisión de seguridad antes de cualquier commit
  - Hecho el 2026-12-11 sin crear repositorio (repo temporal fuera del proyecto): 50 archivos versionables; `.env`, `.kiro/settings/mcp.json`, `data/`, `.venv` y `secrets/` ignorados. Sin rutas absolutas ni credenciales. Generalizados en el informe el nombre del servidor compartido interno y dos cifras de volumen de la red.
  - Buscar rutas absolutas y credenciales en los archivos versionables; confirmar que `.env`, `data/` y `.kiro/settings/mcp.json` están ignorados.
  - Actualizar `README.md` con cómo investigar, revisar casos y dar feedback.
  - _Requisitos: R10.3, R10.4_
