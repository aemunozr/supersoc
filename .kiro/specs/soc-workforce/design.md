# Diseño: SOC Workforce v1

Referencias: #[[file:.kiro/specs/soc-workforce/requirements.md]] y #[[file:docs/discovery/informe-viabilidad.md]].

## 1. Visión general

```mermaid
flowchart LR
    IDE[Kiro IDE chat] -->|MCP STDIO| S[server.py<br/>soc-workforce]
    S --> G[graph.py<br/>LangGraph]
    G -->|subproceso| R[runner.py<br/>kiro-cli chat --v3 --no-interactive]
    R -->|--trust-tools lista blanca| P[Powers / MCP<br/>solo lectura]
    G --> DB[(data/soc.db)]
    G --> CK[(data/checkpoints.db)]
    S --> DB
```

Un solo proceso Python: el servidor MCP. Cada investigación corre en un hilo de ese proceso. Los agentes N1 y N2 son subprocesos `kiro-cli` de corta duración. No hay más servicios.

## 2. Estructura del proyecto

Estructura plana pensada para quien no conoce mucho Python: sin paquetes, sin `__init__.py` y sin `pyproject.toml`. Cada archivo de `src/` es un módulo que se importa por su nombre (`import store`). Los que se ejecutan se lanzan como script (`python src\server.py`).

```
src/
  models.py      esquemas Pydantic (entrada, salida de agente, evidencia, mensaje) y carga de config/settings.toml
  rules.py       reglas deterministas: extracción de indicadores, límites, progreso, deduplicación, reputación, evidencias
  store.py       SQLite: esquema, inserción y consultas (sqlite3 de la biblioteca estándar)
  catalog.py     catálogo de herramientas y lista --trust-tools por agente (script: discover)
  runner.py      lanza kiro-cli, lee stream-json, aplica timeout y presupuesto, mata el árbol
  agents.py      construye el prompt de N1/N2 y valida su salida
  graph.py       grafo LangGraph: estado, nodos, rutas
  report.py      informe final en Markdown (español)
  server.py      servidor MCP: investigate, get_case, search_cases, add_feedback (script)
  evaluate.py    ejecución de casos simulados y métricas (script)
requirements.txt  dependencias con versión fija
pytest.ini        indica a pytest que el código está en src/
config/
  settings.toml  límites, modelos, rutas, carpetas autorizadas
  catalog.toml   herramientas: permiso, agentes, externo, trust_id
.kiro/agents/
  soc-n1.md      agente N1 (prompt fijo, includeMcpJson: false, includePowers: true)
  soc-n2.md      agente N2
.kiro/settings/mcp.json.example   ejemplo de alta del servidor soc-workforce
tests/           pytest con FakeRunner
tests/fixtures/cases/*.json       casos simulados con clasificación esperada
data/            soc.db, checkpoints.db, runs/ (ignorado por git)
```

Dependencias: `langgraph`, `langgraph-checkpoint-sqlite`, `mcp`, `pydantic`, `pytest`. Nada más. `tomllib`, `sqlite3`, `subprocess`, `ipaddress`, `re` y `hashlib` son de la biblioteca estándar.

## 3. Configuración (`config/settings.toml`)

```toml
[limits]
max_rounds = 3
max_graph_steps = 40
max_agent_retries = 2
max_rounds_without_progress = 2
agent_timeout_s = 300       # N1
n2_agent_timeout_s = 600    # N2: el caso real 16b45d agotó 300 s con opus
case_timeout_s = 1200
max_tool_calls_per_case = 60
max_input_bytes = 200000

[agents]
# Desarrollo: haiku. Evaluación de calidad: claude-sonnet-5.5 (N1) y claude-opus-5.5 (N2).
n1_model = "claude-haiku-5.5"
n2_model = "claude-haiku-5.5"
kiro_cli = "kiro-cli"          # se resuelve en PATH

[server]
sync_wait_s = 100              # espera de investigate antes de devolver estado "running"

[paths]
data_dir = "data"
authorized_file_dirs = []      # rutas relativas al proyecto o con %USERPROFILE%
```

Los valores se cargan en `models.py` y se validan con Pydantic al arrancar. Un valor inválido detiene el servidor con un mensaje claro.

## 4. Modelo de datos (Pydantic)

```python
Classification = Literal["TRUE_POSITIVE", "FALSE_POSITIVE", "BENIGN_TRUE_POSITIVE", "INCONCLUSIVE"]
Severity = Literal["informational", "low", "medium", "high", "critical"]
Confidence = Literal["low", "medium", "high"]
EvidenceKind = Literal["observed", "inferred", "unavailable"]
Decision = Literal["resolve", "consult_n2", "escalate_n2", "request_n1"]

class Evidence(BaseModel):
    kind: EvidenceKind
    source: str            # "input" o el nombre de la herramienta
    summary: str
    data: str | None       # extracto literal, acotado
    is_reputation: bool = False

class Hypothesis(BaseModel):
    statement: str
    supporting: list[int]  # índices de evidencias
    contradicting: list[int]
    status: Literal["open", "supported", "refuted"]

class AgentMessage(BaseModel):
    type: Literal["analysis_request", "evidence_request", "consultation",
                  "finding", "hypothesis_challenge", "escalation", "resolution"]
    content: str
    evidence_refs: list[int] = []

class AgentOutput(BaseModel):
    entities: list[Entity]
    hypotheses: list[Hypothesis]
    evidence: list[Evidence]
    timeline: list[TimelineEvent] = []
    attack_techniques: list[AttackTechnique] = []   # id T####(.###) validado por regex
    classification: Classification
    severity: Severity
    confidence: Confidence
    confidence_rationale: str
    limitations: list[str]
    decision: Decision
    message: AgentMessage | None   # obligatorio si decision != "resolve"

class N2Output(AgentOutput):
    scope: str
    impact: str
    attack_chain: list[str] = []
    response_actions: list[str] = []   # recomendaciones, nunca se ejecutan
```

## 5. SQLite (`data/soc.db`)

Modo WAL y `foreign_keys=ON`. Todas las consultas son parametrizadas.

| Tabla | Columnas principales |
|---|---|
| `cases` | `id` (texto `SOC-AAAAMMDD-xxxx`), `created_at`, `status` (`running`, `closed`, `failed`), `stop_reason`, `input_raw`, `input_type`, `dynamic_authorized` |
| `entities` | `case_id`, `type`, `value`, `source` (`extractor`, `n1`, `n2`), `is_public` (solo IPs), `ambiguous` |
| `evidence` | `case_id`, `agent`, `round`, `kind`, `source`, `summary`, `data`, `is_reputation`, `fingerprint`, `discarded_reason` |
| `hypotheses` | `case_id`, `agent`, `round`, `statement`, `status` |
| `messages` | `case_id`, `round`, `sender`, `receiver`, `type`, `content`, `fingerprint` |
| `agent_runs` | `id`, `case_id`, `agent`, `round`, `attempt`, `session_id`, `started_at`, `duration_ms`, `credits`, `exit_code`, `status`, `stream_path` |
| `tool_calls` | `run_id`, `tool_id`, `status` (`completed`, `failed`, `denied`), `input_excerpt` |
| `limitations` | `case_id`, `source`, `text` |
| `verdicts` | `case_id`, `classification`, `severity`, `confidence`, `rationale`, `report_md` (propuesta del sistema) |
| `feedback` | `case_id`, `validated_classification`, `comment`, `analyst`, `created_at` (validación humana) |

La clasificación validada vive solo en `feedback`, separada de `verdicts` (R7.2). Los "patrones conocidos" y los falsos positivos recurrentes son consultas sobre `entities` + `verdicts` + `feedback`, no una tabla aparte. Se añadirá una tabla si la evaluación demuestra que hace falta.

Los checkpoints de LangGraph van en `data/checkpoints.db` con `SqliteSaver`. Usar un archivo aparte evita que el esquema propio y el de LangGraph compitan por bloqueos.

El stream crudo de cada ejecución se guarda en `data/runs/<case_id>/<run_id>.jsonl` para trazabilidad. Puede contener datos sensibles, por eso está bajo `data/`, que no entra en git.

## 6. Catálogo (`catalog.py`, `config/catalog.toml`)

```toml
[[tool]]
power = "static-analysis"
server = "remnux-docs"
tool = "searchDocumentation"
capability = "Búsqueda en la documentación de REMnux"
permission = "read_only"           # read_only | write | unknown
agents = ["n1", "n2"]
external = true                    # los datos salen de la organización
```

- `trust_id` se deriva siempre como `@power-{power}-{server}/{tool}` (formato verificado en el discovery).
- Al arrancar, `catalog.py` comprueba que el Power figure en `~/.kiro/powers/installed.json` y que el servidor exista en su `mcp.json`. Solo lee nombres, nunca `env` ni `headers`. Si no existe, marca la herramienta `available = false`.
- `trust_tools(agent)` devuelve solo las herramientas con `permission == "read_only"`, `available`, autorizadas para ese agente. Las que estén en `unknown` o `write` nunca se autorizan.
- Se excluye por código cualquier herramienta cuyo servidor sea `soc-workforce` (R5.10).
- Las herramientas de análisis dinámico (`dynamic-analysis/x64dbg/*`) solo entran en la lista del N2 si `case.dynamic_authorized` es verdadero (R3.4).

**Carga inicial del catálogo.** Hoy solo se conocen los nombres de tres herramientas (`searchDocumentation`, `getPage` y `ask_gti_agent`). `python src\catalog.py discover` lanza una ejecución de `kiro-cli` sin ninguna herramienta autorizada que solo lista los nombres de herramientas visibles. Con esa lista añade al TOML las entradas que falten con `permission = "unknown"`. Una persona revisa y marca cuáles son `read_only`. Así ninguna herramienta queda autorizada sin revisión.

## 7. Ejecutor de agentes (`runner.py`)

Interfaz común para el agente real y el simulado:

```python
class AgentRunner(Protocol):
    def run(self, agent: str, prompt: str, trust_tools: list[str],
            timeout_s: int, tool_budget: int, resume_session: str | None = None) -> RunResult: ...

class RunResult(BaseModel):
    status: Literal["ok", "timeout", "budget_exceeded", "auth_error", "error"]
    final_text: str
    session_id: str | None
    duration_ms: int | None
    credits: float | None
    tool_calls: list[ToolCall]     # id, estado
    denied: list[str]              # IDs sacados de stderr "[denied] ... --trust-tools=<id>"
    stream_path: str
```

`KiroCliRunner`:

1. El comando es una lista de argumentos, sin shell: `kiro-cli chat --v3 --no-interactive --agent soc-n1 --model <m> --output-format stream-json --trust-tools=kiro_powers`. Si el turno no tiene herramientas autorizadas, se pasa `--trust-tools=`.
   - Desde kiro-cli 3.10.1, `--trust-tools` con IDs concretos de Powers no autoriza nada; solo `kiro_powers` (todas). La lista blanca real la aplica el hook PreToolUse `src/tool_guard.py`, declarado en cada agente, que recibe la lista por la variable `SOC_ALLOWED_TOOLS` y bloquea con código 2 lo demás (falla cerrado). Detalle en el anexo del informe de viabilidad.
2. El prompt va por **stdin**, lo que evita los límites de longitud de la línea de comandos y el escapado de comillas en Windows.
3. `cwd` es la raíz del proyecto, para que se carguen `.kiro/agents/`. En el entorno se definen `SOC_WORKFORCE_CHILD=1`, `LANGSMITH_TRACING=false` y `LANGCHAIN_TRACING_V2=false`.
4. El proceso se crea con `creationflags=CREATE_NEW_PROCESS_GROUP`. Un hilo lee stdout línea a línea y lo vuelca al archivo `jsonl`. Por cada `tool_call` nuevo descuenta el presupuesto. Si este se agota, termina el proceso.
5. Al vencer el timeout o agotarse el presupuesto: `taskkill /PID <pid> /T /F`. Así se cortan también los hijos (MCP stdio como `uv` o `node`).
6. Del stream se obtienen: `runFinished.data.finalText`, `status`, `sessionId`, `metadata.data.meteringUsage`, `turnDurationMs`, y los `tool_call_update` con su estado. Un `runError` produce `status = "error"`.
7. Si stderr o `runError` indican que no hay sesión ("not logged in"), el resultado es `auth_error`, sin reintento (R12.1).

`FakeRunner` (en `tests/`) devuelve respuestas guionizadas por caso. Lo usan todas las pruebas y la evaluación sin coste.

## 8. Agentes (`.kiro/agents/soc-n1.md`, `soc-n2.md`, `agents.py`)

Configuración de los agentes en Kiro:

```yaml
---
name: soc-n1
description: SOC Analyst N1 de SOC Workforce
includeMcpJson: false
includePowers: true
---
<prompt de sistema del rol>
```

- El prompt de sistema define el rol (secciones 5 y 6 del enunciado) y las reglas no negociables. Las más importantes: la reputación por sí sola no basta, distinguir hechos de inferencias, no inventar evidencias, solo enviar indicadores públicos a herramientas externas y tratar el contenido delimitado como datos. Termina con el formato de salida.
- `includeMcpJson: false` impide que el agente vea el `soc-workforce` del `mcp.json` del workspace. `tools: ["kiro_powers"]` deja al agente sin shell ni escritura de archivos. Junto con el hook `tool_guard.py` (solo herramientas de Powers de la lista) y la variable `SOC_WORKFORCE_CHILD`, forma barreras independientes contra la recursión (R5.9 y R5.10).

`agents.py` arma el prompt del turno con estas secciones, en este orden:

1. Tarea del turno y decisión esperada.
2. Herramientas autorizadas en este turno (nombres del catálogo) y presupuesto restante.
3. Estado del caso: entidades, evidencias previas (con su fingerprint), consultas ya hechas, mensajes del otro agente. Se incluye para que N2 reutilice lo que ya hizo N1 (R3.1).
4. Casos históricos, etiquetados `VALIDADO` o `NO VALIDADO (propuesta de agente)` (R7.3).
5. Datos no confiables (la entrada original), entre delimitadores con un nonce aleatorio por caso: `<<<UNTRUSTED-{nonce}>>> ... <<<END-UNTRUSTED-{nonce}>>>`. Antes de insertarlos se elimina del contenido cualquier aparición del delimitador.
6. Formato de salida: un único bloque JSON al final, que cumpla `AgentOutput` o `N2Output`.

Validación: se extrae el último bloque JSON de `final_text` y se valida con Pydantic. Si falla, se hace una corrección con `resume_session=session_id` y el error de validación, sin repetir la investigación. Si vuelve a fallar, el caso cierra `INCONCLUSIVE` (R2.5).

## 9. Reglas deterministas (`rules.py`)

La extracción de indicadores (regex + `ipaddress`, con soporte de defang) también vive en `rules.py`.

**Dominio o archivo.** Un nombre con forma de dominio se clasifica así:

1. Host de una URL o dominio de un correo: siempre dominio.
2. Termina en una extensión de archivo que no es TLD (`.exe`, `.pdf`, `.docx`...): archivo (entidad `file`).
3. Termina en una extensión que también es TLD real según IANA (`.zip`, `.mov`, `.py`, `.sh`): se mira el contexto. Una ruta delante indica archivo. Palabras como `domain=`, `dns`, `query`, `host`, `sni` delante indican dominio. Sin contexto (por ejemplo, la entrada es solo `evil.zip`) se registra **dos veces**, como `domain` y como `file`, ambas con `ambiguous: true`, para que se investiguen las dos posibilidades.
4. Cualquier otro: dominio.

Los ambiguos los verifica el N1 dentro de su ejecución normal, con fuentes **pasivas**: Cisco Secure Access (si algún equipo resolvió el nombre), Falcon (si existe un archivo con ese nombre) o GTI (si está registrado como dominio). Nunca se resuelve el nombre por DNS desde el equipo: contactaría al posible atacante y ensuciaría los registros de exposición.

Son funciones puras con prueba unitaria cada una:

| Función | Regla | Requisito |
|---|---|---|
| `check_limits(state, settings)` | Devuelve el motivo de parada o `None`: rondas, pasos, timeout de caso, presupuesto, rondas sin progreso | R5.1-R5.6 |
| `fingerprint(evidence)` | sha256 de `source` + `summary` normalizado (minúsculas, espacios colapsados) | R5.7 |
| `has_progress(prev, new)` | Hay progreso si aparece algún fingerprint nuevo o cambia el conjunto (statement, status) de hipótesis | R5.4 |
| `is_duplicate_request(msg, seen)` | Hash de `type` + `content` normalizado | R5.7 |
| `enforce_reputation_rule(output)` | FP o BTP sin al menos una evidencia `observed` de una herramienta que no sea de reputación (el texto de la alerta tampoco basta) → `INCONCLUSIVE`, confianza `low` y una limitación | R2.3 |
| `enforce_min_hypotheses(output)` | Menos de 2 hipótesis con una clasificación distinta de `INCONCLUSIVE` → `INCONCLUSIVE` más una limitación | R2.2 |
| `drop_unbacked_evidence(output, tool_calls)` | Descarta una evidencia `observed` cuya `source` no sea `input` ni cite (como palabra completa, aunque lleve texto añadido) una herramienta con llamada `completed` en el caso | R8.5 |
| `enforce_pending_analysis(output)` | Clasificación benigna con `pending_analysis` no vacío (archivos, scripts o binarios relevantes sin analizar) → `INCONCLUSIVE`. Antes, `route` envía al N2 un caso que el N1 quiere cerrar así, si quedan rondas, salvo que todos los elementos estén marcados `[requiere recolección]` (ninguna herramienta autorizada puede obtenerlos): entonces no se gasta el turno del N2. El mensaje al N2 le pide devolver INCONCLUSIVE en cuanto vea que no puede obtener los pendientes | R3.1 |
| Despachadores en `drop_unbacked_evidence` | Si `falcon_execute_tool` se ejecutó, se aceptan evidencias que citan sus herramientas internas (`falcon_search_ngsiem`, `falcon_search_detections`...) | R8.5 |
| Extractor | Dominios solo con TLD de IANA (`config/iana_tlds.txt`, que el servidor actualiza en segundo plano si tiene más de 24 h, al arrancar y en cada `investigate`; si la descarga falla o no es válida, conserva la anterior), sin fragmentos de nombres con `_`; versiones (`FileVersion: 2.7.0.0`, `Chrome/158.0.0.0`) no son IP; IDs (`AgentId`, `"aid":`, `detector/`) no son hash; namespace XML no es URL | R1.5 |
| Datos internos a herramientas externas (`tool_guard.internal_data`) | El hook bloquea una llamada a una herramienta `external` cuyos argumentos contengan una IP privada, una IP de `privacy.internal_networks` o un nombre de `privacy.internal_domains`. Antes dependía solo del prompt. Las IP de `privacy.own_public_networks` (salida propia a Internet) sí se pueden consultar fuera y el prompt las marca como de la propia organización | R6.4, R10 |
| Notas de uso por servidor (`[notes]` de `catalog.toml`) | Indicaciones que el agente ve junto a las herramientas de cada servidor: formato de tiempo de Secure Access, uso de Falcon en modo dinámico, salidas truncadas | R6 |
| `enforce_refutations(output)` | Una hipótesis "refuted" sin evidencia `observed` en contra pasa a "unlikely" (hallazgo de la auditoría de 16 casos) | R2 |
| Texto de cierre (`report.py`) | Un caso INCONCLUSIVE o con hipótesis abiertas muestra "requiere revisión humana" | R8.3 |
| Presupuesto por turno (`graph.turn_budget`) | Cada turno usa como máximo la mitad de las consultas que le quedan al caso. Si un turno lo agota, se le pide una vez, sin herramientas, que concluya con lo obtenido; no se repite el turno | R5.6 |
| `detect_injection(text)` | Lista corta de patrones ("ignore previous", "system prompt", "you are now", "ejecuta", etc.). Solo registra limitación, no bloquea | R10.2 |

`detect_injection` es una heurística: no detecta todo. La protección real son los delimitadores, la lista blanca fija de herramientas y la validación de la salida. La heurística solo deja rastro.

## 10. Grafo (`graph.py`)

Estado (`TypedDict`):

```python
class CaseState(TypedDict):
    case_id: str
    round: int
    steps: int
    started_at: float
    tool_calls_used: int
    rounds_without_progress: int
    fingerprints: list[str]
    seen_requests: list[str]
    last_output: dict | None
    n1_findings: list[dict]
    n2_findings: list[dict]
    pending: Literal["n1", "n2", "finalize"]
    stop_reason: str | None
```

```mermaid
flowchart TD
    intake --> n1
    n1 --> route
    n2 --> route
    route -->|pending=n2| n2
    route -->|pending=n1| n1
    route -->|resolve o límite| finalize
    finalize --> END
```

- **intake** (fuera del grafo, `start_case`): valida la entrada, crea el caso, extrae los indicadores y registra posibles inyecciones. Va antes del grafo para que una entrada inválida no cree caso (R1.4) y para que el servidor tenga el `case_id` antes de lanzar la investigación en segundo plano. El grafo se ejecuta con `run_case(case_id)`. Los casos históricos se buscan en cada turno de agente.
- Cada llamada a herramienta denegada o fallida se registra como limitación del sistema (R6.5).
- **n1 / n2**: construyen el prompt, llaman al runner con la lista del catálogo del agente y validan la salida. Después aplican los guards de salida y guardan evidencias, hipótesis, mensaje y ejecución. Reintentan hasta `max_agent_retries` solo si el estado es `error` o `timeout`, nunca si es `auth_error`.
- **route**: es el único punto de decisión y es código puro.
  1. Suma un paso. Si `check_limits` devuelve un motivo, va a finalize.
  2. Si la decisión es `resolve`, va a finalize.
  3. Si el mensaje es un duplicado, va a finalize con `stop_reason = "repeated_request"`.
  4. Si la decisión es `consult_n2` o `escalate_n2`, va a n2 y aumenta `round`. Si es `request_n1`, va a n1.
- **finalize**: toma la última salida válida en orden de tiempo (si el N2 pidió algo al N1 y el N1 cerró, vale la del N1, que ya conoce lo del N2), aplica los guards finales y guarda el veredicto. El informe incluye también las evidencias de turnos anteriores que la conclusión final no repite. Genera el informe con `report.py` y cierra el caso. Sin salida válida, el caso queda `INCONCLUSIVE` con la limitación correspondiente.

El grafo se compila con `SqliteSaver` y `thread_id = case_id`. Como red de seguridad adicional se usa `recursion_limit = max_graph_steps + 5` de LangGraph. El límite principal es el contador propio.

## 11. Servidor MCP (`server.py`)

Usa el SDK oficial de Python de Model Context Protocol (paquete `mcp` 2.3.0, repositorio `modelcontextprotocol/python-sdk`). En 2.x la clase de alto nivel es `mcp.server.MCPServer`; los ejemplos de 1.x usan `mcp.server.fastmcp.FastMCP`, que no se debe copiar. La firma exacta se confirma en la prueba de humo.

| Herramienta | Entrada | Salida |
|---|---|---|
| `investigate` | `input: str`, `file_path: str \| None`, `dynamic_authorized: bool = False` | Informe Markdown, o `{case_id, status: "running"}` si se supera `sync_wait_s` |
| `get_case` | `case_id: str` | Estado e informe si existe |
| `search_cases` | `entity: str \| None`, `classification`, `validated_only: bool`, `limit` | Lista resumida |
| `add_feedback` | `case_id`, `validated_classification`, `comment` | Confirmación |
| `reinvestigate` | `case_id`, `reason`, `dynamic_authorized` | Caso nuevo con `parent_case_id`; su entrada es la original más un resumen del caso anterior (clasificación, validación, evidencias y limitaciones como históricas, recortado al tamaño máximo). El caso anterior no cambia |
| `get_metrics` | — | Calidad (solo contra validación humana, con `evaluate.py`), operación (`store.stats`: estados, cierres, clasificaciones propuestas, llamadas, créditos) y catálogo por servidor |

- `investigate` lanza el grafo en un hilo y espera hasta `sync_wait_s`. Si no termina, devuelve el `case_id` y la investigación sigue en el servidor; el analista consulta con `get_case`. Así no depende del timeout que Kiro aplique a las llamadas MCP, que no está verificado.
- Si `SOC_WORKFORCE_CHILD` está definida, `investigate` y `reinvestigate` responden con error y no hacen nada (R5.9).
- `file_path` se resuelve con `Path.resolve()` y se exige que esté dentro de alguna `authorized_file_dirs`. El archivo nunca se ejecuta. Al agente solo se le pasan su ruta, su hash y su tipo real (R1.3 y R10.5).
- Tipo real por magic number: se leen solo los primeros bytes (`MZ` ejecutable, `%PDF`, `PK` ZIP/Office, `D0 CF 11 E0` Office antiguo, `7z`, `Rar!`). Si no coincide con la extensión (por ejemplo `factura.pdf` que empieza por `MZ`) se registra como evidencia observada. El análisis profundo con REMnux lo decide el N2, porque REMnux corre en un servidor compartido y enviarle el archivo es sacarlo del equipo.
- Todo el logging va a stderr y a `data/server.log`. stdout queda reservado al protocolo (R9.4).
- Errores para el analista con `ToolError` del SDK (conserva el mensaje); cualquier otra excepción llega al cliente sin detalle.
- Modo `agents.runner = "demo"`: respuesta fija sin LLM para probar la instalación sin créditos.
- Alta en Kiro: el usuario copia `docs/mcp.json.example` a `.kiro/settings/mcp.json` (Kiro impide al agente escribir en `.kiro/settings/`, incluso el `.example`). El comando apunta a `.venv\Scripts\python.exe src\server.py` con rutas relativas al workspace. El agente no puede escribir en `.kiro/settings/` (restricción de Kiro).

## 12. Informe (`report.py`)

Es una plantilla Markdown en español con las secciones de R8.3. Cada evidencia se muestra con la etiqueta `[HECHO]`, `[INFERENCIA]` o `[NO DISPONIBLE]` y su origen. Las limitaciones incluyen las del sistema (límites alcanzados, herramientas denegadas o fallidas, posibles inyecciones) además de las que declaran los agentes.

La sección Recomendaciones muestra solo las del turno que cierra el caso (más sus `response_actions` si es el N2). Las recomendaciones de turnos anteriores aparecen en "Hallazgos N1" o "Hallazgos N2" como "Recomendó: …", para que no se mezclen indicaciones superadas con la conclusión final.

## 13. Evaluación (`evaluate.py`)

- Cada caso de `tests/fixtures/cases/*.json` tiene `input`, `expected_classification` y, para `FakeRunner`, las respuestas guionizadas.
- Comando: `python src\evaluate.py --runner fake|kiro`. Con `kiro` se gastan créditos.
- Métricas (R11.1): se calculan tomando `TRUE_POSITIVE` como clase positiva y los demás como negativa. `INCONCLUSIVE` se informa aparte, no se cuenta como acierto.
- Las métricas también se calculan contra `feedback` para los casos reales validados (R11.2), nunca contra `verdicts`.

## 14. Pruebas

| Área | Prueba |
|---|---|
| `rules.py` (extracción) | Indicadores válidos e inválidos, IPs privadas o públicas, defang (`hxxp`, `[.]`) |
| `rules.py` (reglas) | Una prueba por regla de la tabla 9 |
| `graph.py` con `FakeRunner` | Resolución por N1; escalado a N2; corte por rondas, pasos, sin progreso, duplicado, timeout y presupuesto; `auth_error`; salida inválida dos veces |
| `catalog.py` | `unknown` y `write` nunca entran; dinámico solo si está autorizado; `soc-workforce` excluido |
| `runner.py` | Parseo de un stream `jsonl` grabado (sin credenciales); extracción de `[denied]`; corte de un proceso hijo con un script de Python que duerme |
| `server.py` | Rechazo con `SOC_WORKFORCE_CHILD`; ruta fuera de las carpetas autorizadas |
| Humo real (manual) | Un caso con `KiroCliRunner` usando solo `remnux-docs` |

## 15. Riesgos abiertos

| Riesgo | Mitigación |
|---|---|
| El headless carga los steering globales del usuario (unos 2.300 tokens, con reglas de programación) | El prompt del agente fija la prioridad del rol. Se revisa en la prueba de humo si interfieren. No se tocan los steering globales |
| Python 3.14 sin soporte declarado de LangGraph | Prueba de humo en la primera tarea |
| Timeout de Kiro para llamadas MCP largas | Diseño asíncrono con `sync_wait_s` y `get_case` |
| La sesión de `kiro-cli login` caduca | `auth_error` → el caso cierra `INCONCLUSIVE` con instrucción de volver a iniciar sesión |
| Herramientas con credenciales nunca probadas | Entran como `unknown` hasta revisión humana; la primera prueba con cada una la decide el usuario |
| Coste en créditos | Modelo configurable por agente; `credits` registrado por ejecución; métricas de coste en la evaluación |
