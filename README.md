# SOC Workforce

SOC agéntico local para Kiro IDE. Recibe desde el chat alertas, indicadores (IP, dominio, URL, hash), logs, correos sospechosos, archivos autorizados o preguntas. Los investiga con dos agentes, N1 (SOC Analyst) y N2 (SOC Investigator), orquestados por LangGraph. Usa en solo lectura los MCP de los Powers instalados en Kiro y guarda cada caso en SQLite.

```
Kiro IDE chat → MCP soc-workforce (STDIO) → LangGraph → N1 / N2 (kiro-cli) → Powers / MCP → SQLite
```

Especificación completa en `.kiro/specs/soc-workforce/` y viabilidad técnica en `docs/discovery/informe-viabilidad.md`.

## Requisitos

Ver [REQUISITOS.md](REQUISITOS.md): Python 3.14, Kiro CLI 3.10 o posterior con sesión iniciada (`kiro-cli login`) y los Powers de Kiro que se vayan a usar.

## Puesta en marcha (cmd, desde la carpeta del proyecto)

```
py -3.14 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m pytest
```

Las pruebas no llaman a `kiro-cli` ni a ningún MCP real.

### Dar de alta el servidor en Kiro

```
mkdir .kiro\settings
copy docs\mcp.json.example .kiro\settings\mcp.json
```

Si ya tienes un `.kiro\settings\mcp.json`, añade solo el bloque `soc-workforce`. Después, en la vista de MCP de Kiro, comprueba que `soc-workforce` aparece conectado. Si no conecta, pon rutas completas en tu `mcp.json` local (no se versiona).

`config\settings.toml` → `agents.runner`:
- `"demo"`: respuesta fija sin LLM, no gasta créditos. Sirve para probar la instalación.
- `"kiro"`: investigación real con N1 y N2.

Tras cambiar la configuración, reinicia `soc-workforce` en la vista de MCP.

## Uso desde el chat

| Herramienta | Qué hace |
|---|---|
| `investigate` | Investiga una alerta, IOC, log, correo o pregunta. Devuelve el informe o, si tarda más de `sync_wait_s` (100 s), el número de caso para consultarlo después |
| `get_case` | Informe o estado de un caso |
| `search_cases` | Casos anteriores por entidad o clasificación, distinguiendo propuesta de los agentes y validación humana |
| `add_feedback` | Tu clasificación validada de un caso |
| `reinvestigate` | Caso nuevo sobre un caso cerrado, con el motivo y las evidencias anteriores como históricas |
| `get_metrics` | Calidad (solo casos validados), costo, cierres y estado del catálogo |

Clasificaciones: `TRUE_POSITIVE`, `FALSE_POSITIVE`, `BENIGN_TRUE_POSITIVE`, `INCONCLUSIVE`. La clasificación del sistema es siempre una propuesta hasta que la validas con `add_feedback`.

Para analizar archivos, añade su carpeta a `paths.authorized_file_dirs` en `config\settings.toml`. Los archivos nunca se ejecutan en el equipo.

## Seguridad

- Los agentes solo tienen `kiro_powers`: no pueden usar shell ni escribir archivos.
- El hook `src\tool_guard.py` de cada agente bloquea toda herramienta que no esté en la lista del turno, calculada desde `config\catalog.toml`. Las herramientas `write` (contención y cambios) nunca se autorizan.
- Nunca se usa `--trust-all-tools`.
- Las alertas, logs, correos y salidas de herramientas se tratan como datos no confiables.
- Límites de rondas, pasos, reintentos, tiempo y presupuesto de consultas aplicados en código (`config\settings.toml`).
- Tras actualizar `kiro-cli`, repite una prueba real de permisos: el control de herramientas depende de que los hooks sigan ejecutándose en modo no interactivo.

## Evaluación

```
.venv\Scripts\python src\evaluate.py               8 casos simulados, sin créditos
.venv\Scripts\python src\evaluate.py --validated   casos reales validados con add_feedback
.venv\Scripts\python src\evaluate.py --runner kiro casos simulados con agentes reales (gasta créditos y consulta tus herramientas)
```

Las métricas de calidad se calculan solo contra la clasificación esperada o la validada por una persona.

## Estructura

- `src\`: código, un archivo por responsabilidad (sin paquetes).
- `tests\`: pruebas y casos simulados (`tests\fixtures\cases\`).
- `config\`: límites, modelos (`settings.toml`) y catálogo de herramientas (`catalog.toml`).
- `.kiro\agents\`: agentes `soc-n1` y `soc-n2`.
- `data\`: base de datos, streams de agentes y logs. No se versiona: puede contener datos sensibles.
- `docs\`: viabilidad, decisiones y ejemplo de `mcp.json`.

## Limitaciones conocidas

- radare2 no es utilizable: exige `open_file`, que su Power no expone.
- REMnux y Ghidra son servidores compartidos: no subas archivos propios sin decidirlo antes.
- La sesión de `kiro-cli login` caduca: el caso se cierra como `INCONCLUSIVE` indicando que hay que volver a iniciar sesión.

No subas `.env`, `secrets\`, `data\` ni `.kiro\settings\mcp.json`.
