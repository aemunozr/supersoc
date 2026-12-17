# Estado actual de SOC Workforce

Nota de traspaso para continuar en una sesión nueva. Fecha: 2026-12-14.

Documentos de referencia: `.kiro/specs/soc-workforce/` (requisitos, diseño, tareas: las 18 completadas), `docs/discovery/informe-viabilidad.md` (hallazgos técnicos con fecha), `README.md` (uso).

## Qué funciona

- Servidor MCP `soc-workforce` (STDIO) dado de alta en el `mcp.json` del workspace. Herramientas: `investigate`, `get_case`, `search_cases`, `add_feedback`, `reinvestigate`, `get_metrics`, `audit_cases`.
- Grafo LangGraph N1 → N2 con límites en código, checkpoints y casos en `data/` (no versionado).
- Agentes `soc-n1`, `soc-n2`, `soc-auditor` en `.kiro/agents/`. Se ejecutan como `kiro-cli chat --v3 --no-interactive` con la sesión guardada de `kiro-cli login` (sin API key).
- Control de herramientas: kiro-cli 3.10.1 solo autoriza Powers con `--trust-tools=kiro_powers`; la lista blanca real la aplica el hook PreToolUse `src/tool_guard.py` (`SOC_ALLOWED_TOOLS`). El hook también frena datos internos (RFC1918, redes y dominios de `config/settings.local.toml`) hacia herramientas externas.
- Catálogo `config/catalog.toml`: 335 herramientas de 11 servidores (267 `read_only`, 68 `write`, ninguna `unknown`). Las `write` nunca se autorizan (sin contención en v1). Tabla `[notes]` con indicaciones de uso por servidor.
- Auditor de casos (`src/audit.py`): reglas en código al cerrar cada caso (sin créditos); revisión con LLM a demanda.
- Lista de TLD de IANA (`config/iana_tlds.txt`) actualizada a diario por el servidor.
- 290 pruebas en verde: `.venv\Scripts\python -m pytest -q` (no usan kiro-cli ni MCP reales).

## Configuración vigente (`config/settings.toml`)

| Clave | Valor | Motivo |
|---|---|---|
| `agents.n1_model` | `claude-haiku-5.5` | Caso 62427a: 0,25 créditos frente a 4,36 con sonnet |
| `agents.n2_model` | `claude-sonnet-5.5` | Opus costaba ~35% más |
| `limits.agent_timeout_s` / `n2_agent_timeout_s` | 420 / 600 | Timeouts reales con 300 s |
| `limits.max_tool_calls_per_case` | 500 | Alto mientras se mide; cada turno usa como máximo la mitad de lo que queda |
| `audit.llm_review` | `false` | ~0,6 créditos por caso; usar `src\audit.py` a demanda |
| `[privacy]` | vacío | Los valores reales están en `config/settings.local.toml` (no versionado) |

## Fuentes probadas en real

Funcionan: GTI, Falcon (detecciones, hosts, intel, NG-SIEM), Cisco Secure Access, PAN-OS, Cisco Email, remnux-docs, REMnux, Ghidra, robin (Tor arranca solo).

- Secure Access: `get_activity*` solo acepta tiempos relativos (`-1days`) y no filtra por equipo.
- x64dbg: conecta, requiere sesión de depuración (solo con análisis dinámico autorizado).
- radare2: inutilizable. El contenedor Docker arranca `r2mcp` en solo lectura (`-R`), que oculta `open_file`. Arreglo propuesto al administrador: quitar `-R`, añadir `-s <carpeta de muestras>` y `-E` para rename_function, rename_flag, set_function_prototype, sql y run_script.

## Resultados con casos reales

- 18 casos. Ninguno validado con `add_feedback`: las métricas de calidad siguen vacías.
- N1 investiga bien (cadenas de procesos con NG-SIEM, hipótesis alternativas, no concluye por reputación). Patrón frecuente: alertas generadas por agentes de IA de Kiro en equipos de usuarios que usan LOLBins tras un bloqueo.
- Auditoría con LLM de 16 casos (10 créditos): problemas repetidos de etiquetar interpretaciones como hechos, refutar hipótesis con pruebas débiles y cerrar como benigno con hipótesis abiertas. Se corrigieron con reglas de prompt, `enforce_refutations` (estado `unlikely`) y el texto "requiere revisión humana".

## Cambios recientes sin probar con kiro-cli real

Prueba del 2026-12-15 con 3 casos en paralelo (base limpia, copia en `data/backup-20261215/`): los 9 turnos de N1 agotaron los 420 s y los 3 casos cerraron `agent_failed`. Falcon y NG-SIEM respondían; el tiempo se iba en el trabajo y cada reintento empezaba de cero. Cambios:

- Timeout de un turno: se reanuda la sesión (`--resume-id`) y se pide concluir sin herramientas en 180 s (`agents.CONCLUDE_TIMEOUT_S`), en vez de repetir la investigación.
- `limits.max_concurrent_cases = 2`: el resto de casos espera turno (semáforo en `server.py`); la espera no consume `case_timeout_s`.
- Los streams guardan la hora de cada evento (`soc_ts`), para medir cuánto tarda cada consulta.
- Nota de Falcon en `catalog.toml`: empezar NG-SIEM con ventanas de pocas horas filtradas por equipo.

Anteriores:

- Elementos pendientes marcados `[analizable]` / `[requiere recolección]`: si todos requieren recolección, el caso no pasa al N2 (ahorro de ~4 créditos).
- Cierre de casos colgados al arrancar el servidor (`stop_reason = interrupted`).
- Timeout de N1 en 420 s.

## Pendiente

| Pendiente | Quién |
|---|---|
| Reiniciar `soc-workforce` en la vista de MCP para cargar los cambios | Usuario |
| Validar casos con `add_feedback` y, con 15-20 casos nuevos, ejecutar `src\audit.py` | Usuario |
| radare2: quitar `-R` en el contenedor | Administrador del servidor |
| Decidir si se pueden subir archivos propios a REMnux y Ghidra (servidores compartidos) | Usuario |
| La sesión de `kiro-cli login` caduca a menudo; ver si Identity Center permite alargarla | Administrador de Identity Center |

## Riesgos abiertos

- Si una versión futura de kiro-cli deja de ejecutar hooks en modo no interactivo, `kiro_powers` quedaría sin filtro. Repetir la prueba de permisos tras cada actualización.
- La clasificación `read_only`/`write` del catálogo se hizo por nombre y descripción, sin probar cada herramienta. `falcon_execute_tool` depende de que el servidor mantenga `FALCON_MCP_READ_ONLY=true`.
- La comparación haiku/sonnet se basa en un solo caso.

## Notas de trabajo

- La terminal del agente se cuelga a veces con scripts largos en línea; recargar la ventana de Kiro la recupera. Para procesos largos, lanzarlos con `nohup ... > data\x.log 2>&1 &` y leer el log.
- `data/compare_haiku.py` (no versionado) compara un caso real con N1 en haiku: `.venv\Scripts\python data\compare_haiku.py SOC-...`.
- Comandos para el usuario en `cmd`, no PowerShell.
