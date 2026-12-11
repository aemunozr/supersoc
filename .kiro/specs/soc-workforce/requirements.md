# Requisitos: SOC Workforce v1

## Introducción

SOC Workforce es un SOC agéntico local. Kiro IDE envía una alerta, un indicador o una consulta al servidor MCP `soc-workforce` (STDIO, Python). LangGraph orquesta dos agentes, N1 (SOC Analyst) y N2 (SOC Investigator). Cada agente se ejecuta como subproceso `kiro-cli chat --v3 --no-interactive` con una lista blanca de herramientas de solo lectura. SQLite guarda casos, evidencias, ejecuciones, veredictos y feedback.

Base técnica verificada en `docs/discovery/informe-viabilidad.md`: login guardado de IAM Identity Center (sin API key), salida `stream-json`, permisos por `--trust-tools=@power-<power>-<servidor>/<herramienta>`, Python 3.14.

Fuera de alcance en v1: acciones de contención, escritura en infraestructura, análisis dinámico en el equipo anfitrión, agentes distintos de N1 y N2, interfaz web, Docker, bases de datos distintas de SQLite.

## Glosario

- **Caso**: una investigación con identificador único.
- **Evidencia**: dato obtenido de una herramienta o de la entrada, con su origen. Tipo `observed` (hecho), `inferred` (inferencia) o `unavailable` (no se pudo obtener).
- **Ejecución de agente**: una invocación de `kiro-cli` para N1 o N2.
- **Catálogo**: lista de herramientas disponibles con capacidad, permiso (`read_only` o `write`), agentes autorizados e ID de confianza.
- **Clasificación propuesta**: veredicto del agente. **Clasificación validada**: veredicto confirmado por una persona.
- **Progreso verificable**: una ronda que añade al menos una evidencia nueva (no duplicada) o cambia una hipótesis.

## Requisitos

### R1. Entrada de investigaciones

**Historia:** como analista, quiero enviar desde el chat de Kiro una alerta, un indicador o una consulta, para que el sistema la investigue sin pasos manuales.

1. CUANDO se invoque la herramienta MCP `investigate` con un texto no vacío, el sistema DEBE crear un caso, guardar la entrada original sin modificar y devolver el resultado de la investigación con su identificador.
2. El sistema DEBE aceptar como entrada: alerta, IP, hash, dominio, URL, log, evento, correo sospechoso (texto) y consulta en lenguaje natural.
3. CUANDO la entrada incluya la ruta de un archivo, el sistema DEBE aceptarla solo si el archivo está dentro de una carpeta autorizada en la configuración; si no, DEBE rechazarla sin leerlo.
4. SI la entrada supera el tamaño máximo configurado, ENTONCES el sistema DEBE rechazarla con un mensaje claro y sin crear el caso.
5. El sistema DEBE extraer de la entrada, de forma determinista (sin LLM), los indicadores de tipo IPv4/IPv6, dominio, URL, correo, MD5, SHA1 y SHA256, y guardarlos como entidades del caso.

### R2. Agente N1 (SOC Analyst)

**Historia:** como responsable del SOC, quiero que un analista generalista resuelva los casos con evidencia suficiente y escale solo cuando haga falta.

1. El N1 DEBE producir una salida estructurada que el sistema valide con un esquema: entidades, hipótesis (con evidencias a favor y en contra), evidencias, línea temporal, técnicas MITRE ATT&CK, clasificación propuesta, severidad, confianza con justificación, limitaciones y una decisión: `resolve`, `consult_n2` o `escalate_n2`.
2. El N1 DEBE formular al menos dos hipótesis cuando la clasificación propuesta no sea `INCONCLUSIVE`.
3. El sistema NO DEBE aceptar una clasificación `FALSE_POSITIVE` o `BENIGN_TRUE_POSITIVE` cuya única evidencia sea la reputación de una IP, dominio o hash; en ese caso DEBE convertirla en `INCONCLUSIVE` y registrar el motivo.
4. El N1 DEBE recibir los casos históricos relevantes (misma entidad o patrón) como contexto marcado "histórico, no concluyente".
5. SI la salida del N1 no cumple el esquema, ENTONCES el sistema DEBE pedir una corrección una sola vez y, si vuelve a fallar, cerrar el caso como `INCONCLUSIVE` con la limitación registrada.

### R3. Agente N2 (SOC Investigator)

**Historia:** como responsable del SOC, quiero que un investigador avanzado profundice los casos complejos sin repetir el trabajo del N1.

1. CUANDO el N1 decida `consult_n2` o `escalate_n2`, el sistema DEBE ejecutar el N2 con el estado completo del caso, incluidas todas las evidencias y consultas ya realizadas.
2. El N2 DEBE devolver la misma estructura que el N1 más: alcance, impacto, posible cadena de ataque y acciones de respuesta recomendadas.
3. El N2 DEBE tener acceso a herramientas que el N1 no tiene (análisis estático, ingeniería inversa) según el catálogo.
4. El sistema NO DEBE autorizar herramientas de análisis dinámico salvo que el catálogo las marque como entorno remoto aislado y la entrada del caso incluya autorización explícita.
5. El N2 PUEDE devolver el caso al N1 con una solicitud concreta (`request_n1`) dentro del límite de rondas.

### R4. Comunicación entre agentes

1. Los mensajes entre N1 y N2 DEBEN ser estructurados con: emisor, receptor, tipo (`analysis_request`, `evidence_request`, `consultation`, `finding`, `hypothesis_challenge`, `escalation`, `resolution`), contenido y referencia a evidencias.
2. El sistema DEBE guardar cada mensaje en SQLite asociado al caso.
3. Solo el grafo de LangGraph DEBE decidir qué agente se ejecuta a continuación; los agentes no se invocan entre sí directamente.

### R5. Límites y prevención de loops

Todos los valores son configurables; entre paréntesis, el valor por defecto.

1. El sistema DEBE detener la colaboración al alcanzar el máximo de rondas N1/N2 (3).
2. El sistema DEBE detener el grafo al alcanzar el máximo de pasos (40).
3. El sistema DEBE reintentar una ejecución de agente fallida por error técnico como máximo el número configurado de veces (2).
4. El sistema DEBE detener la colaboración tras el número configurado de rondas consecutivas sin progreso verificable (2).
5. El sistema DEBE aplicar un timeout por ejecución de agente (300 s) y otro por caso (1.200 s). AL vencer, DEBE terminar el árbol de procesos hijo.
6. El sistema DEBE aplicar un presupuesto máximo de llamadas a herramientas por caso (30) contabilizado desde la salida `stream-json`.
7. El sistema DEBE detectar solicitudes repetidas entre agentes (mismo tipo y contenido normalizado) y no ejecutarlas dos veces.
8. CUANDO se alcance cualquier límite, el sistema DEBE guardar todas las evidencias, registrar qué límite se alcanzó y entregar una conclusión parcial o `INCONCLUSIVE`.
9. El sistema DEBE rechazar `investigate` y `reinvestigate` cuando se invoquen desde un proceso hijo del propio sistema.
10. Los agentes N1 y N2 NO DEBEN tener autorizada ninguna herramienta del servidor `soc-workforce` ni la invocación de subagentes.

### R6. Catálogo y uso de herramientas

1. El sistema DEBE construir el catálogo a partir de los Powers instalados y de un archivo de configuración del proyecto, sin leer ni guardar valores de credenciales.
2. Cada entrada del catálogo DEBE indicar: servidor, herramienta, descripción, capacidad, permiso (`read_only`/`write`), agentes autorizados, si envía datos fuera de la organización e ID de `--trust-tools`.
3. El sistema DEBE pasar a cada ejecución de agente solo los IDs `read_only` autorizados para ese agente. NO DEBE usar `--trust-all-tools` ni `--trust-tools=kiro_powers`.
4. Las herramientas marcadas como externas (por ejemplo `gti-agentic`) DEBEN recibir solo indicadores públicos (hash, dominio, IP pública, URL). El prompt del agente DEBE indicarlo y el sistema DEBE registrar cada uso.
5. CUANDO una llamada a herramienta sea denegada o falle, el sistema DEBE registrarla como limitación del caso y la investigación DEBE continuar con las evidencias disponibles.
6. La herramienta `get_metrics` o una consulta equivalente DEBE poder listar el catálogo con su estado.

### R7. Memoria operacional

1. El sistema DEBE guardar en SQLite: casos, entrada original, entidades, evidencias, hipótesis, mensajes entre agentes, ejecuciones de agente (duración, créditos, herramientas llamadas, estado), veredictos, feedback y checkpoints de LangGraph.
2. El sistema DEBE guardar por separado la clasificación propuesta y la validada.
3. Al buscar casos históricos para un caso nuevo, el sistema DEBE marcar cada uno como validado o no validado, y los no validados NO DEBEN presentarse como precedentes confirmados.
4. El sistema NO DEBE descartar ni cerrar un caso automáticamente por coincidir con un patrón histórico.

### R8. Clasificación y resultado

1. La clasificación DEBE ser una de: `TRUE_POSITIVE`, `FALSE_POSITIVE`, `BENIGN_TRUE_POSITIVE`, `INCONCLUSIVE`.
2. Clasificación, severidad (`informational`, `low`, `medium`, `high`, `critical`), confianza (`low`, `medium`, `high`), estado del caso y recomendación DEBEN ser campos separados.
3. El informe final DEBE estar en español y contener: identificador, resumen ejecutivo, contexto, entidades, hipótesis, evidencias, línea temporal (si hay), hallazgos N1, hallazgos N2 (si hay), técnicas ATT&CK, clasificación, severidad, confianza justificada, alcance e impacto, limitaciones, recomendaciones, herramientas usadas y estado final.
4. Cada evidencia del informe DEBE indicar si es hecho observado, inferencia o no disponible, y su origen (herramienta o entrada).
5. El sistema DEBE descartar cualquier evidencia de tipo `observed` cuyo origen sea una herramienta que no figure en las ejecuciones registradas del caso, y registrar el descarte.

### R9. Interfaz MCP

1. v1 DEBE ofrecer `investigate`, `get_case` y `search_cases`.
2. v1 DEBE ofrecer `add_feedback` para registrar la clasificación validada y un comentario.
3. `reinvestigate` y `get_metrics` PUEDEN entregarse en una iteración posterior dentro de v1.
4. El servidor DEBE ejecutarse por STDIO, configurarse en el `mcp.json` del workspace y no escribir en stdout nada distinto del protocolo MCP.

### R10. Seguridad

1. Las alertas, logs, correos y salidas de herramientas DEBEN tratarse como datos no confiables: delimitados en el prompt, sin capacidad de ampliar permisos ni cambiar el flujo del grafo.
2. El sistema DEBE registrar como limitación cualquier instrucción detectada dentro de los datos que intente dirigir al agente.
3. El repositorio NO DEBE contener credenciales, `.env`, la base de datos ni rutas absolutas de la máquina.
4. La base de datos y los archivos de caso DEBEN guardarse en una carpeta del proyecto excluida de git.
5. Ningún componente DEBE ejecutar archivos analizados en el equipo anfitrión.
6. Los scripts para el usuario DEBEN ser `cmd`.

### R11. Evaluación

1. El sistema DEBE poder ejecutar un conjunto de casos simulados con clasificación esperada y calcular: precisión, recall, falsos positivos, falsos negativos, tasa de resolución por N1, tasa de escalamiento a N2, consultas redundantes evitadas, tiempo medio y número de casos cortados por límite.
2. Las métricas de calidad DEBEN calcularse solo contra clasificaciones validadas o esperadas, nunca contra las propuestas por los agentes.
3. Las pruebas automáticas (pytest) DEBEN poder ejecutarse sin `kiro-cli` real, usando un ejecutor de agentes simulado.

### R12. Fallos de entorno

1. SI `kiro-cli` no está autenticado o la sesión caducó, ENTONCES el sistema DEBE cerrar el caso como `INCONCLUSIVE` con la limitación "sin sesión de Kiro CLI" y no reintentar indefinidamente.
2. SI un servidor MCP no conecta, ENTONCES el sistema DEBE continuar con las demás herramientas y registrar la limitación.
