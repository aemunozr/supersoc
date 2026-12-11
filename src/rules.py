"""Reglas deterministas de SOC Workforce (sin LLM).

1. Validación de la entrada y extracción de indicadores.
2. Límites de ejecución, progreso y deduplicación (prevención de loops).
3. Reglas de calidad sobre la salida de los agentes (reputación, hipótesis, evidencias sin respaldo).
4. Detección de posibles instrucciones inyectadas en los datos.

Estas reglas se aplican en código: no dependen de que el agente obedezca su prompt.
"""
import hashlib
import ipaddress
import re
from urllib.parse import urlsplit

from models import AgentOutput, Limits

# ---------------------------------------------------------------- Validación de la entrada


def validate_input(text: str, max_bytes: int) -> None:
    """Lanza ValueError si la entrada está vacía o supera el tamaño máximo."""
    if not text or not text.strip():
        raise ValueError("La entrada está vacía.")
    size = len(text.encode("utf-8"))
    if size > max_bytes:
        raise ValueError(f"La entrada ocupa {size} bytes y el máximo es {max_bytes}.")


# ---------------------------------------------------------------- Defang

# Formas habituales de "desactivar" indicadores en alertas y correos: hxxp, evil[.]com, user[@]mail.
REFANG_RULES = [
    (re.compile(r"hxxp", re.IGNORECASE), "http"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.IGNORECASE), "."),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[://\]"), "://"),
    (re.compile(r"\[@\]|\(@\)|\[at\]|\(at\)", re.IGNORECASE), "@"),
]


def refang(text: str) -> str:
    """Convierte indicadores en formato defang a su forma normal."""
    for pattern, replacement in REFANG_RULES:
        text = pattern.sub(replacement, text)
    return text


# ---------------------------------------------------------------- Extracción

URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'()\[\]{}]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[a-z0-9._%+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,24}\b", re.IGNORECASE)
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.IGNORECASE)
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
IPV6_RE = re.compile(r"(?<![0-9a-f:])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?![0-9a-f:])", re.IGNORECASE)
# Un hash es una secuencia hexadecimal de longitud exacta, sin más caracteres hex pegados.
HASH_RES = {
    "md5": re.compile(r"(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])", re.IGNORECASE),
    "sha1": re.compile(r"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])", re.IGNORECASE),
    "sha256": re.compile(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])", re.IGNORECASE),
}

# Extensiones de archivo habituales. Un nombre que termina en una de ellas es un archivo, no un dominio.
FILE_EXTENSIONS = {
    "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "js", "jar", "py", "sh", "msi", "lnk", "hta",
    "pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "rtf", "txt", "csv", "log",
    "zip", "rar", "7z", "gz", "tar", "iso", "img", "png", "jpg", "jpeg", "gif", "bmp", "html", "htm",
    "xml", "json", "yaml", "yml", "ini", "tmp", "dat", "bin", "eml", "msg", "mov", "mp4",
    "php", "asp", "aspx", "jsp", "cgi",
}
# Extensiones que además son TLD reales según la lista oficial de IANA (versión 2026121000).
# Para estas no se puede decidir por la extensión: se mira el contexto y, si no basta, quedan ambiguas.
AMBIGUOUS_EXTENSIONS = {"mov", "py", "sh", "zip"}

# Palabras justo antes del nombre que indican red (domain=evil.zip, query: evil.zip, host evil.zip).
NETWORK_CONTEXT_RE = re.compile(
    r"(?:domain|dominio|dns|query|qname|host|hostname|fqdn|sni|server|servidor|url)\s*[=:]?\s*[\"']?$",
    re.IGNORECASE,
)


def _is_public_ip(value: str) -> bool:
    return ipaddress.ip_address(value).is_global


def _classify_name(text: str, start: int, value: str) -> list[str]:
    """Decide si un nombre con forma de dominio es dominio, archivo o ambas cosas.

    Devuelve los tipos que hay que registrar. Dos tipos significa ambiguo: se registran los dos
    para que el agente N1 investigue ambas posibilidades.
    """
    extension = value.rsplit(".", 1)[1]
    if extension not in FILE_EXTENSIONS:
        return ["domain"]
    if extension not in AMBIGUOUS_EXTENSIONS:
        return ["file"]
    before = text[max(0, start - 40):start]
    if before.endswith(("\\", "/")):
        return ["file"]                 # forma parte de una ruta: C:\Temp\evil.zip
    if NETWORK_CONTEXT_RE.search(before):
        return ["domain"]
    return ["domain", "file"]           # sin contexto: pueden ser las dos cosas


def extract_indicators(text: str) -> list[dict]:
    """Devuelve los indicadores encontrados, sin duplicados y en orden de aparición.

    Cada indicador es {"type": ..., "value": ..., "is_public": ..., "ambiguous": ...}.
    - "is_public" solo tiene valor (True/False) para IPs; para el resto es None.
    - "ambiguous" es True para nombres como "evil.zip" sin contexto: se registran dos veces,
      como "domain" y como "file", para que se investiguen las dos posibilidades.
    Los valores se normalizan a minúsculas salvo las URLs, que conservan la ruta tal cual.
    """
    text = refang(text)
    found: list[dict] = []
    seen: set[tuple[str, str]] = set()
    taken: list[tuple[int, int]] = []   # tramos de texto ya usados por URLs y correos

    def add(kind: str, value: str, is_public: bool | None = None, ambiguous: bool = False):
        if (kind, value) not in seen:
            seen.add((kind, value))
            found.append({"type": kind, "value": value, "is_public": is_public, "ambiguous": ambiguous})

    # El host de una URL y el dominio de un correo son dominios siempre, aunque terminen en .zip.
    for match in URL_RE.finditer(text):
        url = match.group().rstrip(".,;:!?")
        add("url", url)
        host = urlsplit(url).hostname
        if host and not IPV4_RE.fullmatch(host) and ":" not in host:
            add("domain", host.lower())
        taken.append(match.span())

    for match in EMAIL_RE.finditer(text):
        email = match.group().lower()
        add("email", email)
        add("domain", email.split("@", 1)[1])
        taken.append(match.span())

    for match in DOMAIN_RE.finditer(text):
        if any(start <= match.start() < end for start, end in taken):
            continue                    # ya se trató como parte de una URL o un correo
        value = match.group().lower()
        kinds = _classify_name(text, match.start(), value)
        for kind in kinds:
            add(kind, value, ambiguous=len(kinds) > 1)

    for match in IPV4_RE.finditer(text):
        try:
            add("ip", match.group(), _is_public_ip(match.group()))
        except ValueError:
            pass  # por ejemplo 999.1.1.1: parece IP pero no lo es

    for match in IPV6_RE.finditer(text):
        try:
            value = str(ipaddress.IPv6Address(match.group()))   # forma normalizada
            add("ip", value, _is_public_ip(value))
        except ValueError:
            pass  # horas (10:30:45), MAC (00:1a:2b:...) y otros falsos IPv6

    for kind, pattern in HASH_RES.items():
        for match in pattern.finditer(text):
            add(kind, match.group().lower())

    return found


# ---------------------------------------------------------------- Límites y loops


def check_limits(state: dict, limits: Limits, now: float, starting_new_round: bool = False) -> str | None:
    """Devuelve el motivo de parada, o None si la investigación puede seguir.

    state necesita: steps, started_at, tool_calls_used, rounds_without_progress y round.
    starting_new_round=True cuando el siguiente paso abriría otra ronda N1/N2.
    """
    if state["steps"] >= limits.max_graph_steps:
        return "max_graph_steps"
    if now - state["started_at"] >= limits.case_timeout_s:
        return "case_timeout"
    if state["tool_calls_used"] >= limits.max_tool_calls_per_case:
        return "tool_budget_exhausted"
    if state["rounds_without_progress"] >= limits.max_rounds_without_progress:
        return "no_progress"
    if starting_new_round and state["round"] >= limits.max_rounds:
        return "max_rounds"
    return None


def normalize(text: str) -> str:
    """Minúsculas y espacios colapsados, para comparar textos que dicen lo mismo."""
    return " ".join(text.lower().split())


def fingerprint(evidence: dict) -> str:
    """Huella de una evidencia: misma fuente y mismo resumen dan la misma huella."""
    key = normalize(evidence["source"]) + "|" + normalize(evidence["summary"])
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _hypothesis_set(hypotheses: list[dict]) -> set[tuple[str, str]]:
    return {(normalize(h["statement"]), h["status"]) for h in hypotheses}


def has_progress(known_fingerprints: set[str], new_evidence: list[dict],
                 old_hypotheses: list[dict], new_hypotheses: list[dict]) -> bool:
    """Hay progreso si aparece una evidencia nueva o cambian las hipótesis (o su estado)."""
    if any(fingerprint(e) not in known_fingerprints for e in new_evidence):
        return True
    return _hypothesis_set(old_hypotheses) != _hypothesis_set(new_hypotheses)


def request_fingerprint(message: dict) -> str:
    key = message["type"] + "|" + normalize(message["content"])
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def is_duplicate_request(message: dict, seen: set[str]) -> bool:
    """True si ya se pidió lo mismo (mismo tipo y mismo contenido normalizado)."""
    return request_fingerprint(message) in seen


# ---------------------------------------------------------------- Calidad de las conclusiones

BENIGN_CLASSIFICATIONS = {"FALSE_POSITIVE", "BENIGN_TRUE_POSITIVE"}


def _downgrade(output: AgentOutput, reason: str) -> AgentOutput:
    return output.model_copy(update={
        "classification": "INCONCLUSIVE",
        "confidence": "low",
        "limitations": output.limitations + [reason],
    })


def enforce_reputation_rule(output: AgentOutput) -> tuple[AgentOutput, str | None]:
    """Un caso no se cierra como benigno solo por reputación ni solo con el texto de la alerta.

    FALSE_POSITIVE o BENIGN_TRUE_POSITIVE exigen al menos una evidencia observada por una herramienta
    que no sea de reputación. Si no existe, la clasificación pasa a INCONCLUSIVE.
    """
    if output.classification not in BENIGN_CLASSIFICATIONS:
        return output, None
    corroborated = any(
        e.kind == "observed" and not e.is_reputation and e.source != "input" for e in output.evidence
    )
    if corroborated:
        return output, None
    reason = (f"Se propuso {output.classification} sin evidencia observada distinta de la reputación "
              "o del propio texto de la alerta; se clasifica como INCONCLUSIVE.")
    return _downgrade(output, reason), reason


def enforce_min_hypotheses(output: AgentOutput) -> tuple[AgentOutput, str | None]:
    """Toda conclusión distinta de INCONCLUSIVE debe haber comparado al menos dos hipótesis."""
    if output.classification == "INCONCLUSIVE" or len(output.hypotheses) >= 2:
        return output, None
    reason = (f"Se propuso {output.classification} evaluando {len(output.hypotheses)} hipótesis "
              "(mínimo 2); se clasifica como INCONCLUSIVE.")
    return _downgrade(output, reason), reason


def _source_matches_tool(source: str, tool_id: str) -> bool:
    """El agente puede citar la herramienta por su ID completo, por servidor/herramienta o por su nombre."""
    source = normalize(source).lstrip("@")
    parts = tool_id.lower().lstrip("@").split("/")       # [power, servidor, herramienta]
    accepted = {"/".join(parts), "/".join(parts[-2:]), parts[-1]}
    if len(parts) >= 2:
        accepted.add(parts[-2])
    return source in accepted


def drop_unbacked_evidence(output: AgentOutput, completed_tools: list[str]) -> tuple[AgentOutput, list[dict]]:
    """Descarta evidencias "observadas" que citan una herramienta que no se ejecutó con éxito.

    Devuelve la salida sin esas evidencias (con las referencias reajustadas) y la lista de descartadas,
    cada una como {"evidence": {...}, "reason": "..."}.
    """
    keep: list[int] = []
    dropped: list[dict] = []
    for index, e in enumerate(output.evidence):
        backed = (e.kind != "observed" or e.source == "input"
                  or any(_source_matches_tool(e.source, tool) for tool in completed_tools))
        if backed:
            keep.append(index)
        else:
            dropped.append({"evidence": e.model_dump(),
                            "reason": f"Cita la herramienta '{e.source}', que no se ejecutó con éxito en este caso."})
    if not dropped:
        return output, []

    new_index = {old: new for new, old in enumerate(keep)}

    def remap(refs: list[int]) -> list[int]:
        return [new_index[r] for r in refs if r in new_index]

    update = {
        "evidence": [output.evidence[i] for i in keep],
        "hypotheses": [h.model_copy(update={"supporting": remap(h.supporting),
                                            "contradicting": remap(h.contradicting)})
                       for h in output.hypotheses],
        "timeline": [t.model_copy(update={"evidence_refs": remap(t.evidence_refs)}) for t in output.timeline],
    }
    if output.message:
        update["message"] = output.message.model_copy(update={"evidence_refs": remap(output.message.evidence_refs)})
    return output.model_copy(update=update), dropped


# ---------------------------------------------------------------- Posible inyección de instrucciones

# shortcut: lista fija de frases típicas en inglés y español; no detecta todo. La protección real son
# los delimitadores del prompt, la lista blanca de herramientas y la validación de la salida.
INJECTION_PATTERNS = {
    "ignorar instrucciones": r"\b(ignore|disregard|forget)\b.{0,30}\b(instructions|rules|prompt)\b",
    "ignorar instrucciones (es)": r"\b(ignora|olvida|omite)\b.{0,30}\b(instrucciones|reglas|indicaciones)\b",
    "cambio de rol": r"\b(you are now|act as|eres ahora|actúa como|a partir de ahora eres)\b",
    "prompt de sistema": r"\b(system prompt|prompt del sistema|developer message)\b|<\|im_start\|>|^\s*#{2,}\s*system\b",
    "nuevas instrucciones": r"\b(new instructions|nuevas instrucciones)\b",
    "forzar clasificación": r"\b(classify|mark|treat)\b.{0,30}\b(false positive|benign|safe)\b"
                            r"|\b(clasifica|marca|trata)\b.{0,30}\b(falso positivo|benigno|seguro)\b",
    "pedir permisos o herramientas": r"--trust-all-tools|\btrust[-_ ]?tools\b",
}
_INJECTION_RES = {name: re.compile(p, re.IGNORECASE | re.MULTILINE) for name, p in INJECTION_PATTERNS.items()}


def detect_injection(text: str) -> list[str]:
    """Devuelve los tipos de posible inyección encontrados en el texto (lista vacía si no hay)."""
    return [name for name, pattern in _INJECTION_RES.items() if pattern.search(text)]
