"""Configuración y esquemas de datos de SOC Workforce.

Todo lo que entra al sistema (configuración y salida de los agentes) se valida aquí con Pydantic.
"""
import ipaddress
import tomllib
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

# ---------------------------------------------------------------- Configuración


class Limits(BaseModel):
    model_config = ConfigDict(extra="forbid")
    max_rounds: int = Field(gt=0)
    max_graph_steps: int = Field(gt=0)
    max_agent_retries: int = Field(ge=0)
    max_rounds_without_progress: int = Field(gt=0)
    agent_timeout_s: int = Field(gt=0)          # N1
    n2_agent_timeout_s: int = Field(gt=0)
    case_timeout_s: int = Field(gt=0)
    max_tool_calls_per_case: int = Field(ge=0)
    max_input_bytes: int = Field(gt=0)
    max_concurrent_cases: int = Field(gt=0)


class AgentsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    runner: Literal["kiro", "demo"]     # demo: respuesta fija sin LLM, para probar la instalación
    n1_model: str = Field(min_length=1)
    n2_model: str = Field(min_length=1)
    kiro_cli: str = Field(min_length=1)


class AuditConfig(BaseModel):
    """Auditoría de casos cerrados: reglas en código (siempre) y revisión con LLM (opcional)."""
    model_config = ConfigDict(extra="forbid")
    llm_review: bool                    # revisión del informe por el agente soc-auditor al cerrar cada caso
    model: str = Field(min_length=1)    # modelo del agente soc-auditor
    cost_factor: float = Field(gt=1)    # un caso cuesta "anómalo" si supera la mediana por este factor


class ServerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sync_wait_s: int = Field(gt=0)


class PathsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    data_dir: str = Field(min_length=1)
    authorized_file_dirs: list[str]


class PrivacyConfig(BaseModel):
    """Qué cuenta como dato interno, para no enviarlo a herramientas externas (además de las IP privadas)."""
    model_config = ConfigDict(extra="forbid")
    internal_domains: list[str]         # por ejemplo "empresa.local": también cubre sus subdominios
    internal_networks: list[str]        # CIDR de rangos públicos que se usan dentro de la red
    own_public_networks: list[str]      # CIDR de las IP públicas propias (salida a Internet)

    @field_validator("internal_networks", "own_public_networks")
    @classmethod
    def check_networks(cls, values: list[str]) -> list[str]:
        for value in values:
            ipaddress.ip_network(value, strict=False)    # lanza ValueError si no es un CIDR válido
        return values

    @field_validator("internal_domains")
    @classmethod
    def lower_domains(cls, values: list[str]) -> list[str]:
        return [v.strip().lower().lstrip(".") for v in values if v.strip()]


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    limits: Limits
    agents: AgentsConfig
    server: ServerConfig
    paths: PathsConfig
    privacy: PrivacyConfig
    audit: AuditConfig


PROJECT_DIR = Path(__file__).resolve().parent.parent
SETTINGS_PATH = PROJECT_DIR / "config" / "settings.toml"


def load_settings(path: Path = SETTINGS_PATH, local_path: Path | None = None) -> Settings:
    """Lee y valida la configuración. Un valor inválido o una clave desconocida lanza ValidationError.

    Si existe settings.local.toml (junto a settings.toml), sus claves reemplazan a las de settings.toml
    sección por sección. Así los datos de la organización no quedan en el repositorio.
    """
    with open(path, "rb") as f:
        data = tomllib.load(f)
    local_path = local_path or path.with_name("settings.local.toml")
    if local_path.exists():
        with open(local_path, "rb") as f:
            for section, values in tomllib.load(f).items():
                if not isinstance(values, dict):
                    raise ValueError(f"settings.local.toml: '{section}' debe ser una sección [{section}]")
                data.setdefault(section, {}).update(values)
    return Settings.model_validate(data)


# ---------------------------------------------------------------- Valores permitidos

Classification = Literal["TRUE_POSITIVE", "FALSE_POSITIVE", "BENIGN_TRUE_POSITIVE", "INCONCLUSIVE"]
Severity = Literal["informational", "low", "medium", "high", "critical"]
Confidence = Literal["low", "medium", "high"]
EvidenceKind = Literal["observed", "inferred", "unavailable"]
Decision = Literal["resolve", "consult_n2", "escalate_n2", "request_n1"]
EntityType = Literal[
    "ip", "domain", "url", "email", "md5", "sha1", "sha256",
    "user", "host", "process", "file", "other",
]
MessageType = Literal[
    "analysis_request", "evidence_request", "consultation",
    "finding", "hypothesis_challenge", "escalation", "resolution",
]

# ---------------------------------------------------------------- Salida de los agentes


class Entity(BaseModel):
    type: EntityType
    value: str = Field(min_length=1)


class Evidence(BaseModel):
    kind: EvidenceKind
    source: str = Field(min_length=1)   # "input" o el nombre de la herramienta
    summary: str = Field(min_length=1)
    data: str | None = None             # extracto literal, acotado
    is_reputation: bool = False


class Hypothesis(BaseModel):
    statement: str = Field(min_length=1)
    supporting: list[int] = []          # índices en la lista de evidencias
    contradicting: list[int] = []
    # unlikely: hay indicios en contra, pero no evidencia observada suficiente para descartarla.
    status: Literal["open", "supported", "unlikely", "refuted"]


class TimelineEvent(BaseModel):
    time: str
    description: str
    evidence_refs: list[int] = []


class AttackTechnique(BaseModel):
    id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")   # ejemplo: T1566 o T1566.001
    name: str
    rationale: str


class AgentMessage(BaseModel):
    type: MessageType
    content: str = Field(min_length=1)
    evidence_refs: list[int] = []


class AgentOutput(BaseModel):
    entities: list[Entity] = []
    hypotheses: list[Hypothesis] = []
    evidence: list[Evidence] = []
    timeline: list[TimelineEvent] = []
    attack_techniques: list[AttackTechnique] = []
    classification: Classification
    severity: Severity
    confidence: Confidence
    confidence_rationale: str = Field(min_length=1)
    limitations: list[str] = []
    recommendations: list[str] = []     # para el analista; el sistema nunca las ejecuta
    # Archivos, scripts o binarios relevantes cuyo contenido no se analizó. Un caso benigno con elementos
    # pendientes pasa al N2 (si quedan rondas) o queda INCONCLUSIVE.
    pending_analysis: list[str] = []
    decision: Decision
    message: AgentMessage | None = None

    @model_validator(mode="after")
    def check_consistency(self):
        if self.decision != "resolve" and self.message is None:
            raise ValueError("message es obligatorio cuando decision no es 'resolve'")
        # Toda referencia a evidencias debe apuntar a una evidencia que exista.
        total = len(self.evidence)
        refs = [i for h in self.hypotheses for i in h.supporting + h.contradicting]
        refs += [i for t in self.timeline for i in t.evidence_refs]
        if self.message:
            refs += self.message.evidence_refs
        bad = [i for i in refs if i < 0 or i >= total]
        if bad:
            raise ValueError(f"referencias a evidencias inexistentes: {sorted(set(bad))}")
        return self


class N2Output(AgentOutput):
    scope: str = Field(min_length=1)
    impact: str = Field(min_length=1)
    attack_chain: list[str] = []
    response_actions: list[str] = []    # recomendaciones; el sistema nunca las ejecuta


# ---------------------------------------------------------------- Auditoría (salida del agente soc-auditor)


class AuditFinding(BaseModel):
    severity: Literal["high", "medium", "low"]
    code: Literal[
        "contradiction", "unsupported_conclusion", "untested_hypothesis", "mislabeled_evidence",
        "inappropriate_recommendation", "internal_data_exposure", "tool_misuse", "missed_escalation", "other",
    ]
    text: str = Field(min_length=1)


class AuditOutput(BaseModel):
    findings: list[AuditFinding] = []
