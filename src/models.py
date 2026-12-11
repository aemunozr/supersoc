"""Configuración y esquemas de datos de SOC Workforce.

Todo lo que entra al sistema (configuración y salida de los agentes) se valida aquí con Pydantic.
"""
import tomllib
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

# ---------------------------------------------------------------- Configuración


class Limits(BaseModel):
    model_config = ConfigDict(extra="forbid")
    max_rounds: int = Field(gt=0)
    max_graph_steps: int = Field(gt=0)
    max_agent_retries: int = Field(ge=0)
    max_rounds_without_progress: int = Field(gt=0)
    agent_timeout_s: int = Field(gt=0)
    case_timeout_s: int = Field(gt=0)
    max_tool_calls_per_case: int = Field(ge=0)
    max_input_bytes: int = Field(gt=0)


class AgentsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    runner: Literal["kiro", "demo"]     # demo: respuesta fija sin LLM, para probar la instalación
    n1_model: str = Field(min_length=1)
    n2_model: str = Field(min_length=1)
    kiro_cli: str = Field(min_length=1)


class ServerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sync_wait_s: int = Field(gt=0)


class PathsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    data_dir: str = Field(min_length=1)
    authorized_file_dirs: list[str]


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    limits: Limits
    agents: AgentsConfig
    server: ServerConfig
    paths: PathsConfig


PROJECT_DIR = Path(__file__).resolve().parent.parent
SETTINGS_PATH = PROJECT_DIR / "config" / "settings.toml"


def load_settings(path: Path = SETTINGS_PATH) -> Settings:
    """Lee y valida la configuración. Un valor inválido o una clave desconocida lanza ValidationError."""
    with open(path, "rb") as f:
        return Settings.model_validate(tomllib.load(f))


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
    status: Literal["open", "supported", "refuted"]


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
