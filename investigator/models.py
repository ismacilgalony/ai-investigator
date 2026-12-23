import hashlib
from datetime import datetime, timezone
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field

STEPS = ("ingest", "correlate", "diagnose", "plan", "approve", "release")


def now() -> datetime:
    return datetime.now(timezone.utc)


class Status(str, Enum):
    RUNNING = "running"
    FAILED = "failed"
    PAUSED_BUDGET = "paused_budget"
    AWAITING_APPROVAL = "awaiting_approval"
    REJECTED = "rejected"
    COMPLETED = "completed"


class Frame(BaseModel):
    path: str
    line: int
    function: str = ""
    code: str = ""


class Trace(BaseModel):
    exception: str
    message: str = ""
    frames: list[Frame]


class Hunk(BaseModel):
    path: str
    new_start: int
    new_end: int
    added: list[str] = []
    removed: list[str] = []


class Evidence(BaseModel):
    id: str
    kind: Literal["log", "context", "trace", "diff"]
    source: str
    title: str
    content: str
    count: int = 1
    trace: Trace | None = None
    hunk: Hunk | None = None


class Suspect(BaseModel):
    diff_id: str
    trace_id: str | None = None
    path: str
    score: float
    reasons: list[str]


class Hypothesis(BaseModel):
    title: str
    explanation: str
    confidence: float = Field(ge=0, le=1)
    evidence_ids: list[str]
    disproof: str


class Diagnosis(BaseModel):
    summary: str
    hypotheses: list[Hypothesis]
    missing_information: list[str]


class DraftAction(BaseModel):
    title: str
    kind: Literal["investigate", "mitigate", "rollback", "code_fix", "config_change"]
    description: str
    commands: list[str]
    risk: Literal["low", "medium", "high"]
    undo: str
    evidence_ids: list[str]


class DraftPlan(BaseModel):
    actions: list[DraftAction]


class Action(DraftAction):
    id: str
    policy_notes: list[str] = []


class Plan(BaseModel):
    actions: list[Action]

    def digest(self) -> str:
        return hashlib.sha256(self.model_dump_json().encode()).hexdigest()


class Approval(BaseModel):
    decision: Literal["approved", "rejected"]
    reviewer: str
    decided_at: datetime
    action_ids: list[str] = []
    note: str = ""
    plan_digest: str


class ModelUsage(BaseModel):
    model: str
    input_tokens: int
    output_tokens: int
    cost_usd: float


class CallRecord(BaseModel):
    step: str
    attempt: int
    ok: bool
    latency_ms: int
    usage: list[ModelUsage] = []
    error: str | None = None
    backoff_s: float | None = None


class StepRecord(BaseModel):
    done: bool = False
    executions: int = 0
    duration_ms: int = 0
    error: str | None = None


class Config(BaseModel):
    provider: Literal["claude", "offline"]
    model: str
    max_cost_usd: float
    max_attempts: int
    inject_failures: int = 0


class Sources(BaseModel):
    logs: list[str] = []
    traces: list[str] = []
    diffs: list[str] = []
    repo: str | None = None
    git_range: str | None = None


class Run(BaseModel):
    id: str
    title: str
    created_at: datetime
    status: Status = Status.RUNNING
    config: Config
    sources: Sources
    steps: dict[str, StepRecord] = Field(
        default_factory=lambda: {name: StepRecord() for name in STEPS}
    )
    calls: list[CallRecord] = []
    evidence: list[Evidence] = []
    omissions: list[str] = []
    redactions: dict[str, int] = {}
    suspects: list[Suspect] = []
    diagnosis: Diagnosis | None = None
    plan: Plan | None = None
    approval: Approval | None = None
    awaiting_since: datetime | None = None

    @property
    def cost_usd(self) -> float:
        return sum(usage.cost_usd for call in self.calls for usage in call.usage)

    @property
    def tokens(self) -> tuple[int, int]:
        usages = [usage for call in self.calls for usage in call.usage]
        return sum(u.input_tokens for u in usages), sum(u.output_tokens for u in usages)

    @property
    def model_latency_ms(self) -> int:
        return sum(call.latency_ms for call in self.calls)

    @property
    def approval_wait_s(self) -> float | None:
        if not self.awaiting_since:
            return None
        end = self.approval.decided_at if self.approval else now()
        return (end - self.awaiting_since).total_seconds()

    @property
    def approved_actions(self) -> list[Action]:
        if not self.plan or not self.approval:
            return []
        return [a for a in self.plan.actions if a.id in self.approval.action_ids]
