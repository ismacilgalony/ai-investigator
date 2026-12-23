from typing import Protocol, TypeVar

import anthropic
from pydantic import BaseModel, ValidationError

from investigator.errors import ProviderError
from investigator.models import (
    Diagnosis,
    DraftAction,
    DraftPlan,
    Hypothesis,
    ModelUsage,
    Run,
)
from investigator.pricing import price, worst_case
from investigator.prompts import SYSTEM, diagnose_prompt, plan_prompt

Output = TypeVar("Output", bound=BaseModel)
MAX_TOKENS = 16000
TIMEOUT_SECONDS = 300
TRANSIENT_STATUSES = {408, 409, 429}


class Analyst(Protocol):
    def estimate(self, step: str, run: Run) -> float: ...

    def analyze(self, step: str, run: Run) -> tuple[BaseModel, list[ModelUsage]]: ...


def retry_after(error: anthropic.APIStatusError) -> float | None:
    try:
        return max(0.0, float(error.response.headers.get("retry-after", "")))
    except ValueError:
        return None


class ClaudeAnalyst:
    prompts = {"diagnose": (diagnose_prompt, Diagnosis), "plan": (plan_prompt, DraftPlan)}

    def __init__(self, model: str, client: anthropic.Anthropic | None = None):
        self.model = model
        self.client = client or anthropic.Anthropic(max_retries=0, timeout=TIMEOUT_SECONDS)

    def estimate(self, step: str, run: Run) -> float:
        build, schema = self.prompts[step]
        return worst_case(SYSTEM + build(run) + str(schema.model_json_schema()), MAX_TOKENS)

    def analyze(self, step: str, run: Run) -> tuple[BaseModel, list[ModelUsage]]:
        build, schema = self.prompts[step]
        response = self.send(build(run), schema)
        usage = self.usage(response)
        if response.stop_reason != "end_turn":
            retryable = response.stop_reason == "schema_enforcement_failed"
            raise ProviderError(
                f"The model stopped with {response.stop_reason}", transient=retryable, usage=usage
            )
        texts = [block.text for block in response.content if block.type == "text"]
        try:
            return schema.model_validate_json(texts[-1] if texts else ""), usage
        except ValidationError as error:
            raise ProviderError(
                f"The model output failed validation ({error.error_count()} problems)",
                transient=True,
                usage=usage,
            ) from error

    def send(self, prompt: str, schema: type[BaseModel]):
        try:
            return self.client.beta.messages.create(
                model=self.model,
                max_tokens=MAX_TOKENS,
                system=SYSTEM,
                messages=[{"role": "user", "content": prompt}],
                thinking={"type": "adaptive"},
                output_config={
                    "effort": "medium",
                    "format": {"type": "json_schema", "schema": anthropic.transform_schema(schema)},
                },
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
            )
        except anthropic.EnforcedSpendLimitReachedError as error:
            raise ProviderError("API spend limit reached", transient=False) from error
        except anthropic.AuthenticationError as error:
            raise ProviderError("The API rejected the credentials", transient=False) from error
        except anthropic.RateLimitError as error:
            raise ProviderError(
                "Rate limited", transient=True, retry_after=retry_after(error)
            ) from error
        except anthropic.APIStatusError as error:
            transient = error.status_code in TRANSIENT_STATUSES or error.status_code >= 500
            raise ProviderError(
                f"API error {error.status_code}: {error.message}",
                transient=transient,
                retry_after=retry_after(error),
            ) from error
        except anthropic.APITimeoutError as error:
            raise ProviderError("The API request timed out", transient=True) from error
        except anthropic.APIConnectionError as error:
            raise ProviderError("Could not reach the API", transient=True) from error
        except (anthropic.AnthropicError, TypeError) as error:
            raise ProviderError(f"Could not send the request: {error}", transient=False) from error

    def usage(self, response) -> list[ModelUsage]:
        attempts = response.usage.iterations or [response.usage]
        return [
            price(
                getattr(attempt, "model", None) or response.model,
                attempt.input_tokens,
                attempt.output_tokens,
            )
            for attempt in attempts
        ]


class OfflineAnalyst:
    def estimate(self, step: str, run: Run) -> float:
        return 0.0

    def analyze(self, step: str, run: Run) -> tuple[BaseModel, list[ModelUsage]]:
        return (self.diagnose(run) if step == "diagnose" else self.plan(run)), []

    def diagnose(self, run: Run) -> Diagnosis:
        symptom = next(item for item in run.evidence if item.kind in ("trace", "log"))
        hypotheses = [
            Hypothesis(
                title=f"Recent change to {suspect.path} caused {symptom.title}",
                explanation=". ".join(suspect.reasons) + ".",
                confidence=min(0.85, suspect.score),
                evidence_ids=list(dict.fromkeys([suspect.trace_id or symptom.id, suspect.diff_id])),
                disproof=f"Reproduce the failure with {suspect.diff_id} reverted.",
            )
            for suspect in run.suspects[:3]
        ]
        if not hypotheses:
            hypotheses = [
                Hypothesis(
                    title=f"{symptom.title} without a matching recent change",
                    explanation="No supplied diff matches the failing code or error text.",
                    confidence=0.2,
                    evidence_ids=[symptom.id],
                    disproof="Check configuration, dependency and traffic changes.",
                )
            ]
        return Diagnosis(
            summary=f"Heuristic ranking. {hypotheses[0].title}.",
            hypotheses=hypotheses,
            missing_information=["Offline mode ranks matches and does not reason about the code."],
        )

    def plan(self, run: Run) -> DraftPlan:
        top = run.diagnosis.hypotheses[0]
        diffs = {item.id: item.hunk.path for item in run.evidence if item.hunk}
        path = next((diffs[i] for i in top.evidence_ids if i in diffs), None)
        actions = [
            DraftAction(
                title="Test the leading hypothesis",
                kind="investigate",
                description=top.disproof,
                commands=[],
                risk="low",
                undo="Nothing to undo.",
                evidence_ids=top.evidence_ids,
            )
        ]
        if path:
            actions.append(
                DraftAction(
                    title=f"Roll back the change to {path}",
                    kind="rollback",
                    description="Revert the commit that introduced this hunk and redeploy.",
                    commands=[],
                    risk="medium",
                    undo="Redeploy the current version.",
                    evidence_ids=top.evidence_ids,
                )
            )
        return DraftPlan(actions=actions)


class FaultInjector:
    def __init__(self, inner: Analyst, failures: int):
        self.inner = inner
        self.remaining = failures

    def estimate(self, step: str, run: Run) -> float:
        return self.inner.estimate(step, run)

    def analyze(self, step: str, run: Run) -> tuple[BaseModel, list[ModelUsage]]:
        if self.remaining > 0:
            self.remaining -= 1
            raise ProviderError("Injected transient failure", transient=True)
        return self.inner.analyze(step, run)


def build_analyst(run: Run) -> Analyst:
    config = run.config
    analyst = OfflineAnalyst() if config.provider == "offline" else ClaudeAnalyst(config.model)
    remaining = config.inject_failures - sum(
        call.error == "Injected transient failure" for call in run.calls
    )
    return FaultInjector(analyst, remaining) if remaining > 0 else analyst
