import random
import time
from collections.abc import Callable

from investigator.analysts import Analyst, build_analyst
from investigator.correlate import correlate
from investigator.errors import BudgetExceeded, InvestigatorError, ProviderError
from investigator.guardrails import enforce_policy, ground_diagnosis
from investigator.ingest import ingest
from investigator.models import Approval, CallRecord, Run, Status, now
from investigator.report import render_runbook
from investigator.store import Store

BASE_DELAY = 1.0
MAX_DELAY = 30.0
MAX_RETRY_AFTER = 120.0


def elapsed_ms(started: float) -> int:
    return round((time.perf_counter() - started) * 1000)


def backoff(attempt: int, retry_after: float | None) -> float:
    if retry_after is not None:
        return retry_after
    ceiling = min(MAX_DELAY, BASE_DELAY * 2 ** (attempt - 1))
    return random.uniform(ceiling / 2, ceiling)


class Pipeline:
    def __init__(
        self,
        store: Store,
        analyst: Analyst | None = None,
        notify: Callable[[str], None] = lambda message: None,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.store = store
        self.analyst = analyst
        self.notify = notify
        self.sleep = sleep
        self.handlers = {
            "ingest": ingest,
            "correlate": correlate,
            "diagnose": self.diagnose,
            "plan": self.plan,
            "release": self.release,
        }

    def advance(self, run: Run) -> Run:
        if run.status in (Status.COMPLETED, Status.REJECTED):
            return run
        for name, step in run.steps.items():
            if step.done:
                continue
            if name == "approve":
                run.status = Status.AWAITING_APPROVAL
                run.awaiting_since = run.awaiting_since or now()
                self.store.save(run)
                return run
            if not self.execute(run, name):
                return run
        run.status = Status.COMPLETED
        self.store.save(run)
        return run

    def execute(self, run: Run, name: str) -> bool:
        step = run.steps[name]
        step.executions += 1
        step.error = None
        run.status = Status.RUNNING
        self.store.save(run)
        started = time.perf_counter()
        try:
            self.handlers[name](run)
            step.done = True
        except BudgetExceeded as error:
            run.status = Status.PAUSED_BUDGET
            step.error = str(error)
        except InvestigatorError as error:
            run.status = Status.FAILED
            step.error = str(error)
        finally:
            step.duration_ms += elapsed_ms(started)
            self.store.save(run)
        self.notify(f"{name}: {'done' if step.done else step.error} ({elapsed_ms(started)} ms)")
        return step.done

    def diagnose(self, run: Run) -> None:
        run.diagnosis = self.call(run, "diagnose", ground_diagnosis)

    def plan(self, run: Run) -> None:
        run.plan = self.call(run, "plan", enforce_policy)

    def call(self, run: Run, step: str, check: Callable):
        self.analyst = self.analyst or build_analyst(run)
        for attempt in range(1, run.config.max_attempts + 1):
            self.check_budget(run, step)
            record = CallRecord(step=step, attempt=attempt, ok=False, latency_ms=0)
            started = time.perf_counter()
            try:
                output, record.usage = self.analyst.analyze(step, run)
                record.latency_ms = elapsed_ms(started)
                result = check(output, run)
                record.ok = True
                return result
            except ProviderError as error:
                record.latency_ms = record.latency_ms or elapsed_ms(started)
                record.usage = error.usage or record.usage
                record.error = str(error)
                too_long = (error.retry_after or 0) > MAX_RETRY_AFTER
                if not error.transient or too_long or attempt == run.config.max_attempts:
                    raise
                record.backoff_s = round(backoff(attempt, error.retry_after), 2)
            finally:
                run.calls.append(record)
                self.store.save(run)
            self.notify(
                f"{step}: attempt {attempt} failed, {record.error}. "
                f"Retrying in {record.backoff_s:.1f}s"
            )
            self.sleep(record.backoff_s)

    def check_budget(self, run: Run, step: str) -> None:
        projected = run.cost_usd + self.analyst.estimate(step, run)
        if projected > run.config.max_cost_usd:
            raise BudgetExceeded(
                f"{step} could bring the total to ${projected:.4f}, "
                f"over the ${run.config.max_cost_usd:.4f} limit"
            )

    def approve(self, run: Run, reviewer: str, action_ids: list[str], note: str = "") -> Run:
        self.require_pending(run, reviewer)
        known = {action.id for action in run.plan.actions}
        unknown = [i for i in action_ids if i not in known]
        if unknown:
            raise InvestigatorError(f"Unknown actions: {', '.join(unknown)}")
        if not action_ids:
            raise InvestigatorError("Approve at least one action, or reject the plan")
        self.decide(run, "approved", reviewer, note, action_ids)
        run.steps["approve"].done = True
        run.status = Status.RUNNING
        self.store.save(run)
        return self.advance(run)

    def reject(self, run: Run, reviewer: str, note: str) -> Run:
        self.require_pending(run, reviewer)
        self.decide(run, "rejected", reviewer, note, [])
        run.status = Status.REJECTED
        self.store.save(run)
        return run

    def require_pending(self, run: Run, reviewer: str) -> None:
        if run.status is not Status.AWAITING_APPROVAL:
            raise InvestigatorError(f"{run.id} is {run.status.value}, not awaiting approval")
        if not reviewer.strip():
            raise InvestigatorError("A reviewer name is required")

    def decide(self, run: Run, decision: str, reviewer: str, note: str, ids: list[str]) -> None:
        run.approval = Approval(
            decision=decision,
            reviewer=reviewer.strip(),
            decided_at=now(),
            action_ids=ids,
            note=note,
            plan_digest=run.plan.digest(),
        )
        run.steps["approve"].executions += 1

    def release(self, run: Run) -> None:
        approval = run.approval
        if not approval or approval.decision != "approved":
            raise InvestigatorError("Release needs an approval")
        if approval.plan_digest != run.plan.digest():
            raise InvestigatorError("The plan changed after approval, release blocked")
        self.store.write(run.id, "runbook.md", render_runbook(run))
