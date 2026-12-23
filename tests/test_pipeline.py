import pytest

from investigator import cli
from investigator.analysts import OfflineAnalyst
from investigator.errors import InvestigatorError, ProviderError
from investigator.guardrails import enforce_policy, ground_diagnosis
from investigator.models import DraftAction, DraftPlan, Status
from investigator.pipeline import Pipeline
from investigator.pricing import price


class Scripted(OfflineAnalyst):
    def __init__(self, *errors, cost=0.0):
        self.errors = list(errors)
        self.cost = cost
        self.steps = []

    def estimate(self, step, run):
        return self.cost

    def analyze(self, step, run):
        self.steps.append(step)
        error = self.errors.pop(0) if self.errors else None
        if error:
            raise error
        output, _ = super().analyze(step, run)
        return output, [price("claude-opus-5-6", 1000, 100)]


def pipeline(store, analyst=None, sleeps=None):
    return Pipeline(store, analyst, sleep=(sleeps if sleeps is not None else []).append)


def test_finds_the_cause_and_waits_for_approval(store, new_run):
    run = pipeline(store).advance(new_run())
    assert run.status is Status.AWAITING_APPROVAL
    assert run.suspects[0].path == "shop/pricing.py"
    assert run.redactions == {"email": 3}
    assert "example.com" not in run.model_dump_json()
    assert not (store.directory(run.id) / "runbook.md").exists()


def test_retries_with_backoff_and_counts_failed_cost(store, new_run):
    usage = [price("claude-opus-5-6", 1000, 100)]
    analyst = Scripted(
        ProviderError("busy", transient=True, retry_after=7),
        ProviderError("bad output", transient=True, usage=usage),
    )
    sleeps = []
    run = pipeline(store, analyst, sleeps).advance(new_run())
    assert sleeps[0] == 7
    assert 1 <= sleeps[1] <= 2
    assert [call.ok for call in run.calls] == [False, False, True, True]
    assert run.cost_usd == pytest.approx(3 * 0.006)


def test_permanent_errors_do_not_retry(store, new_run):
    analyst = Scripted(ProviderError("denied", transient=False))
    run = pipeline(store, analyst).advance(new_run())
    assert run.status is Status.FAILED
    assert len(run.calls) == 1


def test_resume_skips_finished_steps(store, new_run):
    analyst = Scripted(None, ProviderError("denied", transient=False))
    run = pipeline(store, analyst).advance(new_run())
    assert run.status is Status.FAILED
    second = Scripted()
    resumed = pipeline(store, second).advance(store.load(run.id))
    assert resumed.status is Status.AWAITING_APPROVAL
    assert second.steps == ["plan"]
    assert resumed.steps["ingest"].executions == 1
    assert len(resumed.calls) == 3


def test_resume_after_a_crash(store, new_run):
    run = new_run()
    with pytest.raises(KeyboardInterrupt):
        pipeline(store, Scripted(None, KeyboardInterrupt())).advance(run)
    saved = store.load(run.id)
    assert saved.steps["diagnose"].done
    assert not saved.steps["plan"].done
    assert pipeline(store, Scripted()).advance(saved).status is Status.AWAITING_APPROVAL


def test_budget_pauses_before_the_call(store, new_run):
    analyst = Scripted(cost=0.5)
    run = pipeline(store, analyst).advance(new_run(max_cost_usd=0.4))
    assert run.status is Status.PAUSED_BUDGET
    assert analyst.steps == []
    run.config.max_cost_usd = 1
    assert pipeline(store, analyst).advance(run).status is Status.AWAITING_APPROVAL


def test_only_approved_actions_are_released(store, new_run):
    run = pipeline(store).advance(new_run())
    skipped = run.plan.actions[1].title
    run = pipeline(store).approve(run, "Ada", ["A1"])
    runbook = (store.directory(run.id) / "runbook.md").read_text()
    assert run.status is Status.COMPLETED
    assert run.plan.actions[0].title in runbook
    assert skipped not in runbook


def test_changed_plan_blocks_release(store, new_run):
    subject = pipeline(store)
    run = subject.advance(new_run())
    subject.decide(run, "approved", "Ada", "", ["A1"])
    run.steps["approve"].done = True
    run.plan.actions[0].commands = ["something else"]
    assert subject.advance(run).status is Status.FAILED
    assert not (store.directory(run.id) / "runbook.md").exists()


def test_rejection_is_final(store, new_run):
    subject = pipeline(store)
    run = subject.reject(subject.advance(new_run()), "Ada", "Wrong service")
    assert subject.advance(run).status is Status.REJECTED
    with pytest.raises(InvestigatorError):
        subject.approve(run, "Ada", ["A1"])


@pytest.mark.parametrize(("reviewer", "ids"), [("Ada", ["A9"]), ("Ada", []), (" ", ["A1"])])
def test_invalid_approvals(store, new_run, reviewer, ids):
    run = pipeline(store).advance(new_run())
    with pytest.raises(InvestigatorError):
        pipeline(store).approve(run, reviewer, ids)


def test_ungrounded_claims_are_rejected(store, new_run):
    run = pipeline(store).advance(new_run())
    claim = run.diagnosis.hypotheses[0].model_copy(update={"evidence_ids": ["X1"]})
    with pytest.raises(ProviderError):
        ground_diagnosis(run.diagnosis.model_copy(update={"hypotheses": [claim]}), run)


def test_destructive_commands_become_high_risk(store, new_run):
    run = pipeline(store).advance(new_run())
    draft = DraftAction(
        title="Clear",
        kind="mitigate",
        description="",
        commands=["kubectl delete pod web"],
        risk="low",
        undo="",
        evidence_ids=["T1"],
    )
    (action,) = enforce_policy(DraftPlan(actions=[draft]), run).actions
    assert action.risk == "high"
    assert action.policy_notes == ["Command deletes infrastructure"]


def test_lock_blocks_a_second_process(store, new_run):
    run = new_run()
    with store.lock(run.id), pytest.raises(InvestigatorError), store.lock(run.id):
        pass


def test_run_id_cannot_leave_the_store(store):
    with pytest.raises(InvestigatorError):
        store.load("../../etc")


def test_cli_review(store, new_run, monkeypatch, capsys):
    run = pipeline(store).advance(new_run())
    answers = iter(["y", ""])
    monkeypatch.setattr("builtins.input", lambda prompt: next(answers))
    root = str(store.root)
    assert cli.main(["--runs", root, "review", run.id, "--by", "Ada"]) == 0
    assert store.load(run.id).approval.action_ids == ["A1"]
    assert cli.main(["--runs", root, "report", run.id]) == 0
    assert "Approved by Ada" in capsys.readouterr().out
