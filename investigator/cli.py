import argparse
import math
import re
import sys
from pathlib import Path

from investigator.errors import InvestigatorError
from investigator.models import Config, Run, Sources, Status
from investigator.pipeline import Pipeline
from investigator.pricing import MODELS
from investigator.redact import redact
from investigator.report import money, render_report, seconds
from investigator.store import Store

CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def say(message: str = "") -> None:
    print(CONTROL.sub("", message))


def progress(message: str) -> None:
    print(CONTROL.sub("", f"  {message}"), file=sys.stderr)


def dollars(text: str) -> float:
    value = float(text)
    if not math.isfinite(value) or value < 0:
        raise argparse.ArgumentTypeError("must be zero or more")
    return value


def positive(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def show(run: Run) -> None:
    say(f"\n{run.title}\n{run.id}  [{run.status.value}]")
    if run.diagnosis:
        say("\nLikely causes")
        for item in run.diagnosis.hypotheses:
            say(f"  {item.confidence:>4.0%}  {item.title}  [{', '.join(item.evidence_ids)}]")
            say(f"        {item.explanation}")
    if run.plan:
        say("\nProposed actions")
        for action in run.plan.actions:
            mark = "x" if run.approval and action.id in run.approval.action_ids else " "
            say(f"  [{mark}] {action.id}  {action.risk:<6}  {action.title}")
    if run.approval:
        say(f"\n{run.approval.decision.capitalize()} by {run.approval.reviewer}")
    failed = sum(not call.ok for call in run.calls)
    tokens = sum(run.tokens)
    say(
        f"\nCost {money(run.cost_usd)} of {money(run.config.max_cost_usd)}"
        f"  Tokens {tokens}  Model latency {seconds(run.model_latency_ms)}"
        f"  Calls {len(run.calls)} ({failed} failed)"
    )


def next_step(run: Run, directory: Path) -> None:
    if run.status is Status.AWAITING_APPROVAL:
        say(f"\nReview with: investigator review {run.id} --by NAME")
    elif run.status is Status.PAUSED_BUDGET:
        say(f"\nContinue with: investigator resume {run.id} --max-cost AMOUNT")
    elif run.status in (Status.FAILED, Status.RUNNING):
        say(f"\nContinue with: investigator resume {run.id}")
    elif run.status is Status.COMPLETED:
        say(f"\nApproved runbook: {directory / 'runbook.md'}")


def finish(run: Run, store: Store) -> int:
    show(run)
    next_step(run, store.directory(run.id))
    return {Status.FAILED: 1, Status.PAUSED_BUDGET: 3}.get(run.status, 0)


def investigate(args, store: Store) -> int:
    if not args.log and not args.trace:
        raise InvestigatorError("Provide at least one --log or --trace file")
    sources = Sources(
        logs=[str(path.resolve()) for path in args.log],
        traces=[str(path.resolve()) for path in args.trace],
        diffs=[str(path.resolve()) for path in args.diff],
        repo=str(args.repo.resolve()),
        git_range=args.git_range,
    )
    config = Config(
        provider=args.provider,
        model=args.model,
        max_cost_usd=args.max_cost,
        max_attempts=args.max_attempts,
        inject_failures=args.inject_failures,
    )
    run = store.create(redact(args.title)[0], config, sources)
    say(f"Started {run.id}")
    with store.lock(run.id):
        Pipeline(store, notify=progress).advance(run)
    return finish(run, store)


def resume(args, store: Store) -> int:
    with store.lock(args.run):
        run = store.load(args.run)
        if args.max_cost is not None:
            run.config.max_cost_usd = args.max_cost
        Pipeline(store, notify=progress).advance(run)
    return finish(run, store)


def review(args, store: Store) -> int:
    with store.lock(args.run):
        run = store.load(args.run)
        pipeline = Pipeline(store, notify=progress)
        pipeline.require_pending(run, args.by)
        show(run)
        chosen = []
        for action in run.plan.actions:
            say(f"\n{action.id}  {action.title}\n  Risk: {action.risk}\n  {action.description}")
            for note in action.policy_notes:
                say(f"  Policy: {note}")
            for command in action.commands:
                say(f"  $ {command}")
            say(f"  Undo: {action.undo}")
            wanted = action.id if action.risk == "high" else "y"
            answer = input(f"Approve? Type {wanted} to approve, anything else to skip: ")
            if answer.strip().lower() == wanted.lower():
                chosen.append(action.id)
        if chosen:
            pipeline.approve(run, args.by, chosen, args.note)
        else:
            say("\nNothing approved. The run is still awaiting approval.")
    return finish(run, store)


def approve(args, store: Store) -> int:
    with store.lock(args.run):
        run = store.load(args.run)
        ids = list(dict.fromkeys(i.strip().upper() for i in args.actions.split(",") if i.strip()))
        Pipeline(store, notify=progress).approve(run, args.by, ids, args.note)
    return finish(run, store)


def reject(args, store: Store) -> int:
    with store.lock(args.run):
        run = Pipeline(store).reject(store.load(args.run), args.by, args.reason)
    return finish(run, store)


def show_run(args, store: Store) -> int:
    run = store.load(args.run)
    show(run)
    next_step(run, store.directory(run.id))
    return 0


def report(args, store: Store) -> int:
    content = render_report(store.load(args.run))
    if args.output:
        args.output.write_text(content, encoding="utf-8")
        say(f"Wrote {args.output}")
    else:
        say(content)
    return 0


def list_runs(args, store: Store) -> int:
    for run in store.list():
        say(f"{run.id}  {run.status.value:<18} {money(run.cost_usd)}  {run.title}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="investigator",
        description="Narrow incidents to likely root causes from logs, stack traces and diffs.",
    )
    parser.add_argument("--runs", type=Path, default=Path(".investigations"), help="run directory")
    commands = parser.add_subparsers(dest="command", required=True)

    def add(name, handler, summary, needs_run=True):
        command = commands.add_parser(name, help=summary)
        command.set_defaults(handler=handler)
        if needs_run:
            command.add_argument("run")
        return command

    start = add("investigate", investigate, "start an investigation", needs_run=False)
    start.add_argument("--title", default="Untitled incident")
    start.add_argument("--log", type=Path, action="append", default=[], help="repeatable")
    start.add_argument("--trace", type=Path, action="append", default=[], help="repeatable")
    start.add_argument("--diff", type=Path, action="append", default=[], help="repeatable")
    start.add_argument("--repo", type=Path, default=Path("."), help="repository for --git-range")
    start.add_argument("--git-range", help="diff to read from git, for example HEAD~5..HEAD")
    start.add_argument("--provider", choices=["claude", "offline"], default="claude")
    start.add_argument("--model", choices=list(MODELS), default="claude-opus-5-6")
    start.add_argument("--max-cost", type=dollars, default=2.0, help="limit in US dollars")
    start.add_argument("--max-attempts", type=positive, default=3)
    start.add_argument("--inject-failures", type=int, default=0, help="simulate failed calls")

    again = add("resume", resume, "continue from the last checkpoint")
    again.add_argument("--max-cost", type=dollars, help="new limit in US dollars")

    ask = add("review", review, "review actions one at a time")
    ask.add_argument("--by", required=True)
    ask.add_argument("--note", default="")

    accept = add("approve", approve, "approve named actions")
    accept.add_argument("--by", required=True)
    accept.add_argument("--actions", required=True, help="for example A1,A2")
    accept.add_argument("--note", default="")

    decline = add("reject", reject, "reject the plan")
    decline.add_argument("--by", required=True)
    decline.add_argument("--reason", required=True)

    add("show", show_run, "show a run")
    export = add("report", report, "write the full report as Markdown")
    export.add_argument("--output", type=Path)
    add("list", list_runs, "list runs", needs_run=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.handler(args, Store(args.runs))
    except (InvestigatorError, OSError) as error:
        print(CONTROL.sub("", f"error: {error}"), file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\nStopped. Progress is saved.", file=sys.stderr)
        return 130
