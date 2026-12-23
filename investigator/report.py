import re

from investigator.models import Action, Run


def fence(content: str, language: str = "") -> str:
    longest = max((len(match) for match in re.findall(r"`+", content)), default=0)
    ticks = "`" * max(3, longest + 1)
    return f"{ticks}{language}\n{content}\n{ticks}"


def inline(text: str) -> str:
    flat = " ".join(text.split())
    return re.sub(r"([\\`*_\[\]<>|#])", r"\\\1", flat)


def money(value: float) -> str:
    return f"${value:.4f}"


def seconds(milliseconds: float) -> str:
    return f"{milliseconds / 1000:.2f}s"


def render_action(action: Action) -> list[str]:
    lines = [
        f"### {action.id}. {inline(action.title)}",
        "",
        f"Risk: **{action.risk}** · Type: {action.kind} · "
        f"Evidence: {', '.join(action.evidence_ids)}",
        "",
        inline(action.description),
        "",
    ]
    lines += [f"- Policy: {inline(note)}" for note in action.policy_notes]
    if action.commands:
        lines += [fence("\n".join(action.commands), "sh"), ""]
    return [*lines, f"Undo: {inline(action.undo)}", ""]


def render_runbook(run: Run) -> str:
    approval = run.approval
    lines = [
        f"# Runbook: {inline(run.title)}",
        "",
        f"Run `{run.id}`, approved by {inline(approval.reviewer)} at "
        f"{approval.decided_at:%Y-%m-%d %H:%M:%S} UTC.",
        "",
    ]
    if approval.note:
        lines += [f"Note: {inline(approval.note)}", ""]
    for action in run.approved_actions:
        lines += render_action(action)
    return "\n".join(lines)


def render_metrics(run: Run) -> list[str]:
    input_tokens, output_tokens = run.tokens
    wait = run.approval_wait_s
    lines = [
        "| Metric | Value |",
        "| --- | --- |",
        f"| Cost | {money(run.cost_usd)} of {money(run.config.max_cost_usd)} |",
        f"| Tokens | {input_tokens} in, {output_tokens} out |",
        f"| Model latency | {seconds(run.model_latency_ms)} |",
        f"| Failed attempts | {sum(not call.ok for call in run.calls)} of {len(run.calls)} |",
        f"| Approval wait | {f'{wait:.0f}s' if wait is not None else 'not reached'} |",
        "",
        "| Step | State | Executions | Time |",
        "| --- | --- | --- | --- |",
    ]
    for name, step in run.steps.items():
        state = "done" if step.done else inline(step.error or "pending")
        lines.append(f"| {name} | {state} | {step.executions} | {seconds(step.duration_ms)} |")
    lines += ["", "| Call | Attempt | Result | Latency | Cost |", "| --- | --- | --- | --- | --- |"]
    for call in run.calls:
        result = "ok" if call.ok else inline(call.error or "interrupted")
        cost = money(sum(usage.cost_usd for usage in call.usage))
        lines.append(
            f"| {call.step} | {call.attempt} | {result} | {seconds(call.latency_ms)} | {cost} |"
        )
    return [*lines, ""]


def render_report(run: Run) -> str:
    lines = [
        f"# {inline(run.title)}",
        "",
        f"Run `{run.id}` · {run.status.value} · {run.config.provider}",
        "",
    ]
    if run.diagnosis:
        lines += ["## Likely causes", "", inline(run.diagnosis.summary), ""]
        for index, item in enumerate(run.diagnosis.hypotheses, 1):
            lines += [
                f"### {index}. {inline(item.title)} ({item.confidence:.0%})",
                "",
                inline(item.explanation),
                "",
                f"- Evidence: {', '.join(item.evidence_ids)}",
                f"- Disproof: {inline(item.disproof)}",
                "",
            ]
        if run.diagnosis.missing_information:
            lines += ["## Missing information", ""]
            lines += [f"- {inline(item)}" for item in run.diagnosis.missing_information]
            lines.append("")
    if run.plan:
        lines += ["## Proposed actions", ""]
        for action in run.plan.actions:
            lines += render_action(action)
    if run.approval:
        approval = run.approval
        chosen = f" ({', '.join(approval.action_ids)})" if approval.action_ids else ""
        lines += [
            "## Decision",
            "",
            f"{approval.decision.capitalize()} by {inline(approval.reviewer)}{chosen}. "
            f"{inline(approval.note)}".rstrip(),
            "",
        ]
    lines += ["## Latency and cost", "", *render_metrics(run)]
    if run.redactions:
        found = ", ".join(f"{count} {label}" for label, count in run.redactions.items())
        lines += ["## Redactions", "", inline(found), ""]
    if run.omissions:
        lines += ["## Omitted evidence", "", *(f"- {item}" for item in run.omissions), ""]
    if run.evidence:
        lines += ["## Evidence", ""]
        for item in run.evidence:
            lines += [
                f"### {item.id}. {inline(item.title)}",
                "",
                f"{inline(item.source)} · seen {item.count}×",
                "",
                fence(item.content, "diff" if item.kind == "diff" else "text"),
                "",
            ]
    return "\n".join(lines)
