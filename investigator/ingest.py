import subprocess
from collections import Counter
from pathlib import Path

from investigator.errors import InvestigatorError
from investigator.models import Evidence, Run
from investigator.parsers import parse_diff, parse_logs, parse_traces, signature
from investigator.redact import redact

MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_CONTENT_CHARS = 4000
MAX_LOG_GROUPS = 25
MAX_TRACES = 10
MAX_HUNKS = 60
CONTEXT_EVENTS = 5
WARNING = 2


def read_source(path: str) -> str:
    file = Path(path)
    try:
        if file.stat().st_size > MAX_FILE_BYTES:
            raise InvestigatorError(f"{path} is larger than {MAX_FILE_BYTES // 1024**2} MB")
        return file.read_text(encoding="utf-8", errors="replace")
    except OSError as error:
        raise InvestigatorError(f"Cannot read {path}: {error.strerror}") from error


def read_git_diff(repo: str, revision: str) -> str:
    command = ["git", "-C", repo, "diff", "--no-color", "--no-ext-diff", "--end-of-options"]
    try:
        result = subprocess.run(
            [*command, revision, "--"], capture_output=True, timeout=60, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise InvestigatorError(f"git diff failed: {error}") from error
    if result.returncode:
        detail = result.stderr.decode(errors="replace").strip()
        raise InvestigatorError(f"git diff failed: {detail}")
    if len(result.stdout) > MAX_FILE_BYTES:
        raise InvestigatorError(f"The diff for {revision} is too large, choose a smaller range")
    return result.stdout.decode(errors="replace")


def clip(text: str) -> str:
    if len(text) <= MAX_CONTENT_CHARS:
        return text
    return f"{text[:MAX_CONTENT_CHARS]}\n[{len(text) - MAX_CONTENT_CHARS} characters omitted]"


def keep(items: list, limit: int, label: str, omissions: list[str]) -> list:
    if len(items) > limit:
        omissions.append(f"{len(items) - limit} of {len(items)} {label} omitted")
    return items[:limit]


def log_evidence(documents: list[tuple[str, str]], omissions: list[str]) -> list[Evidence]:
    groups = {}
    contexts = []
    for source, text in documents:
        events = parse_logs(text)
        first_error = next((i for i, event in enumerate(events) if event.level > WARNING), None)
        if first_error:
            before = events[max(0, first_error - CONTEXT_EVENTS) : first_error]
            contexts.append((source, "\n".join(event.raw for event in before)))
        for event in events:
            if event.level >= WARNING:
                groups.setdefault((source, event.level, signature(event.message)), []).append(event)
    ranked = sorted(groups.items(), key=lambda item: (-item[0][1], -len(item[1])))
    evidence = []
    for (source, _, _), events in keep(ranked, MAX_LOG_GROUPS, "log groups", omissions):
        first, last = events[0], events[-1]
        content = first.raw
        if len(events) > 1:
            content += f"\nLast seen: {last.timestamp or last.raw}"
        evidence.append(
            Evidence(
                id=f"L{len(evidence) + 1}",
                kind="log",
                source=source,
                title=first.message.splitlines()[0][:160],
                content=clip(content),
                count=len(events),
            )
        )
    for index, (source, content) in enumerate(contexts, 1):
        evidence.append(
            Evidence(
                id=f"C{index}",
                kind="context",
                source=source,
                title="Events just before the first error",
                content=clip(content),
            )
        )
    return evidence


def trace_evidence(documents: list[tuple[str, str]], omissions: list[str]) -> list[Evidence]:
    unique = {}
    for source, text in documents:
        for trace in parse_traces(text):
            key = (trace.exception, tuple((f.path, f.line) for f in trace.frames))
            unique.setdefault(key, []).append((source, trace))
    ranked = sorted(unique.values(), key=len, reverse=True)
    evidence = []
    for matches in keep(ranked, MAX_TRACES, "stack traces", omissions):
        source, trace = matches[0]
        frames = [
            f"{f.path}:{f.line} {f.function}".rstrip() + (f"\n    {f.code}" if f.code else "")
            for f in trace.frames
        ]
        title = f"{trace.exception}: {trace.message}".rstrip(": ")
        evidence.append(
            Evidence(
                id=f"T{len(evidence) + 1}",
                kind="trace",
                source=source,
                title=title[:160],
                content=clip("\n".join([title, "Innermost frame first:", *frames])),
                count=len(matches),
                trace=trace,
            )
        )
    return evidence


def diff_evidence(documents: list[tuple[str, str]], omissions: list[str]) -> list[Evidence]:
    hunks = [(source, *parsed) for source, text in documents for parsed in parse_diff(text)]
    return [
        Evidence(
            id=f"D{index}",
            kind="diff",
            source=source,
            title=f"{hunk.path}:{hunk.new_start}-{hunk.new_end}",
            content=clip(body),
            hunk=hunk,
        )
        for index, (source, hunk, body) in enumerate(hunks, 1)
    ]


def ingest(run: Run) -> None:
    counts = Counter()

    def load(paths):
        documents = []
        for path in paths:
            text, found = redact(read_source(path))
            counts.update(found)
            documents.append((Path(path).name, text))
        return documents

    logs = load(run.sources.logs)
    traces = load(run.sources.traces)
    diffs = load(run.sources.diffs)
    if run.sources.git_range:
        text, found = redact(read_git_diff(run.sources.repo or ".", run.sources.git_range))
        counts.update(found)
        diffs.append((f"git {run.sources.git_range}", text))

    omissions = []
    evidence = [
        *trace_evidence(traces + logs, omissions),
        *log_evidence(logs, omissions),
        *diff_evidence(diffs, omissions),
    ]
    if not any(item.kind in ("log", "trace") for item in evidence):
        raise InvestigatorError("No warnings, errors or stack traces found in the inputs")
    run.evidence = evidence
    run.omissions = omissions
    run.redactions = dict(counts)
