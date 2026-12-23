import re
from pathlib import PurePosixPath

from investigator.ingest import MAX_HUNKS, keep
from investigator.models import Evidence, Run, Suspect

IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]{3,}")
COMMON = set(
    "self this return none null true false error exception from import with class function "
    "const else elif raise throw line file type value object string that have while been "
    "failed request redacted attribute has".split()
)
NEARBY_LINES = 25


def path_match(frame_path: str, diff_path: str) -> float:
    left = PurePosixPath(frame_path.replace("\\", "/")).parts[::-1]
    right = PurePosixPath(diff_path).parts[::-1]
    shared = 0
    for a, b in zip(left, right, strict=False):
        if a != b:
            break
        shared += 1
    return shared / min(len(left), len(right)) if shared else 0.0


def identifiers(text: str) -> set[str]:
    return {word.lower() for word in IDENTIFIER.findall(text)} - COMMON


def score(diff: Evidence, trace: Evidence | None, log_words: set[str]) -> Suspect:
    hunk = diff.hunk
    reasons = []
    total = 0.0
    words = set(log_words)
    if trace:
        words |= identifiers(
            " ".join([trace.trace.message, *(f"{f.function} {f.code}" for f in trace.trace.frames)])
        )
        best = (0.0, None, 0, 0)
        for depth, frame in enumerate(trace.trace.frames):
            match = path_match(frame.path, hunk.path)
            if not match:
                continue
            distance = max(hunk.new_start - frame.line, frame.line - hunk.new_end, 0)
            closeness = max(0.0, 1 - distance / NEARBY_LINES)
            points = 0.45 * match + 0.25 * closeness * match + 0.1 * match / (depth + 1)
            if points > best[0]:
                best = (points, frame, depth, distance)
        total, frame, depth, distance = best
        if frame:
            position = "innermost frame" if depth == 0 else f"frame {depth + 1}"
            place = "inside" if distance == 0 else f"{distance} lines from"
            reasons.append(f"{trace.id} {position} at line {frame.line} is {place} the change")
    shared = sorted(words & identifiers(" ".join(hunk.added + hunk.removed)))
    if shared:
        total += 0.2 * min(1.0, len(shared) / 3)
        reasons.append(f"Shares identifiers with the errors: {', '.join(shared[:5])}")
    return Suspect(
        diff_id=diff.id,
        trace_id=trace.id if trace and total and frame else None,
        path=hunk.path,
        score=round(total, 3),
        reasons=reasons,
    )


def correlate(run: Run) -> None:
    traces = [item for item in run.evidence if item.kind == "trace"]
    diffs = [item for item in run.evidence if item.kind == "diff"]
    logs = " ".join(item.title for item in run.evidence if item.kind == "log")
    words = identifiers(logs)
    ranked = [
        max((score(diff, trace, words) for trace in traces or [None]), key=lambda s: s.score)
        for diff in diffs
    ]
    ranked.sort(key=lambda suspect: -suspect.score)
    omissions = list(run.omissions)
    kept = {suspect.diff_id for suspect in keep(ranked, MAX_HUNKS, "diff hunks", omissions)}
    run.omissions = omissions
    run.evidence = [item for item in run.evidence if item.kind != "diff" or item.id in kept]
    run.suspects = [s for s in ranked if s.score > 0 and s.diff_id in kept][:10]
