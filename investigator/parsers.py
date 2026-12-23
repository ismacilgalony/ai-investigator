import json
import re
from dataclasses import dataclass

from investigator.models import Frame, Hunk, Trace

LEVELS = {
    "TRACE": 0,
    "DEBUG": 0,
    "INFO": 1,
    "NOTICE": 1,
    "WARN": 2,
    "WARNING": 2,
    "ERROR": 3,
    "SEVERE": 3,
    "CRITICAL": 4,
    "FATAL": 4,
    "PANIC": 4,
}
LEVEL = re.compile(rf"\b({'|'.join(LEVELS)})\b")
TIMESTAMP = re.compile(
    r"^\[?(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?)\]?"
)

PYTHON_HEADER = "Traceback (most recent call last):"
PYTHON_FRAME = re.compile(
    r'^\s*File "(?P<path>[^"]+)", line (?P<line>\d+)(?:, in (?P<function>.+))?'
)
PYTHON_ERROR = re.compile(r"^(?P<name>[A-Za-z_][\w.]*)(?::\s?(?P<message>.*))?$")
AT_ERROR = re.compile(
    r"(?P<name>(?:[A-Za-z_$][\w$]*\.)*[A-Za-z_$][\w$]*(?:Exception|Error|Throwable))"
    r"(?:\s\[[^\]]+\])?(?::\s?(?P<message>.*))?$"
)
JAVA_FRAME = re.compile(
    r"^\s*at (?:[\w.@-]+/)*(?P<symbol>[\w.$<>]+)"
    r"\((?P<file>[\w$]+\.(?:java|kt|scala|groovy)):(?P<line>\d+)\)"
)
NODE_FRAME = re.compile(
    r"^\s*at (?:async )?(?:(?P<function>.+?) \()?(?:file://)?(?P<path>[^()\s]+):(?P<line>\d+):\d+\)?$"
)
AT_LINE = re.compile(r"^\s*(?:at |\.\.\. \d+ (?:more|common))")
HUNK = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


@dataclass
class LogEvent:
    level: int
    message: str
    raw: str
    timestamp: str = ""


def parse_json_event(line: str) -> LogEvent | None:
    try:
        data = json.loads(line)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    fields = {key.lower(): value for key, value in data.items()}
    level = str(fields.get("level") or fields.get("severity") or "INFO").upper()
    message = fields.get("message") or fields.get("msg") or fields.get("error") or line
    timestamp = fields.get("timestamp") or fields.get("time") or fields.get("ts") or ""
    return LogEvent(LEVELS.get(level, 1), str(message), line, str(timestamp))


def parse_logs(text: str) -> list[LogEvent]:
    events = []
    for line in text.splitlines():
        if not line.strip():
            continue
        event = parse_json_event(line) if line.lstrip().startswith("{") else None
        if event:
            events.append(event)
            continue
        timestamp = TIMESTAMP.match(line)
        body = line[timestamp.end() :] if timestamp else line
        level = LEVEL.search(body[:80])
        if timestamp or (level and not line[0].isspace()):
            message = body[level.end() :] if level else body
            events.append(
                LogEvent(
                    LEVELS[level.group(1)] if level else 1,
                    message.strip(" \t:-|]") or body.strip(),
                    line,
                    timestamp.group(1) if timestamp else "",
                )
            )
        elif events:
            events[-1].raw += "\n" + line
        else:
            events.append(LogEvent(1, line.strip(), line))
    return events


def signature(message: str) -> str:
    first = message.splitlines()[0]
    first = re.sub(r"\b[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\b", "<id>", first)
    first = re.sub(r"\b0x[0-9a-fA-F]+\b", "<hex>", first)
    first = re.sub(r"\b[a-z]+[-_]\d+\b", "<id>", first)
    return re.sub(r"\d+(?:\.\d+)?", "<n>", first)


def expand_json_strings(text: str) -> str:
    lines = []
    for line in text.splitlines():
        if line.lstrip().startswith("{") and "\\n" in line:
            try:
                data = json.loads(line)
            except ValueError:
                data = None
            if isinstance(data, dict):
                embedded = [v for v in data.values() if isinstance(v, str) and "\n" in v]
                lines.extend(part for value in embedded for part in value.splitlines())
                continue
        lines.append(line)
    return "\n".join(lines)


def parse_python_trace(lines: list[str], start: int) -> tuple[Trace | None, int]:
    indent = lines[start].index(PYTHON_HEADER)
    prefix = lines[start][:indent]
    indent = indent if not prefix.strip() else 0
    frames = []
    index = start + 1
    while index < len(lines):
        line = lines[index]
        match = PYTHON_FRAME.match(line)
        if match:
            frames.append(
                Frame(
                    path=match["path"],
                    line=int(match["line"]),
                    function=match["function"] or "",
                )
            )
        elif line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        elif frames and line.strip() and not frames[-1].code:
            frames[-1].code = line.strip()
        index += 1
    if not frames:
        return None, start + 1
    error = PYTHON_ERROR.match(lines[index].strip()) if index < len(lines) else None
    trace = Trace(
        exception=error["name"] if error else "UnknownError",
        message=(error["message"] or "") if error else "",
        frames=list(reversed(frames)),
    )
    return trace, index + 1 if error else index


def parse_at_frame(line: str) -> Frame | None:
    java = JAVA_FRAME.match(line)
    if java:
        parts = java["symbol"].split(".")
        package = [part for part in parts[:-2] if part]
        return Frame(
            path="/".join([*package, java["file"]]), line=int(java["line"]), function=parts[-1]
        )
    node = NODE_FRAME.match(line)
    if node:
        return Frame(path=node["path"], line=int(node["line"]), function=node["function"] or "")
    return None


def parse_traces(text: str) -> list[Trace]:
    lines = expand_json_strings(text).splitlines()
    traces = []
    index = 0
    while index < len(lines):
        if PYTHON_HEADER in lines[index]:
            trace, index = parse_python_trace(lines, index)
            if trace:
                traces.append(trace)
            continue
        error = AT_ERROR.search(lines[index])
        end = index + 1
        while error and end < len(lines) and AT_LINE.match(lines[end]):
            end += 1
        frames = [frame for line in lines[index + 1 : end] if (frame := parse_at_frame(line))]
        if error and frames:
            traces.append(
                Trace(exception=error["name"], message=error["message"] or "", frames=frames)
            )
        index = end
    return traces


def clean_path(raw: str) -> str:
    path = raw.split("\t")[0].strip().strip('"')
    return path[2:] if path.startswith(("a/", "b/")) else path


def parse_diff(text: str) -> list[tuple[Hunk, str]]:
    lines = text.splitlines()
    hunks = []
    old_path = path = ""
    index = 0
    while index < len(lines):
        line = lines[index]
        index += 1
        if line.startswith("--- "):
            old_path = clean_path(line[4:])
            continue
        if line.startswith("+++ "):
            new_path = clean_path(line[4:])
            path = old_path if new_path == "/dev/null" else new_path
            continue
        header = HUNK.match(line)
        if not header or not path:
            continue
        old_left = int(header[1] or 1)
        new_left = int(header[3] or 1)
        start = int(header[2])
        hunk = Hunk(path=path, new_start=start, new_end=start + max(new_left - 1, 0))
        body = [line]
        while index < len(lines) and (old_left > 0 or new_left > 0):
            current = lines[index]
            index += 1
            body.append(current)
            if current.startswith("\\"):
                continue
            if current.startswith("+"):
                hunk.added.append(current[1:])
                new_left -= 1
            elif current.startswith("-"):
                hunk.removed.append(current[1:])
                old_left -= 1
            else:
                old_left -= 1
                new_left -= 1
        hunks.append((hunk, "\n".join(body)))
    return hunks
