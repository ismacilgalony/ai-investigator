import re
from collections import Counter

SECRET_NAME = (
    r"[\w.-]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|credential)[\w.-]*"
)

PATTERNS = [
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S
        ),
    ),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("api_key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,})")),
    ("jwt", re.compile(r"\beyJ[\w-]+\.[\w-]+\.[\w-]*")),
    ("auth_header", re.compile(r"(?i)\b(?P<keep>bearer|basic)\s+[A-Za-z0-9+/_.=~-]{8,}")),
    ("url_credentials", re.compile(r"(?P<keep>\b[a-z][a-z0-9+.-]*://)[^\s/@]+@")),
    (
        "secret",
        re.compile(
            rf"(?i)(?P<keep>\b{SECRET_NAME}[\"']?\s*[:=]\s*)"
            r"(?:\"[^\"\n]*\"|'[^'\n]*'|[^\s,;&}\"']+)"
        ),
    ),
    ("email", re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")),
]


def redact(text: str) -> tuple[str, Counter]:
    counts = Counter()
    for label, pattern in PATTERNS:

        def replace(match, label=label):
            keep = match.groupdict().get("keep") or ""
            separator = " " if label == "auth_header" else ""
            lines = match.group(0).count("\n")
            return f"{keep}{separator}[REDACTED:{label}]" + "\n" * lines

        text, count = pattern.subn(replace, text)
        if count:
            counts[label] += count
    return text, counts
