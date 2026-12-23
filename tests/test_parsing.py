import subprocess

import pytest

from investigator.correlate import path_match
from investigator.errors import InvestigatorError
from investigator.ingest import read_git_diff
from investigator.parsers import parse_diff, parse_logs, parse_traces
from investigator.redact import redact


def test_java_trace_with_cause():
    text = """2026-01-01 10:00:00 ERROR Request failed
java.lang.IllegalStateException: Cart unavailable
\tat com.acme.shop.Cart.load(Cart.java:42)
\tat java.base/java.lang.Thread.run(Thread.java:840)
Caused by: java.io.IOException: Connection reset
\tat com.acme.net.Client.read(Client.java:17)
\t... 2 more
"""
    first, cause = parse_traces(text)
    assert first.exception == "java.lang.IllegalStateException"
    assert first.frames[0].path == "com/acme/shop/Cart.java"
    assert first.frames[0].function == "load"
    assert cause.exception == "java.io.IOException"
    assert cause.frames[0].line == 17


def test_node_trace():
    text = """TypeError: Cannot read properties of undefined (reading 'id')
    at getUser (/srv/app/src/users.js:14:22)
    at async /srv/app/src/server.js:8:3
"""
    (trace,) = parse_traces(text)
    assert trace.frames[0].path == "/srv/app/src/users.js"
    assert trace.frames[1].line == 8


def test_python_trace_embedded_in_json_log():
    line = (
        '{"level":"error","message":"boom","stack":"Traceback (most recent call last):\\n'
        '  File \\"a.py\\", line 3, in go\\n    fail()\\nValueError: bad"}'
    )
    (trace,) = parse_traces(line)
    assert (trace.exception, trace.message, trace.frames[0].line) == ("ValueError", "bad", 3)


def test_chained_python_traces():
    block = 'Traceback (most recent call last):\n  File "{}.py", line 1, in f\n    g()\n{}: x\n'
    text = block.format("a", "KeyError") + "\nDuring handling:\n\n" + block.format("b", "OSError")
    assert [trace.exception for trace in parse_traces(text)] == ["KeyError", "OSError"]


def test_logs_join_continuation_lines():
    events = parse_logs("2026-01-01T00:00:00Z ERROR failed\n  detail\n2026-01-01T00:00:01Z INFO ok")
    assert [event.level for event in events] == [3, 1]
    assert events[0].message == "failed"
    assert events[0].raw.endswith("  detail")


def test_diff_handles_marker_lookalikes_and_deleted_files():
    text = """--- a/db.sql
+++ b/db.sql
@@ -1,2 +1,2 @@
--- old comment
+++ new comment
 select 1;
--- a/gone.py
+++ /dev/null
@@ -1 +0,0 @@
-x = 1
"""
    hunks = [hunk for hunk, _ in parse_diff(text)]
    assert [hunk.path for hunk in hunks] == ["db.sql", "gone.py"]
    assert hunks[0].removed == ["-- old comment"]
    assert hunks[0].added == ["++ new comment"]


def test_path_match_uses_suffix():
    assert path_match("/app/shop/pricing.py", "shop/pricing.py") == 1
    assert path_match("/app/shop/pricing.py", "shop/payments.py") == 0


@pytest.mark.parametrize(
    "text",
    [
        "password=hunter2secret",
        '{"api_key": "hunter2secret"}',
        "Authorization: Bearer hunter2secret",
        "postgres://admin:hunter2secret@db/app",
        "-----BEGIN PRIVATE KEY-----\nhunter2secret\n-----END PRIVATE KEY-----",
        "hunter2secret@example.com",
        "DB_PASSWORD: 'hunter2secret with spaces'",
    ],
)
def test_redaction(text):
    clean, counts = redact(text)
    assert "hunter2secret" not in clean
    assert sum(counts.values()) >= 1
    assert clean.count("\n") == text.count("\n")


def test_git_diff_rejects_options(tmp_path):
    subprocess.run(["git", "init", "-q", tmp_path], check=True)
    target = tmp_path / "written"
    with pytest.raises(InvestigatorError):
        read_git_diff(str(tmp_path), f"--output={target}")
    assert not target.exists()
