# AI Investigator

A command-line tool that reads logs, stack traces and recent diffs, then narrows an incident down to its likely root causes. It proposes a response plan, and nothing from that plan is released until a person approves it.

**Authors:** Claude / Ismacil Galony.

**Project history:** I started this project in 2026 and built it with AI assistance. I have maintained all of its files since I started it.

## Quick start

Requires Python 3.10 or later.

```sh
git clone https://github.com/ismacilgalony/ai-investigator
cd ai-investigator
python -m venv .venv
source .venv/bin/activate
pip install -e .
```

On Windows, activate with `.venv\Scripts\activate`.

Try the sample incident. Offline mode needs no account or API key:

```sh
investigator investigate \
  --title "Checkout errors after v214" \
  --log examples/checkout-outage/app.log \
  --trace examples/checkout-outage/trace.txt \
  --diff examples/checkout-outage/recent.diff \
  --provider offline
```

```text
Likely causes
   85%  Recent change to shop/pricing.py caused AttributeError: 'NoneType' object has no attribute 'percent'  [T1, D1]
        T1 innermost frame at line 27 is inside the change. Shares identifiers with the errors: coupon.

Proposed actions
  [ ] A1  low     Test the leading hypothesis
  [ ] A2  medium  Roll back the change to shop/pricing.py
```

Offline mode only ranks matches between errors and changes. For real analysis, sign in to Claude and leave out `--provider offline`:

```sh
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
investigator investigate --log app.log --repo ../my-service --git-range HEAD~5..HEAD
```

This uses Claude Opus 5.6, which requires 30-day data retention. Pass `--model claude-opus-5-5` if your organization uses zero data retention.

## How it works

```mermaid
flowchart LR
  ingest --> correlate --> diagnose --> plan --> approve{Human approval} --> release
  approve -- rejected --> stop
```

| Step | What happens |
| --- | --- |
| ingest | Redacts secrets, groups repeated errors, parses Python, Java and Node.js traces and splits diffs into hunks |
| correlate | Scores each hunk by file, line distance and names shared with the errors |
| diagnose | Claude returns ranked hypotheses, each citing evidence and a way to disprove it |
| plan | Claude proposes actions with a risk level and undo steps |
| approve | A person approves individual actions or rejects the plan |
| release | Writes the approved actions to `runbook.md` |

The tool never runs the commands it proposes.

## Guardrails

**Human approval.** Review actions one at a time, or name them directly. High-risk actions need their id typed in full during review. The approval is tied to a hash of the plan, so a plan edited afterwards is not released.

```sh
investigator review RUN_ID --by "Ada"
investigator approve RUN_ID --by "Ada" --actions A1,A2
investigator reject RUN_ID --by "Ada" --reason "Wrong service"
```

**Retry.** Rate limits, timeouts, server errors and invalid model output are retried with jittered backoff, and the API's `retry-after` is respected. Other errors stop at once.

**Resume.** Every step is saved, so a failed or interrupted run continues where it stopped and finished model calls are not repeated. Simulate an outage to see it:

```sh
investigator investigate --log examples/checkout-outage/app.log --provider offline --inject-failures 4
investigator resume RUN_ID
```

**Cost limit.** Before each call, the tool compares a worst-case estimate plus the amount already spent with `--max-cost` (default $2). If it would go over, the run pauses until you resume it with a higher limit.

**Latency and cost tracking.** Every attempt records its latency, tokens and cost, including failed ones. `investigator report RUN_ID --output report.md` exports the full timeline.

**Grounding.** Claims must cite evidence that exists. Unsupported hypotheses and actions are dropped. Commands that match known destructive patterns are always marked high risk.

**Redaction.** Common secret formats and email addresses are removed before anything is saved or sent.

## Limits

- Redaction and destructive-command detection use patterns and can miss things. Check sensitive logs before sending them.
- The reviewer name is recorded as typed and is not authenticated.
- Prices live in `investigator/pricing.py`. Costs are estimates, and a request that times out may be billed without being counted.
- Large incidents are trimmed to the strongest evidence, and the report lists what was left out.

## Development

```sh
pip install -e ".[dev]"
pytest
ruff check .
```

Runs are stored in `.investigations/`, which Git ignores.
