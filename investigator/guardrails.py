import re

from investigator.errors import ProviderError
from investigator.models import Action, Diagnosis, DraftPlan, Plan, Run

DESTRUCTIVE = [
    ("deletes files", re.compile(r"\brm\s+(?:-\w*[rf]|--recursive|--force)")),
    (
        "deletes data",
        re.compile(r"(?i)\b(?:drop\s+(?:table|database|schema)|truncate|delete\s+from)\b"),
    ),
    (
        "deletes infrastructure",
        re.compile(r"\b(?:kubectl\s+delete|terraform\s+destroy|helm\s+uninstall)\b"),
    ),
    ("rewrites git history", re.compile(r"\bgit\s+(?:push\b.*(?:\s-f\b|--force)|reset\s+--hard)")),
    ("runs a remote script", re.compile(r"\b(?:curl|wget)\b.*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b")),
    ("wipes a cache", re.compile(r"(?i)\bflush(?:all|db)\b")),
]


def known_ids(ids: list[str], run: Run) -> list[str]:
    known = {item.id for item in run.evidence}
    return [i for i in dict.fromkeys(ids) if i in known]


def ground_diagnosis(diagnosis: Diagnosis, run: Run) -> Diagnosis:
    grounded = [
        hypothesis.model_copy(update={"evidence_ids": ids})
        for hypothesis in diagnosis.hypotheses
        if (ids := known_ids(hypothesis.evidence_ids, run))
    ]
    if not grounded:
        raise ProviderError("No hypothesis cited real evidence", transient=True)
    grounded.sort(key=lambda hypothesis: -hypothesis.confidence)
    return diagnosis.model_copy(update={"hypotheses": grounded})


def enforce_policy(draft: DraftPlan, run: Run) -> Plan:
    actions = []
    for item in draft.actions:
        ids = known_ids(item.evidence_ids, run)
        if not ids:
            continue
        text = "\n".join(item.commands)
        notes = [f"Command {label}" for label, pattern in DESTRUCTIVE if pattern.search(text)]
        fields = item.model_dump() | {"evidence_ids": ids}
        if notes:
            fields["risk"] = "high"
        actions.append(Action(id=f"A{len(actions) + 1}", policy_notes=notes, **fields))
    if not actions:
        raise ProviderError("No proposed action cited real evidence", transient=True)
    return Plan(actions=actions)
