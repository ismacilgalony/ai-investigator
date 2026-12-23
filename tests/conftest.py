from pathlib import Path

import pytest

from investigator.models import Config, Sources
from investigator.store import Store

EXAMPLE = Path(__file__).parent.parent / "examples" / "checkout-outage"


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "runs")


@pytest.fixture
def new_run(store):
    def create(**overrides):
        settings = {
            "provider": "offline",
            "model": "claude-opus-5-6",
            "max_cost_usd": 2.0,
            "max_attempts": 3,
        } | overrides
        sources = Sources(
            logs=[str(EXAMPLE / "app.log")],
            traces=[str(EXAMPLE / "trace.txt")],
            diffs=[str(EXAMPLE / "recent.diff")],
        )
        return store.create("Checkout errors", Config(**settings), sources)

    return create
