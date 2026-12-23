import math

from investigator.models import ModelUsage

MODELS = {
    "claude-opus-5-6": (4.0, 20.0),
    "claude-opus-5-5": (4.0, 20.0),
    "claude-sonnet-5-6": (2.0, 10.0),
}
FALLBACK_MODELS = {
    "claude-opus-5": (5.0, 25.0),
    "claude-opus-4-8": (5.0, 25.0),
    "claude-sonnet-5-5": (2.0, 10.0),
    "claude-sonnet-5": (2.0, 10.0),
}
PRICES = MODELS | FALLBACK_MODELS
HIGHEST = max(PRICES.values())
CHARS_PER_TOKEN = 2.5


def rates(model: str) -> tuple[float, float]:
    matches = [name for name in PRICES if model == name or model.startswith(f"{name}-20")]
    return PRICES[max(matches, key=len)] if matches else HIGHEST


def price(model: str, input_tokens: int, output_tokens: int) -> ModelUsage:
    input_rate, output_rate = rates(model)
    cost = (input_tokens * input_rate + output_tokens * output_rate) / 1_000_000
    return ModelUsage(
        model=model, input_tokens=input_tokens, output_tokens=output_tokens, cost_usd=cost
    )


def worst_case(prompt: str, max_tokens: int) -> float:
    input_rate, output_rate = HIGHEST
    tokens = math.ceil(len(prompt) / CHARS_PER_TOKEN)
    return (tokens * input_rate + max_tokens * output_rate) / 1_000_000
