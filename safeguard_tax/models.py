from dataclasses import dataclass
from decimal import Decimal


@dataclass(frozen=True)
class Model:
    id: str
    provider: str
    protocol: str
    url: str
    default_max_tokens: int
    prompt_price: Decimal | None = None
    completion_price: Decimal | None = None


def _bazaarlink(model_id, protocol, prompt_price, completion_price):
    endpoint = "messages" if protocol == "anthropic" else "chat/completions"
    return Model(model_id, "bazaarlink", protocol,
                 f"https://api.bazaarlink.ai/v1/{endpoint}", 8192,
                 Decimal(prompt_price), Decimal(completion_price))


MODELS = {model.id: model for model in (
    _bazaarlink("claude-opus-5.6", "anthropic", "0.000004", "0.00002"),
    _bazaarlink("claude-sonnet-5.6", "anthropic", "0.000002", "0.00001"),
    _bazaarlink("gpt-6.3-astra", "openai", "0.000008", "0.00004"),
    _bazaarlink("gpt-6.2-sol", "openai", "0.0000018", "0.000009"),
    *(Model(model_id, "lyber", "openai",
            "https://api.lyber.ai/v1/chat/completions", 24576)
      for model_id in ("cyberseek-1214", "deepseek-v4.1-flash-1214-abliterated",
                       "kimi-k31-pro-abliterated")),
)}
