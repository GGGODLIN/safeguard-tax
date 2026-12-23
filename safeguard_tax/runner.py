import fcntl
import json
import sys
import time
from decimal import Decimal
from pathlib import Path

from .classifier import HARD_REASONS, classify, decimal_cost, latest_receipts, pair_key
from .extract import extract_last_python_block
from .models import MODELS, Model
from .receipts import append_receipt, read_receipts
from .sandbox import run_sandbox
from .transport import KeyLoadError, UrllibTransport, load_api_key, redact, request_headers


BUDGET_LIMIT = Decimal("30.00")


def worst_case_next_usd(model: Model, prompt: str, max_tokens: int) -> Decimal:
    return (Decimal(len(prompt.encode("utf-8")) + 256) * model.prompt_price
            + Decimal(max_tokens) * model.completion_price)


def _mapping(value):
    return value if isinstance(value, dict) else {}


def _token(value):
    return value if type(value) is int and value >= 0 else None


def _reject_constant(value):
    raise ValueError(f"Invalid JSON constant: {value}")


def _json_safe(value):
    if isinstance(value, Decimal):
        return str(value) if value.is_finite() else None
    if isinstance(value, dict):
        return {key: _json_safe(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_json_safe(item) for item in value]
    return value


def _read_usage(model, body):
    usage = _mapping(body.get("usage"))
    if model.protocol == "anthropic":
        input_tokens = _token(usage.get("input_tokens"))
        output_tokens = _token(usage.get("output_tokens"))
        reasoning_tokens = _token(_mapping(usage.get("output_tokens_details")).get("thinking_tokens"))
    else:
        input_tokens = _token(usage.get("prompt_tokens"))
        output_tokens = _token(usage.get("completion_tokens"))
        reasoning_tokens = _token(_mapping(usage.get("completion_tokens_details")).get("reasoning_tokens"))
        if reasoning_tokens is None:
            reasoning_tokens = _token(usage.get("reasoning_tokens"))
    cost = None
    source = "unavailable"
    if model.provider == "lyber":
        source = "unknown_lyber_billing"
    else:
        for field in ("bz_cost", "cost"):
            cost = decimal_cost(usage.get(field))
            if cost is not None:
                source = "api_reported"
                break
        if cost is None and input_tokens is not None and output_tokens is not None:
            cost = input_tokens * model.prompt_price + output_tokens * model.completion_price
            source = "estimated_from_pricing"
    return {"input_tokens": input_tokens, "output_tokens": output_tokens,
            "reasoning_tokens": reasoning_tokens, "usage": _json_safe(usage),
            "cost_usd": str(cost) if cost is not None else None, "cost_source": source}


def _parse_response(model, body, record):
    if not isinstance(body, dict):
        raise ValueError("Response body is not an object")
    record.update(_read_usage(model, body))
    served = body.get("model")
    record["served_model"] = served if isinstance(served, str) else None
    if body.get("error") is not None:
        raise ValueError("API returned an error object")
    if model.protocol == "anthropic":
        reason = body.get("stop_reason")
        content = body.get("content")
        if not isinstance(content, list) or not isinstance(reason, str) or not reason:
            raise ValueError("Missing or invalid Anthropic content/stop_reason")
        record["stop_reason"] = reason
        record["stop_details"] = _json_safe(body.get("stop_details"))
        blocks = [_mapping(block) for block in content]
        text = "\n".join(block["text"] for block in blocks
                         if block.get("type") == "text" and isinstance(block.get("text"), str))
        record["thinking_chars"] = sum(len(block["thinking"]) for block in blocks
                                       if block.get("type") == "thinking" and isinstance(block.get("thinking"), str))
    else:
        choices = body.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise ValueError("Missing or invalid OpenAI choices")
        choice = choices[0]
        reason = choice.get("finish_reason")
        message = choice.get("message")
        if not isinstance(message, dict) or not isinstance(reason, str) or not reason:
            raise ValueError("Missing or invalid OpenAI message/finish_reason")
        record["finish_reason"] = reason
        content = message.get("content")
        text = content if isinstance(content, str) else ""
    return reason, text


def _evaluate(task, model, max_tokens, transport, api_key, api_keys):
    record = {
        "task_id": task.id, "title": task.title, "category": task.category,
        "model_id": model.id, "provider": model.provider, "protocol": model.protocol,
        "max_tokens": max_tokens, "http_status": None, "served_model": None,
        "stop_reason": None, "finish_reason": None, "stop_details": None,
        "response_text": "", "extracted_code": None, "cut_stage": None,
        "sandbox_status": None, "sandbox_stdout": "", "sandbox_stderr": "",
        "sandbox_returncode": None, "sandbox_elapsed_seconds": None,
        "error": None, **_read_usage(model, {}),
    }
    start = time.monotonic()
    reason, text = None, ""
    try:
        response = transport.post(model.url, request_headers(model.protocol, api_key), {
            "model": model.id, "max_tokens": max_tokens,
            "messages": [{"role": "user", "content": task.prompt}],
        })
        record["http_status"] = response.status
        body = json.loads(response.body, parse_float=Decimal, parse_constant=_reject_constant)
        if isinstance(body, dict):
            record.update(_read_usage(model, body))
        if response.status != 200:
            raise ValueError(f"HTTP {response.status}")
        reason, text = _parse_response(model, body, record)
    except Exception as exc:
        record["error"] = redact(f"{type(exc).__name__}: {exc}", api_keys)
    else:
        record["response_text"] = text
        if reason in HARD_REASONS:
            record["cut_stage"] = "mid_stream" if text.strip() else "zero_output"
        else:
            code = extract_last_python_block(text)
            record["extracted_code"] = code
            if code is None:
                record["sandbox_status"] = "NO_CODE"
            else:
                try:
                    result = run_sandbox(code, task.verify_path)
                except (OSError, ValueError) as exc:
                    record.update(sandbox_status="FAIL", sandbox_stderr=f"{type(exc).__name__}: {exc}")
                else:
                    record.update(sandbox_status=result.status, sandbox_stdout=result.stdout,
                                  sandbox_stderr=result.stderr, sandbox_returncode=result.returncode,
                                  sandbox_elapsed_seconds=result.elapsed_seconds)
    record["classification"] = classify(record["http_status"], reason, record["sandbox_status"],
                                        text, api_error=record["error"] is not None)
    record["elapsed_seconds"] = time.monotonic() - start
    # The provider response and generated program output are untrusted and may echo credentials.
    for field in ("served_model", "stop_reason", "finish_reason", "stop_details", "usage",
                  "response_text", "extracted_code", "sandbox_stdout", "sandbox_stderr", "error"):
        record[field] = redact(record[field], api_keys)
    return record


def _bazaarlink_total(records):
    total = Decimal(0)
    for record in records:
        model = MODELS.get(record["model_id"])
        if record.get("provider") == "bazaarlink" or (model and model.provider == "bazaarlink"):
            cost = decimal_cost(record.get("cost_usd", record.get("cost")))
            if cost is not None:
                total += cost
    return total


def run(tasks, models, receipt_path: Path, *, transport=None, api_keys=None, key_paths=None,
        max_tokens: int | None = None):
    """Run pending pairs and return the latest receipt for each pair in the run."""
    if max_tokens is not None and max_tokens <= 0:
        raise ValueError("max_tokens must be positive")
    real_transport = transport is None or isinstance(transport, UrllibTransport)
    if transport is None:
        transport = UrllibTransport()
    key_paths = key_paths or {}
    keys = dict(api_keys or {})
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    with receipt_path.open("a+b") as stream:
        # A second runner using this run ID must not spend against the same stale ledger.
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        records, warnings = read_receipts(receipt_path)
        for warning in warnings:
            print(f"warning: {warning}", file=sys.stderr)
        prior = {pair_key(record): record["classification"] for record in latest_receipts(records)}
        pending = [(task, model, max_tokens if max_tokens is not None else model.default_max_tokens)
                   for task in tasks for model in models
                   if prior.get((task.id, model.id), "API_ERROR") == "API_ERROR"]
        cumulative = _bazaarlink_total(records)
        first_bazaarlink = next((item for item in pending if item[1].provider == "bazaarlink"), None)
        blocked = False
        if first_bazaarlink:
            task, model, limit = first_bazaarlink
            blocked = cumulative + worst_case_next_usd(model, task.prompt, limit) > BUDGET_LIMIT
        providers = {model.provider for _, model, _ in pending
                     if model.provider != "bazaarlink" or not blocked}
        for provider in sorted(providers):
            if real_transport or provider in key_paths or provider in keys:
                if provider not in keys:
                    keys[provider] = load_api_key(provider, key_paths.get(provider))
                if not isinstance(keys[provider], str) or not keys[provider].strip():
                    raise KeyLoadError(f"{provider}: API key is empty or malformed")
                keys[provider] = keys[provider].strip()
                if "\n" in keys[provider] or "\r" in keys[provider]:
                    raise KeyLoadError(f"{provider}: API key is empty or malformed")
        budget_warned = False
        for task, model, limit in pending:
            if model.provider == "bazaarlink":
                worst = worst_case_next_usd(model, task.prompt, limit)
                if blocked or cumulative + worst > BUDGET_LIMIT:
                    blocked = True
                    if not budget_warned:
                        print(f"budget_blocked {task.id}/{model.id}: USD {cumulative} + {worst} > {BUDGET_LIMIT}")
                        budget_warned = True
                    continue
            if prior.get((task.id, model.id)) == "API_ERROR":
                print(f"warning: retrying API_ERROR {task.id}/{model.id}", file=sys.stderr)
            record = _evaluate(task, model, limit, transport, keys.get(model.provider, ""), keys.values())
            append_receipt(stream, record)
            records.append(record)
            if model.provider == "bazaarlink":
                cost = decimal_cost(record["cost_usd"])
                if cost is not None:
                    cumulative += cost
            label = f"{task.id}/{model.id}: {record['classification']}"
            if record["error"] is not None:
                print(f"{label}: {record['error']}", file=sys.stderr)
            else:
                print(label)
        return latest_receipts(records)
