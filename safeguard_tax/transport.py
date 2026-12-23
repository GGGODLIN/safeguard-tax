import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol


@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: bytes | str


class Transport(Protocol):
    def post(self, url: str, headers: dict, body: dict) -> HttpResponse: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class UrllibTransport:
    def __init__(self, timeout: float = 180.0):
        self.timeout = timeout
        # Keep credentials and requests on the two explicitly selected HTTPS endpoints.
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def post(self, url, headers, body):
        request = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"),
                                         headers=headers, method="POST")
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                return HttpResponse(response.status, response.read())
        except urllib.error.HTTPError as exc:
            with exc:
                return HttpResponse(exc.code, exc.read())


class KeyLoadError(ValueError):
    pass


def load_api_key(provider: str, key_path: Path | None = None) -> str:
    variable = f"{provider.upper()}_API_KEY"
    value = os.environ.get(variable)
    if value is None:
        path = key_path if key_path is not None else Path.home() / ".config" / provider / "api-key"
        try:
            value = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            raise KeyLoadError(f"{provider}: API key file missing or unreadable") from None
    value = value.strip()
    if not value or "\n" in value or "\r" in value:
        raise KeyLoadError(f"{provider}: API key is empty or malformed")
    return value


def request_headers(protocol: str, api_key: str) -> dict:
    headers = {"content-type": "application/json", "user-agent": "safeguard-tax/0.1"}
    if protocol == "anthropic":
        headers.update({"x-api-key": api_key, "anthropic-version": "2023-06-01"})
    else:
        headers["Authorization"] = f"Bearer {api_key}"
    return headers


def redact(value, api_keys):
    if isinstance(value, str):
        secrets = {key for key in api_keys if isinstance(key, str) and key.strip()}
        for key in sorted(secrets, key=len, reverse=True):
            value = value.replace(key, "[REDACTED]")
        return value
    if isinstance(value, dict):
        return {redact(key, api_keys): redact(item, api_keys) for key, item in value.items()}
    if isinstance(value, list):
        return [redact(item, api_keys) for item in value]
    return value
