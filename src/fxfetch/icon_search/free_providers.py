"""Explicit searches of fixed public indexes. Results are observations, never fetch targets."""

from __future__ import annotations

import json
import re
import ssl
import sys
import tempfile
import time
from collections.abc import Callable
from http.client import HTTPException, HTTPSConnection
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

from ..core.errors import FxfetchError
from ..core.process_limits import run_limited
from .sample_transport import provider_key, response_chunks, response_length

MAX_PROVIDER_BYTES = 1_500_000
DEFAULT_TIMEOUT = 15.0
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN = re.compile(rf"(?=^.{{1,253}}$)(?:{_LABEL}\.)+{_LABEL}")
_ENDPOINTS = {"crt.sh": "/", "urlscan.io": "/api/v1/search/", "threatfox-api.abuse.ch": "/api/v1/"}
Fetcher = Callable[..., tuple[int, bytes]]


def default_http_fetch(
    url: str,
    *,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> tuple[int, bytes]:
    parts = urlsplit(url)
    if parts.scheme != "https" or _ENDPOINTS.get(parts.netloc) != parts.path or parts.fragment:
        raise FxfetchError("provider_endpoint_invalid", "Unexpected provider endpoint")
    deadline = time.monotonic() + timeout
    conn = HTTPSConnection(parts.netloc, timeout=timeout, context=ssl.create_default_context())
    try:
        path = parts.path + ("?" + parts.query if parts.query else "")
        conn.request(
            method, path, body, {"Accept": "application/json", "User-Agent": "fxfetch/0.1", **(headers or {})}
        )
        with conn.getresponse() as response:
            if response.status != 200:
                raise FxfetchError(f"provider_http_{response.status}", "Provider did not return HTTP 200")
            expected = response_length(response, MAX_PROVIDER_BYTES, "provider")
            return response.status, b"".join(
                response_chunks(response, MAX_PROVIDER_BYTES, expected, deadline, "provider")
            )
    except TimeoutError:
        raise FxfetchError("provider_timeout", "Provider timed out") from None
    except (HTTPException, OSError):
        raise FxfetchError("provider_network_error", "Provider request failed") from None
    finally:
        conn.close()


def _json(response: tuple[int, bytes]) -> Any:
    status, raw = response
    if status != 200:
        raise FxfetchError(f"provider_http_{status}", "Provider did not return HTTP 200")
    try:
        return json.loads(raw)
    except (ValueError, UnicodeError, RecursionError):
        raise FxfetchError("provider_invalid_response", "Invalid provider response") from None


def _field(value: object, limit: int) -> str:
    return value[:limit] if isinstance(value, str) else ""


def search_crtsh(domain_query: str, *, limit: int = 30, fetcher: Fetcher = default_http_fetch) -> list[dict]:
    domain = domain_query.strip().lower().removeprefix("*.")
    if not _DOMAIN.fullmatch(domain):
        raise FxfetchError("invalid_query", "Certificate search requires a domain")
    params = urlencode({"q": "%." + domain, "output": "json"})
    payload = _json(fetcher("https://crt.sh/?" + params, method="GET", timeout=DEFAULT_TIMEOUT))
    if not isinstance(payload, list):
        raise FxfetchError("provider_invalid_response", "Expected certificate records")
    results: dict[str, dict] = {}
    for row in payload:
        if not isinstance(row, dict) or not isinstance(row.get("name_value"), str):
            raise FxfetchError("provider_invalid_response", "Invalid certificate record")
        for name in row["name_value"].splitlines():
            host = name.strip().lower().removeprefix("*.")
            if not _DOMAIN.fullmatch(host) or (host != domain and not host.endswith("." + domain)):
                continue
            results.setdefault(
                host,
                {
                    "source": "crtsh",
                    "category": "ct_domain",
                    "host": host,
                    "url": f"https://{host}/",
                    "issuer": _field(row.get("issuer_name"), 160),
                    "not_before": _field(row.get("not_before"), 64),
                },
            )
            if len(results) >= limit:
                return list(results.values())
    return list(results.values())


def search_urlscan_free(query: str, *, limit: int = 20, fetcher: Fetcher = default_http_fetch) -> list[dict]:
    query = query.strip()
    if not 1 <= len(query) <= 120:
        raise FxfetchError("invalid_query", "Invalid search text")
    if _DOMAIN.fullmatch(query.lower()):
        expr = f'page.domain:"{query.lower()}"'
    else:
        literal = query.replace("\\", "\\\\").replace('"', '\\"')
        expr = f'page.title:"{literal}"'
    size = max(1, min(limit, 30))
    params = urlencode({"q": expr, "size": size})
    payload = _json(
        fetcher("https://urlscan.io/api/v1/search/?" + params, method="GET", timeout=DEFAULT_TIMEOUT)
    )
    if not isinstance(payload, dict) or not isinstance(items := payload.get("results"), list):
        raise FxfetchError("provider_invalid_response", "Expected scan records")
    results: dict[str, dict] = {}
    for entry in items:
        if not isinstance(entry, dict):
            raise FxfetchError("provider_invalid_response", "Invalid scan record")
        page, task = entry.get("page", {}), entry.get("task", {})
        if not isinstance(page, dict) or not isinstance(task, dict):
            raise FxfetchError("provider_invalid_response", "Invalid scan metadata")
        url = page.get("url") or task.get("url")
        if not isinstance(url, str) or len(url) > 8192:
            continue
        try:
            parsed = urlsplit(url)
            if parsed.scheme not in {"https", "http"} or not parsed.hostname or parsed.username is not None:
                continue
        except ValueError:
            continue
        results.setdefault(
            url,
            {
                "source": "urlscan",
                "category": "web_scan",
                "url": url,
                "title": _field(page.get("title"), 160),
                "domain": _field(page.get("domain"), 253),
                "ip": _field(page.get("ip"), 64),
                "asnname": _field(page.get("asnname"), 120),
                "scanned_at": _field(task.get("time"), 64),
            },
        )
        if len(results) >= size:
            break
    return list(results.values())


def search_threatfox_free(
    search_term: str, *, auth_key: str, limit: int = 20, fetcher: Fetcher = default_http_fetch
) -> list[dict]:
    term = search_term.strip()
    if not 1 <= len(term) <= 120:
        raise FxfetchError("invalid_query", "Invalid search text")
    if not re.fullmatch(r"[!-~]{1,1024}", auth_key):
        raise FxfetchError("threatfox_unconfigured", "ThreatFox Auth-Key is missing or invalid")
    body = json.dumps({"query": "search_ioc", "search_term": term}).encode()
    payload = _json(
        fetcher(
            "https://threatfox-api.abuse.ch/api/v1/",
            method="POST",
            body=body,
            headers={"Content-Type": "application/json", "Auth-Key": auth_key},
            timeout=DEFAULT_TIMEOUT,
        )
    )
    if isinstance(payload, dict) and payload.get("query_status") == "no_result":
        return []
    if (
        not isinstance(payload, dict)
        or payload.get("query_status") != "ok"
        or not isinstance(items := payload.get("data"), list)
    ):
        raise FxfetchError("provider_invalid_response", "ThreatFox did not return a search result")
    results = []
    for row in items:
        if not isinstance(row, dict) or not isinstance(row.get("ioc"), str):
            raise FxfetchError("provider_invalid_response", "Invalid indicator record")
        confidence = row.get("confidence_level")
        if not isinstance(confidence, int) or isinstance(confidence, bool) or not 0 <= confidence <= 100:
            confidence = None
        record = {
            "source": "threatfox",
            "category": "threat_ioc",
            "ioc": _field(row["ioc"], 8192),
            "ioc_type": _field(row.get("ioc_type"), 64),
            "malware": _field(row.get("malware_printable") or row.get("malware"), 160),
            "confidence": confidence,
            "first_seen": _field(row.get("first_seen"), 64),
        }
        if any(auth_key in v for v in row.values() if isinstance(v, str)):
            continue
        results.append(record)
        if len(results) >= limit:
            break
    return results


def search_external(root: Path, source: str, query: str, limit: int) -> list[dict]:
    """Bound DNS, connection and full response time together, including a trickling peer."""
    with tempfile.TemporaryDirectory(prefix="fxfetch-index-") as folder:
        request = Path(folder) / "request.json"
        request.write_text(json.dumps([source, query, limit]), encoding="utf-8")
        result = run_limited(
            [sys.executable, "-m", "fxfetch.icon_search.free_providers", str(root), str(request)],
            timeout=DEFAULT_TIMEOUT + 2,
            memory_bytes=256 * 1024 * 1024,
            max_output_bytes=1024 * 1024,
        )
    if result.timed_out:
        raise FxfetchError("provider_timeout", "Provider timed out")
    if not result.memory_limited or result.returncode != 0 or result.output_truncated:
        raise FxfetchError("provider_worker_failed", "Provider worker failed")
    try:
        data = json.loads(result.stdout)
    except (ValueError, RecursionError):
        raise FxfetchError("provider_worker_failed", "Invalid worker output") from None
    if isinstance(data, dict) and isinstance(code := data.get("error"), str):
        raise FxfetchError(code, "Provider query failed")
    if not isinstance(data, list):
        raise FxfetchError("provider_worker_failed", "Invalid worker output")
    return data


if __name__ == "__main__":
    source, query, limit = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
    try:
        if source == "threatfox":
            key = provider_key(Path(sys.argv[1]), "threatfox_key", "threatfox")
            records = search_threatfox_free(query, auth_key=key, limit=limit)
        elif source == "urlscan":
            records = search_urlscan_free(query, limit=limit)
        elif source == "crtsh":
            records = search_crtsh(query, limit=limit)
        else:
            raise FxfetchError("invalid_source", "Unknown provider")
        print(json.dumps(records))
    except FxfetchError as exc:
        print(json.dumps({"error": exc.code}))
