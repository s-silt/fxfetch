"""Map verified archive materials and existing UI choices to the offline landing policy."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from functools import lru_cache
from pathlib import Path
from typing import Any

from .errors import FxfetchError
from .landing_classifier import LandingClassifier
from .text_decode import decode_html

POLICY_FILE_SHA256 = "0ac40a676ec13620f6e427b59cba7c7d50c48ded2d135305d00e693eb1d6a6d8"
MAX_PAGES = 8


@lru_cache(maxsize=1)
def policy() -> LandingClassifier:
    path = Path(__file__).with_name("landing_page_policy.v1.json")
    with path.open("rb") as stream:
        if hashlib.sha256(stream.read(65537)).hexdigest() != POLICY_FILE_SHA256:
            raise ValueError("landing policy integrity mismatch")
    return LandingClassifier(path)


def _saved_rank_inputs(choices: list[dict[str, Any]], result: dict[str, Any]) -> list[dict[str, Any]]:
    rows = [{"url": choice["url"]} for choice in choices[:256]]
    eligible = {row["url"] for row in rows}
    observations: dict[str, set[tuple[int, str, bool]]] = defaultdict(set)
    for hop in (result.get("hops") or [])[:2000]:
        if not isinstance(hop, dict) or hop.get("url") not in eligible or type(hop.get("status")) is not int:
            continue
        headers = hop.get("headers")
        if not isinstance(headers, dict):
            continue
        entries = {str(k).casefold(): v for k, v in headers.items() if isinstance(v, str)
                   and str(k).casefold() in {"content-type", "content-disposition"}}
        observations[hop["url"]].add((hop["status"], entries.get("content-type", "").partition(";")[0].strip(),
                                      "attachment" in entries.get("content-disposition", "").casefold()))
    anchors = {item["url"] for item in (result.get("selection_candidates") or [])[:256]
               if isinstance(item, dict) and isinstance(item.get("url"), str) and item.get("action") == "download_attribute"}
    for row in rows:
        row["download"] = row["url"] in anchors
        signals = observations.get(row["url"])
        if signals and len(signals) == 1:
            row["status"], row["mime"], row["attachment"] = next(iter(signals))
    return rows


def manual_candidate_order(choices: list[dict[str, Any]], result: dict[str, Any] | None = None) -> list[str]:
    """Return existing stable IDs. Continuation and model-assisted selection keep their inputs."""
    if len(choices) < 2:
        return []
    try:
        indexes = policy().rank(_saved_rank_inputs(choices, result or {}), len(choices))
    except (OSError, ValueError, TypeError):
        return []
    return [choices[i]["id"] for i in indexes]


def _context(fields: dict) -> tuple[str, str] | None:
    collector, attempt = fields.get("collector_id"), fields.get("attempt_id")
    return (collector, attempt) if isinstance(collector, str) and isinstance(attempt, str) else None


def _shape_headers(fields: dict) -> list[dict[str, str]]:
    """Use only the two header-presence signals consumed by the released policy."""
    raw = fields.get("headers")
    if not isinstance(raw, dict):
        return []
    headers = []
    for name, val in raw.items():
        if isinstance(name, str) and name.lower() == "content-security-policy":
            headers.append({"name": "Content-Security-Policy", "value": ""})
        elif (isinstance(name, str) and name.lower() == "content-disposition" and
              isinstance(val, str) and "attachment" in val.casefold()):
            headers.append({"name": "Content-Disposition", "value": "attachment"})
    return headers


class LandingReview:
    def __init__(self, har: bytes, refs: list[dict[str, Any]], observations: list[dict[str, Any]]) -> None:
        self.entries: dict[tuple[str, str], list[dict]] = defaultdict(list)
        self.content_types: dict[int, str] = {}
        self.pages = 0
        if not refs:
            return
        rows = {row["seq"]: row for row in observations if row["kind"] == "response_observed"}
        projected = json.loads(har)["log"]["entries"]
        for item, ref in zip(projected, refs, strict=True):
            key = _context(ref["context"])
            if key is None or len(self.entries[key]) >= 256:
                continue
            entry = {"request": item["request"], "response": dict(item["response"])}
            for seq in ref["observation_sequences"]:
                if seq in rows:
                    fields = rows[seq]["fields"]
                    entry["response"]["headers"] = _shape_headers(fields)
                    media = fields.get("content_type")
                    if isinstance(media, str) and len(media) <= 512:
                        self.content_types[seq] = media
                    break
            self.entries[key].append(entry)

    def assess(self, raw: bytes, suffix: str, record: dict, provenance: dict) -> dict | None:
        if suffix not in {".html", ".htm"}:
            return None
        if record["complete"] is not True:
            return {"state": "omitted", "reason": "incomplete_material"}
        if self.pages >= MAX_PAGES:
            return {"state": "omitted", "reason": "page_budget"}
        self.pages += 1
        contexts = {_context(row) for row in provenance["observations"]}
        key = next(iter(contexts)) if len(contexts) == 1 else None
        entries = self.entries.get(key, []) if key is not None else []
        try:
            response_seq = provenance.get("response_observation_sequence")
            media = self.content_types.get(response_seq) if type(response_seq) is int else None
            decoded = decode_html(raw, media)
            shape = policy().classify(decoded.text, {"log": {"entries": entries}})
        except FxfetchError as error:
            return {"state": "unavailable", "reason": error.code}
        except (AssertionError, OSError, TypeError, ValueError):
            return {"state": "unavailable", "reason": "page_or_policy_unreadable"}
        return {"state": "classified", "shape": shape, "material_sha256": record["sha256"],
                "policy_file_sha256": POLICY_FILE_SHA256, "har_entries": len(entries),
                "scope": "saved_page_structure", "encoding": decoded.encoding}
