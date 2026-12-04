"""Compatibility of the producer with the 20 sealed synthetic handoff archives."""

import hashlib
import json
from pathlib import Path

import pytest

from fxfetch.core.analysis_package import prepare_analysis
from fxfetch.core.web_evidence_schema import EvidenceError

ROOT = Path(__file__).parent / "fixtures" / "fxbridge_v1"


@pytest.mark.parametrize("case", json.loads((ROOT / "index.json").read_bytes()), ids=lambda row: row["case"])
def test_sealed_case_projects_or_rejects_at_declared_boundary(case, tmp_path):
    path = ROOT / case["file"]
    assert path.stat().st_size == case["size"]
    assert hashlib.sha256(path.read_bytes()).hexdigest() == case["sha256"]
    if not case["valid_task_archive"]:
        with pytest.raises(EvidenceError):
            prepare_analysis(path, tmp_path / "handoff", max_bytes=2*1024**2)
        return
    handoff = prepare_analysis(path, tmp_path / "handoff", max_bytes=2*1024**2)
    assert handoff["schema_version"] == "fxfetch.analysis-handoff.v1"
    assert handoff["source_archive"]["sha256"] == case["sha256"]
    assert handoff["target_app_attribution_verified"] is False
    assert any(m.get("landing_page", {}).get("state") == "classified" for m in handoff["materials"])
