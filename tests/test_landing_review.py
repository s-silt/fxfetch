from __future__ import annotations

import hashlib

from analysis_fixtures import analysis_archive

from fxfetch.core.analysis_package import prepare_analysis
from fxfetch.core.landing_review import LandingReview, _saved_rank_inputs, manual_candidate_order


def test_verified_archive_page_exposes_structural_evidence(tmp_path):
    archive = analysis_archive(tmp_path / "source")
    handoff = prepare_analysis(archive, tmp_path / "out", max_bytes=16*1024**2)
    item = handoff["materials"][0]
    result = item["landing_page"]
    assert result["state"] == "classified" and result["har_entries"] == 2
    assert result["material_sha256"] == item["source"]["sha256"]
    assert result["scope"] == "saved_page_structure"
    assert handoff["source_archive"]["sha256"] == hashlib.sha256(archive.read_bytes()).hexdigest()


def test_saved_page_uses_existing_declared_charset_decoder():
    review = LandingReview(b"", [], [])
    page = '<meta charset="gbk"><article>普通新闻</article>'.encode("gbk")
    row = review.assess(page, ".html", {"complete": True, "sha256": hashlib.sha256(page).hexdigest()},
                        {"observations": []})
    assert row and row["state"] == "classified" and row["encoding"] == "gb18030"


def test_only_agreeing_saved_rank_signals_are_projected():
    url = "https://download.example.invalid/object"
    choices = [{"id": "original", "url": url}]
    hop = {"url": url, "status": 200, "headers": {"Content-Type": "application/vnd.android.package-archive",
            "Content-Disposition": "attachment", "Set-Cookie": "synthetic-marker"}}
    source = {"hops": [hop], "selection_candidates": [{"url": url, "action": "download_attribute"}]}
    assert _saved_rank_inputs(choices, source) == [{"url": url, "status": 200, "download": True,
                "mime": "application/vnd.android.package-archive", "attachment": True}]
    source["hops"].append({**hop, "status": 404})
    assert _saved_rank_inputs(choices, source) == [{"url": url, "download": True}]


def test_partial_page_and_manual_selection_budget():
    review = LandingReview(b"", [], [])
    status = review.assess(b"partial", ".html", {"complete": False}, {})
    assert status == {"state": "omitted", "reason": "incomplete_material"}
    rows = [{"id": str(index), "url": "https://synthetic.invalid/news"} for index in range(260)]
    rows[1]["url"] = "https://synthetic.invalid/release.apk"
    ranked = manual_candidate_order(rows)
    assert ranked[0] == "1" and set(ranked) == {str(i) for i in range(256)}
    assert [row["id"] for row in rows] == [str(i) for i in range(260)]
