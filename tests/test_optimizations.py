"""Tests for storage optimizations, per-worker wake events, lock checks, and SSE job events."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from fxfetch.config import Settings
from fxfetch.core.limits import Limits
from fxfetch.security import password_hash
from fxfetch.service import JobService
from fxfetch.store import Store
from fxfetch.web.api import create_app


def _make_settings(root: Path) -> Settings:
    return Settings(
        root=root,
        password_hash=password_hash("test-pass-123"),
        allowed_hosts={"testserver"},
        allowed_networks=("127.0.0.0/8",),
        limits=Limits(),
        secure_cookie=False,
    )


def test_store_schema_version_and_secondary_indexes(tmp_path: Path):
    store = Store(tmp_path)
    try:
        with store.read_connect() as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            assert version == 1
            indexes = {
                row[0]
                for row in db.execute("SELECT name FROM sqlite_master WHERE type='index'")
                if row[0].startswith("idx_")
            }
        expected = {
            "idx_sessions_expires",
            "idx_images_owner_expires_used",
            "idx_images_expires",
            "idx_jobs_state_created",
            "idx_jobs_owner_archived_created",
            "idx_continuations_child_id",
            "idx_builds_job_state",
            "idx_builds_state_created",
            "idx_artifacts_job_id",
            "idx_analyses_job_state",
        }
        assert expected.issubset(indexes)
    finally:
        store.close()


def test_store_reuses_thread_connection_and_closes_cleanly(tmp_path: Path):
    store = Store(tmp_path)
    with store.read_connect() as first, store.read_connect() as second:
        assert first is second
    worker_connections: list[sqlite3.Connection] = []

    def worker():
        with store.read_connect() as conn:
            worker_connections.append(conn)

    thread = threading.Thread(target=worker)
    thread.start()
    thread.join(timeout=5)
    assert len(worker_connections) == 1 and worker_connections[0] is not first
    with pytest.raises(sqlite3.ProgrammingError):
        worker_connections[0].execute("SELECT 1")
    store.close()
    with pytest.raises(sqlite3.ProgrammingError):
        first.execute("SELECT 1")


def test_service_uses_independent_worker_wake_events(tmp_path: Path):
    service = JobService(_make_settings(tmp_path))
    try:
        assert service._wake_events["collect"] is not service._wake_events["build"]
        assert service._wake is service._wake_events["collect"]
        service._signal_worker("build")
        assert service._wake_events["build"].is_set()
        assert not service._wake_events["collect"].is_set()
        service._signal_worker("collect")
        assert service._wake_events["collect"].is_set()
    finally:
        service.store.close()


def test_job_sse_events_auth_and_terminal_stream(tmp_path: Path):
    settings = _make_settings(tmp_path)
    app = create_app(settings)
    with TestClient(app, base_url="http://testserver", client=("127.0.0.1", 50000)) as client:
        # Unauthenticated request is rejected by boundary middleware.
        unauth = client.get("/api/jobs/" + "a" * 32 + "/events")
        assert unauth.status_code == 401

        login = client.post(
            "/api/login",
            json={"password": "test-pass-123"},
            headers={"Origin": "http://testserver"},
        )
        assert login.status_code == 200
        csrf = login.json()["csrf_token"]

        # Non-existent job returns standard 404 before opening SSE stream.
        missing = client.get("/api/jobs/" + "b" * 32 + "/events")
        assert missing.status_code == 404

        # Insert a completed job directly in store so no network access occurs.
        service: JobService = app.state.service
        session_row = service.store.session(
            __import__("fxfetch.security", fromlist=["token_hash"]).token_hash(
                client.cookies.get("fxfetch_session", "")
            )
        )
        assert session_row is not None
        with service._mutex:
            job, _ = service.store.create_job(
                session_row["id"],
                "sse-idem-key-0001",
                {"entry_url": "https://example.invalid/app.apk", "tls_policy": "auto"},
                max_queue=10,
            )
            service.store.cancel_queued_job(session_row["id"], job["id"])

        with client.stream("GET", f"/api/jobs/{job['id']}/events", headers={"X-CSRF-Token": csrf}) as resp:
            assert resp.status_code == 200
            assert resp.headers["content-type"].startswith("text/event-stream")
            body = "".join(resp.iter_text())
        assert "event: job\n" in body
        data_line = next(line for line in body.splitlines() if line.startswith("data: "))
        payload = json.loads(data_line.removeprefix("data: "))
        assert payload["id"] == job["id"]
        assert payload["state"] == "cancelled"


def test_check_locks_script_passes():
    repo_root = Path(__file__).resolve().parent.parent
    result = subprocess.run(
        [sys.executable, str(repo_root / "scripts" / "check_locks.py")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "OK:" in result.stdout


def test_archive_metadata_failure_preserves_the_original_failure(tmp_path, monkeypatch):
    from fxfetch.core import task_evidence
    from fxfetch.core.web_evidence_schema import EvidenceError

    def fail_archive(*args, **kwargs):
        raise EvidenceError("archive_unavailable")

    def fail_metadata(*args, **kwargs):
        raise EvidenceError("data_package_storage_path_invalid")

    monkeypatch.setattr(task_evidence, "build_task_archive", fail_archive)
    monkeypatch.setattr(task_evidence, "write_package_metadata", fail_metadata)
    result = task_evidence.finalize_package(
        tmp_path, job_id="local", entry_url="https://sample.invalid/", terminal_result={},
        observation_path=tmp_path / "observation", max_bytes=1024,
    )
    assert result["state"] == "failed" and result["reason_code"] == "archive_unavailable"


def test_web_apk_dex_cache_offline_icon_manifest_and_compression(tmp_path: Path, monkeypatch):
    import os
    import zipfile

    from PIL import Image

    from fxfetch.core import web_apk
    from fxfetch.core.offline import OfflineBundle
    from fxfetch.core.process_limits import ProcessResult
    from fxfetch.core.web_apk import WebApkBuilder, WebApkSettings
    from fxfetch.core.web_apk_assets import optimize_offline_images, write_offline_manifest

    sdk, jdk = tmp_path / "sdk", tmp_path / "jdk"
    scratch_root, dex_cache_dir = tmp_path / "scratch", tmp_path / "dex-cache"
    scratch_root.mkdir()
    suffix = ".exe" if os.name == "nt" else ""
    for path in [
        jdk / "bin" / ("java" + suffix),
        jdk / "bin" / ("javac" + suffix),
        sdk / "build-tools/37.0.0" / ("aapt2" + suffix),
        sdk / "build-tools/37.0.0" / ("zipalign" + suffix),
        sdk / "build-tools/37.0.0/lib/d8.jar",
        sdk / "build-tools/37.0.0/lib/apksigner.jar",
        sdk / "platforms/android-35/android.jar",
        tmp_path / "private.keystore",
        tmp_path / "password",
    ]:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"synthetic-tool")

    icon_file = tmp_path / "site-icon.png"
    Image.new("RGBA", (128, 128), (24, 120, 210, 255)).save(icon_file, format="PNG")
    source = tmp_path / "page.html"
    source.write_text('<html><head><link rel="icon" href="/icon.png"></head><body><p>Example</p></body></html>', encoding="utf-8")
    offline = tmp_path / "site"
    assert OfflineBundle().build(source, "https://example.invalid/", {"https://example.invalid/icon.png": icon_file}, offline).available

    calls: list[list[str]] = []
    usage: list[tuple[int, int]] = []

    def fake_run(command: list[str], **kwargs: object) -> ProcessResult:
        calls.append(command)
        cwd = kwargs["cwd"]
        assert isinstance(cwd, Path)
        if "link" in command:
            files = [f for f in (cwd / "assets/site").rglob("*") if f.is_file()]
            usage.append((sum(f.stat().st_size for f in files), len(files)))
            # Verify adaptive icon + manifest update happened before aapt2 link.
            assert (cwd / "res/mipmap-anydpi-v26/ic_launcher.xml").is_file()
            assert (cwd / "res/mipmap-xxhdpi/ic_launcher.png").is_file()
            assert "@mipmap/ic_launcher" in (cwd / "AndroidManifest.xml").read_text(encoding="utf-8")
            with zipfile.ZipFile(cwd / "base.apk", "w") as archive:
                archive.writestr("AndroidManifest.xml", b"synthetic manifest")
        if Path(command[0]).stem == "javac":
            (cwd / "classes/MainActivity.class").write_bytes(b"synthetic class")
        if "com.android.tools.r8.D8" in command:
            (cwd / "dex/classes.dex").write_bytes(b"dex\n035\x00synthetic-dex")
        if Path(command[0]).stem == "zipalign":
            (cwd / "aligned.apk").write_bytes((cwd / "base.apk").read_bytes())
        if "sign" in command:
            (cwd / "signed.apk").write_bytes((cwd / "aligned.apk").read_bytes())
        if "verify" in command:
            return ProcessResult(0, stdout=b"certificate SHA-256 digest: " + b"b" * 64)
        return ProcessResult(0)

    monkeypatch.setattr(web_apk, "run_limited", fake_run)
    builder = WebApkBuilder(
        WebApkSettings(
            sdk_root=sdk,
            java_home=jdk,
            scratch_root=scratch_root,
            dex_cache_dir=dex_cache_dir,
            signing_keystore=tmp_path / "private.keystore",
            signing_password_file=tmp_path / "password",
            max_scratch_bytes=1024 * 1024,
        )
    )

    first = builder.build("https://example.invalid/", tmp_path / "out1", "com.examp", 1, offline_dir=offline)
    assert first.state == "built"
    assert first.dex_cache_hit is False
    assert first.custom_icon_applied is True
    assert (first.resource_bytes, first.resource_files) == usage[0]
    assert not any(scratch_root.iterdir())
    assert any(Path(cmd[0]).stem == "javac" for cmd in calls)

    calls.clear()
    second = builder.build("https://example.invalid/", tmp_path / "out2", "com.examp", 2, offline_dir=offline)
    assert second.state == "built"
    assert second.dex_cache_hit is True
    assert second.custom_icon_applied is True
    assert not any(scratch_root.iterdir())
    assert not any(Path(cmd[0]).stem == "javac" for cmd in calls)
    assert not any("com.android.tools.r8.D8" in cmd for cmd in calls)

    # Verify offline manifest & in-place image optimization helpers.
    fake_scratch = tmp_path / "offline-scratch"
    assets = fake_scratch / "assets" / "site" / "assets"
    assets.mkdir(parents=True)
    (fake_scratch / "assets" / "site" / "index.html").write_text("<html></html>", encoding="utf-8")
    (fake_scratch / "assets" / "site" / "download.html").write_text("<html></html>", encoding="utf-8")
    big_png = assets / ("a" * 64 + ".png")
    Image.new("RGB", (512, 512), (40, 80, 120)).save(big_png, format="PNG", compress_level=0)
    saved = optimize_offline_images(fake_scratch, min_bytes=1024)
    assert saved > 0
    count = write_offline_manifest(fake_scratch)
    assert count == 3
    manifest_data = json.loads((fake_scratch / "assets" / "site" / "manifest.json").read_text(encoding="utf-8"))
    assert "/site/download.html" in manifest_data["paths"]


def test_local_catalog_fts5_dhash_and_impersonation_flags(tmp_path: Path):
    import io

    from PIL import Image

    from fxfetch.local_catalog import CatalogRecord, LocalSampleCatalog, compute_image_dhash, dhash_distance

    img_a = io.BytesIO()
    base = Image.new("RGB", (64, 64), (255, 255, 255))
    for x in range(32):
        for y in range(64):
            base.putpixel((x, y), (20, 40, 200))
    base.save(img_a, format="PNG")
    hash_a = compute_image_dhash(img_a.getvalue())

    img_b = io.BytesIO()
    similar = base.resize((48, 48))
    similar.save(img_b, format="PNG")
    hash_b = compute_image_dhash(img_b.getvalue())
    assert dhash_distance(hash_a, hash_b) <= 4

    catalog = LocalSampleCatalog(tmp_path)
    try:
        catalog.upsert(
            CatalogRecord(
                apk_sha256="1" * 64,
                app_name="某官方钱包",
                package_name="com.official.wallet",
                cert_sha256="a" * 64,
                icon_dhash=hash_a,
                is_official=True,
                store_source="xiaomi",
            )
        )
        catalog.upsert(
            CatalogRecord(
                apk_sha256="2" * 64,
                app_name="某官方钱包",
                package_name="com.fake.wallet.clone",
                cert_sha256="f" * 64,
                source_domain="dl.fake-entry.invalid",
                icon_dhash=hash_b,
                is_official=False,
            )
        )
        text_hits = catalog.search(query="官方钱包")
        assert len(text_hits) == 2
        fake_hit = next(item for item in text_hits if item["apk_sha256"] == "2" * 64)
        assert "cert_mismatch_vs_official" in fake_hit["impersonation_flags"]
        assert "package_mismatch_vs_official:com.official.wallet" in fake_hit["impersonation_flags"]

        icon_hits = catalog.search(icon_dhash=hash_a, max_dhash_distance=6)
        assert {item["apk_sha256"] for item in icon_hits} == {"1" * 64, "2" * 64}
    finally:
        catalog.close()


def test_free_osint_providers_with_synthetic_fetcher():
    from fxfetch.icon_search.free_providers import search_crtsh, search_threatfox_free, search_urlscan_free

    def fake_crtsh(url: str, **_kwargs) -> tuple[int, bytes]:
        assert "crt.sh" in url
        data = [
            {"name_value": "*.dl.synthetic.invalid\napp.synthetic.invalid", "issuer_name": "CA", "not_before": "2026-01-01"},
            {"name_value": "app.synthetic.invalid", "issuer_name": "CA", "not_before": "2026-01-02"},
        ]
        return 200, json.dumps(data).encode("utf-8")

    crt_items = search_crtsh("synthetic.invalid", fetcher=fake_crtsh)
    assert [item["host"] for item in crt_items] == ["dl.synthetic.invalid", "app.synthetic.invalid"]

    def fake_urlscan(url: str, **_kwargs) -> tuple[int, bytes]:
        assert "urlscan.io/api/v1/search/" in url
        data = {
            "results": [
                {
                    "page": {"url": "https://dl.synthetic.invalid/down", "title": "测试应用下载", "domain": "dl.synthetic.invalid", "ip": "198.51.100.10", "asnname": "EXAMPLE-AS"},
                    "task": {"time": "2026-11-28T00:00:00Z"},
                }
            ]
        }
        return 200, json.dumps(data).encode("utf-8")

    scan_items = search_urlscan_free("测试应用下载", fetcher=fake_urlscan)
    assert len(scan_items) == 1 and scan_items[0]["domain"] == "dl.synthetic.invalid"

    def fake_threatfox(url: str, **kwargs) -> tuple[int, bytes]:
        assert "threatfox-api.abuse.ch" in url
        assert kwargs["headers"]["Auth-Key"] == "fixture-key"
        data = {
            "query_status": "ok",
            "data": [{"ioc": "https://dl.synthetic.invalid/app.apk", "ioc_type": "url", "malware_printable": "FakeBank", "confidence_level": 90, "first_seen": "2026-11-20"}],
        }
        return 200, json.dumps(data).encode("utf-8")

    tf_items = search_threatfox_free("synthetic.invalid", auth_key="fixture-key", fetcher=fake_threatfox)
    assert len(tf_items) == 1 and tf_items[0]["malware"] == "FakeBank"


def test_local_catalog_and_free_intel_api_endpoints(tmp_path: Path):
    settings = _make_settings(tmp_path)
    app = create_app(settings)
    with TestClient(app, base_url="http://testserver", client=("127.0.0.1", 50000)) as client:
        assert client.post("/api/local-catalog/search", json={"query": "test"}, headers={"Origin": "http://testserver"}).status_code == 401
        login = client.post("/api/login", json={"password": "test-pass-123"}, headers={"Origin": "http://testserver"})
        headers = {"Origin": "http://testserver", "X-CSRF-Token": login.json()["csrf_token"]}

        up = client.post(
            "/api/local-catalog/records",
            json={
                "apk_sha256": "3" * 64,
                "app_name": "示例涉诈客户端",
                "package_name": "com.synthetic.fraud",
                "source_domain": "fraud.synthetic.invalid",
            },
            headers=headers,
        )
        assert up.status_code == 200

        search = client.post("/api/local-catalog/search", json={"query": "示例涉诈"}, headers=headers)
        assert search.status_code == 200
        assert len(search.json()["items"]) == 1

        free_res = client.post(
            "/api/free-intel/search",
            json={"query": "示例涉诈", "sources": ["local"]},
            headers=headers,
        )
        assert free_res.status_code == 200
        assert len(free_res.json()["results"]["local"]) == 1
