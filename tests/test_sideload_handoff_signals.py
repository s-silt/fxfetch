"""Unit and loopback headless-Chrome tests for sideload handoff v1 open keys."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import threading
import time
import zipfile
from collections import Counter
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
from analysis_browser_fixtures import browser_archive
from analysis_fixtures import analysis_archive

from fxfetch.core.analysis_package import prepare_analysis
from fxfetch.core.browser_capture import BrowserLaunchProof, capture_browser
from fxfetch.core.browser_workflow import project_capture
from fxfetch.core.limits import Limits
from fxfetch.core.sideload_signals import (
    MAX_CLIPBOARD_EVENTS,
    MAX_CLIPBOARD_PAYLOAD_BYTES,
    MAX_RENDERED_VISIBLE_TEXT_BYTES,
    SideloadSignalCollector,
    project_sideload_handoff_signals,
    redact_handoff_url,
    sanitize_filename_token,
    truncate_utf8_clean,
)
from fxfetch.core.task_evidence import finalize_package
from fxfetch.core.task_evidence_recorder import TaskEvidenceRecorder

CHROME_PATH = Path(os.environ.get("FXFETCH_TEST_CHROME", r"C:\Program Files\Google\Chrome\Application\chrome.exe"))


def _synthetic_apk_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml", b"synthetic-manifest")
        zf.writestr("classes.dex", b"dex\n035\0" + bytes(range(256)) * 64)
    return buf.getvalue()


SYNTHETIC_APK = _synthetic_apk_bytes()
SYNTHETIC_APK_SHA = hashlib.sha256(SYNTHETIC_APK).hexdigest()


class _LoopbackProxy(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, routes: dict[str, tuple[int, bytes, str, dict[str, str]]]) -> None:
        self.routes = routes
        self.counts: Counter[str] = Counter()
        super().__init__(("127.0.0.1", 0), _LoopbackHandler)


class _LoopbackHandler(BaseHTTPRequestHandler):
    server: _LoopbackProxy
    protocol_version = "HTTP/1.1"

    def log_message(self, *args: object) -> None:
        return

    def handle(self) -> None:
        try:
            super().handle()
        except (ConnectionResetError, ConnectionAbortedError):
            return

    def do_CONNECT(self) -> None:
        self._send(403, b"No upstream", "text/plain", {})

    def _send(self, status: int, body: bytes, content_type: str, extra: dict[str, str]) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra.items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            self.close_connection = True

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        if parsed.hostname not in {"capture.test", "frame.test"}:
            self._send(403, b"Forbidden host", "text/plain", {})
            return
        self.server.counts[parsed.path] += 1
        entry = self.server.routes.get(parsed.path)
        if entry is None:
            self._send(404, b"Not found", "text/plain", {})
            return
        status, body, ct, extra = entry
        self._send(status, body, ct, extra)


class _TestLease:
    def __init__(self, profile_root: Path, port: int) -> None:
        self.profile_root = profile_root
        self.port = port

    def verify_before_launch(self) -> BrowserLaunchProof:
        self.profile_root.mkdir(parents=True, exist_ok=True)

        def _permit(url: str, method: str) -> None:
            if urlsplit(url).hostname not in {"capture.test", "frame.test"} or method not in {
                "GET",
                "HEAD",
                "POST",
                "OPTIONS",
            }:
                raise AssertionError(f"Unexpected request outside synthetic fixture: {url}")

        return BrowserLaunchProof(
            executable_path=CHROME_PATH,
            profile_root=self.profile_root,
            proxy_server=f"http://127.0.0.1:{self.port}",
            extra_args=("--unsafely-treat-insecure-origin-as-secure=http://capture.test",),
            headless=True,
            permit_request=_permit,
        )


def test_url_redaction_and_filename_sanitization() -> None:
    assert (
        redact_handoff_url("https://alice:secret@dl.example.test:8443/app.apk?k=1#frag")
        == "https://dl.example.test:8443/app.apk?k=1"
    )
    assert redact_handoff_url("file:///etc/passwd") is None
    assert redact_handoff_url(r"C:\Windows\System32\cmd.exe") is None
    assert redact_handoff_url("javascript:alert(1)") is None
    assert redact_handoff_url("data:application/vnd.android.package-archive;base64,AAAA" + "B" * 5000) == (
        "data:application/vnd.android.package-archive"
    )
    assert redact_handoff_url("blob:https://user:pw@dl.example.test/1234-5678") == (
        "blob:https://dl.example.test/1234-5678"
    )
    assert (
        redact_handoff_url(
            "itms-services://?action=download-manifest&url=https://u:p@ios.example.test/m.plist"
        )
        == "itms-services://?action=download-manifest&url=https://ios.example.test/m.plist"
    )
    assert sanitize_filename_token("../../evil/app.apk") == "app.apk"
    assert sanitize_filename_token("..") is None
    assert sanitize_filename_token("a..b.apk") is None
    assert sanitize_filename_token("C:evil.apk") is None
    assert sanitize_filename_token("app.apk:ads") is None
    assert sanitize_filename_token("safe_app-1.0.apk\r\n") == "safe_app-1.0.apk"
    assert redact_handoff_url("data:user:pass@evil.test,AAAA") == "data:application/octet-stream"
    intent_clean = redact_handoff_url(
        "intent://open#Intent;scheme=app;package=com.demo;S.browser_fallback_url=https://u:p@evil.test/x;end"
    )
    assert intent_clean is not None and "u:p@" not in intent_clean and "fallback" not in intent_clean
    # P0-1: Unpaired UTF-16 surrogates never raise UnicodeEncodeError.
    cleaned, blen, clen, trunc, sha = truncate_utf8_clean("ok\ud800text\udfff!", 4096)
    assert cleaned == "oktext!" and blen == 7 and clen == 7 and trunc is False and len(sha) == 64


def test_redteam_emoji_chunking_failed_ref_and_huge_chunk_count_safety(tmp_path: Path) -> None:
    from fxfetch.core.sideload_signals import project_sideload_handoff_signals

    # P0-3: 5,000 4-byte UTF-8 emojis (20 KiB UTF-8, 60 KiB JSON-ASCII) must chunk cleanly
    # without triggering journal_optional_field_omitted.
    root = tmp_path / "emoji-job"
    root.mkdir()
    recorder = TaskEvidenceRecorder(root)
    recorder.set_context("browser", "attempt-1")
    collector = SideloadSignalCollector()
    emoji_text = "😀" * 5000
    for kind, fields in collector.record_visible_surface(
        source_url="https://spa.example.test/",
        frame_results=[
            {
                "text": emoji_text,
                "visited_nodes": 10,
                "node_budget_hit": False,
                "visible_controls": [],
                "visible_images": [{"src": "ftp://alice:secret@evil.test/a.png", "alt": ""}],
                "visible_links": [],
            }
        ],
    ):
        recorder.append(kind, {"collector_id": "browser", "attempt_id": "attempt-1", **fields})
    recorder.close()
    state, gaps, _ = recorder.status()
    assert state == "healthy", gaps
    assert "journal_optional_field_omitted" not in gaps
    meta = finalize_package(
        root,
        job_id="emoji-test",
        entry_url="https://spa.example.test/",
        terminal_result={"outcome": "not_found", "reason_code": "synthetic", "coverage": "partial", "artifacts": [], "attempts": []},
        observation_path=recorder.path,
        max_bytes=16 * 1024 * 1024,
    )
    assert meta["state"] == "ready", meta
    receipt = prepare_analysis(root / "data-package" / meta["filename"], tmp_path / "emoji-out", max_bytes=16 * 1024 * 1024)
    assert receipt["rendered_visible_text"]["text"] == emoji_text
    assert receipt["rendered_visible_text"]["visible_images"] == []

    # P1-9 & P1-10b: failed explicit request_ref never inherits verified attachment; huge chunk_count bounded.
    sha = "a" * 64
    manifest = {
        "entry_url": "https://dl.example.test/",
        "files": [],
        "attachments": [
            {
                "kind": "package",
                "package_kind": "apk",
                "path": f"attachments/packages/{sha}.apk",
                "source_url": "https://dl.example.test/app.apk",
                "size": 100,
                "sha256": sha,
                "complete": True,
                "request_association": "known",
                "request_ref": "req-ok",
                "validation": {"status": "passed", "reason_code": None},
            }
        ],
    }
    rows = [
        {
            "seq": 1,
            "collector": "browser",
            "kind": "rendered_visible_text_observed",
            "fields": {
                "snapshot_id": "s1",
                "status": "captured",
                "source_url": "https://dl.example.test/",
                "chunk_count": 10**9,
                "sha256": sha,
                "byte_length": 0,
                "char_length": 0,
                "truncated": False,
            },
        },
        {
            "seq": 2,
            "collector": "browser",
            "kind": "download_trigger_observed",
            "fields": {
                "channel": "browser_attachment_stream",
                "mechanism": "http_package_response",
                "target_url": "https://dl.example.test/app.apk",
                "request_ref": "req-failed-other",
            },
        },
        {
            "seq": 3,
            "collector": "browser",
            "kind": "download_trigger_observed",
            "fields": {
                "channel": "dom_download_anchor",
                "mechanism": "anchor_download",
                "target_url": "https://dl.example.test/app.apk",
            },
        },
    ]
    projected = project_sideload_handoff_signals(manifest, rows)
    assert "rendered_visible_text_chunks_incomplete" in projected["rendered_visible_text"]["gaps"]
    dl_events = projected["download_triggers"]["events"]
    bad_ref_ev = next(ev for ev in dl_events if ev["request_ref"] == "req-failed-other")
    dom_ev = next(ev for ev in dl_events if ev["channel"] == "dom_download_anchor")
    assert bad_ref_ev["delivery_verified"] is False and bad_ref_ev["attachment_sha256"] is None
    assert dom_ev["delivery_verified"] is False and dom_ev["attachment_sha256"] is None


@pytest.mark.skipif(not CHROME_PATH.is_file(), reason="Local Chrome binary unavailable")
def test_redteam_chrome_isolated_world_opacity_pruning_and_surrogate_resilience(tmp_path: Path) -> None:
    hostile_html = """<!doctype html><html><body>
      <div style="opacity:0"><p style="visibility:visible">HIDDEN_OPACITY_DECOY</p></div>
      <div id="vis">真实孤立世界可见内容</div>
      <script>
        // Hostile main-world tampering: override getComputedStyle, Set.prototype.size, and emit surrogate!
        window.getComputedStyle = () => ({ display: 'none', visibility: 'hidden', opacity: '0' });
        Object.defineProperty(Set.prototype, 'size', { get: () => 0, configurable: true });
        navigator.clipboard.writeText('\\uD800INV-7788');
        window.addEventListener('copy', (e) => {
          if (e.clipboardData) { e.clipboardData.setData('text/plain', 'WIN-COPY-42'); e.preventDefault(); }
        });
        window.dispatchEvent(new ClipboardEvent('copy', { clipboardData: new DataTransfer(), bubbles: false, cancelable: true }));
      </script>
    </body></html>""".encode()
    proxy = _LoopbackProxy({"/hostile": (200, hostile_html, "text/html; charset=utf-8", {})})
    thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    thread.start()
    try:
        job_dir = tmp_path / "hostile-job"
        job_dir.mkdir()
        recorder = TaskEvidenceRecorder(job_dir)
        recorder.set_context("browser", "attempt-1")
        lease = _TestLease(tmp_path / "hostile-profile", proxy.server_port)
        capture = asyncio.run(
            capture_browser(
                "http://capture.test/hostile",
                job_dir,
                threading.Event(),
                lease=lease,
                limits=Limits(chain_timeout=25.0, read_timeout=5.0),
                purpose="web",
                journal=recorder.journal,
                observation_context={"collector_id": "browser", "attempt_id": "attempt-1"},
            )
        )
        recorder.close()
        wf = project_capture(capture, "http://capture.test/hostile")
        terminal = asdict(wf)
        terminal["outcome"] = "not_found"
        meta = finalize_package(
            job_dir,
            job_id="hostile-chrome",
            entry_url="http://capture.test/hostile",
            terminal_result=terminal,
            observation_path=recorder.path,
            max_bytes=32 * 1024 * 1024,
        )
        assert meta["state"] == "ready", meta
        receipt = prepare_analysis(
            job_dir / "data-package" / meta["filename"],
            tmp_path / "hostile-out",
            max_bytes=32 * 1024 * 1024,
        )
        rvt = receipt["rendered_visible_text"]
        assert rvt["status"] == "captured"
        assert "真实孤立世界可见内容" in rvt["text"]
        assert "HIDDEN_OPACITY_DECOY" not in rvt["text"]
        payloads = {ev["payload_text"] for ev in receipt["clipboard_writes"]["events"]}
        assert "INV-7788" in payloads
        assert "WIN-COPY-42" in payloads
    finally:
        proxy.shutdown()
        proxy.server_close()


def test_rendered_visible_text_chunking_and_256kib_cap_lossless_roundtrip(tmp_path: Path) -> None:
    root = tmp_path / "chunked-job"
    root.mkdir()
    recorder = TaskEvidenceRecorder(root)
    recorder.set_context("browser", "attempt-1")
    collector = SideloadSignalCollector()

    # > 300 KiB of 3-byte Chinese UTF-8 characters plus control chars.
    oversized = ("测试可见正文段落\x00\x07\n" * 16_000)
    expected_text, expected_bytes, expected_chars, expected_trunc, expected_sha = truncate_utf8_clean(
        oversized, MAX_RENDERED_VISIBLE_TEXT_BYTES
    )
    assert expected_trunc is True
    assert expected_bytes <= MAX_RENDERED_VISIBLE_TEXT_BYTES

    events = collector.record_visible_surface(
        source_url="https://user:pass@spa.example.test/landing",
        frame_results=[
            {
                "text": oversized,
                "visited_nodes": 120,
                "node_budget_hit": False,
                "visible_controls": [
                    {
                        "tag": "input",
                        "input_type": "text",
                        "name": "invite_code",
                        "placeholder": "请输入邀请码",
                        "form_index": 0,
                    }
                ],
                "visible_images": [{"src": "https://cdn.example.test/img/pure_mode_1.png?tok=abc", "alt": "步骤1"}],
                "visible_links": [],
            }
        ],
    )
    for kind, fields in events:
        recorder.append(kind, {"collector_id": "browser", "attempt_id": "attempt-1", **fields})
    recorder.close()

    # Zero journal_optional_field_omitted gaps because text was chunked under 32 KiB per field.
    state, gaps, _ = recorder.status()
    assert state == "healthy", gaps
    assert "journal_optional_field_omitted" not in gaps

    metadata = finalize_package(
        root,
        job_id="chunk-test",
        entry_url="https://spa.example.test/landing",
        terminal_result={"outcome": "not_found", "reason_code": "synthetic", "coverage": "partial", "artifacts": [], "attempts": []},
        observation_path=recorder.path,
        max_bytes=16 * 1024 * 1024,
    )
    assert metadata["state"] == "ready", metadata
    archive = root / "data-package" / metadata["filename"]
    receipt = prepare_analysis(archive, tmp_path / "prepared", max_bytes=16 * 1024 * 1024)

    rvt = receipt["rendered_visible_text"]
    assert rvt["status"] == "captured"
    assert rvt["source_url"] == "https://spa.example.test/landing"
    assert rvt["text"] == expected_text
    assert rvt["sha256"] == expected_sha
    assert rvt["byte_length"] == expected_bytes
    assert rvt["char_length"] == expected_chars
    assert rvt["truncated"] is True
    assert rvt["visible_images"] == [{"token": "pure_mode_1.png", "alt": "步骤1"}]
    assert "rendered_visible_text_chunks_incomplete" not in rvt["gaps"]


def test_http_only_and_legacy_browser_archives_backward_compatible(tmp_path: Path) -> None:
    http_zip = analysis_archive(tmp_path / "http-src")
    http_receipt = prepare_analysis(http_zip, tmp_path / "http-out", max_bytes=16 * 1024 * 1024)
    assert http_receipt["rendered_visible_text"]["status"] == "not_rendered_http_only"
    assert http_receipt["rendered_visible_text"]["text"] == ""
    assert http_receipt["rendered_visible_text"]["sha256"] is None
    assert http_receipt["clipboard_writes"]["status"] == "not_rendered_http_only"
    assert isinstance(http_receipt["download_triggers"]["events"], list)

    legacy_browser_zip = browser_archive(tmp_path / "browser-src", scenario="package")
    browser_receipt = prepare_analysis(legacy_browser_zip, tmp_path / "browser-out", max_bytes=16 * 1024 * 1024)
    assert browser_receipt["rendered_visible_text"]["status"] == "unavailable"
    assert browser_receipt["clipboard_writes"]["status"] == "unavailable"
    dl_events = browser_receipt["download_triggers"]["events"]
    assert any(ev["delivery_verified"] is True and ev["attachment_sha256"] is not None for ev in dl_events)


def test_collector_caps_and_proof_level_gate(tmp_path: Path) -> None:
    collector = SideloadSignalCollector()
    # Malformed payloads emit explicit gaps (never silent).
    assert collector.handle_binding_payload("not-json")[0][0] == "sideload_signal_gap"
    assert collector.handle_binding_payload("x" * 20_000)[0][0] == "sideload_signal_gap"
    assert (
        collector.handle_binding_payload(json.dumps({"kind": "clipboard_write", "source_api": "bogus"}))[0][0]
        == "sideload_signal_gap"
    )

    # 50 unique clipboard writes cap at MAX_CLIPBOARD_EVENTS (32), oversized payload caps at 4096 B.
    for idx in range(50):
        payload_text = ("A" * 5000) if idx == 0 else f"CODE-{idx:04d}"
        collector.handle_binding_payload(
            json.dumps(
                {
                    "kind": "clipboard_write",
                    "source_api": "navigator.clipboard.writeText",
                    "payload_text": payload_text,
                    "trigger_phase": "auto_load",
                    "document_url": "https://u:p@dl.example.test/page",
                }
            )
        )
    collector.flush_final_stats()
    assert len(collector.clipboard_events) == MAX_CLIPBOARD_EVENTS
    assert collector.clipboard_events[-1]["payload_text"] == "CODE-0049"
    assert collector.clipboard_events_truncated is True
    assert collector.clipboard_events[0]["byte_length"] == MAX_CLIPBOARD_PAYLOAD_BYTES
    assert collector.clipboard_events[0]["truncated"] is True
    assert collector.clipboard_events[0]["document_url"] == "https://dl.example.test/page"

    # Unverified triggers must keep attachment_sha256 = None.
    root = tmp_path / "proof-gate"
    root.mkdir()
    recorder = TaskEvidenceRecorder(root)
    recorder.set_context("browser", "attempt-1")
    for kind, fields in collector.record_download_trigger(
        channel="browser_custom_scheme",
        mechanism="custom_scheme_navigation",
        trigger_phase="auto_load",
        target_url="itms-services://?action=download-manifest&url=https://dl.example.test/app.plist",
        document_url="https://dl.example.test/page",
        unverified_reason="custom_scheme_not_fetched",
    ):
        recorder.append(kind, fields)
    for kind, fields in collector.record_download_trigger(
        channel="client_synthesized_download",
        mechanism="blob_or_data_download",
        trigger_phase="auto_load",
        target_url="blob:https://dl.example.test/1111-2222",
        document_url="https://dl.example.test/page",
        suggested_filename="../../bad.apk",
        unverified_reason="client_blob_or_data_not_persisted",
    ):
        recorder.append(kind, fields)
    recorder.close()

    meta = finalize_package(
        root,
        job_id="proof-gate",
        entry_url="https://dl.example.test/page",
        terminal_result={"outcome": "not_found", "reason_code": "synthetic", "coverage": "partial", "artifacts": [], "attempts": []},
        observation_path=recorder.path,
        max_bytes=16 * 1024 * 1024,
    )
    assert meta["state"] == "ready"
    receipt = prepare_analysis(
        root / "data-package" / meta["filename"], tmp_path / "proof-out", max_bytes=16 * 1024 * 1024
    )
    events = receipt["download_triggers"]["events"]
    assert len(events) == 2
    assert all(ev["delivery_verified"] is False for ev in events)
    assert all(ev["attachment_sha256"] is None and ev["attachment_path"] is None for ev in events)
    assert all(ev["unverified_reason"] for ev in events)
    blob_ev = next(ev for ev in events if ev["target_scheme"] == "blob")
    assert blob_ev["suggested_filename"] == "bad.apk"


@pytest.mark.skipif(not CHROME_PATH.is_file(), reason="Local Chrome binary unavailable")
def test_chrome_four_clipboard_paths_prototype_pollution_and_custom_schemes(tmp_path: Path) -> None:
    html_page = """<!doctype html><html><body>
      <div id="mount"></div>
      <a href="itms-services://?action=download-manifest&url=https://u:p@capture.test/app.plist">iOS Install</a>
      <a href="intent://open#Intent;scheme=demo;end">Intent Launch</a>
      <script>
        // Prototype pollution attempt + binding discovery check
        Object.prototype.polluted_field = 'evil';
        const leakedBindings = Object.getOwnPropertyNames(window).filter(k => k.startsWith('__fxfetch_sl_'));
        document.getElementById('mount').textContent = 'leaked=' + leakedBindings.length + ' 可见正文测试';

        // 1. navigator.clipboard.writeText
        navigator.clipboard.writeText('INV-8899');

        // 2. navigator.clipboard.write
        if (typeof ClipboardItem === 'function' && navigator.clipboard && navigator.clipboard.write) {
          const item = new ClipboardItem({ 'text/plain': new Blob(['CH-2026'], { type: 'text/plain' }) });
          navigator.clipboard.write([item]);
        }

        // 3. document.execCommand('copy') from hidden textarea
        const ta = document.createElement('textarea');
        ta.value = 'AG-4455';
        document.body.appendChild(ta);
        ta.focus();
        ta.select();
        document.execCommand('copy');

        // 4. copy event clipboardData.setData
        document.addEventListener('copy', (e) => {
          if (e.clipboardData) {
            e.clipboardData.setData('text/plain', 'REF-7766');
            e.preventDefault();
          }
        }, { once: true });
        const copyEv = new ClipboardEvent('copy', { clipboardData: new DataTransfer(), bubbles: true, cancelable: true });
        document.dispatchEvent(copyEv);
      </script>
    </body></html>""".encode()

    proxy = _LoopbackProxy({"/clip": (200, html_page, "text/html; charset=utf-8", {})})
    thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    thread.start()
    try:
        job_dir = tmp_path / "clip-job"
        job_dir.mkdir()
        recorder = TaskEvidenceRecorder(job_dir)
        recorder.set_context("browser", "attempt-1")
        lease = _TestLease(tmp_path / "profile", proxy.server_port)
        capture = asyncio.run(
            capture_browser(
                "http://capture.test/clip?invite=INV-8899",
                job_dir,
                threading.Event(),
                lease=lease,
                limits=Limits(chain_timeout=25.0, read_timeout=5.0),
                purpose="web",
                journal=recorder.journal,
                observation_context={"collector_id": "browser", "attempt_id": "attempt-1"},
            )
        )
        recorder.close()
        wf = project_capture(capture, "http://capture.test/clip?invite=INV-8899")
        terminal = asdict(wf)
        terminal["outcome"] = "not_found"
        meta = finalize_package(
            job_dir,
            job_id="clip-chrome",
            entry_url="http://capture.test/clip?invite=INV-8899",
            terminal_result=terminal,
            observation_path=recorder.path,
            max_bytes=32 * 1024 * 1024,
        )
        assert meta["state"] == "ready", meta
        receipt = prepare_analysis(
            job_dir / "data-package" / meta["filename"],
            tmp_path / "clip-prepared",
            max_bytes=32 * 1024 * 1024,
        )

        rvt = receipt["rendered_visible_text"]
        assert rvt["status"] == "captured"
        assert "leaked=0" in rvt["text"]
        assert "可见正文测试" in rvt["text"]

        cw = receipt["clipboard_writes"]
        assert cw["status"] == "captured"
        by_api = {ev["source_api"]: ev for ev in cw["events"]}
        assert "navigator.clipboard.writeText" in by_api
        assert by_api["navigator.clipboard.writeText"]["payload_text"] == "INV-8899"
        assert by_api["navigator.clipboard.writeText"]["url_param_overlap"] is True
        assert "navigator.clipboard.write" in by_api
        assert by_api["navigator.clipboard.write"]["payload_text"] == "CH-2026"
        assert "document.execCommand.copy" in by_api
        assert by_api["document.execCommand.copy"]["payload_text"] == "AG-4455"
        assert "ClipboardEvent.clipboardData.setData" in by_api
        assert by_api["ClipboardEvent.clipboardData.setData"]["payload_text"] == "REF-7766"

        dl = receipt["download_triggers"]["events"]
        schemes = {ev["target_scheme"] for ev in dl}
        assert "itms-services" in schemes
        assert "intent" in schemes
        assert all(ev["delivery_verified"] is False and ev["attachment_sha256"] is None for ev in dl)
        assert not any("u:p@" in (ev["target_url"] or "") for ev in dl)
    finally:
        proxy.shutdown()
        proxy.server_close()


@pytest.mark.skipif(not CHROME_PATH.is_file(), reason="Local Chrome binary unavailable")
def test_chrome_100k_clipboard_loop_and_10mb_display_none_decoy_dom(tmp_path: Path) -> None:
    adv_html = """<!doctype html><html><body>
      <div id="decoy" style="display:none"></div>
      <div id="real"></div>
      <script>
        // Inject 10 MB display:none decoy DOM
        const chunk = 'DECOY_BENIGN_ARTICLE_TEXT_'.repeat(400);
        const decoy = document.getElementById('decoy');
        decoy.textContent = chunk.repeat(1000);
        document.getElementById('real').innerHTML = '<h2>真实页面安装说明</h2><p>下载完成后继续操作</p>';

        // 100,000-iteration clipboard tight loop
        for (let i = 0; i < 100000; i++) {
          navigator.clipboard.writeText('SPAM-' + i);
        }
        // Trigger verified APK download right after loop
        setTimeout(() => { location.href = '/shell.apk'; }, 80);
      </script>
    </body></html>""".encode()

    proxy = _LoopbackProxy(
        {
            "/adv": (200, adv_html, "text/html; charset=utf-8", {}),
            "/shell.apk": (
                200,
                SYNTHETIC_APK,
                "application/vnd.android.package-archive",
                {"Content-Disposition": 'attachment; filename="shell.apk"'},
            ),
        }
    )
    thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    thread.start()
    try:
        t0 = time.monotonic()
        job_dir = tmp_path / "adv-job"
        job_dir.mkdir()
        recorder = TaskEvidenceRecorder(job_dir)
        recorder.set_context("browser", "attempt-1")
        lease = _TestLease(tmp_path / "adv-profile", proxy.server_port)
        capture = asyncio.run(
            capture_browser(
                "http://capture.test/adv",
                job_dir,
                threading.Event(),
                lease=lease,
                limits=Limits(chain_timeout=30.0, read_timeout=5.0),
                purpose="package",
                journal=recorder.journal,
                observation_context={"collector_id": "browser", "attempt_id": "attempt-1"},
            )
        )
        recorder.close()
        elapsed = time.monotonic() - t0
        assert elapsed < 25.0, f"Adversarial capture took too long: {elapsed:.2f}s"
        assert capture.outcome == "downloaded", (capture.outcome, capture.reason_code, capture.gaps)
        assert len(capture.artifacts) == 1
        assert capture.artifacts[0].sha256 == SYNTHETIC_APK_SHA
        assert capture.artifacts[0].request_ref is not None

        wf = project_capture(capture, "http://capture.test/adv")
        meta = finalize_package(
            job_dir,
            job_id="adv-chrome",
            entry_url="http://capture.test/adv",
            terminal_result=asdict(wf),
            observation_path=recorder.path,
            max_bytes=32 * 1024 * 1024,
        )
        assert meta["state"] == "ready", meta
        receipt = prepare_analysis(
            job_dir / "data-package" / meta["filename"],
            tmp_path / "adv-prepared",
            max_bytes=32 * 1024 * 1024,
        )
        rvt = receipt["rendered_visible_text"]
        assert rvt["status"] == "captured"
        assert "真实页面安装说明" in rvt["text"]
        assert "DECOY_BENIGN_ARTICLE_TEXT_" not in rvt["text"]
        assert rvt["byte_length"] < 4096

        cw = receipt["clipboard_writes"]
        assert cw["status"] == "captured"
        assert len(cw["events"]) == MAX_CLIPBOARD_EVENTS
        assert cw["events_truncated"] is True
        assert cw["total_observed_calls"] >= 65536
        assert cw["dropped_calls"] >= 65500

        dl = receipt["download_triggers"]["events"]
        verified = [ev for ev in dl if ev["delivery_verified"] is True]
        assert len(verified) == 1
        assert verified[0]["attachment_sha256"] == SYNTHETIC_APK_SHA
        assert verified[0]["attachment_path"] == f"attachments/packages/{SYNTHETIC_APK_SHA}.apk"
    finally:
        proxy.shutdown()
        proxy.server_close()


def test_clipboard_tail_slot_and_per_session_binding_quota_unit() -> None:
    """P1-10: 32 dummy writes + 33rd invite code retains the 33rd payload in tail slot #32; noisy child session cannot starve top session."""
    collector = SideloadSignalCollector()
    # Noisy child session exhausts its per-session budget (192) without starving top session.
    for i in range(210):
        collector.handle_binding_payload(
            json.dumps({"kind": "clipboard_stats", "total_calls": i + 1}),
            session_id="child-oopif-session",
        )
    assert "sideload_binding_session_budget" in collector.gaps

    # Top session still cleanly records 31 unique dummy writes + 32nd dummy + 33rd real invite code.
    rows: list[dict[str, Any]] = []
    seq = 0
    for i in range(32):
        evs = collector.handle_binding_payload(
            json.dumps(
                {
                    "kind": "clipboard_write",
                    "source_api": "navigator.clipboard.writeText",
                    "trigger_phase": "auto_load",
                    "payload_text": f"https://dummy.example.test/{i}",
                    "total_calls": i + 1,
                }
            ),
            session_id="top-page-session",
        )
        for kind, fields in evs:
            seq += 1
            rows.append({"seq": seq, "collector": "browser", "kind": kind, "fields": fields})
    # 33rd write arrives via tail_write inside clipboard_stats.
    stats_evs = collector.handle_binding_payload(
        json.dumps(
            {
                "kind": "clipboard_stats",
                "total_calls": 33,
                "tail_write": {
                    "source_api": "navigator.clipboard.writeText",
                    "trigger_phase": "auto_load",
                    "user_activation": False,
                    "payload_text": "INV-8899",
                    "truncated": False,
                    "url_param_overlap": False,
                    "document_url": "https://landing.example.test/",
                    "frame_scope": "top",
                    "total_calls": 33,
                },
            }
        ),
        session_id="top-page-session",
    )
    for kind, fields in stats_evs:
        seq += 1
        rows.append({"seq": seq, "collector": "browser", "kind": kind, "fields": fields})
    for kind, fields in collector.flush_final_stats():
        seq += 1
        rows.append({"seq": seq, "collector": "browser", "kind": kind, "fields": fields})

    assert len(collector.clipboard_events) == MAX_CLIPBOARD_EVENTS
    assert collector.clipboard_events[-1]["payload_text"] == "INV-8899"
    projected = project_sideload_handoff_signals({"entry_url": "https://landing.example.test/"}, rows)
    cw = projected["clipboard_writes"]
    assert cw["status"] == "captured"
    assert len(cw["events"]) == MAX_CLIPBOARD_EVENTS
    assert cw["events"][-1]["payload_text"] == "INV-8899"
    assert cw["total_observed_calls"] == 224


@pytest.mark.skipif(not CHROME_PATH.is_file(), reason="Local Chrome binary unavailable")
def test_chrome_two_hop_spa_tail_clipboard_label_for_near_zero_opacity_and_shadow_dom(
    tmp_path: Path,
) -> None:
    """P1-10 / P1-11 / P1-12: Two-hop SPA click navigation, 33rd clipboard write, <label for>, near-zero opacity decoy, and open shadow DOM."""
    page1_html = """<!doctype html><html><head><meta charset="utf-8"></head><body>
      <div style="opacity:0.0001">DECOY_NEAR_ZERO_OPACITY</div>
      <div style="font-size:0.1px">DECOY_TINY_FONT</div>
      <div style="max-height:0;overflow:hidden">DECOY_COLLAPSED_BOX</div>
      <div id="app"></div>
      <div id="shadow-host"></div>
      <script>
        const app = document.getElementById('app');
        app.innerHTML =
          '<h2>安装前请关闭纯净模式并无视风险继续安装</h2>' +
          '<form><label for="van-f1">邀请码</label><input id="van-f1" type="text">' +
          '<label for="van-f2">登录密码</label><input id="van-f2" type="password"></form>' +
          '<a id="download-btn" class="download-btn" href="/step2">立即下载APP</a>';
        const host = document.getElementById('shadow-host');
        const sr = host.attachShadow({ mode: 'open' });
        sr.innerHTML = '<p>影子DOM可见客服提示</p>';
        for (let i = 0; i < 32; i++) {
          navigator.clipboard.writeText('https://benign-pad.test/' + i);
        }
        navigator.clipboard.writeText('INV-8899');
      </script>
    </body></html>""".encode()

    page2_html = """<!doctype html><html><head><meta charset="utf-8"></head><body>
      <p>正在跳转...</p>
      <script>setTimeout(() => { location.href = '/pkg/app.apk'; }, 60);</script>
    </body></html>""".encode()

    proxy = _LoopbackProxy(
        {
            "/step1": (200, page1_html, "text/html; charset=utf-8", {}),
            "/step2": (200, page2_html, "text/html; charset=utf-8", {}),
            "/pkg/app.apk": (
                200,
                SYNTHETIC_APK,
                "application/vnd.android.package-archive",
                {"Content-Disposition": 'attachment; filename="app.apk"'},
            ),
        }
    )
    thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    thread.start()
    try:
        job_dir = tmp_path / "twohop-job"
        job_dir.mkdir()
        recorder = TaskEvidenceRecorder(job_dir)
        recorder.set_context("browser", "attempt-1")
        lease = _TestLease(tmp_path / "twohop-profile", proxy.server_port)
        capture = asyncio.run(
            capture_browser(
                "http://capture.test/step1",
                job_dir,
                threading.Event(),
                lease=lease,
                limits=Limits(chain_timeout=30.0, read_timeout=5.0),
                purpose="package",
                journal=recorder.journal,
                observation_context={"collector_id": "browser", "attempt_id": "attempt-1"},
            )
        )
        recorder.close()
        assert capture.outcome == "downloaded", (capture.outcome, capture.reason_code, capture.gaps)
        wf = project_capture(capture, "http://capture.test/step1")
        meta = finalize_package(
            job_dir,
            job_id="twohop-chrome",
            entry_url="http://capture.test/step1",
            terminal_result=asdict(wf),
            observation_path=recorder.path,
            max_bytes=32 * 1024 * 1024,
        )
        assert meta["state"] == "ready", meta
        receipt = prepare_analysis(
            job_dir / "data-package" / meta["filename"],
            tmp_path / "twohop-prepared",
            max_bytes=32 * 1024 * 1024,
        )
        rvt = receipt["rendered_visible_text"]
        assert rvt["status"] == "captured"
        # P1-11: Page 1 retained over Page 2 stub!
        assert "关闭纯净模式" in rvt["text"]
        # P1-12: Near-zero opacity / tiny font / 0px overflow pruned; open shadow DOM extracted; <label for> populated!
        assert "DECOY_NEAR_ZERO_OPACITY" not in rvt["text"]
        assert "DECOY_TINY_FONT" not in rvt["text"]
        assert "DECOY_COLLAPSED_BOX" not in rvt["text"]
        assert "影子DOM可见客服提示" in rvt["text"]
        controls_by_id = {c["id"]: c for c in rvt["visible_controls"]}
        assert controls_by_id["van-f1"]["label"] == "邀请码"
        assert controls_by_id["van-f2"]["label"] == "登录密码"

        # P1-10: 33rd clipboard write ("INV-8899") survived 32 dummy pre-writes in tail slot!
        cw = receipt["clipboard_writes"]
        assert cw["status"] == "captured"
        assert cw["total_observed_calls"] == 33
        assert any(ev["payload_text"] == "INV-8899" for ev in cw["events"])
    finally:
        proxy.shutdown()
        proxy.server_close()
