import hashlib
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path

import pytest
from PIL import Image

from fxfetch import task_worker
from fxfetch.build_setup import load_builder
from fxfetch.core.offline import OfflineBundle, resource_references
from fxfetch.core.web_apk import BuildResult, WebApkBuilder
from fxfetch.core.web_apk_assets import (
    apply_offline_icon,
    dex_cache_path,
    restore_dex_cache,
    store_dex_cache,
    write_offline_manifest,
)


@pytest.mark.parametrize(
    ("href", "saved", "applied"),
    [("/logo.png", True, True), ("/missing.png", True, False), ("/logo.png", False, False),
     ("https://other.invalid/logo.png", True, False)],
)
def test_launcher_uses_only_a_declared_and_already_saved_same_origin_image(tmp_path, href, saved, applied):
    url = "https://site.invalid/page"
    html = tmp_path / "page.html"
    html.write_text(f'<head><link rel="icon" href="{href}"></head><p>Sample</p>', encoding="utf-8")
    image = tmp_path / "captured.png"
    Image.new("RGBA", (24, 24), (20, 80, 100, 128)).save(image)
    # HTTP acquisition uses this exact call and must not gain another target request.
    assert resource_references(html.read_bytes(), url) == []
    resources = {"https://site.invalid/logo.png": image, "https://other.invalid/logo.png": image} if saved else {}
    site = tmp_path / "snapshot"
    assert OfflineBundle().build(html, url, resources, site).available
    scratch = tmp_path / "scratch"
    WebApkBuilder._render(scratch, url, "sample", "org.sample", 1)
    WebApkBuilder()._prepare_offline(scratch, url, site)
    assert apply_offline_icon(scratch) is applied
    launcher = scratch / "res/mipmap-mdpi/ic_launcher.png"
    assert launcher.exists() is applied
    if applied:
        expected = hashlib.sha256(image.read_bytes()).hexdigest() + ".png"
        assert f'assets/{expected}' in (site / "index.html").read_text(encoding="utf-8")
        with Image.open(launcher) as generated:
            assert generated.getpixel((24, 24))[3] == 128


def test_archive_index_respects_remaining_resource_budget_and_layout(tmp_path):
    site = tmp_path / "assets/site"
    site.mkdir(parents=True)
    (site / "index.html").write_bytes(b"page")
    (site / "accidental private file.html").write_bytes(b"unrelated")
    manifest = site / "manifest.json"
    assert write_offline_manifest(tmp_path, max_bytes=1) == 0
    assert not manifest.exists()
    expected = b'{"paths":["/site/index.html"]}'
    assert write_offline_manifest(tmp_path, max_bytes=len(expected)) == 1
    assert manifest.read_bytes() == expected


def test_ambiguous_base_relative_icon_preserves_absolute_image_reference(tmp_path):
    document = (
        b'<base href="https://other.invalid/"><link rel="icon" href="/a.png">'
        b'<p>Photo</p><img src="https://site.invalid/a.png">'
    )
    url = "https://site.invalid/"
    saved = {"https://site.invalid/a.png": tmp_path / "captured"}
    original = resource_references(document, url)
    assert len(original) == 1 and original[0].kind == "image"
    assert resource_references(document, url, saved=saved) == original


def test_dex_cache_is_atomic_and_corrupt_or_cross_key_entries_are_misses(tmp_path):
    cache = tmp_path / "private/template.cache"
    inputs = [tmp_path / f"built-{i}.dex" for i in range(4)]
    payloads = [b"dex\n035\x00" + bytes([i]) * (65536 + i) for i in range(4)]
    for built, payload in zip(inputs, payloads, strict=True):
        built.write_bytes(payload)
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda built: store_dex_cache(cache, built), inputs * 3))
    assert list(cache.parent.iterdir()) == [cache]
    output = tmp_path / "classes.dex"
    assert restore_dex_cache(cache, output)
    assert output.read_bytes() in payloads
    other = cache.with_name("other.cache")
    other.write_bytes(cache.read_bytes())
    assert not restore_dex_cache(other, output)
    cache.write_bytes(cache.read_bytes()[:-1])
    assert not restore_dex_cache(cache, output)
    cache.write_bytes(b"x" * 3_000_000)
    assert not restore_dex_cache(cache, output)
    store_dex_cache(cache, inputs[0])
    assert restore_dex_cache(cache, output)
    assert output.read_bytes() == payloads[0]


def test_dex_cache_rebuilds_after_same_size_tool_change_and_compiler_flag_change(tmp_path):
    source = tmp_path / "MainActivity.java"
    source.write_text("synthetic")
    tools = {}
    for name in ("java", "javac", "d8", "android_jar"):
        path = tmp_path / "bin" / name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(b"v1")
        tools[name] = str(path)
    first = dex_cache_path(tmp_path, source, tools, ["-target", "8"], ["--release"])
    replacement = Path(tools["javac"])
    stamp = replacement.stat()
    replacement.write_bytes(b"v2")
    os.utime(replacement, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    changed = dex_cache_path(tmp_path, source, tools, ["-target", "8"], ["--release"])
    assert first is not None and changed is not None and first != changed
    assert changed != dex_cache_path(tmp_path, source, tools, ["-target", "8"], ["--debug"])


def test_configured_builder_and_private_worker_use_the_same_cache(tmp_path, monkeypatch):
    root = tmp_path / "service"
    root.mkdir()
    (root / "build.json").write_text(
        json.dumps({key: str(tmp_path / key) for key in ("sdk_root", "build_tools_root", "java_home")}),
        encoding="utf-8",
    )
    settings = load_builder(root).settings
    expected = root / ".build-private/dex-cache"
    assert settings.dex_cache_dir == expected
    request = {
        "operation": "build", "root": str(root), "identifier": "synthetic",
        "url": "https://site.invalid/", "output_dir": str(tmp_path / "output"),
        "package": "org.synthetic", "version": 1, "builder_settings": asdict(settings),
    }
    request_file = tmp_path / "request.json"
    result_file = tmp_path / "result.json"
    request_file.write_text(json.dumps(request, default=str), encoding="utf-8")

    def build(self, *_args, **_kwargs):
        assert self.settings.dex_cache_dir == expected
        return BuildResult("built", dex_cache_hit=True)

    monkeypatch.setattr(WebApkBuilder, "build", build)
    monkeypatch.setattr(sys, "argv", ["worker", str(request_file), str(result_file)])
    assert task_worker.main() == 0
    assert json.loads(result_file.read_text(encoding="utf-8"))["dex_cache_hit"] is True
