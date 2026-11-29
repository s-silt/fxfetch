"""Offline asset helpers for WebView APK builds: DEX cache, icon sanitization, manifest, image compression."""

from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import re
import tempfile
from pathlib import Path
from xml.etree import ElementTree as ET

from PIL import Image, ImageOps

from .offline import MAX_RESOURCE_BYTES
from .web_evidence_io import check_ancestors
from .web_evidence_schema import EvidenceError

log = logging.getLogger(__name__)
_ANDROID = "http://schemas.android.com/apk/res/android"
_MAX_DEX_BYTES = 2 * 1024 * 1024
_ICON_LINK = re.compile(r'<link rel="icon" href="assets/([a-f0-9]{64}\.(?:png|jpe?g|webp))">')
_ICON_DENSITIES = (
    ("mipmap-mdpi", 48),
    ("mipmap-hdpi", 72),
    ("mipmap-xhdpi", 96),
    ("mipmap-xxhdpi", 144),
)
_OFFLINE_MANIFEST_PATH = re.compile(
    r"(?:[A-Za-z0-9_-]{1,80}\.html?|assets/(?:style\.css|offline-sc\.otf|[a-f0-9]{64}\.(?:png|jpe?g|webp|gif|woff2)))"
)
_ADAPTIVE_ICON_XML = """<?xml version="1.0" encoding="utf-8"?>
<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">
  <background android:drawable="@color/ic_launcher_background" />
  <foreground android:drawable="@mipmap/ic_launcher_foreground" />
</adaptive-icon>
"""
_ICON_BG_COLORS_XML = """<?xml version="1.0" encoding="utf-8"?>
<resources>
  <color name="ic_launcher_background">#FFFFFF</color>
</resources>
"""


def dex_cache_path(
    cache_root: Path,
    java_source: Path,
    tools: dict[str, str],
    compile_options: list[str],
    dex_options: list[str],
) -> Path | None:
    """Key the compiled template to its actual source, SDK, compilers and bytecode options."""
    hasher = hashlib.sha256(json.dumps([compile_options, dex_options]).encode())
    inputs = [java_source, *(Path(tools[key]) for key in ("java", "javac", "d8", "android_jar"))]
    jdk = Path(tools["javac"]).parent.parent
    try:
        for name in ("release", "lib/modules"):
            if (jdk / name).is_file():
                inputs.append(jdk / name)
        for item in inputs:
            with item.open("rb") as stream:
                hasher.update(hashlib.file_digest(stream, "sha256").digest())
    except OSError as error:
        log.debug("dex_cache_inputs_unavailable exception_type=%s", type(error).__name__)
        return None
    return cache_root / (hasher.hexdigest() + ".cache")


def restore_dex_cache(cache_file: Path, output: Path) -> bool:
    """Consume only complete, bounded D8 output previously saved for this key."""
    try:
        check_ancestors(cache_file)
        if not cache_file.is_file():
            return False
        with cache_file.open("rb") as stream:
            checksum = stream.read(32)
            data = stream.read(_MAX_DEX_BYTES + 1)
        if not data.startswith(b"dex\n") or len(data) > _MAX_DEX_BYTES:
            return False
        if checksum != hashlib.sha256(cache_file.name.encode("ascii") + data).digest():
            return False
    except (OSError, EvidenceError) as error:
        log.debug("dex_cache_read_failed exception_type=%s", type(error).__name__)
        return False
    output.write_bytes(data)
    return True


def store_dex_cache(cache_file: Path, built_dex: Path) -> None:
    """Publish one complete cache object. Concurrent builders never share a pending file."""
    pending: Path | None = None
    try:
        check_ancestors(cache_file)
        with built_dex.open("rb") as stream:
            data = stream.read(_MAX_DEX_BYTES + 1)
        if not data.startswith(b"dex\n") or len(data) > _MAX_DEX_BYTES:
            return
        cache_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=cache_file.parent, suffix=".tmp", delete=False) as stream:
            pending = Path(stream.name)
            stream.write(hashlib.sha256(cache_file.name.encode("ascii") + data).digest())
            stream.write(data)
        os.replace(pending, cache_file)
        pending = None
    except (OSError, EvidenceError) as error:
        log.debug("dex_cache_write_failed exception_type=%s", type(error).__name__)
    finally:
        if pending is not None:
            try:
                pending.unlink(missing_ok=True)
            except OSError as error:
                log.debug("dex_cache_cleanup_failed exception_type=%s", type(error).__name__)


def apply_offline_icon(scratch: Path) -> bool:
    """Render a declared icon from the sanitizer's already-copied, hashed snapshot."""
    site = scratch / "assets" / "site"
    match = _ICON_LINK.search((site / "index.html").read_text(encoding="utf-8"))
    if not match:
        return False
    source = site / "assets" / match[1]
    try:
        check_ancestors(source)
        with source.open("rb") as stream:
            data = stream.read(MAX_RESOURCE_BYTES + 1)
        if len(data) > MAX_RESOURCE_BYTES or hashlib.sha256(data).hexdigest() != source.stem:
            return False
        with Image.open(io.BytesIO(data), formats=["PNG", "JPEG", "WEBP"]) as raw:
            if raw.width * raw.height > 4_000_000 or getattr(raw, "n_frames", 1) != 1:
                return False
            rgba = ImageOps.exif_transpose(raw).convert("RGBA")
    except (OSError, ValueError, Image.DecompressionBombError) as error:
        log.debug("offline_icon_unavailable exception_type=%s", type(error).__name__)
        return False

    res_dir = scratch / "res"
    for folder, size in _ICON_DENSITIES:
        out_dir = res_dir / folder
        out_dir.mkdir(parents=True, exist_ok=True)
        fitted = ImageOps.contain(rgba, (size, size), Image.Resampling.LANCZOS)
        canvas = Image.new("RGBA", (size, size), (255, 255, 255, 0))
        canvas.paste(fitted, ((size - fitted.width) // 2, (size - fitted.height) // 2))
        canvas.save(out_dir / "ic_launcher.png", format="PNG", optimize=True)
        # Foreground with safe-zone padding (~66%) for Android 8+ adaptive icons.
        fg_inner = max(16, int(size * 0.66))
        fg_fitted = ImageOps.contain(rgba, (fg_inner, fg_inner), Image.Resampling.LANCZOS)
        fg_canvas = Image.new("RGBA", (size, size), (255, 255, 255, 0))
        fg_canvas.paste(fg_fitted, ((size - fg_fitted.width) // 2, (size - fg_fitted.height) // 2))
        fg_canvas.save(out_dir / "ic_launcher_foreground.png", format="PNG", optimize=True)

    anydpi = res_dir / "mipmap-anydpi-v26"
    anydpi.mkdir(parents=True, exist_ok=True)
    (anydpi / "ic_launcher.xml").write_text(_ADAPTIVE_ICON_XML, encoding="utf-8")
    values_dir = res_dir / "values"
    values_dir.mkdir(parents=True, exist_ok=True)
    (values_dir / "icon_colors.xml").write_text(_ICON_BG_COLORS_XML, encoding="utf-8")

    manifest_path = scratch / "AndroidManifest.xml"
    ET.register_namespace("android", _ANDROID)
    tree = ET.parse(manifest_path)
    app = tree.getroot().find("application")
    if app is not None:
        app.set(f"{{{_ANDROID}}}icon", "@mipmap/ic_launcher")
        tree.write(manifest_path, encoding="utf-8", xml_declaration=True)
    return True


def write_offline_manifest(scratch: Path, *, max_bytes: int = 32 * 1024) -> int:
    """Write assets/site/manifest.json listing all safe static files packaged under assets/site/."""
    site_dir = scratch / "assets" / "site"
    if not site_dir.is_dir():
        return 0
    paths: list[str] = []
    for item in sorted(site_dir.rglob("*")):
        if not item.is_file() or item.name == "manifest.json":
            continue
        if not _OFFLINE_MANIFEST_PATH.fullmatch(item.relative_to(site_dir).as_posix()):
            continue
        rel = item.relative_to(scratch / "assets").as_posix()
        paths.append("/" + rel)
        if len(paths) >= 256:
            break
    if not paths:
        return 0
    data = json.dumps({"paths": paths}, separators=(",", ":")).encode("utf-8")
    if len(data) > max_bytes:
        return 0
    (site_dir / "manifest.json").write_bytes(data)
    return len(paths)


def optimize_offline_images(scratch: Path, *, min_bytes: int = 16 * 1024) -> int:
    """Re-encode large PNG/JPEG offline assets in-place without changing filenames; returns bytes saved."""
    assets_dir = scratch / "assets" / "site" / "assets"
    if not assets_dir.is_dir():
        return 0
    saved_total = 0
    for item in sorted(assets_dir.iterdir()):
        if not item.is_file():
            continue
        ext = item.suffix.lower()
        if ext not in {".png", ".jpg", ".jpeg"}:
            continue
        orig_size = item.stat().st_size
        if orig_size < min_bytes:
            continue
        try:
            with Image.open(item, formats=["PNG", "JPEG"]) as img:
                if img.width * img.height > 4_000_000 or getattr(img, "n_frames", 1) != 1:
                    continue
                clean = ImageOps.exif_transpose(img)
                buf = io.BytesIO()
                if ext == ".png":
                    clean.save(buf, format="PNG", optimize=True, compress_level=9)
                else:
                    clean.convert("RGB").save(buf, format="JPEG", quality=82, optimize=True)
                optimized = buf.getvalue()
        except (OSError, ValueError, Image.DecompressionBombError) as error:
            log.debug("offline_image_optimization_skipped exception_type=%s", type(error).__name__)
            continue
        if 0 < len(optimized) < orig_size:
            item.write_bytes(optimized)
            saved_total += orig_size - len(optimized)
    return saved_total
