"""Build signed synthetic APKs with the runner's preinstalled Android SDK and JDK."""

import hashlib
import json
import os
import zipfile
from pathlib import Path

import pytest
from PIL import Image

from fxfetch.build_setup import load_builder, setup_build
from fxfetch.core.offline import OfflineBundle


@pytest.mark.acceptance
def test_signed_apks_reuse_dex_and_preserve_offline_resources(tmp_path: Path):
    sdk = Path(os.environ["ANDROID_HOME"])
    jdk = Path(os.environ["JAVA_HOME_17_X64"])
    state = tmp_path / "service"
    setup = setup_build(state, sdk, sdk / "build-tools" / "37.0.0", jdk)
    assert setup.state == "ready", setup.reason_codes
    builder = load_builder(state)
    entry = "https://example.invalid/page?q=fixture#section"
    source = tmp_path / "source.html"
    source.write_text(
        '<html><head><link rel="icon" href="/icon.png"></head><body>Sample page</body></html>',
        encoding="utf-8",
    )
    icon = tmp_path / "icon.png"
    Image.new("RGB", (96, 96), "teal").save(icon)
    offline = tmp_path / "snapshot"
    assert OfflineBundle().build(source, entry, {"https://example.invalid/icon.png": icon}, offline).available

    cold = builder.build(entry, tmp_path / "artifacts", "app.fixture", 1, offline_dir=offline)
    warm = builder.build(entry, tmp_path / "artifacts", "app.fixture", 2, offline_dir=offline)
    assert cold.state == "built", cold.reason_code
    assert warm.state == "built", warm.reason_code
    assert not cold.dex_cache_hit and warm.dex_cache_hit
    assert (
        cold.signing_certificate_sha256 and cold.signing_certificate_sha256 == warm.signing_certificate_sha256
    )
    dex = []
    for result in (cold, warm):
        assert result.custom_icon_applied and result.artifact_path
        with result.artifact_path.open("rb") as artifact:
            assert hashlib.file_digest(artifact, "sha256").hexdigest() == result.sha256
        with zipfile.ZipFile(result.artifact_path) as apk:
            assert apk.testzip() is None
            assert json.loads(apk.read("assets/config.json")) == {"url": entry, "offline": True}
            assert "/site/index.html" in json.loads(apk.read("assets/site/manifest.json"))["paths"]
            assert not any(info.filename.endswith((".p12", ".keystore", ".jks")) for info in apk.infolist())
            dex.append(apk.read("classes.dex"))
    assert dex[0].startswith(b"dex\n") and dex[0] == dex[1]
