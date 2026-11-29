"""Session visibility, offline defaults and bounded decoding for the sample catalog."""

import io
import json
import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from fxfetch.config import Settings
from fxfetch.core.errors import FxfetchError
from fxfetch.core.limits import Limits
from fxfetch.icon_search.free_providers import (
    search_crtsh,
    search_threatfox_free,
    search_urlscan_free,
)
from fxfetch.local_catalog import LocalSampleCatalog, compute_image_dhash, hash_uploaded_icon
from fxfetch.security import password_hash
from fxfetch.web.api import create_app
from fxfetch.web.routers import free_intel


def test_catalog_visibility_and_explicit_public_sources(tmp_path, monkeypatch):
    web = create_app(
        Settings(
            root=tmp_path,
            password_hash=password_hash("fixture-password"),
            allowed_hosts={"testserver"},
            allowed_networks=("127.0.0.0/8",),
            secure_cookie=False,
        )
    )
    calls = []

    def index_query(root, source, query, limit):
        calls.append((source, query))
        return []

    monkeypatch.setattr(free_intel, "search_external", index_query)
    with TestClient(web, base_url="http://testserver", client=("127.0.0.1", 10000)) as client:

        def login():
            origin = {"Origin": "http://testserver"}
            response = client.post("/api/login", json={"password": "fixture-password"}, headers=origin)
            assert response.status_code == 200
            return {**origin, "X-CSRF-Token": response.json()["csrf_token"]}

        first = login()
        item = {"apk_sha256": "a" * 64, "app_name": "Reference", "notes": "session one"}
        assert client.post("/api/local-catalog/records", json=item, headers=first).json()["shared"] is False
        shared = {**item, "apk_sha256": "b" * 64, "notes": "shared reference", "shared": True}
        assert client.post("/api/local-catalog/records", json=shared, headers=first).json()["shared"] is True
        results = client.post("/api/free-intel/search", json={"query": "Reference"}, headers=first).json()
        assert set(results["results"]) == {"local"}
        assert {hit["notes"] for hit in results["results"]["local"]} == {"session one", "shared reference"}
        second = login()
        search = client.post("/api/local-catalog/search", json={"query": "Reference"}, headers=second).json()
        assert [record["notes"] for record in search["items"]] == ["shared reference"]
        assert "owner" not in search["items"][0]
        assert client.post(
            "/api/local-catalog/records", json={**item, "notes": "session two"}, headers=second
        ).is_success
        assert (
            client.post(
                "/api/local-catalog/records", json={**item, "icon_dhash": "z" * 16}, headers=second
            ).status_code
            == 422
        )
        assert calls == []
        res = client.post(
            "/api/free-intel/search",
            json={"query": "Reference", "sources": ["urlscan", "urlscan"]},
            headers=second,
        )
        assert res.is_success and calls == [("urlscan", "Reference")]


def test_catalog_migrates_existing_shared_reference_without_duplicate_fts_rows(tmp_path: Path):
    # First version of the supplied catalog used a unique digest and no owner column.
    path = tmp_path / "local-catalog.sqlite3"
    with closing(sqlite3.connect(path)) as db:
        db.execute("""CREATE TABLE samples(id INTEGER PRIMARY KEY,apk_sha256 TEXT UNIQUE,app_name TEXT,package_name TEXT,
                     cert_sha256 TEXT,source_domain TEXT,source_url TEXT,icon_dhash TEXT,is_official INTEGER,
                     store_source TEXT,notes TEXT,created REAL,updated REAL)""")
        db.execute("INSERT INTO samples VALUES(1,?,'Reference','','','','','',0,'','',0,0)", ("a" * 64,))
        db.execute("PRAGMA user_version=1")
        db.commit()
    for _ in range(2):
        catalog = LocalSampleCatalog(tmp_path)
        try:
            hits = catalog.search(query="Reference", owner="another-session")
            assert len(hits) == 1 and hits[0]["shared"] is True
            assert catalog.search(query="%") == []
        finally:
            catalog.close()


def test_icon_hash_worker_uses_same_digest_and_enforces_pixels_before_decoding():
    data = io.BytesIO()
    Image.new("RGB", (32, 16), "white").save(data, format="PNG")
    raw = data.getvalue()
    assert hash_uploaded_icon(raw, Limits()) == compute_image_dhash(raw)
    with pytest.raises(FxfetchError, match="Unsupported or invalid image"):
        hash_uploaded_icon(raw, replace(Limits(), max_image_pixels=128))


@pytest.mark.parametrize(
    "provider,payload",
    [
        (search_crtsh, {}),
        (search_urlscan_free, {"unavailable": True}),
        (search_threatfox_free, {"query_status": "auth_failed"}),
    ],
)
def test_provider_errors_are_distinct_from_empty_results(provider, payload):
    options = {"auth_key": "fixture-key"} if provider is search_threatfox_free else {}
    with pytest.raises(FxfetchError) as error:
        provider(
            "sample.invalid", **options, fetcher=lambda *args, **kwargs: (200, json.dumps(payload).encode())
        )
    assert error.value.code == "provider_invalid_response"
    if provider is search_threatfox_free:
        assert (
            provider(
                "sample.invalid",
                **options,
                fetcher=lambda *args, **kwargs: (200, b'{"query_status":"no_result"}'),
            )
            == []
        )


def test_unconfigured_threatfox_fails_in_worker_before_transport(tmp_path):
    assert free_intel.FreeIntelSearchInput(query="local-only").sources == ["local"]
    with pytest.raises(FxfetchError) as error:
        free_intel.search_external(tmp_path, "threatfox", "sample.invalid", 10)
    assert error.value.code == "threatfox_unconfigured"
