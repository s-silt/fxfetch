"""Authenticated local reference catalog and opt-in public index queries."""

from __future__ import annotations

import asyncio
from typing import Annotated, Literal

from fastapi import APIRouter, File, HTTPException, UploadFile
from pydantic import Field, StrictBool, StrictStr, field_validator
from starlette.concurrency import run_in_threadpool

from ...core.errors import FxfetchError
from ...icon_search.free_providers import search_external
from ...local_catalog import CatalogRecord, hash_uploaded_icon
from .deps import AppContext, CurrentSession, StrictModel

OptionalCert = Annotated[StrictStr, Field(pattern=r"^(?:[a-fA-F0-9]{64})?$")]
OptionalIcon = Annotated[StrictStr, Field(pattern=r"^(?:[a-fA-F0-9]{16})?$")]
Source = Literal["local", "crtsh", "urlscan", "threatfox"]


class CatalogRecordInput(StrictModel):
    apk_sha256: StrictStr = Field(pattern=r"^[0-9a-fA-F]{64}$")
    app_name: StrictStr = Field(min_length=1, max_length=120, pattern=r"\S")
    package_name: StrictStr = Field(default="", max_length=160)
    cert_sha256: OptionalCert = ""
    source_domain: StrictStr = Field(default="", max_length=253)
    source_url: StrictStr = Field(default="", max_length=2048)
    icon_dhash: OptionalIcon = ""
    is_official: StrictBool = False
    store_source: StrictStr = Field(default="", max_length=80)
    notes: StrictStr = Field(default="", max_length=500)
    shared: StrictBool = False


class CatalogSearchInput(StrictModel):
    query: StrictStr = Field(default="", max_length=120)
    package_name: StrictStr = Field(default="", max_length=160)
    cert_sha256: OptionalCert = ""
    icon_dhash: OptionalIcon = ""
    max_dhash_distance: int = Field(default=10, ge=0, le=32)
    limit: int = Field(default=30, ge=1, le=100)


class FreeIntelSearchInput(StrictModel):
    query: StrictStr = Field(min_length=1, max_length=120, pattern=r"\S")
    sources: list[Source] = Field(default_factory=lambda: ["local"], min_length=1, max_length=4)
    limit: int = Field(default=20, ge=1, le=50)

    @field_validator("sources")
    @classmethod
    def unique_sources(cls, sources: list[Source]) -> list[Source]:
        return list(dict.fromkeys(sources))


def _run_free_intel_search(ctx: AppContext, owner: str, value: FreeIntelSearchInput) -> dict:
    results: dict[str, list[dict]] = {}
    errors: dict[str, str] = {}
    for source in value.sources:
        try:
            if source == "local":
                results[source] = ctx.catalog.search(owner=owner, query=value.query, limit=value.limit)
            else:
                results[source] = search_external(ctx.jobs.store.root, source, value.query, value.limit)
        except FxfetchError as exc:
            errors[source] = exc.code
            results[source] = []
    return {"query": value.query, "results": results, "errors": errors}


def build_free_intel_router(ctx: AppContext) -> APIRouter:
    router = APIRouter()
    external_search = asyncio.Lock()

    @router.post("/api/local-catalog/records")
    async def upsert_catalog_record(value: CatalogRecordInput, current: CurrentSession):
        record = CatalogRecord(**value.model_dump(exclude={"shared"}))
        return await run_in_threadpool(
            ctx.catalog.upsert,
            record,
            owner="" if value.shared else current["id"],
            expires=None if value.shared else current["expires"],
        )

    @router.post("/api/local-catalog/search")
    async def search_local_catalog(value: CatalogSearchInput, current: CurrentSession):
        items = await run_in_threadpool(ctx.catalog.search, owner=current["id"], **value.model_dump())
        return {"items": items}

    @router.post("/api/local-catalog/icon-search")
    async def search_local_catalog_by_icon(
        current: CurrentSession, file: Annotated[UploadFile, File()], max_distance: int = 10
    ):
        try:
            data = await file.read(ctx.settings.limits.max_image_bytes + 1)
            if len(data) > ctx.settings.limits.max_image_bytes:
                raise HTTPException(413, detail="image_too_large")
            try:
                digest = await run_in_threadpool(hash_uploaded_icon, data, ctx.settings.limits)
            except FxfetchError as exc:
                raise HTTPException(415 if exc.code == "invalid_image" else 422, detail=exc.code) from None
            items = await run_in_threadpool(
                ctx.catalog.search,
                owner=current["id"],
                icon_dhash=digest,
                max_dhash_distance=max(0, min(max_distance, 32)),
            )
            return {"icon_dhash": digest, "items": items}
        finally:
            await file.close()

    @router.post("/api/free-intel/search")
    async def free_intel_search(value: FreeIntelSearchInput, current: CurrentSession):
        if value.sources == ["local"]:
            return await run_in_threadpool(_run_free_intel_search, ctx, current["id"], value)
        if external_search.locked():
            raise HTTPException(429, detail="provider_busy")
        async with external_search:
            return await run_in_threadpool(_run_free_intel_search, ctx, current["id"], value)

    return router
