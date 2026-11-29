"""Icon recognition, name search, and sample repository routes."""

from __future__ import annotations

import time
from typing import Annotated, Literal

from fastapi import APIRouter, File, Header, HTTPException, Request, UploadFile
from fastapi.responses import Response
from starlette.concurrency import run_in_threadpool

from ...core.errors import FxfetchError
from ...icon_search.service import saved_candidates
from ...security import contained_path
from ..malshare_service import SampleResponse
from ..malshare_worker import SampleProvider
from .deps import (
    AppContext,
    ContinuationInput,
    CurrentSession,
    EmptyInput,
    NameSearchInput,
    require_idempotency_key,
)


def build_search_router(ctx: AppContext) -> APIRouter:
    router = APIRouter()

    @router.post("/api/icon-searches", status_code=202)
    @router.post("/api/icon-recognitions", status_code=202)
    async def icon_search(
        request: Request,
        current: CurrentSession,
        file: Annotated[UploadFile, File()],
        idempotency_key: Annotated[str | None, Header()] = None,
    ):
        try:
            key = require_idempotency_key(idempotency_key)
            data = await file.read(ctx.settings.limits.max_image_bytes + 1)
            if len(data) > ctx.settings.limits.max_image_bytes:
                raise HTTPException(413, detail="image_too_large")
            submit = ctx.icons.submit_recognition if request.url.path == "/api/icon-recognitions" else ctx.icons.submit
            return await run_in_threadpool(submit, current["id"], key, data)
        finally:
            await file.close()

    @router.post("/api/name-searches", status_code=202)
    async def name_search(
        value: NameSearchInput,
        current: CurrentSession,
        idempotency_key: Annotated[str | None, Header()] = None,
    ):
        return await run_in_threadpool(
            ctx.icons.submit_name,
            current["id"],
            require_idempotency_key(idempotency_key),
            value.name,
            value.recognition_id,
        )

    @router.get("/api/icon-searches/{identifier}")
    async def icon_result(identifier: str, current: CurrentSession):
        return await run_in_threadpool(ctx.samples.result, current["id"], identifier)

    @router.get("/api/icon-searches/{identifier}/candidates/{candidate}/{provider}/file")
    async def sample_file(
        identifier: str,
        candidate: str,
        provider: SampleProvider,
        current: CurrentSession,
    ):
        return SampleResponse(ctx.samples, current["id"], identifier, candidate, provider)

    @router.post("/api/icon-searches/{identifier}/candidates/{candidate}/{provider}/{action}")
    async def sample_action(
        identifier: str,
        candidate: str,
        provider: SampleProvider,
        action: Literal["lookup", "download"],
        value: EmptyInput,
        current: CurrentSession,
        idempotency_key: Annotated[str | None, Header()] = None,
    ):
        return await run_in_threadpool(
            ctx.samples.act,
            current["id"],
            identifier,
            candidate,
            action,
            require_idempotency_key(idempotency_key),
            provider,
        )

    @router.get("/api/icon-searches/{identifier}/image/{kind}")
    async def icon_image(
        identifier: str,
        kind: Literal["preview", "icon"],
        current: CurrentSession,
    ):
        # Read the small sanitized JPEG under the same lock as expiry; no FileResponse race.
        def read_image() -> bytes:
            with ctx.icons.lock:
                ctx.icons.get(current["id"], identifier)
                path = contained_path(ctx.icons.root, f"icon-searches/{identifier}/{kind}.jpg")
                return path.read_bytes()

        try:
            return Response(await run_in_threadpool(read_image), media_type="image/jpeg")
        except (OSError, ValueError):
            raise HTTPException(404, detail="not_found") from None

    @router.post("/api/icon-searches/{identifier}/cancel")
    async def icon_cancel(identifier: str, current: CurrentSession):
        return await run_in_threadpool(ctx.icons.cancel, current["id"], identifier)

    @router.post("/api/icon-searches/{identifier}/collect", status_code=202)
    async def icon_collect(
        identifier: str,
        value: ContinuationInput,
        current: CurrentSession,
        idempotency_key: Annotated[str | None, Header()] = None,
    ):
        key = require_idempotency_key(idempotency_key)

        def collect():
            with ctx.icons.lock:
                result = ctx.icons.get(current["id"], identifier)
                if result["finished_at"] is None or result["state"] not in ("completed", "partial", "cancelled"):
                    raise FxfetchError("invalid_selection", "Search is not finished")
                if result["expires_at"] is None or result["expires_at"] <= time.time():
                    raise FxfetchError("not_found", "Search has expired")
                selected = next(
                    (item for item in saved_candidates(result) if item["id"] == value.candidate_id), None
                )
                if selected is None:
                    raise FxfetchError("invalid_selection", "Unknown candidate")
                if selected.get("category") in ("sample_index", "sample_record"):
                    raise FxfetchError("invalid_selection", "Sample index is a reference page, not a download entry")
                ctx.icons.validate_evidence(identifier, result)
                evidence = {
                    "search_id": identifier,
                    "candidate": selected,
                    "recognition": result.get("recognition"),
                    "input_sha256": result.get("input_sha256"),
                    "icon_sha256": result.get("icon_sha256"),
                    "same_app_verified": False,
                }
                named = result.get("mode") == "name"
                if named:
                    evidence.update(
                        query_name=result["query_name"],
                        recognition_id=result.get("recognition_id"),
                    )
                images = None
                if not named or result.get("recognition_id"):
                    original, icon = ctx.icons.evidence_files(identifier, result)
                    images = (evidence, original, icon)
                return ctx.jobs.create_job(
                    current["id"],
                    key,
                    {
                        "url": selected["url"],
                        "tls_policy": value.tls_policy,
                        "icon_search_id": identifier,
                        "icon_candidate_id": value.candidate_id,
                    },
                    icon_evidence=images,
                    name_evidence=evidence if named else None,
                )

        return await run_in_threadpool(collect)

    return router
