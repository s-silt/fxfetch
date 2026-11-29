"""Preview, QR decoding, acquisition jobs, SSE progress stream, and download routes."""

from __future__ import annotations

import asyncio
import json
import secrets
import time
from collections.abc import AsyncIterator
from dataclasses import asdict
from typing import Annotated

from fastapi import APIRouter, File, Header, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, StreamingResponse
from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool

from ...core.classify import classify_input, normalize_entry_url
from ...core.errors import FxfetchError
from ...security import contained_path
from ...store import TERMINAL
from .deps import (
    AppContext,
    ContinuationInput,
    CurrentSession,
    JobInput,
    PreviewInput,
    require_idempotency_key,
)


def _qr_decoder():
    from .. import api as api_module
    return api_module.decode_image


def _job_events_complete(job: dict) -> bool:
    return (
        job["state"] in TERMINAL
        and job.get("data_package", {}).get("state") not in {"pending", "building"}
        and not job.get("continuation_active_child_job_id")
        and not any(
            item["state"] in {"queued", "running"}
            for group in ("builds", "analyses")
            for item in job.get(group, ())
        )
    )


async def _decode_uploaded_qr(ctx: AppContext, owner: str, file: UploadFile) -> dict:
    await run_in_threadpool(ctx.jobs.cleanup_images)
    directory = ctx.jobs.store.root / "images"
    directory.mkdir(exist_ok=True)
    path = directory / (secrets.token_hex(16) + ".image")
    try:
        size = 0
        with path.open("xb") as stream:
            while data := await file.read(64 * 1024):
                size += len(data)
                if size > ctx.settings.limits.max_image_bytes:
                    raise HTTPException(413, detail="image_too_large")
                stream.write(data)
        thumbnail = path.with_name(path.name + ".jpg")
        result = asdict(
            await run_in_threadpool(_qr_decoder(), path, ctx.settings.limits, thumbnail_path=thumbnail)
        )
        if result["status"] == "invalid_image":
            raise HTTPException(415, detail=result.get("reason_code") or "invalid_image")
        if (
            result["status"] in ("failed", "timed_out", "limit_exceeded")
            and result.get("reason_code") != "qr_candidates"
        ):
            # No invalid/partial image is registered as an accepted upload.
            raise HTTPException(422, detail=result.get("reason_code") or result["status"])
        identifier = await run_in_threadpool(
            ctx.jobs.store.add_image,
            owner,
            str(path.relative_to(ctx.jobs.store.root)),
            result,
            ctx.settings.limits.image_ttl_seconds,
            ctx.settings.limits.max_pending_images,
        )
        return {
            "id": identifier,
            **result,
            "thumbnail_url": f"/api/qr-images/{identifier}/thumbnail"
            if result.get("thumbnail_available")
            else None,
        }
    except Exception:
        path.unlink(missing_ok=True)
        path.with_name(path.name + ".jpg").unlink(missing_ok=True)
        raise


async def _stream_job_events(
    ctx: AppContext,
    owner: str,
    identifier: str,
    request: Request,
    initial: dict,
) -> AsyncIterator[str]:
    previous = None
    job = initial
    last_ping = time.monotonic()
    while not await request.is_disconnected():
        try:
            session = await ctx.session(request)
        except HTTPException as exc:
            if exc.status_code != 401:
                raise
            session = None
        if session is None or session["id"] != owner:
            yield 'event: error\ndata: {"code":"authentication_required"}\n\n'
            return
        if job != previous:
            last_ping = time.monotonic()
            payload = json.dumps(job, ensure_ascii=False, separators=(",", ":"))
            yield f"event: job\ndata: {payload}\n\n"
        elif time.monotonic() - last_ping >= 15.0:
            last_ping = time.monotonic()
            yield ": keepalive\n\n"
        if _job_events_complete(job):
            return
        previous = job
        await asyncio.sleep(0.5)
        try:
            job = await run_in_threadpool(ctx.jobs.get_job, owner, identifier)
        except FxfetchError as exc:
            error = json.dumps({"code": exc.code}, separators=(",", ":"))
            yield f"event: error\ndata: {error}\n\n"
            return


def build_jobs_router(ctx: AppContext) -> APIRouter:
    router = APIRouter()

    @router.post("/api/preview")
    async def preview(value: PreviewInput, current: CurrentSession):
        parsed = classify_input(normalize_entry_url(value.url))
        return {
            "kind": parsed.kind,
            "url": parsed.original,
            "request_url": parsed.request_url,
            "original_input": value.url,
            "normalized": parsed.original != value.url,
            "network_requests": 0,
        }

    @router.post("/api/qr-images")
    async def qr(current: CurrentSession, file: Annotated[UploadFile, File()]):
        if ctx.decode_lock.locked():
            await file.close()
            raise HTTPException(429, detail="decoder_busy")
        try:
            async with ctx.decode_lock:
                return await _decode_uploaded_qr(ctx, current["id"], file)
        finally:
            await file.close()

    @router.get("/api/qr-images/{identifier}/thumbnail")
    async def thumbnail(identifier: str, current: CurrentSession):
        value = await run_in_threadpool(ctx.jobs.store.image, current["id"], identifier)
        if not value["result"].get("thumbnail_available"):
            raise HTTPException(404, detail="thumbnail_unavailable")
        return FileResponse(contained_path(ctx.jobs.store.root, value["path"] + ".jpg"), media_type="image/jpeg")

    @router.post("/api/jobs", status_code=202)
    async def create_job(
        value: JobInput,
        current: CurrentSession,
        idempotency_key: Annotated[str | None, Header()] = None,
    ):
        return await run_in_threadpool(
            ctx.jobs.create_job,
            current["id"],
            require_idempotency_key(idempotency_key),
            value.model_dump(exclude={"ignore_tls_errors"}),
        )

    @router.delete("/api/jobs")
    async def clear_jobs(current: CurrentSession):
        async with ctx.decode_lock:
            await run_in_threadpool(ctx.samples.clear, current["id"])
            return await run_in_threadpool(ctx.jobs.clear_jobs, current["id"])

    @router.get("/api/jobs")
    async def list_jobs(current: CurrentSession):
        values = await run_in_threadpool(ctx.jobs.store.list_jobs, current["id"])
        return {
            "jobs": [
                {
                    "id": item["id"],
                    "state": item["state"],
                    "outcome": item["outcome"],
                    "created": item["created"],
                    "url": item["input"]["entry_url"],
                    "active_builds": item["active_builds"],
                    "active_analyses": item["active_analyses"],
                }
                for item in values
            ]
        }

    @router.get("/api/jobs/{identifier}")
    async def get_job(identifier: str, current: CurrentSession):
        return await run_in_threadpool(ctx.jobs.get_job, current["id"], identifier)

    @router.get("/api/jobs/{identifier}/events")
    async def job_events(
        identifier: str,
        request: Request,
        current: CurrentSession,
    ):
        initial = await run_in_threadpool(ctx.jobs.get_job, current["id"], identifier)
        return StreamingResponse(
            _stream_job_events(ctx, current["id"], identifier, request, initial),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
        )

    @router.post("/api/jobs/{identifier}/continue", status_code=202)
    async def continue_job(
        identifier: str,
        value: ContinuationInput,
        current: CurrentSession,
        idempotency_key: Annotated[str | None, Header()] = None,
    ):
        return await run_in_threadpool(
            ctx.jobs.continue_job,
            current["id"],
            identifier,
            require_idempotency_key(idempotency_key),
            value.candidate_id,
            tls_policy=value.tls_policy,
        )

    @router.post("/api/jobs/{identifier}/cancel")
    async def cancel_job(identifier: str, current: CurrentSession):
        return await run_in_threadpool(ctx.jobs.cancel_job, current["id"], identifier)

    @router.get("/api/jobs/{identifier}/artifacts/{artifact_id}")
    async def artifact(identifier: str, artifact_id: str, current: CurrentSession):
        value = await run_in_threadpool(ctx.jobs.store.artifact, current["id"], identifier, artifact_id)
        path = contained_path(ctx.jobs.store.root, value["path"])
        return FileResponse(path, media_type="application/octet-stream", filename=value["filename"])

    @router.get("/api/jobs/{identifier}/rejected-files/{file_id}")
    async def rejected_file(identifier: str, file_id: str, current: CurrentSession):
        stream, metadata = await run_in_threadpool(ctx.jobs.rejected_file, current["id"], identifier, file_id)

        def chunks():
            try:
                remaining = metadata["size"]
                while remaining and (block := stream.read(min(65536, remaining))):
                    remaining -= len(block)
                    yield block
            finally:
                stream.close()

        return StreamingResponse(
            chunks(),
            media_type="application/octet-stream",
            background=BackgroundTask(stream.close),
            headers={
                "Cache-Control": "no-store",
                "Content-Length": str(metadata["size"]),
                "Content-Disposition": f'attachment; filename="{metadata["filename"]}"',
                "X-Content-Type-Options": "nosniff",
            },
        )

    @router.get("/api/jobs/{identifier}/data-package")
    async def data_package(identifier: str, current: CurrentSession):
        path, filename = await run_in_threadpool(ctx.jobs.data_package_file, current["id"], identifier)
        return FileResponse(
            path,
            media_type="application/zip",
            filename=filename,
            headers={"Cache-Control": "no-store"},
        )

    return router
