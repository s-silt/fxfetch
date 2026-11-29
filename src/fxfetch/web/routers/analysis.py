"""Offline fxapk analysis routes."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Header
from fastapi.responses import FileResponse
from starlette.concurrency import run_in_threadpool

from .deps import AppContext, CurrentSession, EmptyInput, require_idempotency_key


def build_analysis_router(ctx: AppContext) -> APIRouter:
    router = APIRouter()

    @router.post("/api/jobs/{identifier}/analyses", status_code=202)
    async def create_analysis(
        identifier: str,
        current: CurrentSession,
        value: EmptyInput | None = None,
        idempotency_key: Annotated[str | None, Header()] = None,
    ):
        return await run_in_threadpool(
            ctx.jobs.analysis.create,
            current["id"],
            identifier,
            require_idempotency_key(idempotency_key),
        )

    @router.get("/api/jobs/{identifier}/analyses/{analysis_id}")
    async def get_analysis(
        identifier: str,
        analysis_id: str,
        current: CurrentSession,
    ):
        return await run_in_threadpool(ctx.jobs.analysis.get, current["id"], identifier, analysis_id)

    @router.post("/api/jobs/{identifier}/analyses/{analysis_id}/cancel")
    async def cancel_analysis(
        identifier: str,
        analysis_id: str,
        current: CurrentSession,
    ):
        return await run_in_threadpool(ctx.jobs.analysis.cancel, current["id"], identifier, analysis_id)

    @router.get("/api/jobs/{identifier}/analyses/{analysis_id}/report.zip")
    async def analysis_report(
        identifier: str,
        analysis_id: str,
        current: CurrentSession,
    ):
        path, filename = await run_in_threadpool(
            ctx.jobs.analysis.report_file, current["id"], identifier, analysis_id
        )
        return FileResponse(
            path,
            media_type="application/zip",
            filename=filename,
            headers={"Cache-Control": "no-store"},
        )

    return router
