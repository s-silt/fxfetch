"""WebView APK build routes."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Header
from starlette.concurrency import run_in_threadpool

from .deps import AppContext, BuildInput, CurrentSession, require_idempotency_key


def build_builds_router(ctx: AppContext) -> APIRouter:
    router = APIRouter()

    @router.post("/api/jobs/{identifier}/web-apk-builds", status_code=202)
    async def build(
        identifier: str,
        value: BuildInput,
        current: CurrentSession,
        idempotency_key: Annotated[str | None, Header()] = None,
    ):
        return await run_in_threadpool(
            ctx.jobs.create_build,
            current["id"],
            identifier,
            require_idempotency_key(idempotency_key),
            value.candidate_id,
        )

    @router.get("/api/jobs/{identifier}/web-apk-builds/{build_id}")
    async def get_build(identifier: str, build_id: str, current: CurrentSession):
        return await run_in_threadpool(ctx.jobs.get_build, current["id"], identifier, build_id)

    @router.post("/api/jobs/{identifier}/web-apk-builds/{build_id}/cancel")
    async def cancel_build(identifier: str, build_id: str, current: CurrentSession):
        return await run_in_threadpool(ctx.jobs.cancel_build, current["id"], identifier, build_id)

    return router
