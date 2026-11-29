"""Model settings routes."""

from __future__ import annotations

from fastapi import APIRouter
from starlette.concurrency import run_in_threadpool

from .deps import AppContext, CurrentSession, EmptyInput, ModelSelectionInput


def build_models_router(ctx: AppContext) -> APIRouter:
    router = APIRouter()

    @router.get("/api/model-settings")
    async def model_settings(current: CurrentSession):
        return await run_in_threadpool(ctx.models.current)

    @router.post("/api/model-settings/refresh")
    async def refresh_models(value: EmptyInput, current: CurrentSession):
        return await run_in_threadpool(ctx.models.refresh, current["id"])

    @router.post("/api/model-settings")
    async def select_model(value: ModelSelectionInput, current: CurrentSession):
        return await run_in_threadpool(ctx.models.select, current["id"], value.model, value.list_token)

    return router
