"""Authentication, session, and runtime capabilities routes."""

from __future__ import annotations

import secrets
import time

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from ...security import password_matches, token_hash
from .deps import AppContext, CurrentSession, Login


def build_auth_router(ctx: AppContext) -> APIRouter:
    router = APIRouter()

    @router.get("/api/session")
    async def get_session(request: Request):
        token = request.cookies.get("fxfetch_session", "")
        value = await run_in_threadpool(ctx.jobs.store.session, token_hash(token)) if token else None
        return {
            "authenticated": bool(value),
            "csrf_token": value["csrf"] if value else None,
            "expires": value["expires"] if value else None,
        }

    @router.post("/api/login")
    async def login(value: Login, request: Request):
        address = request.client.host if request.client else "unknown"
        now = time.monotonic()
        if len(ctx.attempts) > 1024:
            ctx.attempts.clear()
        queue = ctx.attempts[address]
        while queue and queue[0] < now - 60:
            queue.popleft()
        if len(queue) >= 5:
            raise HTTPException(429, detail="login_rate_limited")
        queue.append(now)
        valid = await run_in_threadpool(password_matches, value.password, ctx.settings.password_hash)
        if not valid:
            raise HTTPException(401, detail="invalid_credentials")
        token = secrets.token_urlsafe(32)
        value_session = await run_in_threadpool(
            ctx.jobs.store.new_session, token_hash(token), ctx.settings.session_seconds
        )
        response = JSONResponse(
            {"authenticated": True, "csrf_token": value_session["csrf"], "expires": value_session["expires"]}
        )
        response.set_cookie(
            "fxfetch_session",
            token,
            max_age=ctx.settings.session_seconds,
            httponly=True,
            secure=ctx.settings.secure_cookie,
            samesite="strict",
            path="/",
        )
        return response

    @router.post("/api/logout")
    async def logout(current: CurrentSession):
        await run_in_threadpool(ctx.jobs.store.logout, current["id"])
        response = JSONResponse({"authenticated": False})
        response.delete_cookie("fxfetch_session", path="/")
        return response

    @router.get("/api/capabilities")
    async def capabilities(current: CurrentSession):
        value = await run_in_threadpool(ctx.jobs.capabilities)
        value["icon_search"] = await run_in_threadpool(ctx.icons.capability)
        return value

    return router
