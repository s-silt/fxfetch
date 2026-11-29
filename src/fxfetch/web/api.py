"""Version-one LAN API. All target access enters the explicit job action."""

from __future__ import annotations

import asyncio
import re
import secrets
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from http.cookies import CookieError, SimpleCookie
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ..config import Settings
from ..core.errors import FxfetchError
from ..core.lan import client_allowed
from ..core.qr import decode_image
from ..icon_search.service import IconSearchService
from ..local_catalog import LocalSampleCatalog
from ..model_settings import ModelSettingsService
from ..security import token_hash
from ..service import JobService
from ..store import Store
from .malshare_service import SampleService
from .routers.analysis import build_analysis_router
from .routers.auth import build_auth_router
from .routers.builds import build_builds_router
from .routers.deps import (
    AppContext,
    BuildInput,
    ContinuationInput,
    EmptyInput,
    JobInput,
    Login,
    ModelSelectionInput,
    NameSearchInput,
    PreviewInput,
    StrictModel,
    TLSInput,
    domain_error_status,
)
from .routers.free_intel import build_free_intel_router
from .routers.jobs import build_jobs_router
from .routers.models import build_models_router
from .routers.search import build_search_router

__all__ = [
    "BoundaryMiddleware",
    "BuildInput",
    "ContinuationInput",
    "EmptyInput",
    "JobInput",
    "Login",
    "ModelSelectionInput",
    "NameSearchInput",
    "PreviewInput",
    "StrictModel",
    "TLSInput",
    "create_app",
    "decode_image",
]


class BoundaryMiddleware:
    def __init__(self, app: ASGIApp, settings: Settings, store: Store, jobs: JobService):
        self.app, self.settings, self.store = app, settings, store
        self.jobs = jobs
        self.upload_busy = False

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        peer = scope.get("client")
        if not client_allowed(peer[0] if peer else None, self.settings.allowed_networks):
            await JSONResponse({"error": {"code": "lan_access_only"}}, status_code=403)(scope, receive, send)
            return
        headers = {key.decode().lower(): value.decode("latin-1") for key, value in scope["headers"]}
        host = headers.get("host", "").lower()
        if host not in self.settings.allowed_hosts:
            await JSONResponse({"error": {"code": "invalid_host"}}, status_code=400)(scope, receive, send)
            return
        if scope["method"] not in ("GET", "HEAD", "OPTIONS"):
            if headers.get("origin") != f"{scope['scheme']}://{host}":
                await JSONResponse({"error": {"code": "invalid_origin"}}, status_code=403)(
                    scope, receive, send
                )
                return
        image_upload = scope["path"] in ("/api/qr-images", "/api/icon-searches", "/api/icon-recognitions", "/api/local-catalog/icon-search")
        maximum = self.settings.limits.max_upload_bytes if image_upload else 64 * 1024
        try:
            if int(headers.get("content-length", "0")) > maximum:
                raise ValueError
        except ValueError:
            await JSONResponse({"error": {"code": "request_too_large"}}, status_code=413)(
                scope, receive, send
            )
            return
        # Authenticate before multipart parsing/spooling, not only inside the endpoint.
        current = None
        if scope["path"].startswith("/api/") and scope["path"] not in ("/api/login", "/api/session"):
            cookie = SimpleCookie()
            try:
                cookie.load(headers.get("cookie", ""))
                token = cookie["fxfetch_session"].value if "fxfetch_session" in cookie else ""
            except CookieError:
                token = ""
            current = await run_in_threadpool(self.store.session, token_hash(token)) if token else None
            error = "authentication_required" if current is None else None
            if current and scope["method"] not in ("GET", "HEAD"):
                if not secrets.compare_digest(headers.get("x-csrf-token", ""), current["csrf"]):
                    error = "invalid_csrf"
            if error:
                await JSONResponse({"detail": error}, status_code=401 if current is None else 403)(
                    scope, receive, send
                )
                return
        uploading = image_upload and scope["method"] == "POST"
        if uploading:
            if self.upload_busy:
                await JSONResponse({"detail": "decoder_busy"}, status_code=429)(scope, receive, send)
                return
            self.upload_busy = True
            try:
                buffered = bytearray()
                deadline = time.monotonic() + 30
                while True:
                    message = await asyncio.wait_for(
                        receive(), timeout=max(0.01, deadline - time.monotonic())
                    )
                    if message["type"] == "http.disconnect":
                        raise HTTPException(400, detail="upload_disconnected")
                    chunk = message.get("body", b"")
                    if len(buffered) + len(chunk) > maximum:
                        raise HTTPException(413, detail="request_too_large")
                    buffered.extend(chunk)
                    if not message.get("more_body", False):
                        break
                original_receive = receive
                delivered = False

                async def replay_receive() -> Message:
                    nonlocal delivered
                    if not delivered:
                        delivered = True
                        return {"type": "http.request", "body": bytes(buffered), "more_body": False}
                    return await original_receive()

                receive = replay_receive
            except (HTTPException, TimeoutError) as exc:
                self.upload_busy = False
                code = str(exc.detail) if isinstance(exc, HTTPException) else "upload_timeout"
                status = exc.status_code if isinstance(exc, HTTPException) else 408
                await JSONResponse({"error": {"code": code}}, status_code=status)(scope, receive, send)
                return
        size = 0
        started = False

        async def bounded_receive() -> Message:
            nonlocal size
            message = await receive()
            size += len(message.get("body", b""))
            if size > maximum:
                raise HTTPException(413, detail="request_too_large")
            return message

        async def guarded_send(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                # FastAPI's multipart parser can translate a receive exception to 400.
                if size > maximum:
                    message["status"] = 413
                extra = [
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"cache-control", b"no-store"),
                    (
                        b"content-security-policy",
                        b"default-src 'self'; script-src 'self'; style-src 'self'; "
                        b"img-src 'self' blob: data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
                    ),
                ]
                message["headers"] = list(message.get("headers", [])) + extra
            await send(message)

        retained = None
        download = re.fullmatch(
            r"/api/jobs/([0-9a-f]{32})/(?:data-package|artifacts/[^/]+|rejected-files/[^/]+|analyses/[^/]+/report\.zip)",
            scope["path"],
        )
        if download and current and scope["method"] in ("GET", "HEAD"):
            try:
                await run_in_threadpool(self.jobs.retain_download, current["id"], download[1])
                retained = download[1]
            except FxfetchError:
                await JSONResponse({"detail": "not_found"}, status_code=404)(scope, receive, send)
                return
        try:
            await self.app(scope, bounded_receive, guarded_send)
        except HTTPException as exc:
            if started:
                raise
            await JSONResponse({"error": {"code": str(exc.detail)}}, status_code=exc.status_code)(
                scope, receive, send
            )
        finally:
            if retained:
                self.jobs.release_download(retained)
            if uploading:
                self.upload_busy = False


def create_app(settings: Settings, *, service: JobService | None = None) -> FastAPI:
    jobs = service or JobService(settings)
    icons = IconSearchService(jobs.store.root)
    samples = SampleService(icons)
    models = ModelSettingsService(jobs.store.root)
    catalog = LocalSampleCatalog(jobs.store.root)
    ctx = AppContext(
        settings=settings,
        jobs=jobs,
        icons=icons,
        samples=samples,
        models=models,
        catalog=catalog,
        decode_lock=asyncio.Lock(),
        attempts=defaultdict(deque),
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        jobs.start()
        samples.recover()
        icons.start()
        try:
            yield
        finally:
            samples.close()
            await run_in_threadpool(icons.close)
            await run_in_threadpool(catalog.close)
            await run_in_threadpool(jobs.close)

    app = FastAPI(
        title="fxfetch",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.ctx = ctx
    app.state.service = jobs
    app.state.icon_search = icons
    app.state.malshare = samples
    app.state.model_settings = models
    app.state.local_catalog = catalog
    app.add_middleware(BoundaryMiddleware, settings=settings, store=jobs.store, jobs=jobs)

    @app.exception_handler(FxfetchError)
    async def domain_error(request: Request, exc: FxfetchError):
        detail: dict = {"code": exc.code, "message": exc.message}
        upstream_status = getattr(exc, "http_status", None)
        if type(upstream_status) is int and 100 <= upstream_status <= 599:
            detail["http_status"] = upstream_status
        return JSONResponse({"error": detail}, status_code=domain_error_status(exc.code))

    for router in (
        build_auth_router(ctx),
        build_models_router(ctx),
        build_search_router(ctx),
        build_jobs_router(ctx),
        build_builds_router(ctx),
        build_analysis_router(ctx),
        build_free_intel_router(ctx),
    ):
        app.include_router(router)

    static = Path(__file__).parent / "static"
    if static.is_dir():
        app.mount("/static", StaticFiles(directory=static), name="static")

    @app.get("/")
    async def index():
        return FileResponse(static / "index.html", media_type="text/html")

    return app
