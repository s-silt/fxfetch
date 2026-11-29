"""Shared API context, auth/idempotency dependencies, error mapping, and schemas."""

from __future__ import annotations

import asyncio
import secrets
from collections import deque
from dataclasses import dataclass
from typing import Annotated, Literal

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictStr, model_validator
from starlette.concurrency import run_in_threadpool

from ...config import Settings
from ...core.tls_policy import web_tls_policy
from ...icon_search.service import IconSearchService
from ...local_catalog import LocalSampleCatalog
from ...model_settings import ModelSettingsService
from ...security import token_hash
from ...service import JobService
from ..malshare_service import SampleService

_CONFLICT_CODES = frozenset(
    {
        "idempotency_conflict",
        "queue_full",
        "image_queue_full",
        "invalid_build_source",
        "invalid_continuation",
        "candidate_already_selected",
        "continuation_active",
        "continuation_limit",
        "continuation_cycle",
        "analysis_active",
        "analysis_source_unavailable",
        "analysis_queue_full",
        "analysis_limit",
        "malshare_busy",
        "malshare_lookup_required",
        "bazaar_busy",
        "bazaar_lookup_required",
    }
)
_RATE_LIMIT_CODES = frozenset(
    {
        "malshare_daily_limit",
        "malshare_storage_limit",
        "bazaar_daily_limit",
        "bazaar_storage_limit",
    }
)
_UNAVAILABLE_CODES = frozenset(
    {
        "build_unavailable",
        "analysis_unavailable",
        "malshare_unconfigured",
        "bazaar_unconfigured",
    }
)


def domain_error_status(code: str) -> int:
    if code == "not_found":
        return 404
    if code in _CONFLICT_CODES:
        return 409
    if code in _RATE_LIMIT_CODES:
        return 429
    if code in _UNAVAILABLE_CODES:
        return 503
    return 400


@dataclass(slots=True)
class AppContext:
    settings: Settings
    jobs: JobService
    icons: IconSearchService
    samples: SampleService
    models: ModelSettingsService
    catalog: LocalSampleCatalog
    decode_lock: asyncio.Lock
    attempts: dict[str, deque[float]]

    async def session(self, request: Request) -> dict:
        token = request.cookies.get("fxfetch_session", "")
        item = await run_in_threadpool(self.jobs.store.session, token_hash(token)) if token else None
        if item is None:
            raise HTTPException(401, detail="authentication_required")
        if request.method not in ("GET", "HEAD"):
            if not secrets.compare_digest(request.headers.get("x-csrf-token", ""), item["csrf"]):
                raise HTTPException(403, detail="invalid_csrf")
        return item




async def get_session(request: Request) -> dict:
    ctx: AppContext = request.app.state.ctx
    return await ctx.session(request)


CurrentSession = Annotated[dict, Depends(get_session)]

def require_idempotency_key(value: str | None) -> str:
    if value is None or not 8 <= len(value) <= 128 or not value.isascii():
        raise HTTPException(400, detail="idempotency_key_required")
    return value


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Login(StrictModel):
    password: str = Field(min_length=1, max_length=1024)


class TLSInput(StrictModel):
    tls_policy: Literal["auto", "strict"] = "auto"
    ignore_tls_errors: StrictBool | None = None

    @model_validator(mode="after")
    def validate_tls_choice(self):
        self.tls_policy = web_tls_policy(
            {key: getattr(self, key) for key in self.model_fields_set if key in {"tls_policy", "ignore_tls_errors"}}
        )
        return self


class JobInput(TLSInput):
    gemini_select: StrictBool = False
    url: str | None = Field(default=None, max_length=8192)
    image_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")
    candidate_id: str | None = Field(default=None, max_length=80)


class PreviewInput(StrictModel):
    url: str = Field(min_length=1, max_length=8192)


class BuildInput(StrictModel):
    candidate_id: str = Field(min_length=1, max_length=80)


class ContinuationInput(TLSInput):
    candidate_id: str = Field(min_length=1, max_length=80)


class EmptyInput(StrictModel):
    pass


class ModelSelectionInput(StrictModel):
    model: str = Field(min_length=1, max_length=200)
    list_token: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_-]+$")


class NameSearchInput(StrictModel):
    name: StrictStr = Field(min_length=1, max_length=100)
    recognition_id: StrictStr | None = Field(
        default=None, min_length=32, max_length=32, pattern=r"^[0-9a-f]{32}$"
    )
