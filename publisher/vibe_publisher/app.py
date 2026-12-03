"""vibe-publisher HTTP API (FastAPI). Deployed by Terraform as a private Cloud Run service.

Every route derives the caller from the token Cloud Run validated (`identity.py`); request
bodies forbid unknown fields, so identity can never be smuggled in a payload.
"""

from __future__ import annotations

from functools import lru_cache
import json
import logging
from typing import Any, AsyncIterator, Literal

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from . import __version__, uploads
from .identity import AuthError, Caller, caller_from_headers
from .pipeline import PublishError, PublishRequest, Publisher
from .settings import Settings

logging.basicConfig(level=logging.INFO)

UPLOAD_TTL_S = 900
UPLOAD_CONTENT_TYPE = "application/gzip"
UPLOAD_LENGTH_HEADER = "x-goog-content-length-range"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PublishBody(_Strict):
    app: str = Field(min_length=3, max_length=24)
    upload_id: str = Field(min_length=32, max_length=32)
    import_: Literal["none", "seed"] = Field(default="none", alias="import")
    share: str | None = Field(default=None, max_length=200)
    dry_run: bool = False


class ShareBody(_Strict):
    share: str = Field(max_length=200)


class EmptyBody(_Strict):
    pass


def create_app(*, settings: Settings | None = None, cloud: Any | None = None,
               signature_verifier: Any | None = None) -> FastAPI:
    app = FastAPI(title="vibe-publisher", version=__version__, docs_url=None, redoc_url=None)

    @lru_cache(maxsize=1)
    def _settings() -> Settings:
        return settings or Settings.from_env()

    @lru_cache(maxsize=1)
    def _publisher() -> Publisher:
        c = cloud
        if c is None:
            from .gcp import GcpCloud
            c = GcpCloud(_settings())
        return Publisher(c, _settings())

    def caller(request: Request) -> Caller:
        s = _settings()
        items = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in request.headers.raw]
        try:
            return caller_from_headers(items, allowed_domains=s.allowed_domains,
                                       allowed_audiences=s.allowed_audiences,
                                       signature_verifier=signature_verifier)
        except AuthError as exc:
            status = 401 if "missing" in str(exc) or "Bearer" in str(exc) else 403
            raise HTTPException(status_code=status, detail=str(exc)) from exc

    def _raise(exc: PublishError) -> None:
        raise HTTPException(status_code=exc.http_status, detail={"error": str(exc), "details": exc.details})

    @app.get("/healthz")
    async def healthz() -> dict:
        return {"ok": True, "version": __version__}

    @app.post("/v1/uploads")
    async def create_upload(body: EmptyBody | None = None, who: Caller = Depends(caller)) -> dict:
        upload_id = uploads.new_upload_id()
        obj = uploads.staging_object(who.owner_label, upload_id)
        headers = {UPLOAD_LENGTH_HEADER: f"0,{uploads.MAX_COMPRESSED_BYTES}"}
        url = await _publisher().cloud.signed_url(obj, method="PUT", ttl_s=UPLOAD_TTL_S,
                                                  content_type=UPLOAD_CONTENT_TYPE, headers=headers)
        return {"upload_id": upload_id, "upload_url": url, "method": "PUT",
                "required_headers": {"Content-Type": UPLOAD_CONTENT_TYPE, **headers},
                "expires_in": UPLOAD_TTL_S}

    @app.post("/v1/publish")
    async def publish(body: PublishBody, who: Caller = Depends(caller)) -> StreamingResponse:
        req = PublishRequest(app=body.app, upload_id=body.upload_id, import_mode=body.import_,
                             share=body.share, dry_run=body.dry_run)

        async def stream() -> AsyncIterator[bytes]:
            async for event in _publisher().run(who, req):
                yield (json.dumps(event) + "\n").encode("utf-8")

        return StreamingResponse(stream(), media_type="application/x-ndjson")

    @app.get("/v1/apps")
    async def list_apps(who: Caller = Depends(caller)) -> dict:
        return {"owner": who.email, "apps": await _publisher().list_apps(who)}

    @app.post("/v1/apps/{app_name}/share")
    async def share(app_name: str, body: ShareBody, who: Caller = Depends(caller)) -> dict:
        try:
            return await _publisher().share(who, app_name, body.share)
        except PublishError as exc:
            _raise(exc)
            raise

    @app.post("/v1/apps/{app_name}/unpublish")
    async def unpublish(app_name: str, body: EmptyBody | None = None, who: Caller = Depends(caller)) -> dict:
        try:
            return await _publisher().unpublish(who, app_name)
        except PublishError as exc:
            _raise(exc)
            raise

    return app


def app_factory() -> FastAPI:  # uvicorn --factory vibe_publisher.app:app_factory
    return create_app()
