"""vibe-publisher HTTP API (FastAPI). Deployed by Terraform as a private Cloud Run service.

Every route derives the caller from the token Cloud Run validated (`identity.py`); JSON bodies
and multipart forms both forbid unknown fields, so identity can never be smuggled in a payload.
"""

from __future__ import annotations

from functools import lru_cache
import json
import logging
from pathlib import Path
import tempfile
from typing import Any, AsyncIterator, Literal

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.datastructures import UploadFile

from . import __version__, uploads
from .identity import AuthError, Caller, caller_from_headers
from .pipeline import PublishError, PublishRequest, Publisher
from .settings import Settings

logging.basicConfig(level=logging.INFO)

UPLOAD_TTL_S = 900
UPLOAD_CONTENT_TYPE = "application/gzip"
UPLOAD_LENGTH_HEADER = "x-goog-content-length-range"
MULTIPART_FIELDS = frozenset({"bundle", "app", "import", "share", "dry_run"})


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PublishBody(_Strict):
    app: str = Field(min_length=1, max_length=80)
    upload_id: str = Field(min_length=32, max_length=32)
    import_: Literal["none", "seed"] = Field(default="none", alias="import")
    share: str | None = Field(default=None, max_length=200)
    dry_run: bool = False


class ShareBody(_Strict):
    share: str = Field(max_length=200)


class EmptyBody(_Strict):
    pass


def _parse_bool(raw: Any) -> bool:
    if isinstance(raw, bool):
        return raw
    val = str(raw).strip().lower()
    if val in {"", "0", "false", "no"}:
        return False
    if val in {"1", "true", "yes"}:
        return True
    raise HTTPException(status_code=422, detail="dry_run must be true or false")


async def _parse_multipart_publish(request: Request, pub: Publisher, who: Caller) -> PublishRequest:
    form = await request.form(max_files=1, max_fields=8)
    try:
        unknown = sorted(set(form.keys()) - MULTIPART_FIELDS)
        if unknown:
            raise HTTPException(status_code=422, detail=f"unknown form fields: {', '.join(unknown)}")
        bundle = form.get("bundle")
        app_name = form.get("app")
        if not isinstance(bundle, UploadFile) or not isinstance(app_name, str) or not (1 <= len(app_name) <= 80):
            raise HTTPException(status_code=422, detail="multipart publish requires `bundle` file and `app` name")
        import_mode = str(form.get("import", "none")).strip()
        if import_mode not in {"none", "seed"}:
            raise HTTPException(status_code=422, detail='import must be "none" or "seed"')
        raw_share = form.get("share")
        share = str(raw_share).strip() if raw_share not in (None, "") else None
        if share is not None and len(share) > 200:
            raise HTTPException(status_code=422, detail="share value too long")
        dry_run = _parse_bool(form.get("dry_run", "false"))

        with tempfile.TemporaryDirectory(prefix="vibe-direct-") as tmp:
            arc = Path(tmp) / "bundle.tgz"
            total = 0
            with arc.open("wb") as out:
                while chunk := await bundle.read(1 << 16):
                    total += len(chunk)
                    if total > uploads.MAX_DIRECT_BYTES:
                        raise HTTPException(
                            status_code=413,
                            detail={
                                "error": "bundle is larger than 30 MB; use POST /v1/uploads for big bundles",
                                "details": [],
                            },
                        )
                    out.write(chunk)
            if total == 0:
                raise HTTPException(status_code=422, detail="uploaded bundle is empty")
            upload_id = await pub.stage_upload(who, arc)
        return PublishRequest(app=app_name, upload_id=upload_id, import_mode=import_mode,
                              share=share, dry_run=dry_run)
    finally:
        await form.close()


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

    @app.get("/v1/whoami")
    async def whoami(who: Caller = Depends(caller)) -> dict:
        s = _settings()
        return {
            "email": who.email,
            "owner_slug": who.owner_slug,
            "allowed_domains": list(s.allowed_domains),
            "team_share_enabled": bool(s.team_share_principal),
        }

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
    async def publish(request: Request, who: Caller = Depends(caller)) -> StreamingResponse:
        pub = _publisher()
        ctype = request.headers.get("content-type", "").lower()
        if ctype.startswith("multipart/form-data"):
            try:
                req = await _parse_multipart_publish(request, pub, who)
            except PublishError as exc:
                _raise(exc)
                raise
        else:
            try:
                body = PublishBody.model_validate(await request.json())
            except (json.JSONDecodeError, ValidationError) as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            req = PublishRequest(app=body.app, upload_id=body.upload_id, import_mode=body.import_,
                                 share=body.share, dry_run=body.dry_run)

        async def stream() -> AsyncIterator[bytes]:
            async for event in pub.run(who, req):
                yield (json.dumps(event) + "\n").encode("utf-8")

        return StreamingResponse(stream(), media_type="application/x-ndjson")

    @app.get("/v1/apps")
    async def list_apps(who: Caller = Depends(caller)) -> dict:
        return {"owner": who.email, "apps": await _publisher().list_apps(who)}

    @app.get("/v1/apps/{app_name}")
    async def get_app(app_name: str, who: Caller = Depends(caller)) -> dict:
        try:
            return await _publisher().app_info(who, app_name)
        except PublishError as exc:
            _raise(exc)
            raise

    @app.get("/v1/apps/{app_name}/logs")
    async def get_logs(app_name: str, since_minutes: int = 15, limit: int = 200,
                       who: Caller = Depends(caller)) -> dict:
        try:
            return await _publisher().logs(who, app_name, since_minutes=since_minutes, limit=limit)
        except PublishError as exc:
            _raise(exc)
            raise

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
