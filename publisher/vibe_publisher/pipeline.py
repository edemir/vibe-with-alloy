"""The publish pipeline: one verified caller + one uploaded bundle -> one IAP-protected app.

Ordering is a security property (Z3 T16, coupled to `PIPELINE_STEPS`):
  * Nothing is mutated before the bundle passed the server-side lint gate.
  * Nothing is mutated before ownership of the resource name is proven or claimed
    (immutable 128-bit `vibe_owner_id` label on the cluster, re-checked on the service
    right before deploy).
  * Tenant SQL (migrations, seed rows) only ever travels through
    `Cloud.tenant_transaction`, i.e. a non-superuser login as the app's runtime IAM role
    (Z3 T17). The platform (superuser) connection only runs publisher-owned SQL.
  * Humans only ever receive `roles/iap.httpsResourceAccessor` (Z3 T18); `run.invoker`
    on app services is reserved for the IAP service agent.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import datetime as dt
import hashlib
import json
import logging
from pathlib import Path
import re
import secrets
import tempfile
import time
from typing import Any, AsyncIterator, Callable, Sequence

from . import lint, naming, uploads
from .cloud import AlreadyExistsError, BuildFailedError, Cloud, DeployFailedError, QuotaExceededError, Statement
from .identity import Caller
from .render import ASSETS, ManifestPolicyError, render_manifest
from .settings import Settings

logger = logging.getLogger("vibe_publisher")

PIPELINE_STEPS: tuple[str, ...] = (
    "check_upload",
    "extract_bundle",
    "lint_bundle",
    "claim_ownership",
    "ensure_runtime_identity",
    "ensure_state_folder",
    "build_image",
    "apply_platform_sql",
    "apply_migrations",
    "import_seed",
    "render_manifest",
    "deploy",
    "grant_access",
)
READ_ONLY_STEPS: frozenset[str] = frozenset({"check_upload", "extract_bundle", "lint_bundle"})
DRY_RUN_LAST_STEP = "lint_bundle"
STEP_MESSAGES: dict[str, str] = {
    "check_upload": "Checking your app bundle...",
    "extract_bundle": "Unpacking your app files...",
    "lint_bundle": "Running safety and database checks...",
    "claim_ownership": "Preparing your team database...",
    "ensure_runtime_identity": "Setting up app permissions...",
    "ensure_state_folder": "Preparing private file storage...",
    "build_image": "Building your app...",
    "apply_platform_sql": "Configuring your team database...",
    "apply_migrations": "Applying your database schema...",
    "import_seed": "Importing starter data...",
    "render_manifest": "Preparing your app configuration...",
    "deploy": "Launching your app...",
    "grant_access": "Activating company sign-in and database access...",
}

ACCESS_ROLES: tuple[str, ...] = ("roles/iap.httpsResourceAccessor",)
RUNTIME_PROJECT_ROLES: tuple[str, ...] = (
    "roles/alloydb.client",
    "roles/alloydb.databaseUser",
    "roles/aiplatform.user",
    "roles/serviceusage.serviceUsageConsumer",
)
STATE_FOLDER_ROLE = "roles/storage.objectUser"
IMPORT_MODES = ("none", "seed")
SEED_BATCH_ROWS = 500
STALE_AFTER_DAYS = 90
COLUMN_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
MIGRATION_TIMEOUT = "10min"
LOG_MAX_SINCE_MIN = 24 * 60
LOG_MAX_LINES = 1000
BUILDPACKS_HINT = (
    "No Dockerfile, so the app was built with Google Cloud buildpacks: Node needs a `start` script "
    "in package.json, Python needs `main.py`/`app.py` or a Procfile, and the server must listen on $PORT."
)


class PublishError(Exception):
    http_status = 400

    def __init__(self, message: str, details: list[str] | None = None):
        super().__init__(message)
        self.details = details or []


class OwnershipError(PublishError):
    http_status = 403


class PolicyError(PublishError):
    http_status = 422


class NotFoundError(PublishError):
    http_status = 404


class ConflictError(PublishError):
    http_status = 409


@dataclass(frozen=True)
class PublishRequest:
    app: str
    upload_id: str
    import_mode: str = "none"
    share: str | None = None
    dry_run: bool = False


@dataclass
class _Ctx:
    caller: Caller
    req: PublishRequest
    names: naming.AppNames
    workdir: Path
    staging_object: str = ""
    archive_sha256: str = ""
    bundle: uploads.Bundle | None = None
    image_digest: str = ""
    manifest: str = ""
    url: str = ""
    iap_granted_at: float | None = None
    runtime_iam_changed: bool = False
    cluster_created: bool = False
    notes: list[str] = field(default_factory=list)


def assert_owner(labels: dict[str, str] | None, caller: Caller) -> None:
    """The ONLY ownership predicate: the immutable 128-bit label must equal the caller's."""
    label = (labels or {}).get("vibe_owner_id")
    if label != caller.owner_label:
        raise OwnershipError(
            "this app name is already taken by someone else; choose a different app name"
        )


def resolve_share(share: str, settings: Settings) -> str:
    if share == "team":
        if not settings.team_share_principal:
            raise PolicyError("team sharing is not configured by your platform admin")
        return settings.team_share_principal
    if isinstance(share, str) and share.startswith("user:"):
        email = share[len("user:"):].strip().lower()
        try:
            naming.validate_email(email)
        except naming.NamingError as exc:
            raise PolicyError(str(exc)) from exc
        if email.rsplit("@", 1)[-1] not in settings.allowed_domains:
            raise PolicyError("can only share with people in the allowed company domains")
        if email.endswith(".gserviceaccount.com"):
            raise PolicyError("apps are shared with people, not service accounts")
        return f"user:{email}"
    raise PolicyError('share must be "team" or "user:<email>"')


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _event(step: str, status: str, **extra: Any) -> dict[str, Any]:
    return {"step": step, "status": status, **extra}


class Publisher:
    def __init__(self, cloud: Cloud, settings: Settings, *, today: Callable[[], dt.date] | None = None):
        self.cloud = cloud
        self.settings = settings
        self._today = today or (lambda: dt.datetime.now(dt.timezone.utc).date())

    # ------------------------------------------------------------------ publish
    async def run(self, caller: Caller, req: PublishRequest) -> AsyncIterator[dict[str, Any]]:
        """Executes PIPELINE_STEPS in order, yielding NDJSON-able progress events.

        Always ends with exactly one terminal event: status "done", "dry_run_ok" or "error".
        """
        current = "validate_request"
        try:
            if req.import_mode not in IMPORT_MODES:
                raise PolicyError('import must be "none" or "seed"')
            if req.share is not None:
                resolve_share(req.share, self.settings)
            names = self._names(caller, req.app)

            with tempfile.TemporaryDirectory(prefix="vibe-publish-") as tmp:
                ctx = _Ctx(caller=caller, req=req, names=names, workdir=Path(tmp))
                for step in PIPELINE_STEPS:
                    current = step
                    msg = STEP_MESSAGES[step]
                    yield _event(step, "start", message=msg)
                    started = time.monotonic()
                    task = asyncio.create_task(getattr(self, f"_step_{step}")(ctx))
                    try:
                        while not task.done():
                            done, _ = await asyncio.wait({task}, timeout=30.0)
                            if not done:
                                elapsed = int(time.monotonic() - started)
                                still = f"Still {msg[0].lower()}{msg[1:]} ({elapsed}s)"
                                yield _event(step, "waiting", elapsed_s=elapsed, message=still)
                        result = task.result()
                    except BaseException:
                        if not task.done():
                            task.cancel()
                        raise
                    yield _event(step, "ok", **(result or {}))
                    if req.dry_run and step == DRY_RUN_LAST_STEP:
                        yield {"status": "dry_run_ok", "app": names.app_slug,
                               "resource": names.resource_id, "notes": ctx.notes,
                               "message": "Pre-publish checks passed."}
                        return
                try:
                    await self.cloud.delete_object(ctx.staging_object)
                except Exception:  # noqa: BLE001 - lifecycle rule deletes it within a day anyway
                    ctx.notes.append("staging upload will be removed by the bucket lifecycle rule")
                yield {"status": "done", "app": names.app_slug, "resource": names.resource_id,
                       "url": ctx.url, "notes": ctx.notes, "message": "Your app is live!"}
        except PublishError as exc:
            yield {"status": "error", "step": current, "http_status": exc.http_status,
                   "error": str(exc), "details": exc.details}
        except QuotaExceededError as exc:
            yield {"status": "error", "step": current, "http_status": 429,
                   "error": (
                       "This workspace has reached its database capacity limit. "
                       "Ask your platform admin to raise the regional AlloyDB cluster quota "
                       "or clean up unused apps."
                   ),
                   "details": [str(exc)]}
        except uploads.UploadError as exc:
            yield {"status": "error", "step": current, "http_status": 400, "error": str(exc), "details": []}
        except ManifestPolicyError as exc:
            yield {"status": "error", "step": current, "http_status": 500,
                   "error": "rendered manifest failed policy (platform bug)", "details": exc.errors}
        except Exception as exc:  # noqa: BLE001 - always terminate the stream with an error event
            logger.exception("publish failed at step %s", current)
            yield {"status": "error", "step": current, "http_status": 500,
                   "error": f"internal error during {current} ({type(exc).__name__}); safe to retry",
                   "details": []}

    # Steps 1-3: read-only -------------------------------------------------------
    async def _step_check_upload(self, ctx: _Ctx) -> dict:
        ctx.staging_object = uploads.staging_object(ctx.caller.owner_label, ctx.req.upload_id)
        if not await self.cloud.object_exists(ctx.staging_object):
            raise NotFoundError("upload not found or expired; request a new upload URL")
        return {}

    async def _step_extract_bundle(self, ctx: _Ctx) -> dict:
        archive = ctx.workdir / "bundle.tgz"
        await self.cloud.download_object(ctx.staging_object, archive)
        ctx.archive_sha256 = _sha256_file(archive)
        root = ctx.workdir / "src"
        uploads.safe_extract(archive, root)
        ctx.bundle = uploads.load_bundle(root, include_seed=ctx.req.import_mode == "seed")
        return {"migrations": len(ctx.bundle.migrations), "seed_tables": len(ctx.bundle.seeds)}

    async def _step_lint_bundle(self, ctx: _Ctx) -> dict:
        assert ctx.bundle is not None
        errors = lint.lint_bundle(ctx.bundle.root)
        if errors:
            raise PolicyError("bundle failed the vibe policy gate", errors)
        tables = lint.classify_tables(ctx.bundle.migrations)
        shared = sorted(t for t, kind in tables.items() if kind == "shared")
        if shared:
            ctx.notes.append(
                "shared tables (every signed-in user of the app can read and change all rows): "
                + ", ".join(shared) + ". Add an `owner_email text` column to make a table private per user."
            )
        if not ctx.bundle.has_dockerfile:
            ctx.notes.append("no Dockerfile: the image will be built with Google Cloud buildpacks")
        return {"tables": tables, "build": "dockerfile" if ctx.bundle.has_dockerfile else "buildpacks"}

    # Step 4: ownership gate (first mutation) ------------------------------------
    async def _step_claim_ownership(self, ctx: _Ctx) -> dict:
        n = ctx.names
        cluster = await self.cloud.get_cluster(n.resource_id)
        if cluster is not None:
            assert_owner(cluster.get("labels"), ctx.caller)
            return {"database": "existing"}
        service = await self.cloud.get_service(n.resource_id)
        if service is not None:
            assert_owner(service.get("labels"), ctx.caller)
        labels = {
            "vibe_owner": n.owner_slug,
            "vibe_owner_id": n.owner_label,
            "vibe_app": n.app_slug,
            "managed_by": "vibe-publisher",
        }
        try:
            await self.cloud.create_cluster(n.resource_id, labels)
        except AlreadyExistsError:
            raced = await self.cloud.get_cluster(n.resource_id)
            assert_owner((raced or {}).get("labels"), ctx.caller)
            return {"database": "existing"}
        ctx.cluster_created = True
        return {"database": "created"}

    def _desired_iap_members(self, ctx: _Ctx) -> list[str]:
        members = [f"user:{ctx.caller.email}"]
        if ctx.req.share is not None:
            members.append(resolve_share(ctx.req.share, self.settings))
        return members

    # Steps 5-6: per-app identity & storage --------------------------------------
    async def _step_ensure_runtime_identity(self, ctx: _Ctx) -> dict:
        n = ctx.names
        sa = await self.cloud.ensure_service_account(
            n.runtime_sa_id,
            display_name=f"vibe runtime {n.resource_id}"[:100],
            description=f"vibe_owner_id={n.owner_label} app={n.app_slug} managed_by=vibe-publisher",
        )
        if sa != n.runtime_sa_email:
            raise PublishError("unexpected runtime service account email")
        await self.cloud.allow_publisher_on_service_account(sa)
        if await self.cloud.grant_runtime_project_roles(sa, RUNTIME_PROJECT_ROLES):
            ctx.runtime_iam_changed = True
        await self.cloud.ensure_db_users(
            n.resource_id, runtime_role=n.db_runtime_role,
            runtime_sa_email=n.runtime_sa_email, db_url_secret=n.db_url_secret,
        )
        # Pre-warm the IAP-enabled Cloud Run service shell before `build_image` so GFE's IAP
        # policy propagation runs in parallel with Cloud Build, DB setup, and the real deploy.
        existing_svc = await self.cloud.get_service(n.resource_id)
        if existing_svc is not None:
            assert_owner(existing_svc.get("labels"), ctx.caller)
        else:
            await self.cloud.prewarm_iap_service(
                n.resource_id,
                labels={
                    "vibe_owner": n.owner_slug,
                    "vibe_owner_id": n.owner_label,
                    "vibe_app": n.app_slug,
                    "managed_by": "vibe-publisher",
                },
                runtime_sa_email=n.runtime_sa_email,
            )
        for member in self._desired_iap_members(ctx):
            for role in ACCESS_ROLES:
                if await self.cloud.grant_iap_access(n.resource_id, member=member, role=role):
                    ctx.iap_granted_at = time.monotonic()
        return {}

    async def _step_ensure_state_folder(self, ctx: _Ctx) -> dict:
        n = ctx.names
        await self.cloud.ensure_managed_folder(
            n.state_folder_object_prefix, member=f"serviceAccount:{n.runtime_sa_email}", role=STATE_FOLDER_ROLE
        )
        return {"state_folder": n.state_folder}

    # Steps 7-9: database ---------------------------------------------------------
    async def _step_apply_platform_sql(self, ctx: _Ctx) -> dict:
        bootstrap = (ASSETS / "platform_bootstrap_v2.sql").read_text(encoding="utf-8")
        roles = (ASSETS / "publisher_roles.sql").read_text(encoding="utf-8").replace(
            "__RUNTIME_ROLE__", naming.quote_ident(ctx.names.db_runtime_role)
        )
        await self.cloud.platform_transaction(ctx.names.resource_id, [(bootstrap, ()), (roles, ())])
        return {}

    async def _step_apply_migrations(self, ctx: _Ctx) -> dict:
        assert ctx.bundle is not None
        n = ctx.names
        rows = await self.cloud.platform_transaction(
            n.resource_id, [("SELECT filename, sha256 FROM _vibe_publish.schema_migrations", ())]
        )
        applied = {r["filename"]: r["sha256"] for r in (rows[0] if rows else [])}
        pending: list[tuple[str, str, str]] = []
        changed: list[str] = []
        for filename, sql in ctx.bundle.migrations:
            digest = hashlib.sha256(sql.encode("utf-8")).hexdigest()
            if filename in applied:
                if applied[filename] != digest:
                    changed.append(filename)
                continue
            pending.append((filename, sql, digest))
        if changed:
            nxt = f"{len(applied) + 1:04d}_<change>.sql"
            raise PolicyError(
                "these migrations are already live and can't be edited; restore them and put the "
                f"change in a new file such as migrations/{nxt}", changed
            )
        missing = sorted(set(applied) - {f for f, _ in ctx.bundle.migrations})
        if missing:
            ctx.notes.append(f"applied migrations missing from bundle (ignored): {', '.join(missing)}")
        if not pending:
            return {"applied": 0}

        role = naming.quote_ident(n.db_runtime_role)
        lock_token = secrets.token_hex(16)
        locked = await self.cloud.platform_transaction(n.resource_id, [(
            "INSERT INTO _vibe_publish.publish_lock (id, holder, expires_at) "
            "VALUES (1, $1, clock_timestamp() + INTERVAL '15 minutes') "
            "ON CONFLICT (id) DO UPDATE SET holder = EXCLUDED.holder, expires_at = EXCLUDED.expires_at "
            "WHERE _vibe_publish.publish_lock.expires_at < clock_timestamp() "
            "RETURNING holder",
            (lock_token,),
        )])
        if not locked or not locked[0]:
            raise ConflictError("another publish of this app is currently running migrations; wait a moment and retry")
        owner_sql = (ASSETS / "owner_policies.sql").read_text(encoding="utf-8")
        try:
            # PG 18 `WITH INHERIT FALSE, SET TRUE`: live app traffic sharing `role` NEVER inherits
            # DDL/owner privileges passively; only explicit `SET LOCAL ROLE vibe_app_owner` activates it.
            await self.cloud.platform_transaction(
                n.resource_id, [(f"GRANT vibe_app_owner TO {role} WITH INHERIT FALSE, SET TRUE", ())]
            )
            for filename, sql, digest in pending:
                # Owner convention runs atomically in the same transaction as each migration so a
                # table with `owner_email` never commits without FORCE ROW LEVEL SECURITY.
                await self._tenant_sql(ctx, f"migration {filename}", [
                    ("SET LOCAL ROLE vibe_app_owner", ()),
                    (f"SET LOCAL statement_timeout = '{MIGRATION_TIMEOUT}'", ()),
                    (sql, ()),
                    (owner_sql, ()),
                ])
                await self.cloud.platform_transaction(
                    n.resource_id,
                    [(
                        "INSERT INTO _vibe_publish.schema_migrations (filename, sha256, applied_by) "
                        "VALUES ($1, $2, $3)",
                        (filename, digest, ctx.caller.email),
                    )],
                )
        finally:
            await self.cloud.platform_transaction(n.resource_id, [
                (f"REVOKE vibe_app_owner FROM {role}", ()),
                ("DELETE FROM _vibe_publish.publish_lock WHERE holder = $1", (lock_token,)),
            ])
        return {"applied": len(pending)}

    @staticmethod
    def _topo_order_seeds(
        seeds: Sequence[tuple[str, list[dict]]], fk_edges: Sequence[tuple[str, str]]
    ) -> list[tuple[str, list[dict]]]:
        """Orders seed tables parent-before-child based on FK edges (stable alphabetical tie-break)."""
        by_name = dict(seeds)
        parents: dict[str, set[str]] = {t: set() for t in by_name}
        children: dict[str, set[str]] = {t: set() for t in by_name}
        for child, parent in fk_edges:
            if child in by_name and parent in by_name and child != parent:
                parents[child].add(parent)
                children[parent].add(child)
        ready = sorted(t for t, ps in parents.items() if not ps)
        ordered: list[str] = []
        while ready:
            cur = ready.pop(0)
            ordered.append(cur)
            for ch in sorted(children[cur]):
                parents[ch].discard(cur)
                if not parents[ch]:
                    ready.append(ch)
            ready.sort()
        # Any remaining tables (e.g. mutual FK cycle) keep deterministic alphabetical order.
        for t in sorted(by_name):
            if t not in ordered:
                ordered.append(t)
        return [(t, by_name[t]) for t in ordered]

    async def _step_import_seed(self, ctx: _Ctx) -> dict:
        assert ctx.bundle is not None
        if ctx.req.import_mode != "seed" or not ctx.bundle.seeds:
            return {"imported_tables": 0}
        n = ctx.names
        seeds = list(ctx.bundle.seeds)
        if len(seeds) > 1:
            fk_rows = await self.cloud.platform_transaction(
                n.resource_id,
                [(
                    "SELECT c.relname AS child, p.relname AS parent "
                    "FROM pg_constraint con "
                    "JOIN pg_class c ON c.oid = con.conrelid "
                    "JOIN pg_namespace cn ON cn.oid = c.relnamespace "
                    "JOIN pg_class p ON p.oid = con.confrelid "
                    "JOIN pg_namespace pn ON pn.oid = p.relnamespace "
                    "WHERE con.contype = 'f' AND cn.nspname = 'public' AND pn.nspname = 'public'",
                    (),
                )],
            )
            edges = [(r["child"], r["parent"]) for r in (fk_rows[0] if fk_rows else [])]
            seeds = self._topo_order_seeds(seeds, edges)
        imported = 0
        for table, rows in seeds:
            qtable = f"public.{naming.quote_ident(table)}"
            check = await self.cloud.platform_transaction(
                n.resource_id,
                [
                    ("SELECT to_regclass($1) IS NOT NULL AS present", (f"public.{table}",)),
                    ("SELECT count(*) AS n FROM _vibe_publish.seed_imports WHERE table_name = $1", (table,)),
                ],
            )
            if not check[0][0]["present"]:
                raise PolicyError(f"seed/{table}.jsonl has no matching table; create it in a migration first")
            if check[1][0]["n"]:
                ctx.notes.append(f"seed for {table} was already imported on an earlier publish; skipped")
                continue
            if not rows:
                continue
            columns = sorted({k for r in rows for k in r})
            bad = [c for c in columns if not COLUMN_RE.match(c)]
            if bad:
                raise PolicyError(f"seed/{table}.jsonl has invalid column names", bad)
            cols = ", ".join(naming.quote_ident(c) for c in columns)
            insert = (
                f"INSERT INTO {qtable} ({cols}) SELECT {cols} "
                f"FROM jsonb_populate_recordset(NULL::{qtable}, $1::jsonb)"
            )
            statements: list[Statement] = [
                ("SELECT set_config('app.iap_user_email', $1, true)", (ctx.caller.email,)),
                (f"SET LOCAL statement_timeout = '{MIGRATION_TIMEOUT}'", ()),
            ]
            for i in range(0, len(rows), SEED_BATCH_ROWS):
                statements.append((insert, (json.dumps(rows[i:i + SEED_BATCH_ROWS]),)))
            # Runs as the runtime login WITHOUT vibe_app_owner: FORCE RLS and Ring-2 apply.
            await self._tenant_sql(ctx, f"seed/{table}.jsonl", statements)
            await self.cloud.platform_transaction(
                n.resource_id,
                [(
                    "INSERT INTO _vibe_publish.seed_imports (table_name, row_count, imported_by) VALUES ($1, $2, $3)",
                    (table, len(rows), ctx.caller.email),
                )],
            )
            imported += 1
        return {"imported_tables": imported}

    async def _tenant_sql(self, ctx: _Ctx, label: str, statements: list[Statement]) -> None:
        """The ONLY path for tenant-authored SQL: a non-superuser login as the runtime role."""
        n = ctx.names
        try:
            await self.cloud.tenant_transaction(
                n.resource_id, runtime_sa_email=n.runtime_sa_email, db_role=n.db_runtime_role,
                statements=statements,
            )
        except Exception as exc:  # noqa: BLE001 - the owner's own SQL error is safe to show them
            raise PolicyError(f"{label} failed in your database (rolled back): {exc}") from exc

    # Steps 10-13: build, render, deploy, share -----------------------------------
    async def _step_build_image(self, ctx: _Ctx) -> dict:
        n = ctx.names
        source_url = await self.cloud.signed_url(ctx.staging_object, method="GET", ttl_s=3600)
        assert ctx.bundle is not None
        buildpacks = not ctx.bundle.has_dockerfile
        try:
            ctx.image_digest = await self.cloud.build_image(
                source_url=source_url,
                source_sha256=ctx.archive_sha256,
                image=n.image,
                labels={"vibe_owner_id": n.owner_label, "vibe_app": n.app_slug},
                buildpacks=buildpacks,
            )
        except BuildFailedError as exc:
            hint = [BUILDPACKS_HINT] if buildpacks else []
            raise PolicyError("your app failed to build; the end of the build log is in details",
                              hint + exc.log_tail) from exc
        if not ctx.image_digest.startswith(f"{n.image}@sha256:"):
            raise PublishError("build did not return a digest-pinned image for this app")
        return {"image": ctx.image_digest}

    async def _step_render_manifest(self, ctx: _Ctx) -> dict:
        ctx.manifest = render_manifest(ctx.names, self.settings, ctx.image_digest, self._today().isoformat())
        return {}

    async def _step_deploy(self, ctx: _Ctx) -> dict:
        n = ctx.names
        service = await self.cloud.get_service(n.resource_id)  # TOCTOU re-check right before deploy
        if service is not None:
            assert_owner(service.get("labels"), ctx.caller)
        db_iam_verified = False
        if ctx.runtime_iam_changed or ctx.cluster_created:
            # Verify the runtime SA passes AlloyDB's IAM check BEFORE launching the Cloud Run
            # revision so alloydb-proxy never starts against an unpropagated SA.
            await self.cloud.wait_runtime_db_ready(
                n.resource_id,
                runtime_sa_email=n.runtime_sa_email,
                db_role=n.db_runtime_role,
                timeout_s=300.0,
            )
            db_iam_verified = True
            service = await self.cloud.get_service(n.resource_id)  # re-verify ownership after wait
            if service is not None:
                assert_owner(service.get("labels"), ctx.caller)
        try:
            ctx.url = await self.cloud.deploy_service(n.resource_id, ctx.manifest, exists=service is not None)
        except DeployFailedError as exc:
            raise PolicyError(
                "your app was built but did not start (it must listen on $PORT and answer "
                "GET /_vibe/alive); the end of its log is in details",
                [exc.reason] + exc.log_tail,
            ) from exc
        out: dict[str, Any] = {"url": ctx.url}
        if db_iam_verified:
            out["db_iam_verified"] = True
        return out

    async def _step_grant_access(self, ctx: _Ctx) -> dict:
        n = ctx.names
        members = self._desired_iap_members(ctx)
        for member in members:
            for role in ACCESS_ROLES:
                if await self.cloud.grant_iap_access(n.resource_id, member=member, role=role):
                    ctx.iap_granted_at = time.monotonic()

        waited_s = 0.0
        if ctx.iap_granted_at is not None and ctx.url:
            await self.cloud.wait_iap_edge_ready(ctx.url, timeout_s=30.0)
            remaining = self.settings.iap_propagation_wait_s - (time.monotonic() - ctx.iap_granted_at)
            if remaining > 0:
                await asyncio.sleep(remaining)
                waited_s = round(remaining, 1)

        out: dict[str, Any] = {"shared_with": members}
        if waited_s > 0:
            out["iap_waited_s"] = waited_s
        return out

    # ------------------------------------------------------------------ app admin
    def _names(self, caller: Caller, app: str) -> naming.AppNames:
        try:
            return naming.derive(caller.email, naming.normalize_app_name(app),
                                 project_id=self.settings.project_id,
                                 region=self.settings.region, state_bucket=self.settings.state_bucket)
        except naming.NamingError as exc:
            raise PolicyError(str(exc)) from exc

    async def _owned_service(self, caller: Caller, app: str) -> tuple[naming.AppNames, dict]:
        names = self._names(caller, app)
        service = await self.cloud.get_service(names.resource_id)
        if service is None:
            raise NotFoundError("no published app with that name")
        assert_owner(service.get("labels"), caller)
        return names, service

    async def list_apps(self, caller: Caller) -> list[dict[str, Any]]:
        today = self._today()
        apps = []
        for svc in await self.cloud.list_services(caller.owner_label):
            labels = svc.get("labels") or {}
            if labels.get("vibe_owner_id") != caller.owner_label:
                continue  # defense in depth: never trust the list filter alone
            published = labels.get("vibe_published")
            if not published:
                continue  # ignore pre-warmed IAP shells that never completed deploy
            stale = False
            try:
                stale = (today - dt.date.fromisoformat(published)).days > STALE_AFTER_DAYS
            except ValueError:
                published = None
            app_slug = labels.get("vibe_app")
            resource_id = svc.get("name")
            entry: dict[str, Any] = {
                "app": app_slug,
                "resource": resource_id,
                "url": svc.get("url"),
                "published": published,
                "stale": stale,
                "project": self.settings.project_id,
                "region": self.settings.region,
                "db_cluster": resource_id,
                "db_instance": "primary",
                "database": "postgres",
            }
            if resource_id:
                entry["db_instance_uri"] = (
                    f"projects/{self.settings.project_id}/locations/{self.settings.region}"
                    f"/clusters/{resource_id}/instances/primary"
                )
            if app_slug:
                try:
                    n = self._names(caller, app_slug)
                    entry["runtime_sa"] = n.runtime_sa_email
                    entry["db_runtime_role"] = n.db_runtime_role
                    entry["state_folder"] = n.state_folder
                except PolicyError:
                    pass
            apps.append(entry)
        return sorted(apps, key=lambda a: a["app"] or "")

    async def share(self, caller: Caller, app: str, share: str) -> dict[str, Any]:
        member = resolve_share(share, self.settings)
        names, _ = await self._owned_service(caller, app)
        for role in ACCESS_ROLES:
            await self.cloud.grant_iap_access(names.resource_id, member=member, role=role)
        return {"app": names.app_slug, "shared_with": member}

    async def unpublish(self, caller: Caller, app: str) -> dict[str, Any]:
        names, _ = await self._owned_service(caller, app)
        await self.cloud.delete_service(names.resource_id)
        return {"app": names.app_slug, "unpublished": True,
                "note": "the database and state folder are kept; publish again to restore the app"}

    async def stage_upload(self, caller: Caller, src: Path) -> str:
        """Direct (multipart) upload: the publisher itself writes the caller's staging object."""
        if src.stat().st_size > uploads.MAX_DIRECT_BYTES:
            raise PublishError("bundle is larger than 30 MB; use POST /v1/uploads for big bundles")
        upload_id = uploads.new_upload_id()
        await self.cloud.upload_object(uploads.staging_object(caller.owner_label, upload_id), src)
        return upload_id

    async def app_info(self, caller: Caller, app: str) -> dict[str, Any]:
        names, service = await self._owned_service(caller, app)
        schema_sql = (
            "SELECT c.relname AS table_name, "
            "c.relrowsecurity AS rls_enabled, "
            "c.relforcerowsecurity AS rls_forced, "
            "COALESCE(("
            "  SELECT string_agg(a.attname || ' ' || format_type(a.atttypid, a.atttypmod), ', ' ORDER BY a.attnum) "
            "    FROM pg_attribute a "
            "   WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped"
            "), '') AS columns, "
            "COALESCE(("
            "  SELECT string_agg(i.indexname, ', ' ORDER BY i.indexname) "
            "    FROM pg_indexes i "
            "   WHERE i.schemaname = 'public' AND i.tablename = c.relname"
            "), '') AS indexes "
            "FROM pg_class c "
            "JOIN pg_namespace ns ON ns.oid = c.relnamespace "
            "WHERE ns.nspname = 'public' AND c.relkind IN ('r', 'p') "
            "ORDER BY c.relname"
        )
        rows = await self.cloud.platform_transaction(
            names.resource_id,
            [
                ("SELECT filename, sha256 FROM _vibe_publish.schema_migrations ORDER BY filename", ()),
                (schema_sql, ()),
            ],
        )
        labels = service.get("labels") or {}
        migrations = [{"filename": r["filename"], "sha256": r["sha256"]} for r in (rows[0] if rows else [])]
        tables = [
            {
                "name": r["table_name"],
                "rls_enabled": bool(r.get("rls_enabled")),
                "rls_forced": bool(r.get("rls_forced")),
                "columns": [c.strip() for c in str(r.get("columns") or "").split(",") if c.strip()],
                "indexes": [i.strip() for i in str(r.get("indexes") or "").split(",") if i.strip()],
            }
            for r in (rows[1] if len(rows) > 1 else [])
        ]
        return {
            "app": names.app_slug,
            "resource": names.resource_id,
            "url": service.get("url"),
            "published": labels.get("vibe_published"),
            "project": self.settings.project_id,
            "region": self.settings.region,
            "db_cluster": names.resource_id,
            "db_instance": "primary",
            "db_instance_uri": names.instance_uri,
            "database": "postgres",
            "db_runtime_role": names.db_runtime_role,
            "runtime_sa": names.runtime_sa_email,
            "state_folder": names.state_folder,
            "migrations": migrations,
            "tables": tables,
        }

    async def logs(self, caller: Caller, app: str, *, since_minutes: int = 15, limit: int = 200) -> dict[str, Any]:
        """Recent log lines of ONE owned app. Ownership is checked before the read (Z3 T19)."""
        if not (1 <= since_minutes <= LOG_MAX_SINCE_MIN and 1 <= limit <= LOG_MAX_LINES):
            raise PolicyError(f"since_minutes must be 1..{LOG_MAX_SINCE_MIN} and limit 1..{LOG_MAX_LINES}")
        names, _ = await self._owned_service(caller, app)
        lines = await self.cloud.read_logs(names.resource_id, since_s=since_minutes * 60, limit=limit)
        return {"app": names.app_slug, "since_minutes": since_minutes, "lines": lines}
