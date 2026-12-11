"""`Cloud` implementation over Google Cloud REST APIs (runs inside the publisher service).

NOTE: this adapter is exercised only against fakes in CI. It encodes the request shapes from
public API references (AlloyDB v1beta Express, IAM, CRM v3, GCS JSON + managed folders,
Cloud Build v1, Cloud Run Knative v1 + v2, IAP v1) and must be smoke-tested against a real
Housing Project before production use (see publisher/README.md, "Live E2E").
"""

from __future__ import annotations

import asyncio
import base64
import datetime as dt
import json
import re
import secrets
import time
from pathlib import Path
from typing import Any, Callable, Sequence
from urllib.parse import quote, urlparse

import yaml

from .cloud import AlreadyExistsError, BuildFailedError, DeployFailedError, QuotaExceededError, Statement
from .lint import CANONICAL_NAME_RE
from .settings import Settings
from .uploads import MAX_COMPRESSED_BYTES

CLOUD_PLATFORM = "https://www.googleapis.com/auth/cloud-platform"
ALLOYDB = "https://alloydb.googleapis.com/v1beta"
IAM = "https://iam.googleapis.com/v1"
CRM = "https://cloudresourcemanager.googleapis.com/v3"
GCS = "https://storage.googleapis.com/storage/v1"
GCS_DL = "https://storage.googleapis.com/download/storage/v1"
BUILD = "https://cloudbuild.googleapis.com/v1"
RUN2 = "https://run.googleapis.com/v2"
IAP = "https://iap.googleapis.com/v1"
LOGGING = "https://logging.googleapis.com/v2"
DNS = "https://dns.googleapis.com/dns/v1"
SECRET_MANAGER = "https://secretmanager.googleapis.com/v1"
INVOKER = "roles/run.invoker"


def _gen_db_password() -> str:
    """256-bit URL-safe password meeting AlloyDB's complexity policy (no percent-encoding needed)."""
    return f"vA1-{secrets.token_hex(24)}_9z"


class CloudApiError(RuntimeError):
    def __init__(self, method: str, url: str, status: int, body: str):
        super().__init__(f"{method} {url.split('?')[0]} -> HTTP {status}: {' '.join(body.split())[:800]}")
        self.status = status


_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:+-]{1,64}$")
_BUILD_ID_RE = re.compile(r"^[0-9a-fA-F-]{8,64}$")


def service_log_filter(project_id: str, region: str, resource_id: str, since_iso: str) -> str:
    """Builds the Cloud Logging filter for ONE canonical app service (Z3 T19).

    Every interpolated token is validated against a quote/space-free grammar before string
    assembly, so no caller input can inject `OR`, wildcards, or another service's name.
    """
    if not CANONICAL_NAME_RE.match(resource_id or "") or "--" in resource_id.split("--", 2)[-1]:
        raise ValueError(f"refusing log query for non-canonical service {resource_id!r}")
    for name, val in (("project_id", project_id), ("region", region), ("since_iso", since_iso)):
        if not _SAFE_TOKEN_RE.match(val or ""):
            raise ValueError(f"unsafe {name} token in log filter")
    return (
        'resource.type="cloud_run_revision"'
        f' AND resource.labels.project_id="{project_id}"'
        f' AND resource.labels.location="{region}"'
        f' AND resource.labels.service_name="{resource_id}"'
        f' AND timestamp>="{since_iso}"'
        ' AND NOT logName:"cloudaudit.googleapis.com"'
    )


def build_log_filter(build_id: str) -> str:
    if not _BUILD_ID_RE.match(build_id or ""):
        raise ValueError("invalid build id")
    return f'resource.type="build" AND resource.labels.build_id="{build_id}"'


def _format_entry_text(entry: dict) -> str:
    if "textPayload" in entry:
        text = str(entry["textPayload"])
    elif "jsonPayload" in entry:
        text = json.dumps(entry["jsonPayload"], ensure_ascii=False, sort_keys=True)
    else:
        text = str(entry.get("protoPayload") or "")
    return text.rstrip("\r\n")[:1000]


def _q(segment: str) -> str:
    return quote(segment, safe="")


def _add_member(policy: dict, role: str, member: str) -> bool:
    for b in policy.setdefault("bindings", []):
        if b.get("role") == role and "condition" not in b:
            if member in b.setdefault("members", []):
                return False
            b["members"].append(member)
            return True
    policy["bindings"].append({"role": role, "members": [member]})
    return True


class GcpCloud:
    def __init__(self, settings: Settings, credentials: Any | None = None):
        import google.auth
        from google.auth.transport.requests import AuthorizedSession

        if credentials is None:
            credentials, _ = google.auth.default(scopes=[CLOUD_PLATFORM])
        self.s = settings
        self.creds = credentials
        self.http = AuthorizedSession(credentials)
        self.parent = f"projects/{settings.project_id}/locations/{settings.region}"

    # ------------------------------------------------------------------ plumbing
    def _call_sync(self, method: str, url: str, *, ok404: bool = False, **kw: Any) -> dict | None:
        resp = self.http.request(method, url, timeout=kw.pop("timeout", 60), **kw)
        if resp.status_code == 404 and ok404:
            return None
        if resp.status_code == 409:
            raise AlreadyExistsError(url)
        if resp.status_code == 429:
            msg = ""
            try:
                msg = str((resp.json().get("error") or {}).get("message") or "")
            except Exception:  # noqa: BLE001
                pass
            raise QuotaExceededError(msg or "GCP quota limit exceeded (HTTP 429)")
        if resp.status_code >= 400:
            raise CloudApiError(method, url, resp.status_code, resp.text)
        return resp.json() if resp.content else {}

    async def _call(self, method: str, url: str, **kw: Any) -> dict | None:
        return await asyncio.to_thread(self._call_sync, method, url, **kw)

    async def _wait(self, op: dict, base: str, *, timeout_s: int = 1800,
                    return_op_on_error: bool = False) -> dict:
        deadline = time.monotonic() + timeout_s
        delay = 1.0
        while not op.get("done"):
            if time.monotonic() > deadline:
                raise TimeoutError(f"operation {op.get('name')} timed out")
            await asyncio.sleep(delay)
            delay = min(delay * 1.5, 10.0)
            op = await self._call("GET", f"{base}/{op['name']}") or {}
        if "error" in op:
            if return_op_on_error:
                return op
            raise RuntimeError(f"operation {op.get('name')} failed: {op['error']}")
        return op.get("response", {})

    async def _update_policy(self, get_url: str, set_url: str, mutate, *, get_body: dict | None = None,
                             method_get: str = "POST", method_set: str = "POST", wrap: bool = True) -> bool:
        for attempt in range(6):
            policy = await self._call(method_get, get_url, json=get_body) if method_get == "POST" \
                else await self._call(method_get, get_url)
            policy = policy or {}
            if not mutate(policy):
                return False
            try:
                await self._call(method_set, set_url, json={"policy": policy} if wrap else policy)
                return True
            except AlreadyExistsError:  # 409 = etag conflict; re-read and retry
                await asyncio.sleep(0.5 * (attempt + 1))
        raise RuntimeError(f"IAM policy update kept conflicting: {set_url}")

    # ------------------------------------------------------------------ storage
    def _obj_url(self, path: str) -> str:
        return f"{GCS}/b/{self.s.state_bucket}/o/{_q(path)}"

    async def object_exists(self, path: str) -> bool:
        return await self._call("GET", self._obj_url(path), ok404=True) is not None

    async def upload_object(self, path: str, src: Path) -> None:
        def _up() -> None:
            from google.api_core.exceptions import PreconditionFailed
            from google.cloud import storage

            blob = storage.Client(project=self.s.project_id, credentials=self.creds) \
                .bucket(self.s.state_bucket).blob(path)
            try:
                blob.upload_from_filename(str(src), content_type="application/gzip", if_generation_match=0)
            except PreconditionFailed as exc:
                raise AlreadyExistsError(path) from exc
        await asyncio.to_thread(_up)

    async def download_object(self, path: str, dest: Path) -> None:
        def _dl() -> None:
            url = f"{GCS_DL}/b/{self.s.state_bucket}/o/{_q(path)}?alt=media"
            with self.http.get(url, stream=True, timeout=120) as resp:
                if resp.status_code >= 400:
                    raise CloudApiError("GET", url, resp.status_code, resp.text)
                total = 0
                with dest.open("wb") as fh:
                    for chunk in resp.iter_content(1 << 20):
                        total += len(chunk)
                        if total > MAX_COMPRESSED_BYTES:
                            raise ValueError("source bundle exceeds 50 MB compressed")
                        fh.write(chunk)
        await asyncio.to_thread(_dl)

    async def delete_object(self, path: str) -> None:
        await self._call("DELETE", self._obj_url(path), ok404=True)

    async def signed_url(self, path: str, *, method: str, ttl_s: int, content_type: str | None = None,
                         headers: dict[str, str] | None = None) -> str:
        def _sign() -> str:
            from google.auth.transport.requests import Request
            from google.cloud import storage

            if not self.creds.valid:
                self.creds.refresh(Request())
            blob = storage.Client(project=self.s.project_id, credentials=self.creds) \
                .bucket(self.s.state_bucket).blob(path)
            return blob.generate_signed_url(
                version="v4", expiration=dt.timedelta(seconds=ttl_s), method=method,
                content_type=content_type, headers=headers,
                service_account_email=self.s.publisher_sa, access_token=self.creds.token,
            )
        return await asyncio.to_thread(_sign)

    # ------------------------------------------------------------------ Secret Manager
    def _secret(self, secret_id: str) -> str:
        return f"projects/{self.s.project_id}/secrets/{secret_id}"

    async def _read_secret(self, secret_id: str) -> str | None:
        resp = await self._call("GET", f"{SECRET_MANAGER}/{self._secret(secret_id)}/versions/latest:access",
                                ok404=True)
        if not resp:
            return None
        raw = ((resp.get("payload") or {}).get("data")) or ""
        return base64.b64decode(raw).decode("utf-8")

    async def _ensure_secret(
        self, secret_id: str, value_factory: Callable[[], str], *,
        accessor_member: str | None = None, labels: dict[str, str] | None = None,
    ) -> str:
        base = f"{SECRET_MANAGER}/projects/{self.s.project_id}/secrets"
        try:
            body: dict[str, Any] = {"replication": {"automatic": {}}}
            if labels:
                body["labels"] = labels
            await self._call("POST", f"{base}?secretId={_q(secret_id)}", json=body)
        except AlreadyExistsError:
            pass
        val = await self._read_secret(secret_id)
        if val is None:
            val = value_factory()
            encoded = base64.b64encode(val.encode("utf-8")).decode("ascii")
            await self._call("POST", f"{SECRET_MANAGER}/{self._secret(secret_id)}:addVersion",
                             json={"payload": {"data": encoded}})
        if accessor_member:
            sec = f"{SECRET_MANAGER}/{self._secret(secret_id)}"
            await self._update_policy(
                f"{sec}:getIamPolicy", f"{sec}:setIamPolicy",
                lambda p: _add_member(p, "roles/secretmanager.secretAccessor", accessor_member),
                method_get="GET",
            )
        return val

    # ------------------------------------------------------------------ AlloyDB Express
    def _cluster(self, rid: str) -> str:
        return f"{self.parent}/clusters/{rid}"

    async def get_cluster(self, resource_id: str) -> dict | None:
        c = await self._call("GET", f"{ALLOYDB}/{self._cluster(resource_id)}", ok404=True)
        return None if c is None else {"name": resource_id, "labels": c.get("labels") or {}}

    async def create_cluster(self, resource_id: str, labels: dict[str, str]) -> None:
        # Publisher-only admin password (never granted to any runtime SA).
        admin_pw = await self._ensure_secret(f"{resource_id}--db-admin", _gen_db_password, labels=labels)
        cluster = {
            "databaseVersion": "POSTGRES_18",
            "expressConfig": {"enabled": True},
            "pscConfig": {"pscEnabled": True},
            "initialUser": {"password": admin_pw},
            "labels": labels,
        }
        op = await self._call("POST", f"{ALLOYDB}/{self.parent}/clusters?clusterId={resource_id}", json=cluster)
        await self._wait(op or {}, ALLOYDB)
        instance = {
            "instanceType": "PRIMARY",
            "availabilityType": "ZONAL",
            "machineConfig": {"cpuCount": 1},
            # Omit alloydb.iam_authentication: Express warm-pool instances take 2-5 min to SIGHUP
            # that flag, whereas built-in users over mTLS PSC work immediately once PSC is ACTIVE.
            "databaseFlags": {
                "google_ml_integration.enable_model_support": "on",
                "google_ml_integration.enable_ai_query_engine": "on",
            },
            "pscInstanceConfig": {
                "allowedConsumerProjects": [self.s.project_id],
                "pscAutoConnections": [{
                    "consumerProject": self.s.project_id,
                    "consumerNetwork": self.s.vpc_network if self.s.vpc_network.startswith("projects/")
                    else f"projects/{self.s.project_id}/global/networks/{self.s.vpc_network}",
                }],
            },
            "labels": labels,
        }
        try:
            op = await self._call("POST", f"{ALLOYDB}/{self._cluster(resource_id)}/instances?instanceId=primary",
                                  json=instance)
            await self._wait(op or {}, ALLOYDB)
        except AlreadyExistsError:
            pass
        # PSC activates asynchronously (~40s) while build_image runs; _run_statements ensures DNS.

    async def _ensure_psc_dns(self, resource_id: str) -> None:
        """Waits for AlloyDB auto-PSC endpoint IP and writes the private A record for `pscDnsName`."""
        if not self.s.psc_dns_zone:
            return
        inst_url = f"{ALLOYDB}/{self._cluster(resource_id)}/instances/primary"
        psc_dns, ip = "", ""
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            inst = await self._call("GET", inst_url) or {}
            psc = inst.get("pscInstanceConfig") or {}
            psc_dns = str(psc.get("pscDnsName") or "")
            conns = psc.get("pscAutoConnections") or []
            active = [c for c in conns if c.get("ipAddress") and c.get("status") == "ACTIVE"]
            if psc_dns and active:
                ip = str(active[0]["ipAddress"])
                break
            await asyncio.sleep(3)
        if not (psc_dns and ip):
            raise RuntimeError(f"AlloyDB PSC endpoint for {resource_id} did not become ACTIVE with an IP")
        if not psc_dns.endswith("."):
            psc_dns += "."
        rr_base = f"{DNS}/projects/{self.s.project_id}/managedZones/{self.s.psc_dns_zone}/rrsets"
        existing = await self._call("GET", f"{rr_base}/{_q(psc_dns)}/A", ok404=True)
        if existing and existing.get("rrdatas") == [ip]:
            return
        body = {"name": psc_dns, "type": "A", "ttl": 30, "rrdatas": [ip]}
        if existing:
            await self._call("PATCH", f"{rr_base}/{_q(psc_dns)}/A", json=body)
        else:
            try:
                await self._call("POST", rr_base, json=body)
            except AlreadyExistsError:
                pass

    async def ensure_db_users(
        self, resource_id: str, *, runtime_role: str, runtime_sa_email: str, db_url_secret: str
    ) -> None:
        db_url = await self._ensure_secret(
            db_url_secret,
            lambda: f"postgresql://{runtime_role}:{_gen_db_password()}@127.0.0.1:5432/postgres?connect_timeout=35",
            accessor_member=f"serviceAccount:{runtime_sa_email}",
        )
        runtime_pw = urlparse(db_url).password or ""
        base = f"{ALLOYDB}/{self._cluster(resource_id)}/users"
        if await self._call("GET", f"{base}/{_q(runtime_role)}", ok404=True) is None:
            try:
                await self._call("POST", f"{base}?userId={_q(runtime_role)}", json={
                    "userType": "ALLOYDB_BUILT_IN",
                    "password": runtime_pw,
                    "databaseRoles": [],
                })
            except AlreadyExistsError:
                pass

    _db_connect_timeout_s: float = 180.0
    _db_connect_retry_delay_s: float = 3.0

    @staticmethod
    def _is_transient_db_connect_error(exc: BaseException) -> bool:
        if isinstance(exc, (ConnectionRefusedError, TimeoutError, OSError)):
            return True
        return type(exc).__name__ in {
            "CannotConnectNowError",
            "RefreshError",
        }

    async def _run_statements(self, resource_id: str, user: str, password: str,
                              statements: Sequence[Statement]) -> list[list[dict]]:
        from google.cloud.alloydbconnector import AsyncConnector

        await self._ensure_psc_dns(resource_id)
        uri = f"{self._cluster(resource_id)}/instances/primary"
        deadline = time.monotonic() + self._db_connect_timeout_s
        delay = self._db_connect_retry_delay_s
        while True:
            # Retry transient connect errors (fresh private DNS propagation / Express cold wake)
            # before opening any transaction; never retry SQL execution.
            async with AsyncConnector(credentials=self.creds, enable_iam_auth=False, ip_type="PSC",
                                      refresh_strategy="lazy") as connector:
                try:
                    conn = await connector.connect(uri, "asyncpg", user=user, password=password, db="postgres")
                except Exception as exc:
                    if not self._is_transient_db_connect_error(exc) or time.monotonic() >= deadline:
                        raise
                else:
                    out: list[list[dict]] = []
                    try:
                        async with conn.transaction():
                            for sql, args in statements:
                                head = sql.lstrip().split(None, 1)[0].upper() if sql.strip() else ""
                                if args or head in {"SELECT", "WITH"}:
                                    out.append([dict(r) for r in await conn.fetch(sql, *args)])
                                else:  # simple-query protocol: multi-statement scripts allowed
                                    await conn.execute(sql)
                                    out.append([])
                    finally:
                        await conn.close()
                    return out
            await asyncio.sleep(delay)
            delay = min(delay * 1.25, 10.0)

    async def platform_transaction(self, resource_id: str, statements: Sequence[Statement]) -> list[list[dict]]:
        admin_pw = await self._read_secret(f"{resource_id}--db-admin")
        if not admin_pw:
            raise RuntimeError(f"missing admin credential secret for {resource_id}")
        return await self._run_statements(resource_id, "postgres", admin_pw, statements)

    async def tenant_transaction(self, resource_id: str, *, runtime_sa_email: str, db_role: str,
                                 statements: Sequence[Statement]) -> list[list[dict]]:
        expected_role = runtime_sa_email.split("@", 1)[0].replace("-", "_")
        if db_role != expected_role or db_role == "postgres":
            raise ValueError("tenant login role must be the app's non-superuser runtime DB role")
        db_url = await self._read_secret(f"{resource_id}--db-url")
        parsed = urlparse(db_url or "")
        if parsed.username != db_role or not parsed.password:
            raise RuntimeError(f"runtime credential secret mismatch for {resource_id}")
        return await self._run_statements(resource_id, db_role, parsed.password, statements)

    async def wait_runtime_db_ready(
        self, resource_id: str, *, runtime_sa_email: str, db_role: str, timeout_s: float = 300.0
    ) -> None:
        """Verifies a freshly granted runtime SA passes AlloyDB's IAM check end-to-end.

        Impersonates `runtime_sa_email` (using `sa-vibe-publisher`'s scoped TokenCreator grant)
        and runs `SELECT 1` over PSC with `AsyncConnector` — exercising the exact same
        `roles/alloydb.client` + `roles/serviceusage.serviceUsageConsumer` + server-side
        AlloyDB Auth Proxy IAM check path that the Cloud Run sidecar uses.
        """
        from google.auth import impersonated_credentials
        from google.cloud.alloydbconnector import AsyncConnector

        expected_role = runtime_sa_email.split("@", 1)[0].replace("-", "_")
        if db_role != expected_role or db_role == "postgres":
            raise ValueError("runtime DB readiness check must use the app's non-superuser runtime DB role")
        db_url = await self._read_secret(f"{resource_id}--db-url")
        parsed = urlparse(db_url or "")
        if parsed.username != db_role or not parsed.password:
            raise RuntimeError(f"runtime credential secret mismatch for {resource_id}")

        await self._ensure_psc_dns(resource_id)
        uri = f"{self._cluster(resource_id)}/instances/primary"
        deadline = time.monotonic() + max(1.0, timeout_s)
        delay = 4.0
        consecutive_ok = 0
        while True:
            imp_creds = impersonated_credentials.Credentials(
                source_credentials=self.creds,
                target_principal=runtime_sa_email,
                target_scopes=["https://www.googleapis.com/auth/cloud-platform"],
                lifetime=300,
            )
            async with AsyncConnector(
                credentials=imp_creds, enable_iam_auth=False, ip_type="PSC", refresh_strategy="lazy"
            ) as connector:
                try:
                    conn = await connector.connect(
                        uri, "asyncpg", user=db_role, password=parsed.password, db="postgres"
                    )
                    try:
                        await conn.fetchval("SELECT 1")
                    finally:
                        await conn.close()
                    consecutive_ok += 1
                    if consecutive_ok >= 2:
                        return
                    await asyncio.sleep(2.0)
                    continue
                except Exception as exc:  # noqa: BLE001 - retry transient IAM/PSC propagation errors
                    consecutive_ok = 0
                    if time.monotonic() >= deadline:
                        raise RuntimeError(
                            f"runtime service account {runtime_sa_email} could not connect to AlloyDB "
                            f"after {int(timeout_s)}s: {exc}"
                        ) from exc
            await asyncio.sleep(delay)
            delay = min(delay * 1.25, 10.0)

    # ------------------------------------------------------------------ IAM & storage folders
    async def ensure_service_account(self, account_id: str, *, display_name: str, description: str) -> str:
        email = f"{account_id}@{self.s.project_id}.iam.gserviceaccount.com"
        try:
            await self._call("POST", f"{IAM}/projects/{self.s.project_id}/serviceAccounts", json={
                "accountId": account_id,
                "serviceAccount": {"displayName": display_name, "description": description},
            })
        except AlreadyExistsError:
            pass
        for _ in range(10):  # IAM is eventually consistent right after creation
            if await self._call("GET", f"{IAM}/projects/{self.s.project_id}/serviceAccounts/{email}", ok404=True):
                return email
            await asyncio.sleep(2)
        raise RuntimeError(f"service account {email} not visible after creation")

    async def allow_publisher_on_service_account(self, sa_email: str) -> None:
        base = f"{IAM}/projects/{self.s.project_id}/serviceAccounts/{sa_email}"
        member = f"serviceAccount:{self.s.publisher_sa}"

        def mutate(p: dict) -> bool:
            changed = _add_member(p, "roles/iam.serviceAccountUser", member)
            return _add_member(p, "roles/iam.serviceAccountTokenCreator", member) or changed
        await self._update_policy(f"{base}:getIamPolicy", f"{base}:setIamPolicy", mutate)

    async def grant_runtime_project_roles(self, sa_email: str, roles: Sequence[str]) -> bool:
        base = f"{CRM}/projects/{self.s.project_id}"
        member = f"serviceAccount:{sa_email}"

        def mutate(p: dict) -> bool:
            p["version"] = 3  # keep conditional bindings intact
            changed = False
            for role in roles:
                changed = _add_member(p, role, member) or changed
            return changed
        return await self._update_policy(
            f"{base}:getIamPolicy", f"{base}:setIamPolicy", mutate,
            get_body={"options": {"requestedPolicyVersion": 3}},
        )

    async def ensure_managed_folder(self, prefix: str, *, member: str, role: str) -> None:
        base = f"{GCS}/b/{self.s.state_bucket}/managedFolders"
        try:
            await self._call("POST", base, json={"name": prefix})
        except AlreadyExistsError:
            pass
        iam = f"{base}/{_q(prefix)}/iam"

        def mutate(p: dict) -> bool:
            return _add_member(p, role, member)
        await self._update_policy(iam, iam, mutate, method_get="GET", method_set="PUT", wrap=False)

    # ------------------------------------------------------------------ build
    async def build_image(self, *, source_url: str, source_sha256: str, image: str,
                          labels: dict[str, str], buildpacks: bool = False) -> str:
        tag = f"{image}:{source_sha256[:16]}"
        fetch = (
            "set -euo pipefail; "
            "curl -fsSL --max-filesize 52428800 \"$$SRC_URL\" -o /workspace/src.tgz; "
            "echo \"$$SRC_SHA256  /workspace/src.tgz\" | sha256sum -c -; "
            "mkdir -p /workspace/src; tar -xzf /workspace/src.tgz -C /workspace/src --no-same-owner; "
            "rm -f /workspace/src.tgz"
        )
        compile_steps = (
            [
                {"name": self.s.pack_image, "entrypoint": "pack",
                 "args": ["build", tag, "--path", "/workspace/src", "--builder", self.s.buildpacks_builder,
                          "--network", "cloudbuild", "--publish"]},
                {"name": "gcr.io/cloud-builders/docker", "args": ["pull", tag]},
            ]
            if buildpacks
            else [{"name": "gcr.io/cloud-builders/docker", "args": ["build", "-t", tag, "/workspace/src"]}]
        )
        build = {
            "steps": [
                {"name": "gcr.io/cloud-builders/gcloud", "entrypoint": "bash", "args": ["-c", fetch],
                 "env": [f"SRC_URL={source_url}", f"SRC_SHA256={source_sha256}"]},
                *compile_steps,
            ],
            "images": [tag],
            "serviceAccount": f"projects/{self.s.project_id}/serviceAccounts/{self.s.builder_sa}",
            "options": {"logging": "CLOUD_LOGGING_ONLY", "substitutionOption": "ALLOW_LOOSE"},
            "timeout": "1200s",
            "tags": [f"{k}-{v}"[:128] for k, v in sorted(labels.items())],
        }
        op = await self._call("POST", f"{BUILD}/{self.parent}/builds", json=build)
        meta_build = ((op or {}).get("metadata") or {}).get("build") or {}
        bid = str(meta_build.get("id") or "")
        if not bid:
            raise RuntimeError("Cloud Build did not return a build id")
        # Poll the regional Build resource directly (global `operations/...` 404s for regional builds).
        deadline = time.monotonic() + 1500
        delay = 2.0
        result = meta_build
        while result.get("status") in (None, "", "STATUS_UNKNOWN", "PENDING", "QUEUED", "WORKING"):
            if time.monotonic() > deadline:
                raise TimeoutError(f"build {bid} timed out")
            await asyncio.sleep(delay)
            delay = min(delay * 1.4, 8.0)
            result = await self._call("GET", f"{BUILD}/{self.parent}/builds/{bid}") or {}
        status = result.get("status") or "UNKNOWN"
        if status != "SUCCESS":
            tail = await self._safe_build_log_tail(bid)
            msg = result.get("statusDetail") or f"build {bid} finished with status {status}"
            raise BuildFailedError(bid, tail or [str(msg)])
        for img in (result.get("results") or {}).get("images", []):
            if img.get("name") == tag and str(img.get("digest", "")).startswith("sha256:"):
                return f"{image}@{img['digest']}"
        raise RuntimeError("build succeeded but returned no image digest")

    # ------------------------------------------------------------------ Cloud Run + IAP
    def _svc(self, rid: str) -> str:
        return f"{self.parent}/services/{rid}"

    @staticmethod
    def _norm_service(svc: dict) -> dict:
        return {"name": svc.get("name", "").rsplit("/", 1)[-1], "labels": svc.get("labels") or {},
                "url": svc.get("uri")}

    async def get_service(self, resource_id: str) -> dict | None:
        svc = await self._call("GET", f"{RUN2}/{self._svc(resource_id)}", ok404=True)
        return None if svc is None else self._norm_service(svc)

    async def _set_iap_only_invoker(self, resource_id: str) -> None:
        # Only the IAP service agent may invoke app services (Z3 T18): replace, never append.
        iap_agent = f"serviceAccount:service-{self.s.project_number}@gcp-sa-iap.iam.gserviceaccount.com"
        base = f"{RUN2}/{self._svc(resource_id)}"

        def mutate(p: dict) -> bool:
            others = [b for b in p.get("bindings", []) if b.get("role") != INVOKER]
            p["bindings"] = others + [{"role": INVOKER, "members": [iap_agent]}]
            return True
        await self._update_policy(f"{base}:getIamPolicy", f"{base}:setIamPolicy", mutate, method_get="GET")

    async def prewarm_iap_service(
        self, resource_id: str, *, labels: dict[str, str], runtime_sa_email: str
    ) -> None:
        knative = (f"https://{self.s.region}-run.googleapis.com/apis/serving.knative.dev/v1/"
                   f"namespaces/{self.s.project_id}/services")
        shell = {
            "apiVersion": "serving.knative.dev/v1",
            "kind": "Service",
            "metadata": {
                "name": resource_id,
                "labels": dict(labels),
                "annotations": {
                    "run.googleapis.com/ingress": "all",
                    "run.googleapis.com/iap-enabled": "true",
                    "run.googleapis.com/launch-stage": "BETA",
                },
            },
            "spec": {
                "template": {
                    "metadata": {
                        "annotations": {
                            "autoscaling.knative.dev/minScale": "0",
                            "autoscaling.knative.dev/maxScale": "1",
                        }
                    },
                    "spec": {
                        "serviceAccountName": runtime_sa_email,
                        "containers": [{"image": self.s.prewarm_image}],
                    },
                }
            },
        }
        try:
            await self._call("POST", knative, json=shell)
        except AlreadyExistsError:
            pass
        await self._set_iap_only_invoker(resource_id)

    async def deploy_service(self, resource_id: str, manifest_yaml: str, *, exists: bool) -> str:
        body = yaml.safe_load(manifest_yaml)
        knative = (f"https://{self.s.region}-run.googleapis.com/apis/serving.knative.dev/v1/"
                   f"namespaces/{self.s.project_id}/services")
        if exists:
            cur = await self._call("GET", f"{knative}/{resource_id}", ok404=True) or {}
            rv = (cur.get("metadata") or {}).get("resourceVersion")
            if rv:
                body.setdefault("metadata", {})["resourceVersion"] = rv
            await self._call("PUT", f"{knative}/{resource_id}", json=body)
        else:
            await self._call("POST", knative, json=body)
        await self._set_iap_only_invoker(resource_id)
        deadline = time.monotonic() + 600
        while time.monotonic() < deadline:
            svc = await self._call("GET", f"{knative}/{resource_id}") or {}
            conds = {c.get("type"): c for c in (svc.get("status") or {}).get("conditions", [])}
            ready = conds.get("Ready", {})
            if ready.get("status") == "True" and svc.get("status", {}).get("url"):
                return svc["status"]["url"]
            if ready.get("status") == "False" and ready.get("reason") not in (None, "", "Deploying"):
                reason = f"{ready.get('reason')}: {ready.get('message')}"
                raise DeployFailedError(reason, await self._safe_service_log_tail(resource_id))
            await asyncio.sleep(3)
        raise DeployFailedError("service did not become ready within 10 minutes",
                                await self._safe_service_log_tail(resource_id))

    async def grant_iap_access(self, resource_id: str, *, member: str, role: str) -> bool:
        base = f"{IAP}/projects/{self.s.project_number}/iap_web/cloud_run-{self.s.region}/services/{resource_id}"
        for attempt in range(6):
            try:
                return await self._update_policy(
                    f"{base}:getIamPolicy", f"{base}:setIamPolicy",
                    lambda p: _add_member(p, role, member), get_body={},
                )
            except CloudApiError as exc:
                # Immediately after prewarm_iap_service POST, IAP registration can take 1-2s.
                if exc.status == 404 and attempt < 5:
                    await asyncio.sleep(2)
                    continue
                raise
        return False

    async def wait_iap_edge_ready(self, url: str, *, timeout_s: float = 30.0) -> bool:
        import requests

        probe_url = f"{url.rstrip('/')}/_vibe/alive"
        deadline = time.monotonic() + max(0.0, timeout_s)
        while True:
            try:
                resp = await asyncio.to_thread(
                    requests.get, probe_url, allow_redirects=False, timeout=10
                )
                if (
                    resp.status_code == 302
                    and resp.headers.get("x-goog-iap-generated-response", "").lower() == "true"
                ):
                    return True
            except Exception:  # noqa: BLE001 - transient DNS/TLS error while route warms up
                pass
            if time.monotonic() >= deadline:
                return False
            await asyncio.sleep(2)

    async def list_services(self, owner_label: str) -> list[dict]:
        out: list[dict] = []
        token = ""
        while True:
            url = f"{RUN2}/{self.parent}/services?pageSize=500" + (f"&pageToken={_q(token)}" if token else "")
            page = await self._call("GET", url) or {}
            for svc in page.get("services", []):
                n = self._norm_service(svc)
                if n["labels"].get("vibe_owner_id") == owner_label:
                    out.append(n)
            token = page.get("nextPageToken", "")
            if not token:
                return out

    async def delete_service(self, resource_id: str) -> None:
        op = await self._call("DELETE", f"{RUN2}/{self._svc(resource_id)}", ok404=True)
        if op:
            await self._wait(op, RUN2)

    # ------------------------------------------------------------------ Cloud Logging (owner-scoped)
    async def _list_log_entries(self, flt: str, *, limit: int) -> list[dict]:
        body = {
            "resourceNames": [f"projects/{self.s.project_id}"],
            "filter": flt,
            "orderBy": "timestamp desc",
            "pageSize": min(max(limit, 1), 1000),
        }
        resp = await self._call("POST", f"{LOGGING}/entries:list", json=body) or {}
        entries = list(reversed(resp.get("entries") or []))
        return [
            {
                "time": str(e.get("timestamp", "")),
                "severity": str(e.get("severity", "DEFAULT")),
                "text": _format_entry_text(e),
            }
            for e in entries
            if _format_entry_text(e)
        ]

    async def read_logs(self, resource_id: str, *, since_s: int, limit: int) -> list[dict]:
        since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=max(since_s, 1))).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        flt = service_log_filter(self.s.project_id, self.s.region, resource_id, since)
        return await self._list_log_entries(flt, limit=limit)

    async def _safe_build_log_tail(self, build_id: str, *, limit: int = 100) -> list[str]:
        try:
            entries = await self._list_log_entries(build_log_filter(build_id), limit=limit)
            return [e["text"] for e in entries]
        except Exception:  # noqa: BLE001 - never mask the build failure if logs aren't ready yet
            return []

    async def _safe_service_log_tail(self, resource_id: str, *, limit: int = 80) -> list[str]:
        try:
            entries = await self.read_logs(resource_id, since_s=900, limit=limit)
            return [f"{e['severity']}: {e['text']}" for e in entries]
        except Exception:  # noqa: BLE001
            return []
