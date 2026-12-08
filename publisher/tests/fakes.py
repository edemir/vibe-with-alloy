"""In-memory `Cloud` fake that records every call (used by unit tests and the Z3 suite)."""

from __future__ import annotations

import base64
import io
import json
from pathlib import Path
import re
import sys
import tarfile
from typing import Any, Sequence

PUBLISHER_DIR = Path(__file__).resolve().parent.parent
if str(PUBLISHER_DIR) not in sys.path:
    sys.path.insert(0, str(PUBLISHER_DIR))

import yaml  # noqa: E402

from vibe_publisher.cloud import AlreadyExistsError, BuildFailedError, DeployFailedError  # noqa: E402
from vibe_publisher.settings import Settings  # noqa: E402

MUTATING = {
    "upload_object", "delete_object", "create_cluster", "ensure_db_users", "platform_transaction", "tenant_transaction",
    "ensure_service_account", "allow_publisher_on_service_account", "grant_runtime_project_roles",
    "ensure_managed_folder", "prewarm_iap_service", "build_image", "deploy_service", "grant_iap_access", "delete_service",
}

SETTINGS = Settings(
    project_id="acme-vibe-housing",
    project_number="123456789012",
    region="us-central1",
    state_bucket="acme-vibe-state",
    vpc_network="vibe-vpc",
    vpc_subnet="vibe-egress",
    publisher_sa="sa-vibe-publisher@acme-vibe-housing.iam.gserviceaccount.com",
    builder_sa="sa-vibe-builder@acme-vibe-housing.iam.gserviceaccount.com",
    allowed_domains=("acme.com",),
    allowed_audiences=("32555940559.apps.googleusercontent.com",),
    team_share_principal="group:vibe-team@acme.com",
    iap_propagation_wait_s=0.0,
)


def make_token(email: str = "alice@acme.com", *, sig: str = "SIGNATURE_REMOVED_BY_GOOGLE", **over: Any) -> str:
    claims = {
        "iss": "https://accounts.google.com",
        "aud": "32555940559.apps.googleusercontent.com",
        "email": email,
        "email_verified": True,
        "hd": email.rsplit("@", 1)[-1],
        "iat": 1_700_000_000,
        "exp": 4_000_000_000,
    }
    claims.update(over)
    claims = {k: v for k, v in claims.items() if v is not None}

    def seg(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    return f"{seg({'alg': 'RS256', 'typ': 'JWT'})}.{seg(claims)}.{sig}"


def make_bundle(files: dict[str, str | bytes], *, extra: list[tarfile.TarInfo] | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, content in files.items():
            data = content.encode() if isinstance(content, str) else content
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
        for info in extra or []:
            tf.addfile(info, io.BytesIO(b"") if info.isfile() else None)
    return buf.getvalue()


GOOD_APP = {
    "Dockerfile": "FROM node:22-slim\nCOPY . .\nCMD [\"node\", \"server.js\"]\n",
    "server.js": "const http = require('http');\nhttp.createServer((q, s) => s.end('ok')).listen(8080);\n",
    "migrations/0001_init.sql": (
        "CREATE TABLE items (id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, title TEXT NOT NULL,\n"
        "  owner_email TEXT NOT NULL DEFAULT current_setting('app.iap_user_email', true));\n"
        "ALTER TABLE items ENABLE ROW LEVEL SECURITY;\nALTER TABLE items FORCE ROW LEVEL SECURITY;\n"
    ),
}


class FakeCloud:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.call_steps: list[str | None] = []  # pipeline step active when each call was made
        self.current_step: str | None = None
        self.objects: dict[str, bytes] = {}
        self.clusters: dict[str, dict] = {}
        self.services: dict[str, dict] = {}
        self.tables: dict[str, set[str]] = {}
        self.applied: dict[str, dict[str, str]] = {}
        self.seeded: dict[str, set[str]] = {}
        self.owner_member: dict[str, bool] = {}
        self.publish_locks: dict[str, str] = {}
        self.iap: dict[str, list[tuple[str, str]]] = {}
        self.runtime_roles: dict[str, set[str]] = {}
        self.rows: dict[tuple[str, str], int] = {}
        self.fail_tenant_sql = False
        self.fail_build_logs: list[str] | None = None
        self.fail_deploy_logs: list[str] | None = None
        self.logs: dict[str, list[dict]] = {}
        self.on_before_deploy = None  # hook to simulate races

    def _rec(self, name: str, **kw: Any) -> None:
        self.calls.append((name, kw))
        self.call_steps.append(self.current_step)

    def mutating_steps(self) -> set[str]:
        return {st for (c, _), st in zip(self.calls, self.call_steps) if c in MUTATING and st}

    def names(self) -> list[str]:
        return [c for c, _ in self.calls]

    def mutations(self) -> list[str]:
        return [c for c in self.names() if c in MUTATING]

    # storage
    async def object_exists(self, path: str) -> bool:
        self._rec("object_exists", path=path)
        return path in self.objects

    async def upload_object(self, path: str, src: Path) -> None:
        self._rec("upload_object", path=path)
        if path in self.objects:
            raise AlreadyExistsError(path)
        self.objects[path] = src.read_bytes()

    async def download_object(self, path: str, dest: Path) -> None:
        self._rec("download_object", path=path)
        dest.write_bytes(self.objects[path])

    async def delete_object(self, path: str) -> None:
        self._rec("delete_object", path=path)
        self.objects.pop(path, None)

    async def signed_url(self, path: str, *, method: str, ttl_s: int, content_type: str | None = None,
                         headers: dict[str, str] | None = None) -> str:
        self._rec("signed_url", path=path, method=method, ttl_s=ttl_s, headers=headers)
        return f"https://storage.googleapis.com/{SETTINGS.state_bucket}/{path}?X-Goog-Signature=fake&m={method}"

    # alloydb
    async def get_cluster(self, resource_id: str) -> dict | None:
        self._rec("get_cluster", resource_id=resource_id)
        return self.clusters.get(resource_id)

    async def create_cluster(self, resource_id: str, labels: dict[str, str]) -> None:
        self._rec("create_cluster", resource_id=resource_id, labels=dict(labels))
        if resource_id in self.clusters:
            raise AlreadyExistsError(resource_id)
        self.clusters[resource_id] = {"name": resource_id, "labels": dict(labels)}

    async def ensure_db_users(
        self, resource_id: str, *, runtime_role: str, runtime_sa_email: str, db_url_secret: str
    ) -> None:
        self._rec("ensure_db_users", resource_id=resource_id, runtime_role=runtime_role,
                  runtime_sa_email=runtime_sa_email, db_url_secret=db_url_secret)

    async def platform_transaction(self, resource_id: str, statements: Sequence[tuple[str, tuple]]) -> list[list[dict]]:
        self._rec("platform_transaction", resource_id=resource_id, statements=list(statements))
        out: list[list[dict]] = []
        for sql, args in statements:
            if sql.startswith("SELECT filename, sha256"):
                out.append([{"filename": f, "sha256": s} for f, s in self.applied.get(resource_id, {}).items()])
            elif sql.startswith("SELECT c.relname AS table_name"):
                out.append([
                    {
                        "table_name": t,
                        "rls_enabled": True,
                        "rls_forced": True,
                        "columns": "id bigint, owner_email text",
                        "indexes": f"{t}_pkey",
                    }
                    for t in sorted(self.tables.get(resource_id, set()))
                ])
            elif sql.startswith("INSERT INTO _vibe_publish.schema_migrations"):
                self.applied.setdefault(resource_id, {})[args[0]] = args[1]
                out.append([])
            elif sql.startswith("SELECT to_regclass"):
                table = args[0].split(".", 1)[1]
                out.append([{"present": table in self.tables.get(resource_id, set())}])
            elif sql.startswith("SELECT count(*) AS n FROM _vibe_publish.seed_imports"):
                out.append([{"n": int(args[0] in self.seeded.get(resource_id, set()))}])
            elif sql.startswith("INSERT INTO _vibe_publish.seed_imports"):
                self.seeded.setdefault(resource_id, set()).add(args[0])
                out.append([])
            elif sql.startswith("INSERT INTO _vibe_publish.publish_lock"):
                if resource_id in self.publish_locks:
                    out.append([])
                else:
                    self.publish_locks[resource_id] = args[0]
                    out.append([{"holder": args[0]}])
            elif sql.startswith("DELETE FROM _vibe_publish.publish_lock"):
                if self.publish_locks.get(resource_id) == args[0]:
                    self.publish_locks.pop(resource_id, None)
                out.append([])
            elif sql.startswith("GRANT vibe_app_owner TO"):
                self.owner_member[resource_id] = True
                out.append([])
            elif sql.startswith("REVOKE vibe_app_owner FROM"):
                self.owner_member[resource_id] = False
                out.append([])
            else:
                out.append([])
        return out

    async def tenant_transaction(self, resource_id: str, *, runtime_sa_email: str, db_role: str,
                                 statements: Sequence[tuple[str, tuple]]) -> list[list[dict]]:
        self._rec("tenant_transaction", resource_id=resource_id, runtime_sa_email=runtime_sa_email,
                  db_role=db_role, statements=list(statements),
                  owner_member=self.owner_member.get(resource_id, False))
        if self.fail_tenant_sql:
            raise RuntimeError("syntax error at or near ...")
        for sql, args in statements:
            for t in re.findall(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?([a-z_][a-z0-9_]*)", sql, re.I):
                self.tables.setdefault(resource_id, set()).add(t.lower())
            m = re.match(r'INSERT INTO public\."([a-z_0-9]+)"', sql)
            if m and args:
                key = (resource_id, m.group(1))
                self.rows[key] = self.rows.get(key, 0) + len(json.loads(args[0]))
        return [[] for _ in statements]

    # identity / storage
    async def ensure_service_account(self, account_id: str, *, display_name: str, description: str) -> str:
        self._rec("ensure_service_account", account_id=account_id)
        return f"{account_id}@{SETTINGS.project_id}.iam.gserviceaccount.com"

    async def allow_publisher_on_service_account(self, sa_email: str) -> None:
        self._rec("allow_publisher_on_service_account", sa_email=sa_email)

    async def grant_runtime_project_roles(self, sa_email: str, roles: Sequence[str]) -> bool:
        self._rec("grant_runtime_project_roles", sa_email=sa_email, roles=list(roles))
        cur = self.runtime_roles.setdefault(sa_email, set())
        before = len(cur)
        cur.update(roles)
        return len(cur) > before

    async def ensure_managed_folder(self, prefix: str, *, member: str, role: str) -> None:
        self._rec("ensure_managed_folder", prefix=prefix, member=member, role=role)

    # build / run
    async def build_image(self, *, source_url: str, source_sha256: str, image: str, labels: dict[str, str],
                          buildpacks: bool = False) -> str:
        self._rec("build_image", source_url=source_url, source_sha256=source_sha256, image=image,
                  buildpacks=buildpacks)
        if self.fail_build_logs is not None:
            raise BuildFailedError("build-1234", list(self.fail_build_logs))
        return f"{image}@sha256:{'a' * 64}"

    async def get_service(self, resource_id: str) -> dict | None:
        self._rec("get_service", resource_id=resource_id)
        if self.on_before_deploy and "build_image" in self.names():
            hook, self.on_before_deploy = self.on_before_deploy, None
            hook(self)
        return self.services.get(resource_id)

    async def prewarm_iap_service(
        self, resource_id: str, *, labels: dict[str, str], runtime_sa_email: str
    ) -> None:
        self._rec("prewarm_iap_service", resource_id=resource_id, labels=dict(labels),
                  runtime_sa_email=runtime_sa_email)
        self.services.setdefault(resource_id, {"name": resource_id, "labels": dict(labels), "url": None})

    async def deploy_service(self, resource_id: str, manifest_yaml: str, *, exists: bool) -> str:
        self._rec("deploy_service", resource_id=resource_id, manifest=manifest_yaml, exists=exists)
        if self.fail_deploy_logs is not None:
            raise DeployFailedError("HealthCheckContainerError: port 8080 never opened", list(self.fail_deploy_logs))
        doc = yaml.safe_load(manifest_yaml)
        url = f"https://{resource_id}-abc123-uc.a.run.app"
        self.services[resource_id] = {"name": resource_id, "labels": doc["metadata"]["labels"], "url": url}
        return url

    async def grant_iap_access(self, resource_id: str, *, member: str, role: str) -> bool:
        self._rec("grant_iap_access", resource_id=resource_id, member=member, role=role)
        bindings = self.iap.setdefault(resource_id, [])
        if (member, role) in bindings:
            return False
        bindings.append((member, role))
        return True

    async def wait_iap_edge_ready(self, url: str, *, timeout_s: float = 30.0) -> bool:
        self._rec("wait_iap_edge_ready", url=url, timeout_s=timeout_s)
        return True

    async def wait_runtime_db_ready(
        self, resource_id: str, *, runtime_sa_email: str, db_role: str, timeout_s: float = 300.0
    ) -> None:
        self._rec("wait_runtime_db_ready", resource_id=resource_id, runtime_sa_email=runtime_sa_email,
                  db_role=db_role, timeout_s=timeout_s)

    async def list_services(self, owner_label: str) -> list[dict]:
        self._rec("list_services", owner_label=owner_label)
        return list(self.services.values())  # deliberately unfiltered: pipeline must filter

    async def delete_service(self, resource_id: str) -> None:
        self._rec("delete_service", resource_id=resource_id)
        self.services.pop(resource_id, None)

    async def read_logs(self, resource_id: str, *, since_s: int, limit: int) -> list[dict]:
        self._rec("read_logs", resource_id=resource_id, since_s=since_s, limit=limit)
        return list(self.logs.get(resource_id, []))[-limit:]
