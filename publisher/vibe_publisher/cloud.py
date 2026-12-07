"""The narrow cloud surface the publish pipeline is allowed to use.

`gcp.GcpCloud` implements it against Google Cloud REST APIs; tests and the Z3 suite use an
in-memory fake. Keeping the surface small makes the pipeline auditable: tenant-controlled SQL
can only reach `tenant_transaction` (non-superuser login), never `platform_transaction`.

`get_cluster` / `get_service` / `list_services` return normalized dicts:
``{"name": str, "labels": dict[str, str], "url": str | None}`` (``url`` for services only).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Protocol, Sequence

Statement = tuple[str, tuple[Any, ...]]


class AlreadyExistsError(Exception):
    """Raised by create_* calls when the resource already exists."""


class QuotaExceededError(Exception):
    """Raised when a GCP API rejects a request with HTTP 429 / RESOURCE_EXHAUSTED."""


class BuildFailedError(Exception):
    """The tenant's source failed to build. `log_tail` is shown to the owner so their agent can fix it."""

    def __init__(self, build_id: str, log_tail: list[str]):
        super().__init__(f"build {build_id} failed")
        self.build_id = build_id
        self.log_tail = log_tail


class DeployFailedError(Exception):
    """The image deployed but the container never became ready (crash, wrong port, ...)."""

    def __init__(self, reason: str, log_tail: list[str]):
        super().__init__(reason)
        self.reason = reason
        self.log_tail = log_tail


class Cloud(Protocol):
    # --- Staging objects (cloudbuild-staging/<owner_label>/...) ---
    async def object_exists(self, path: str) -> bool: ...
    async def upload_object(self, path: str, src: Path) -> None:
        """Creates a staging object; never overwrites (ifGenerationMatch=0)."""
        ...
    async def download_object(self, path: str, dest: Path) -> None: ...
    async def delete_object(self, path: str) -> None: ...
    async def signed_url(
        self, path: str, *, method: str, ttl_s: int, content_type: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> str: ...

    # --- AlloyDB Express (ownership anchor = cluster label `vibe_owner_id`) ---
    async def get_cluster(self, resource_id: str) -> dict | None: ...
    async def create_cluster(self, resource_id: str, labels: dict[str, str]) -> None: ...
    async def ensure_db_users(
        self, resource_id: str, *, runtime_role: str, runtime_sa_email: str, db_url_secret: str
    ) -> None: ...
    async def platform_transaction(self, resource_id: str, statements: Sequence[Statement]) -> list[list[dict]]: ...
    async def tenant_transaction(
        self, resource_id: str, *, runtime_sa_email: str, db_role: str, statements: Sequence[Statement]
    ) -> list[list[dict]]: ...

    # --- Per-app runtime identity & storage ---
    async def ensure_service_account(self, account_id: str, *, display_name: str, description: str) -> str: ...
    async def allow_publisher_on_service_account(self, sa_email: str) -> None: ...
    async def grant_runtime_project_roles(self, sa_email: str, roles: Sequence[str]) -> bool:
        """Grants project-level runtime roles to the per-app SA; returns True if policy changed."""
        ...
    async def ensure_managed_folder(self, prefix: str, *, member: str, role: str) -> None: ...

    # --- Build & deploy ---
    async def build_image(
        self, *, source_url: str, source_sha256: str, image: str, labels: dict[str, str],
        buildpacks: bool = False,
    ) -> str:
        """Builds from a signed GET URL, refusing any archive whose sha256 differs from the
        bytes that were linted. Uses the bundle's Dockerfile, or Google Cloud buildpacks when
        `buildpacks` is set. Returns the pinned `image@sha256:...` reference; raises
        `BuildFailedError` (with the build log tail) when the tenant's source fails to build."""
        ...
    async def get_service(self, resource_id: str) -> dict | None: ...
    async def prewarm_iap_service(
        self, resource_id: str, *, labels: dict[str, str], runtime_sa_email: str
    ) -> None:
        """Creates a minimal, locked-down IAP-enabled Cloud Run shell before build_image so
        GFE's IAP IAM propagation overlaps the build + DB migration phase."""
        ...
    async def deploy_service(self, resource_id: str, manifest_yaml: str, *, exists: bool) -> str:
        """Raises `DeployFailedError` (with container log tail) if the revision never gets ready."""
        ...
    async def grant_iap_access(self, resource_id: str, *, member: str, role: str) -> bool:
        """Grants an IAP role on the service; returns True if the policy changed."""
        ...
    async def wait_iap_edge_ready(self, url: str, *, timeout_s: float = 30.0) -> bool:
        """Probes the service URL (unauthenticated) until GFE responds with an IAP 302 redirect."""
        ...
    async def wait_runtime_db_ready(
        self, resource_id: str, *, runtime_sa_email: str, db_role: str, timeout_s: float = 300.0
    ) -> None:
        """Verifies the per-app runtime SA passes AlloyDB Auth Proxy's IAM check (SELECT 1)."""
        ...
    async def list_services(self, owner_label: str) -> list[dict]: ...
    async def delete_service(self, resource_id: str) -> None: ...

    # --- Observability (callers MUST have passed `assert_owner` for `resource_id`, Z3 T19) ---
    async def read_logs(self, resource_id: str, *, since_s: int, limit: int) -> list[dict]:
        """Recent log lines of one app service: ``[{"time", "severity", "text"}]``, oldest first."""
        ...
