"""Runtime configuration for vibe-publisher (injected by Terraform as env vars)."""

from __future__ import annotations

from dataclasses import dataclass
import os
from typing import Mapping

from .identity import GCLOUD_CLI_AUDIENCE


def _csv(value: str) -> tuple[str, ...]:
    return tuple(v.strip() for v in value.split(",") if v.strip())


@dataclass(frozen=True)
class Settings:
    project_id: str
    project_number: str
    region: str
    state_bucket: str
    vpc_network: str
    vpc_subnet: str
    publisher_sa: str
    builder_sa: str
    allowed_domains: tuple[str, ...]
    allowed_audiences: tuple[str, ...]
    team_share_principal: str | None = None
    proxy_image: str = "gcr.io/alloydb-connectors/alloydb-auth-proxy:latest"

    @property
    def publisher_db_user(self) -> str:
        return self.publisher_sa.removesuffix(".gserviceaccount.com")

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Settings":
        env = os.environ if env is None else env
        audiences = _csv(env.get("VIBE_ALLOWED_AUDIENCES", "")) or (GCLOUD_CLI_AUDIENCE,)
        team = env.get("VIBE_TEAM_SHARE_PRINCIPAL", "").strip() or None
        domains = _csv(env.get("VIBE_ALLOWED_DOMAINS", ""))
        if not domains:
            raise RuntimeError("VIBE_ALLOWED_DOMAINS must list at least one company email domain")
        return cls(
            project_id=env["VIBE_PROJECT_ID"],
            project_number=env["VIBE_PROJECT_NUMBER"],
            region=env["VIBE_REGION"],
            state_bucket=env["VIBE_STATE_BUCKET"],
            vpc_network=env["VIBE_VPC_NETWORK"],
            vpc_subnet=env["VIBE_VPC_SUBNET"],
            publisher_sa=env["VIBE_PUBLISHER_SA"],
            builder_sa=env["VIBE_BUILDER_SA"],
            allowed_domains=tuple(d.lower() for d in domains),
            allowed_audiences=audiences,
            team_share_principal=team,
            proxy_image=env.get("VIBE_PROXY_IMAGE", cls.proxy_image),
        )
