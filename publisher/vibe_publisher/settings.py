"""Runtime configuration for vibe-publisher (injected by Terraform as env vars)."""

from __future__ import annotations

from dataclasses import dataclass
import os
import re
from typing import Mapping

from .identity import GCLOUD_CLI_AUDIENCE


PROXY_IMAGE = (
    "gcr.io/alloydb-connectors/alloydb-auth-proxy:1.18.0"
    "@sha256:1afab4c04259edf4886b98f4a16e9a902664bf52a037821ecc79b3dc67d8896b"
)
BUILDPACKS_BUILDER = (
    "gcr.io/buildpacks/builder@sha256:0b2f3fcd8108f1a3a5f5d6bbf7fa49fbf139e35da937ad1827c7e91eb91673f3"
)
PACK_IMAGE = "gcr.io/k8s-skaffold/pack@sha256:221c0c0d9a90f46f108bb888a1da9e99c82ff631e8b1c63b0223ea951752bd53"
PREWARM_IMAGE = (
    "us-docker.pkg.dev/cloudrun/container/hello"
    "@sha256:f0cb0a4216c925e3175e5b9e55e46e1761845adcd1e92222fc249cb404260afc"
)
DEFAULT_IAP_PROPAGATION_WAIT_S = 135.0
DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")


def _pinned(name: str, value: str) -> str:
    if not DIGEST_RE.search(value):
        raise RuntimeError(f"{name} must be pinned by digest (@sha256:...)")
    return value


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
    psc_dns_zone: str | None = None
    # Digest-pinned so a new upstream release can't change (or break) every app on its next
    # deploy. `housing/bootstrap.sh` operators bump these deliberately.
    proxy_image: str = PROXY_IMAGE
    buildpacks_builder: str = BUILDPACKS_BUILDER
    pack_image: str = PACK_IMAGE
    prewarm_image: str = PREWARM_IMAGE
    # Minimum time after a new IAP IAM grant before returning the app URL to the user
    # (overlapped with build_image + migrations + deploy via early IAP pre-warming).
    iap_propagation_wait_s: float = DEFAULT_IAP_PROPAGATION_WAIT_S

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
        raw_iap_wait = env.get("VIBE_IAP_PROPAGATION_WAIT_S", "").strip()
        iap_wait = float(raw_iap_wait) if raw_iap_wait else DEFAULT_IAP_PROPAGATION_WAIT_S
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
            psc_dns_zone=env.get("VIBE_PSC_DNS_ZONE", "").strip() or None,
            proxy_image=_pinned("VIBE_PROXY_IMAGE", env.get("VIBE_PROXY_IMAGE", PROXY_IMAGE)),
            buildpacks_builder=_pinned("VIBE_BUILDPACKS_BUILDER", env.get("VIBE_BUILDPACKS_BUILDER", BUILDPACKS_BUILDER)),
            pack_image=_pinned("VIBE_PACK_IMAGE", env.get("VIBE_PACK_IMAGE", PACK_IMAGE)),
            prewarm_image=_pinned("VIBE_PREWARM_IMAGE", env.get("VIBE_PREWARM_IMAGE", PREWARM_IMAGE)),
            iap_propagation_wait_s=max(0.0, iap_wait),
        )
