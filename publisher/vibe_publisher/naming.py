"""Deterministic, collision-free resource naming for published vibe apps.

Every name is derived server-side from the *verified* caller email and a validated
app slug. Nothing here ever reads request-body identity fields.

Two identifiers exist per owner:
  - ``owner_slug``  : short, human-readable (local-part[:12] + 4 hex of sha256). It is
                      NOT collision-resistant (16-bit suffix) and is only used for names.
  - ``owner_label`` : 128-bit sha256 prefix. This is the ownership anchor written as an
                      immutable resource label and compared on every mutation, so a slug
                      collision can only cause "name taken", never a takeover (Z3 T12).
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re

EMAIL_RE = re.compile(r"^[a-z0-9][a-z0-9._%+-]{0,63}@[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$")
APP_SLUG_RE = re.compile(r"^[a-z][a-z0-9-]{1,22}[a-z0-9]$")
OWNER_LABEL_RE = re.compile(r"^[0-9a-f]{32}$")
RUNTIME_ROLE_RE = re.compile(r"^vrt_[a-z0-9]{1,14}_[0-9a-f]{8}$")


class NamingError(ValueError):
    """Raised when an email or app slug violates the canonical grammar."""


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def validate_email(email: str) -> str:
    if not isinstance(email, str) or email != email.strip().lower() or not EMAIL_RE.match(email):
        raise NamingError("caller email must be a lowercase, verified address")
    return email


def validate_app_slug(app_slug: str) -> str:
    if not isinstance(app_slug, str) or not APP_SLUG_RE.match(app_slug) or "--" in app_slug:
        raise NamingError(
            "app name must be 3-24 chars of lowercase letters, digits and single hyphens, "
            "start with a letter and end with a letter or digit"
        )
    return app_slug


def normalize_app_name(raw: str) -> str:
    """Turns a friendly name ("Team Tracker!") into a slug candidate ("team-tracker").

    Only a convenience for non-technical callers: the result still goes through
    `validate_app_slug`, and ownership never depends on the name (128-bit label, Z3 T12).
    """
    if not isinstance(raw, str):
        raise NamingError("app name must be a string")
    slug = re.sub(r"[^a-z0-9]+", "-", raw.strip().lower()).strip("-")
    if slug and not slug[0].isalpha():
        slug = f"app-{slug}"
    return slug[:24].rstrip("-")


def owner_slug(email: str) -> str:
    email = validate_email(email)
    local = re.sub(r"[^a-z0-9]", "", email.split("@", 1)[0])
    if not local or not local[0].isalpha():
        local = "u" + local
    return local[:12] + _sha256_hex(email)[:4]


def owner_label(email: str) -> str:
    return _sha256_hex(validate_email(email))[:32]


@dataclass(frozen=True)
class AppNames:
    email: str
    app_slug: str
    owner_slug: str
    owner_label: str
    resource_id: str
    runtime_sa_id: str
    runtime_sa_email: str
    db_runtime_role: str
    db_url_secret: str
    db_admin_secret: str
    state_folder: str
    state_folder_object_prefix: str
    image: str
    instance_uri: str


def derive(email: str, app_slug: str, *, project_id: str, region: str, state_bucket: str) -> AppNames:
    email = validate_email(email)
    app_slug = validate_app_slug(app_slug)
    slug = owner_slug(email)
    resource_id = f"vibe--{slug}--{app_slug}"
    suffix = _sha256_hex(f"{slug}:{app_slug}")[:8]
    runtime_sa_id = f"vrt-{slug[:14]}-{suffix}"
    runtime_sa_email = f"{runtime_sa_id}@{project_id}.iam.gserviceaccount.com"
    db_runtime_role = f"vrt_{slug[:14]}_{suffix}"
    if not RUNTIME_ROLE_RE.match(db_runtime_role):
        raise NamingError("derived runtime role violates grammar")
    folder_prefix = f"tenants/{slug}/{app_slug}/"
    return AppNames(
        email=email,
        app_slug=app_slug,
        owner_slug=slug,
        owner_label=owner_label(email),
        resource_id=resource_id,
        runtime_sa_id=runtime_sa_id,
        runtime_sa_email=runtime_sa_email,
        db_runtime_role=db_runtime_role,
        db_url_secret=f"{resource_id}--db-url",
        db_admin_secret=f"{resource_id}--db-admin",
        state_folder=f"gs://{state_bucket}/{folder_prefix}",
        state_folder_object_prefix=folder_prefix,
        image=f"{region}-docker.pkg.dev/{project_id}/vibe-apps/{resource_id}",
        instance_uri=f"projects/{project_id}/locations/{region}/clusters/{resource_id}/instances/primary",
    )


def quote_ident(identifier: str) -> str:
    """Quotes a PostgreSQL identifier that has already passed a strict grammar check."""
    if not (RUNTIME_ROLE_RE.match(identifier) or re.match(r"^[a-z_][a-z0-9_]{0,62}$", identifier)):
        raise NamingError(f"refusing to quote unexpected identifier {identifier!r}")
    return '"' + identifier.replace('"', '""') + '"'
