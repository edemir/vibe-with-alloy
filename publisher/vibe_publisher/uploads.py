"""Upload confinement and safe source-bundle extraction (Z3 T13).

Staging objects live at ``cloudbuild-staging/<owner_label>/<upload_id>.tgz``. The path is
built server-side from the caller's 128-bit owner label and a server-minted upload id, so a
caller can only ever reference their own uploads (no client-chosen path segments).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import secrets
import shutil
import tarfile

from . import naming

STAGING_ROOT = "cloudbuild-staging/"
UPLOAD_ID_RE = re.compile(r"^[0-9a-f]{32}$")
SEED_TABLE_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
MIGRATION_NAME_RE = re.compile(r"^[0-9]{4}_[a-z0-9_]{1,60}\.sql$")

MAX_COMPRESSED_BYTES = 50 * 1024 * 1024
# Direct multipart uploads to POST /v1/publish stay under Cloud Run's 32 MiB HTTP/1 request cap.
MAX_DIRECT_BYTES = 30 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 250 * 1024 * 1024
MAX_MEMBERS = 20_000


class UploadError(ValueError):
    """Raised for invalid upload ids, oversized bundles, or unsafe archive members."""


def new_upload_id() -> str:
    return secrets.token_hex(16)


def staging_object(owner_label: str, upload_id: str) -> str:
    if not naming.OWNER_LABEL_RE.match(owner_label or ""):
        raise UploadError("invalid owner label")
    if not isinstance(upload_id, str) or not UPLOAD_ID_RE.match(upload_id):
        raise UploadError("upload_id must be a 32-hex id minted by the publisher")
    return f"{STAGING_ROOT}{owner_label}/{upload_id}.tgz"


def safe_extract(archive: Path, dest: Path) -> None:
    """Extracts a gzip tarball with size/member caps and the PEP 706 `data` filter."""
    if archive.stat().st_size > MAX_COMPRESSED_BYTES:
        raise UploadError("source bundle exceeds 50 MB compressed")
    dest.mkdir(parents=True, exist_ok=True)
    try:
        with tarfile.open(archive, mode="r:gz") as tf:
            members = tf.getmembers()
            if len(members) > MAX_MEMBERS:
                raise UploadError("source bundle has too many files")
            if sum(max(m.size, 0) for m in members) > MAX_UNCOMPRESSED_BYTES:
                raise UploadError("source bundle exceeds 250 MB uncompressed")
            for m in members:
                if not (m.isfile() or m.isdir()):
                    raise UploadError(f"only regular files and directories are allowed ({m.name!r})")
                parts = m.name.replace("\\", "/").split("/")
                if m.name.startswith(("/", "\\")) or ".." in parts or ":" in parts[0]:
                    raise UploadError(f"archive member escapes the bundle root ({m.name!r})")
            # `data` filter rejects absolute paths, `..` traversal, links and special files.
            tf.extractall(dest, filter="data")
        # Strip macOS Finder / BSD tar metadata (`._*` AppleDouble, `.DS_Store`, `__MACOSX`)
        # so Mac users' bundles never trip migration/seed filename checks or UTF-8 decoding.
        for item in sorted(dest.rglob("*"), reverse=True):
            if item.name == "__MACOSX" and item.is_dir():
                shutil.rmtree(item, ignore_errors=True)
            elif item.is_file() and (item.name == ".DS_Store" or item.name.startswith("._")):
                item.unlink(missing_ok=True)
    except (tarfile.TarError, OSError) as exc:
        raise UploadError(f"source bundle is not a valid .tgz: {exc}") from exc


@dataclass
class Bundle:
    root: Path
    migrations: list[tuple[str, str]] = field(default_factory=list)  # (filename, sql)
    seeds: list[tuple[str, list[dict]]] = field(default_factory=list)  # (table, rows)
    has_dockerfile: bool = False  # False -> Google Cloud buildpacks build the image


def load_bundle(root: Path, *, include_seed: bool) -> Bundle:
    bundle = Bundle(root=root, has_dockerfile=(root / "Dockerfile").is_file())
    mig_dir = root / "migrations"
    if mig_dir.is_dir():
        for p in sorted(mig_dir.iterdir()):
            if p.is_file() and p.suffix == ".sql" and not p.name.startswith("._"):
                if not MIGRATION_NAME_RE.match(p.name):
                    raise UploadError(f"migration {p.name!r} must be named NNNN_description.sql")
                bundle.migrations.append((p.name, p.read_text(encoding="utf-8")))
    seed_dir = root / "seed"
    if include_seed and seed_dir.is_dir():
        for p in sorted(seed_dir.iterdir()):
            if not (p.is_file() and p.suffix == ".jsonl") or p.name.startswith("._"):
                continue
            table = p.stem
            if not SEED_TABLE_RE.match(table):
                raise UploadError(f"seed file {p.name!r} must be named <table>.jsonl")
            rows: list[dict] = []
            for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), start=1):
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise UploadError(f"{p.name}:{n} is not valid JSON") from exc
                if not isinstance(row, dict):
                    raise UploadError(f"{p.name}:{n} must be a JSON object")
                rows.append(row)
            bundle.seeds.append((table, rows))
    return bundle
