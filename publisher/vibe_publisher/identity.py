"""Caller identity for vibe-publisher, derived only from the token Cloud Run verified.

Trust model (proven in Z3 T11, coupled to this file and to Terraform):
  1. The publisher Cloud Run service requires IAM (`run.invoker`); `allUsers` /
     `allAuthenticatedUsers` are never bound and `invoker_iam_disabled` is false. Cloud Run
     therefore validates the ID token's signature, expiry and audience before the request
     reaches this container.
  2. When BOTH `X-Serverless-Authorization` and `Authorization` are present, Cloud Run
     validates ONLY `X-Serverless-Authorization`. We must read the same header Cloud Run
     validated, otherwise an attacker can pair their own valid token with a forged,
     unsigned `Authorization` JWT naming a victim. Hence `HEADER_PRECEDENCE` and no
     fallback once the preferred header is present.
  3. For Google user accounts Cloud Run replaces the JWT signature with
     `SIGNATURE_REMOVED_BY_GOOGLE` (anti-replay). Such tokens are accepted only because of
     (1)+(2). Tokens that still carry a signature are additionally verified against
     Google's public keys (defense in depth).
  4. Identity fields in request bodies are never read (pydantic models forbid extras).
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import json
import time
from typing import Any, Callable, Iterable, Mapping

from . import naming

HEADER_PRECEDENCE: tuple[str, ...] = ("x-serverless-authorization", "authorization")
SIGNATURE_REMOVED_MARKER = "SIGNATURE_REMOVED_BY_GOOGLE"
GOOGLE_ISSUERS = frozenset({"accounts.google.com", "https://accounts.google.com"})
# Audience of tokens minted by `gcloud auth print-identity-token` for user accounts.
GCLOUD_CLI_AUDIENCE = "32555940559.apps.googleusercontent.com"
MAX_CLOCK_SKEW_S = 300
FORBIDDEN_CALLER_SUFFIXES = (".gserviceaccount.com",)


class AuthError(PermissionError):
    """Raised when the caller cannot be bound to a verified human identity."""


@dataclass(frozen=True)
class Caller:
    email: str
    owner_slug: str
    owner_label: str


def _b64url_json(segment: str) -> dict[str, Any]:
    padded = segment + "=" * (-len(segment) % 4)
    try:
        data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
    except (ValueError, UnicodeDecodeError) as exc:
        raise AuthError("malformed token payload") from exc
    if not isinstance(data, dict):
        raise AuthError("malformed token payload")
    return data


HeaderInput = Mapping[str, str] | Iterable[tuple[str, str]]


def _header_items(headers: HeaderInput) -> list[tuple[str, str]]:
    items = headers.items() if isinstance(headers, Mapping) else headers
    return [(str(k).lower(), str(v)) for k, v in items]


def select_token(headers: HeaderInput) -> str:
    """Returns the bearer token from the header Cloud Run validated (no fallback)."""
    items = _header_items(headers)
    for name in HEADER_PRECEDENCE:
        values = [v for k, v in items if k == name]
        if len(values) > 1:
            raise AuthError(f"duplicate {name} headers are not allowed")
        if values:
            value = values[0].strip()
            if not value.startswith("Bearer ") or len(value) <= len("Bearer "):
                raise AuthError(f"{name} must carry a Bearer ID token")
            return value[len("Bearer "):].strip()
    raise AuthError("missing ID token")


def _google_signature_verifier(token: str) -> dict[str, Any]:
    from google.auth.transport import requests as ga_requests  # lazy: optional in unit tests
    from google.oauth2 import id_token

    return dict(id_token.verify_token(token, ga_requests.Request(), audience=None))


def caller_from_headers(
    headers: HeaderInput,
    *,
    allowed_domains: Iterable[str],
    allowed_audiences: Iterable[str],
    now: float | None = None,
    signature_verifier: Callable[[str], dict[str, Any]] | None = None,
) -> Caller:
    token = select_token(headers)
    parts = token.split(".")
    if len(parts) != 3 or not all(parts[:2]):
        raise AuthError("ID token must be a compact JWS")

    claims = _b64url_json(parts[1])
    if parts[2] != SIGNATURE_REMOVED_MARKER:
        verifier = signature_verifier or _google_signature_verifier
        try:
            claims = verifier(token)
        except AuthError:
            raise
        except Exception as exc:  # noqa: BLE001 - any verification failure is a rejection
            raise AuthError("ID token signature verification failed") from exc

    now = time.time() if now is None else now
    if claims.get("iss") not in GOOGLE_ISSUERS:
        raise AuthError("ID token issuer is not Google")
    aud = claims.get("aud")
    if aud not in set(allowed_audiences):
        raise AuthError("ID token audience is not accepted by this publisher")
    exp = claims.get("exp")
    if not isinstance(exp, (int, float)) or exp <= now:
        raise AuthError("ID token expired")
    iat = claims.get("iat")
    if isinstance(iat, (int, float)) and iat > now + MAX_CLOCK_SKEW_S:
        raise AuthError("ID token issued in the future")
    if claims.get("email_verified") is not True:
        raise AuthError("caller email is not verified")

    email = claims.get("email")
    if not isinstance(email, str) or email != email.lower():
        raise AuthError("caller email claim missing or not canonical")
    if email.endswith(FORBIDDEN_CALLER_SUFFIXES):
        raise AuthError("service accounts cannot publish apps; sign in as a person")
    domain = email.rsplit("@", 1)[-1]
    domains = {d.lower() for d in allowed_domains}
    if domain not in domains:
        raise AuthError("caller is outside the allowed company domains")
    hd = claims.get("hd")
    if hd is not None and hd != domain:
        raise AuthError("hosted-domain claim does not match caller email")

    try:
        return Caller(email=email, owner_slug=naming.owner_slug(email), owner_label=naming.owner_label(email))
    except naming.NamingError as exc:
        raise AuthError(str(exc)) from exc
