import unittest

from fakes import SETTINGS, make_token  # noqa: F401  (sets sys.path)

from vibe_publisher.identity import AuthError, caller_from_headers, select_token

KW = dict(allowed_domains=SETTINGS.allowed_domains, allowed_audiences=SETTINGS.allowed_audiences, now=1_800_000_000)


def bearer(tok: str) -> str:
    return f"Bearer {tok}"


class IdentityTests(unittest.TestCase):
    def test_valid_user_token_including_gfe_lowercase_bearer(self):
        for prefix in ("Bearer", "bearer", "BEARER"):
            c = caller_from_headers({"Authorization": f"{prefix} {make_token()}"}, **KW)
            self.assertEqual(c.email, "alice@acme.com")
            self.assertRegex(c.owner_label, r"^[0-9a-f]{32}$")

    def test_dual_header_reads_only_x_serverless(self):
        # Cloud Run validated X-Serverless-Authorization (attacker's own token); Authorization is a forgery.
        headers = [
            ("x-serverless-authorization", bearer(make_token("mallory@acme.com"))),
            ("authorization", bearer(make_token("victim@acme.com"))),
        ]
        self.assertEqual(caller_from_headers(headers, **KW).email, "mallory@acme.com")

    def test_no_fallback_when_preferred_header_is_malformed(self):
        headers = [("x-serverless-authorization", "Basic abc"), ("authorization", bearer(make_token()))]
        with self.assertRaises(AuthError):
            caller_from_headers(headers, **KW)

    def test_duplicate_headers_rejected(self):
        for name in ("authorization", "x-serverless-authorization"):
            with self.assertRaises(AuthError):
                select_token([(name, bearer(make_token())), (name, bearer(make_token("v@acme.com")))])

    def test_missing_token(self):
        with self.assertRaises(AuthError):
            caller_from_headers({}, **KW)

    def test_claim_rejections(self):
        bad = {
            "expired": make_token(exp=1_700_000_100),
            "future": make_token(iat=1_900_000_000),
            "aud": make_token(aud="https://evil.example"),
            "iss": make_token(iss="https://evil.example"),
            "unverified": make_token(email_verified=False),
            "domain": make_token("eve@evil.com"),
            "hd": make_token(hd="other.com"),
            "service_account": make_token("bot@acme-vibe-housing.iam.gserviceaccount.com", hd=None),
            "uppercase": make_token("Alice@acme.com", hd="acme.com"),
        }
        for label, tok in bad.items():
            with self.subTest(label), self.assertRaises(AuthError):
                caller_from_headers({"authorization": bearer(tok)}, **KW)

    def test_intact_signature_is_verified(self):
        tok = make_token(sig="c2lnbmF0dXJl")
        seen = []

        def verifier(t):
            seen.append(t)
            raise ValueError("bad signature")

        with self.assertRaises(AuthError):
            caller_from_headers({"authorization": bearer(tok)}, signature_verifier=verifier, **KW)
        self.assertEqual(seen, [tok])

    def test_intact_signature_uses_verified_claims_not_payload(self):
        tok = make_token("victim@acme.com", sig="c2ln")
        verified = {"iss": "accounts.google.com", "aud": SETTINGS.allowed_audiences[0], "email": "alice@acme.com",
                    "email_verified": True, "exp": 4_000_000_000}
        c = caller_from_headers({"authorization": bearer(tok)}, signature_verifier=lambda t: verified, **KW)
        self.assertEqual(c.email, "alice@acme.com")


if __name__ == "__main__":
    unittest.main()
