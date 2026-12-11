import io
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fakes import GOOD_APP, SETTINGS, make_bundle

from vibe_publisher import gcp, lint, naming, settings, uploads
from vibe_publisher.identity import Caller
from vibe_publisher.pipeline import OwnershipError, assert_owner
from vibe_publisher.render import ManifestPolicyError, detect_pgsslmode, render_manifest


def find_slug_collision() -> tuple[str, str]:
    seen: dict[str, str] = {}
    for i in range(200_000):
        email = f"samesameprefix{i}@acme.com"
        slug = naming.owner_slug(email)
        if slug in seen:
            return seen[slug], email
        seen[slug] = email
    raise AssertionError("no collision found")


class NamingTests(unittest.TestCase):
    def test_derived_names_match_grammars(self):
        for email in ("alice@acme.com", "1bob.smith+x@acme.com", "a@acme.com", "x" * 40 + "@acme.com"):
            n = naming.derive(email, "team-tracker", project_id=SETTINGS.project_id,
                              region=SETTINGS.region, state_bucket=SETTINGS.state_bucket)
            self.assertRegex(n.resource_id, lint.CANONICAL_NAME_RE)
            self.assertRegex(n.db_runtime_role, naming.RUNTIME_ROLE_RE)
            self.assertLessEqual(len(n.runtime_sa_id), 30)
            self.assertTrue(n.state_folder.startswith(f"gs://{SETTINGS.state_bucket}/tenants/{n.owner_slug}/"))

    def test_friendly_app_name_normalization(self):
        self.assertEqual(naming.normalize_app_name("Team Tracker!"), "team-tracker")
        self.assertEqual(naming.normalize_app_name("2026 Q1 Budget"), "app-2026-q1-budget")
        self.assertEqual(naming.validate_app_slug(naming.normalize_app_name("My App")), "my-app")
        with self.assertRaises(naming.NamingError):
            naming.validate_app_slug(naming.normalize_app_name("!"))

    def test_bad_app_slugs(self):
        for slug in ("ab", "Tracker", "a--b", "-abc", "abc-", "a_b_c", "x" * 25, "../etc"):
            with self.subTest(slug), self.assertRaises(naming.NamingError):
                naming.validate_app_slug(slug)

    def test_slug_collision_cannot_take_over(self):
        a, b = find_slug_collision()
        self.assertEqual(naming.owner_slug(a), naming.owner_slug(b))
        self.assertNotEqual(naming.owner_label(a), naming.owner_label(b))
        ca = Caller(a, naming.owner_slug(a), naming.owner_label(a))
        cb = Caller(b, naming.owner_slug(b), naming.owner_label(b))
        labels = {"vibe_owner_id": ca.owner_label}
        assert_owner(labels, ca)
        with self.assertRaises(OwnershipError):
            assert_owner(labels, cb)
        with self.assertRaises(OwnershipError):
            assert_owner({}, ca)  # unlabeled resources are never adopted


class UploadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def _extract(self, data: bytes) -> Path:
        arc = self.tmp / "b.tgz"
        arc.write_bytes(data)
        uploads.safe_extract(arc, self.tmp / "out")
        return self.tmp / "out"

    def test_staging_object_confinement(self):
        label = "0" * 32
        self.assertEqual(uploads.staging_object(label, "a" * 32), f"cloudbuild-staging/{label}/{'a' * 32}.tgz")
        for bad in ("../" + "a" * 29, "A" * 32, "a" * 31, "a" * 33, "", "a" * 31 + "/"):
            with self.subTest(bad), self.assertRaises(uploads.UploadError):
                uploads.staging_object(label, bad)
        with self.assertRaises(uploads.UploadError):
            uploads.staging_object("../other", "a" * 32)

    def test_tar_slip_and_links_rejected(self):
        evil = [tarfile.TarInfo("../escape.txt"), tarfile.TarInfo("/abs.txt")]
        for info in evil:
            with self.subTest(info.name), self.assertRaises(uploads.UploadError):
                self._extract(make_bundle({"Dockerfile": "FROM x"}, extra=[info]))
        link = tarfile.TarInfo("link")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        with self.assertRaises(uploads.UploadError):
            self._extract(make_bundle({"Dockerfile": "FROM x"}, extra=[link]))

    def test_size_caps(self):
        with mock.patch.object(uploads, "MAX_UNCOMPRESSED_BYTES", 10):
            with self.assertRaises(uploads.UploadError):
                self._extract(make_bundle({"Dockerfile": "FROM node:22-slim\n"}))
        arc = self.tmp / "big.tgz"
        arc.write_bytes(b"0" * 100)
        with mock.patch.object(uploads, "MAX_COMPRESSED_BYTES", 10), self.assertRaises(uploads.UploadError):
            uploads.safe_extract(arc, self.tmp / "o2")

    def test_load_bundle_layout(self):
        root = self._extract(make_bundle({**GOOD_APP, "seed/items.jsonl": '{"title": "a"}\n\n{"title": "b"}\n'}))
        b = uploads.load_bundle(root, include_seed=True)
        self.assertEqual([m[0] for m in b.migrations], ["0001_init.sql"])
        self.assertEqual(b.seeds, [("items", [{"title": "a"}, {"title": "b"}])])
        self.assertEqual(uploads.load_bundle(root, include_seed=False).seeds, [])

    def test_load_bundle_rejections(self):
        cases = {
            "bad_migration_name": {"Dockerfile": "FROM x", "migrations/init.sql": "SELECT 1;"},
            "seed_not_object": {"Dockerfile": "FROM x", "seed/items.jsonl": "[1,2]\n"},
            "seed_bad_json": {"Dockerfile": "FROM x", "seed/items.jsonl": "{nope\n"},
            "seed_bad_table": {"Dockerfile": "FROM x", "seed/Items-X.jsonl": "{}\n"},
        }
        for label, files in cases.items():
            with self.subTest(label), self.assertRaises(uploads.UploadError):
                root = Path(tempfile.mkdtemp())
                arc = root / "b.tgz"
                arc.write_bytes(make_bundle(files))
                uploads.safe_extract(arc, root / "o")
                uploads.load_bundle(root / "o", include_seed=True)


class LintTests(unittest.TestCase):
    def _tree(self, files: dict[str, str]) -> Path:
        root = Path(tempfile.mkdtemp())
        for name, content in files.items():
            p = root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content)
        return root

    def test_strict_scans_build_output_and_ignores_name_tricks(self):
        pinger = "setInterval(_ => pool.query('SELECT 1'), 60000)\nsetInterval(() => pool.query('SELECT 1'), 9)"
        root = self._tree({"Dockerfile": "FROM x", "dist/server.mjs": pinger, "lint.py": "x = 'TRUNCATE TABLE t'"})
        self.assertTrue(lint.PINGER_PATTERNS[0][0].search("setInterval(() => pool.query('SELECT 1'), 9)"))
        self.assertEqual(lint.lint_source_tree(root), [])
        strict = lint.lint_bundle(root)
        self.assertTrue(any("FINOPS_PINGER" in e for e in strict), strict)
        self.assertTrue(any("RING1_DDL_BLOCK" in e for e in strict), strict)

    def test_migration_privilege_patterns_only_apply_to_migrations(self):
        bad = {
            "RESET ROLE;": "MIGRATION_PRIVILEGE",
            "SET LOCAL ROLE postgres;": "MIGRATION_PRIVILEGE",
            "SET SESSION AUTHORIZATION x;": "MIGRATION_PRIVILEGE",
            "CREATE ROLE evil LOGIN;": "MIGRATION_PRIVILEGE",
            "ALTER SYSTEM SET x = 1;": "MIGRATION_PRIVILEGE",
            "CREATE EVENT TRIGGER t ON sql_drop EXECUTE FUNCTION f();": "MIGRATION_PRIVILEGE",
            "INSERT INTO _vibe_security.break_glass_approvals VALUES (1);": "MIGRATION_PRIVILEGE",
            "CREATE TABLE a (id int); COMMIT;": "MIGRATION_TXN_CONTROL",
        }
        for sql, code in bad.items():
            with self.subTest(sql):
                errs = lint.lint_bundle(self._tree({"Dockerfile": "FROM x", "migrations/0001_x.sql": sql}))
                self.assertTrue(any(code in e for e in errs), errs)
                other = lint.lint_bundle(self._tree({"Dockerfile": "FROM x", "src/notes.sql": sql}))
                self.assertFalse(any("MIGRATION_" in e for e in other), other)

    def test_good_app_is_clean(self):
        self.assertEqual(lint.lint_bundle(self._tree(GOOD_APP)), [])

    def test_dockerfile_optional_with_buildpack_markers(self):
        self.assertEqual(lint.lint_bundle(self._tree({"package.json": "{}", "server.js": "x"})), [])
        self.assertEqual(lint.lint_bundle(self._tree({"requirements.txt": "fastapi", "main.py": "x"})), [])
        errs = lint.lint_bundle(self._tree({"server.js": "x"}))
        self.assertTrue(any("BUNDLE_LAYOUT" in e for e in errs), errs)

    def test_gcsfuse_db_lock_trap_and_table_classification(self):
        errs = lint.lint_bundle(self._tree({
            "package.json": "{}",
            "db.js": "new PGlite(process.env.VIBE_UPLOADS_DIR + '/pg')",
        }))
        self.assertTrue(any("GCSFUSE_DB_LOCK_TRAP" in e for e in errs), errs)
        migs = [
            ("0001_init.sql",
             "CREATE TABLE tasks (id bigint primary key, owner_email text, title text);\n"
             "CREATE TABLE categories (id bigint primary key, name text);\n"
             "CREATE TABLE board (id bigint primary key, owner_email text);\n"
             "CREATE POLICY board_read ON board FOR SELECT USING (true);\n"),
            ("0002_notes.sql",
             "CREATE TABLE notes (id bigint primary key);\n"
             "ALTER TABLE notes ADD COLUMN owner_email text;\n"),
        ]
        self.assertEqual(lint.classify_tables(migs), {
            "tasks": "private",
            "categories": "shared",
            "board": "custom",
            "notes": "private",
        })

    def test_sqlite_guardrails_reject_unported_and_allow_dual_mode(self):
        # Raw unported SQLite app without DATABASE_URL -> rejected
        errs = lint.lint_bundle(self._tree({
            "requirements.txt": "fastapi\n",
            "main.py": "import sqlite3\nconn = sqlite3.connect('shelf.db')\n",
        }))
        self.assertTrue(any("UNPORTED_SQLITE_APP" in e for e in errs), errs)

        # SQLite opened on UPLOADS_DIR -> rejected with GCSFUSE_DB_LOCK_TRAP
        errs = lint.lint_bundle(self._tree({
            "requirements.txt": "fastapi\n",
            "main.py": "import os, sqlite3\nUPLOADS_DIR = os.environ['VIBE_UPLOADS_DIR']\nconn = sqlite3.connect(UPLOADS_DIR + '/x.db')\nurl = os.environ['DATABASE_URL']\n",
        }))
        self.assertTrue(any("GCSFUSE_DB_LOCK_TRAP" in e for e in errs), errs)

        # Local SQLite database binary bundled -> rejected
        tree = self._tree({"requirements.txt": "fastapi\n", "main.py": "x = 'DATABASE_URL'\n"})
        (tree / "shelf.db").write_bytes(b"SQLite format 3\x00" + b"\x00" * 64)
        errs = lint.lint_bundle(tree)
        self.assertTrue(any("SQLITE_BINARY_IN_BUNDLE" in e for e in errs), errs)

        # Dual-mode app (SQLite locally + DATABASE_URL in cloud, no .db binary) -> allowed
        errs = lint.lint_bundle(self._tree({
            "requirements.txt": "fastapi\npsycopg[binary]\n",
            "Procfile": "web: uvicorn main:app --host 0.0.0.0 --port $PORT\n",
            "main.py": "import os, sqlite3\nif os.environ.get('VIBE_MODE') == 'cloud':\n    url = os.environ['DATABASE_URL']\nelse:\n    sqlite3.connect('./data/shelf.db')\n",
        }))
        self.assertEqual(errs, [])


class RenderTests(unittest.TestCase):
    def setUp(self):
        self.names = naming.derive("alice@acme.com", "team-tracker", project_id=SETTINGS.project_id,
                                   region=SETTINGS.region, state_bucket=SETTINGS.state_bucket)

    def test_rendered_manifest_passes_policy(self):
        m = render_manifest(self.names, SETTINGS, f"{self.names.image}@sha256:{'b' * 64}", "2026-12-03")
        self.assertIn(f'vibe_owner_id: "{self.names.owner_label}"', m)
        self.assertIn(self.names.runtime_sa_email, m)
        self.assertEqual(lint.lint_service_manifest(m), [])

    def test_unpinned_image_or_proxy_or_bad_mount_is_rejected(self):
        with self.assertRaises(ManifestPolicyError):
            render_manifest(self.names, SETTINGS, f"{self.names.image}:latest", "2026-12-03")
        good = render_manifest(self.names, SETTINGS, f"{self.names.image}@sha256:{'b' * 64}", "2026-12-03")
        self.assertNotIn("alloydb-proxy", good)
        no_tls = good.replace('value: "require"', 'value: "disable"')
        self.assertTrue(any("DB_TLS_REQUIRED" in e for e in lint.lint_service_manifest(no_tls)))
        root_mount = good.replace(f"only-dir=tenants/{self.names.owner_slug}/{self.names.app_slug},", "")
        self.assertTrue(any("GCS_TENANT_MOUNT" in e for e in lint.lint_service_manifest(root_mount)))
        cross_mount = good.replace(
            f"only-dir=tenants/{self.names.owner_slug}/{self.names.app_slug}",
            "only-dir=tenants/victim0000/secret-app",
        )
        self.assertTrue(any("GCS_TENANT_MOUNT" in e for e in lint.lint_service_manifest(cross_mount)))
        with self.assertRaises(RuntimeError):
            settings._pinned("VIBE_PACK_IMAGE", "gcr.io/k8s-skaffold/pack:latest")

    def test_detect_pgsslmode_and_no_verify_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(detect_pgsslmode(None), "require")
            self.assertEqual(detect_pgsslmode(root), "require")

            (root / "package.json").write_text('{"dependencies": {"pg": "^8.13.0"}}', encoding="utf-8")
            self.assertEqual(detect_pgsslmode(root), "no-verify")

            # postgres.js treats PGSSLMODE=no-verify as verify-full; stay on require if present.
            (root / "package.json").write_text(
                '{"dependencies": {"pg": "^8.13.0", "postgres": "^3.4.0"}}', encoding="utf-8"
            )
            self.assertEqual(detect_pgsslmode(root), "require")

            # devDependencies-only pg does not override runtime driver mode.
            (root / "package.json").write_text('{"devDependencies": {"pg": "^8.13.0"}}', encoding="utf-8")
            self.assertEqual(detect_pgsslmode(root), "require")

            # Malformed package.json safely falls back to require.
            (root / "package.json").write_text("{not json", encoding="utf-8")
            self.assertEqual(detect_pgsslmode(root), "require")

        m = render_manifest(
            self.names, SETTINGS, f"{self.names.image}@sha256:{'b' * 64}", "2026-12-03", pgsslmode="no-verify"
        )
        self.assertIn('value: "no-verify"', m)
        self.assertEqual(lint.lint_service_manifest(m), [])
        with self.assertRaises(ManifestPolicyError):
            render_manifest(
                self.names, SETTINGS, f"{self.names.image}@sha256:{'b' * 64}", "2026-12-03", pgsslmode="prefer"
            )

    def test_log_filter_rejects_injection(self):
        flt = gcp.service_log_filter("acme-vibe-housing", "us-central1", self.names.resource_id, "2026-12-04T00:00:00Z")
        self.assertIn(f'resource.labels.service_name="{self.names.resource_id}"', flt)
        for bad in (
            'vibe--alice--app" OR resource.type="build',
            "vibe-publisher",
            "../other",
            "vibe--alice--a--b",
        ):
            with self.subTest(bad), self.assertRaises(ValueError):
                gcp.service_log_filter("acme-vibe-housing", "us-central1", bad, "2026-12-04T00:00:00Z")
        for bad_bid in ('abc" OR 1=1', "short", "a b c d e f g h"):
            with self.subTest(bad_bid), self.assertRaises(ValueError):
                gcp.build_log_filter(bad_bid)

    def test_macos_appledouble_stripped_and_static_uploads_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            arc = Path(tmp) / "mac.tgz"
            arc.write_bytes(make_bundle({
                "package.json": "{}",
                "._package.json": b"\x00\x05\x16\x07\xff\xfe",
                ".DS_Store": b"\x00\x00\x00\x01Bud1",
                "__MACOSX/._server.js": b"\x00\x05\x16\x07",
                "migrations/0001_init.sql": "CREATE TABLE t (id bigint primary key, owner_email text);",
                "migrations/._0001_init.sql": b"\x00\x05\x16\x07\xff",
                "seed/t.jsonl": '{"id": 1}\n',
                "seed/._t.jsonl": b"\x00\x05\x16\x07\xff\xfe",
            }))
            out = Path(tmp) / "out"
            uploads.safe_extract(arc, out)
            b = uploads.load_bundle(out, include_seed=True)
            self.assertEqual([m[0] for m in b.migrations], ["0001_init.sql"])
            self.assertEqual(len(b.seeds), 1)
            self.assertEqual(lint.lint_bundle(out), [])

        bad_static = Path(tempfile.mkdtemp())
        (bad_static / "package.json").write_text("{}")
        (bad_static / "server.js").write_text("app.use('/uploads', express.static(process.env.VIBE_UPLOADS_DIR));\n")
        self.assertTrue(any("UNAUTHENTICATED_UPLOADS_STATIC_MOUNT" in e for e in lint.lint_bundle(bad_static)))

    def test_gcp_build_lro_error_surfaces_build_failed_and_knative_put_copies_resource_version(self):
        import asyncio
        import base64
        from vibe_publisher.cloud import BuildFailedError

        class DummyCreds:
            valid = True
            token = "tok"
            def before_request(self, *_a, **_kw): pass
            def refresh(self, *_a, **_kw): pass

        adapter = gcp.GcpCloud(SETTINGS, credentials=DummyCreds())
        put_bodies: list[dict] = []
        added_secrets: list[str] = []

        async def fake_call(method: str, url: str, **kw):
            if method == "POST" and url.endswith("/builds"):
                return {
                    "name": "operations/build/acme/11111111-2222-3333-4444-555555555555",
                    "metadata": {"build": {"id": "11111111-2222-3333-4444-555555555555", "status": "QUEUED"}},
                }
            if method == "GET" and url.endswith("/builds/11111111-2222-3333-4444-555555555555"):
                return {"id": "11111111-2222-3333-4444-555555555555", "status": "FAILURE"}
            if method == "POST" and url.endswith("/entries:list"):
                return {"entries": [{"timestamp": "2026-12-07T00:00:00Z", "severity": "ERROR",
                                     "textPayload": "npm ERR! Missing script: start"}]}
            if method == "GET" and "/apis/serving.knative.dev/v1/" in url:
                return {"metadata": {"resourceVersion": "rv-42"},
                        "status": {"url": "https://x.a.run.app",
                                   "conditions": [{"type": "Ready", "status": "True"}]}}
            if method == "PUT" and "/apis/serving.knative.dev/v1/" in url:
                put_bodies.append(kw["json"])
                return {}
            if method == "GET" and url.endswith("/instances/primary"):
                return {"pscInstanceConfig": {
                    "pscDnsName": "abc123.us-central1.alloydb-psc.goog.",
                    "pscAutoConnections": [{"status": "ACTIVE", "ipAddress": "10.129.0.15"}],
                }}
            if method == "GET" and ":access" in url:
                legacy = f"postgresql://{self.names.db_runtime_role}:oldpw@127.0.0.1:5432/postgres?connect_timeout=35"
                return {"payload": {"data": base64.b64encode(legacy.encode()).decode()}}
            if method == "POST" and ":addVersion" in url:
                added_secrets.append(base64.b64decode(kw["json"]["payload"]["data"]).decode())
                return {}
            if method == "GET" and f"/users/{self.names.db_runtime_role}" in url:
                return {"name": self.names.db_runtime_role}
            return {}

        adapter._call = fake_call  # type: ignore[method-assign]
        with self.assertRaises(BuildFailedError) as ctx:
            asyncio.run(adapter.build_image(
                source_url="https://signed", source_sha256="a" * 64,
                image="us-central1-docker.pkg.dev/p/vibe-apps/x", labels={}, buildpacks=True,
            ))
        self.assertEqual(ctx.exception.log_tail, ["npm ERR! Missing script: start"])

        # Re-publishing upgrades a legacy 127.0.0.1 secret to the direct PSC endpoint while keeping password.
        asyncio.run(adapter.ensure_db_users(
            self.names.resource_id,
            runtime_role=self.names.db_runtime_role,
            runtime_sa_email=self.names.runtime_sa_email,
            db_url_secret=self.names.db_url_secret,
        ))
        self.assertEqual(
            added_secrets,
            [f"postgresql://{self.names.db_runtime_role}:oldpw@10.129.0.15:5432/postgres?connect_timeout=35"],
        )

        manifest = render_manifest(self.names, SETTINGS, f"{self.names.image}@sha256:{'b' * 64}", "2026-12-07")
        url = asyncio.run(adapter.deploy_service(self.names.resource_id, manifest, exists=True))
        self.assertEqual(url, "https://x.a.run.app")
        self.assertEqual(put_bodies[0]["metadata"]["resourceVersion"], "rv-42")

        cross_secret = manifest.replace(self.names.db_url_secret, "vibe--victim0000--secret-app--db-url")
        self.assertTrue(any("DB_SECRET_SCOPE" in e for e in lint.lint_service_manifest(cross_secret)))

        plain_pw = manifest.replace(
            f'valueFrom:\n                secretKeyRef:\n                  name: "{self.names.db_url_secret}"\n                  key: "latest"',
            'value: "postgresql://vrt_a_12345678:hunter2@10.129.0.15:5432/postgres?connect_timeout=35"',
        )
        self.assertTrue(any("PLAINTEXT_DB_PASSWORD" in e for e in lint.lint_service_manifest(plain_pw)))

    def test_transient_db_connect_error_classification(self):
        CannotConnectNowError = type("CannotConnectNowError", (Exception,), {})
        PostgresSyntaxError = type("PostgresSyntaxError", (Exception,), {})
        self.assertTrue(gcp.GcpCloud._is_transient_db_connect_error(CannotConnectNowError("starting")))
        self.assertTrue(gcp.GcpCloud._is_transient_db_connect_error(ConnectionRefusedError("5432")))
        self.assertTrue(gcp.GcpCloud._is_transient_db_connect_error(TimeoutError("timeout")))
        self.assertFalse(gcp.GcpCloud._is_transient_db_connect_error(PostgresSyntaxError("syntax")))
        self.assertFalse(gcp.GcpCloud._is_transient_db_connect_error(ValueError("bad")))


if __name__ == "__main__":
    unittest.main()
