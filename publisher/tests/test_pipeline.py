import asyncio
import datetime as dt
import unittest

from fakes import GOOD_APP, SETTINGS, FakeCloud, make_bundle

from vibe_publisher import naming, uploads
from vibe_publisher.identity import Caller
from vibe_publisher.pipeline import (
    ACCESS_ROLES, DRY_RUN_LAST_STEP, PIPELINE_STEPS, READ_ONLY_STEPS, PublishRequest, Publisher,
)

UPLOAD = "c" * 32
TODAY = dt.date(2026, 12, 3)


def caller(email: str = "alice@acme.com") -> Caller:
    return Caller(email, naming.owner_slug(email), naming.owner_label(email))


def run(cloud: FakeCloud, who: Caller, files=None, **req):
    cloud.objects[uploads.staging_object(who.owner_label, UPLOAD)] = make_bundle(files or GOOD_APP)
    pub = Publisher(cloud, SETTINGS, today=lambda: TODAY)

    async def go():
        return [e async for e in pub.run(who, PublishRequest(app=req.pop("app", "team-tracker"),
                                                              upload_id=UPLOAD, **req))]
    return asyncio.run(go())


def names(who: Caller, app: str = "team-tracker") -> naming.AppNames:
    return naming.derive(who.email, app, project_id=SETTINGS.project_id, region=SETTINGS.region,
                         state_bucket=SETTINGS.state_bucket)


class PipelineTests(unittest.TestCase):
    def test_step_order_and_contract(self):
        self.assertEqual(PIPELINE_STEPS.index(DRY_RUN_LAST_STEP), len(READ_ONLY_STEPS) - 1)
        self.assertLess(PIPELINE_STEPS.index("lint_bundle"), PIPELINE_STEPS.index("claim_ownership"))
        self.assertEqual(set(PIPELINE_STEPS[:3]), READ_ONLY_STEPS)
        self.assertEqual(ACCESS_ROLES, ("roles/iap.httpsResourceAccessor",))

    def test_happy_path(self):
        cloud, who = FakeCloud(), caller()
        events = run(cloud, who, share="team")
        self.assertEqual(events[-1]["status"], "done", events[-1])
        started = [e["step"] for e in events if e.get("status") == "start"]
        self.assertEqual(tuple(started), PIPELINE_STEPS)
        n = names(who)
        self.assertEqual(cloud.clusters[n.resource_id]["labels"]["vibe_owner_id"], who.owner_label)
        self.assertEqual(cloud.services[n.resource_id]["labels"]["vibe_owner_id"], who.owner_label)
        self.assertEqual(sorted(cloud.iap[n.resource_id]),
                         sorted([(f"user:{who.email}", ACCESS_ROLES[0]), ("group:vibe-team@acme.com", ACCESS_ROLES[0])]))
        self.assertEqual(cloud.objects, {}, "staging upload deleted after success")
        first_mutation = cloud.names().index(cloud.mutations()[0])
        self.assertGreater(first_mutation, cloud.names().index("download_object"))
        self.assertEqual(cloud.mutations()[0], "create_cluster")

    def test_tenant_sql_only_on_tenant_login_with_window_membership(self):
        cloud, who = FakeCloud(), caller()
        run(cloud, who)
        n = names(who)
        migration_sql = GOOD_APP["migrations/0001_init.sql"]
        tenant = [kw for c, kw in cloud.calls if c == "tenant_transaction"]
        self.assertEqual(len(tenant), 1)
        self.assertEqual(tenant[0]["db_role"], n.db_runtime_role)
        self.assertEqual(tenant[0]["runtime_sa_email"], n.runtime_sa_email)
        self.assertTrue(tenant[0]["owner_member"])
        self.assertEqual(tenant[0]["statements"][0][0], "SET LOCAL ROLE vibe_app_owner")
        self.assertIn(migration_sql, [s for s, _ in tenant[0]["statements"]])
        for c, kw in cloud.calls:
            if c == "platform_transaction":
                self.assertNotIn(migration_sql, [s for s, _ in kw["statements"]])
        self.assertFalse(cloud.owner_member[n.resource_id], "membership revoked after migrations")

    def test_membership_revoked_even_when_migration_fails(self):
        cloud, who = FakeCloud(), caller()
        cloud.fail_tenant_sql = True
        events = run(cloud, who)
        self.assertEqual(events[-1]["status"], "error")
        self.assertEqual(events[-1]["step"], "apply_migrations")
        self.assertEqual(events[-1]["http_status"], 422)
        self.assertIn("0001_init.sql", events[-1]["error"])
        self.assertFalse(cloud.owner_member[names(who).resource_id])
        self.assertNotIn("deploy_service", cloud.names())

    def test_dry_run_is_read_only(self):
        cloud, who = FakeCloud(), caller()
        events = run(cloud, who, dry_run=True)
        self.assertEqual(events[-1]["status"], "dry_run_ok")
        self.assertEqual(cloud.mutations(), [])

    def test_lint_failure_blocks_all_mutation(self):
        cloud, who = FakeCloud(), caller()
        bad = {**GOOD_APP, "migrations/0002_drop.sql": "DROP TABLE items;"}
        events = run(cloud, who, files=bad)
        self.assertEqual(events[-1]["status"], "error")
        self.assertEqual(events[-1]["http_status"], 422)
        self.assertEqual(cloud.mutations(), [])

    def test_foreign_cluster_is_403_without_mutation(self):
        cloud, who, other = FakeCloud(), caller(), caller("mallory@acme.com")
        cloud.clusters[names(who).resource_id] = {"name": "x", "labels": {"vibe_owner_id": other.owner_label}}
        events = run(cloud, who)
        self.assertEqual(events[-1]["http_status"], 403)
        self.assertEqual(cloud.mutations(), [])

    def test_foreign_orphan_service_is_403_without_mutation(self):
        cloud, who, other = FakeCloud(), caller(), caller("mallory@acme.com")
        cloud.services[names(who).resource_id] = {"name": "x", "labels": {"vibe_owner_id": other.owner_label}}
        events = run(cloud, who)
        self.assertEqual(events[-1]["http_status"], 403)
        self.assertEqual(cloud.mutations(), [])

    def test_service_hijack_race_rechecked_before_deploy(self):
        cloud, who, other = FakeCloud(), caller(), caller("mallory@acme.com")
        rid = names(who).resource_id
        cloud.on_before_deploy = lambda c: c.services.__setitem__(
            rid, {"name": rid, "labels": {"vibe_owner_id": other.owner_label}})
        events = run(cloud, who)
        self.assertEqual(events[-1]["http_status"], 403)
        self.assertNotIn("deploy_service", cloud.names())

    def test_edited_applied_migration_rejected(self):
        cloud, who = FakeCloud(), caller()
        self.assertEqual(run(cloud, who)[-1]["status"], "done")
        edited = {**GOOD_APP, "migrations/0001_init.sql": GOOD_APP["migrations/0001_init.sql"] + "-- edit\nSELECT 1;\n"}
        events = run(cloud, who, files=edited)
        self.assertEqual(events[-1]["http_status"], 422)
        self.assertEqual(events[-1]["details"], ["0001_init.sql"])

    def test_republish_is_idempotent(self):
        cloud, who = FakeCloud(), caller()
        run(cloud, who)
        events = run(cloud, who)
        self.assertEqual(events[-1]["status"], "done")
        self.assertEqual([c for c in cloud.names() if c == "create_cluster"], ["create_cluster"])
        self.assertEqual(len([c for c in cloud.names() if c == "tenant_transaction"]), 1)

    def test_seed_import_once_under_rls_identity(self):
        cloud, who = FakeCloud(), caller()
        files = {**GOOD_APP, "seed/items.jsonl": "\n".join('{"title": "t%d"}' % i for i in range(1200))}
        self.assertEqual(run(cloud, who, files=files, import_mode="seed")[-1]["status"], "done")
        rid = names(who).resource_id
        self.assertEqual(cloud.rows[(rid, "items")], 1200)
        seed_tx = [kw for c, kw in cloud.calls if c == "tenant_transaction"][-1]
        self.assertFalse(seed_tx["owner_member"], "seed runs without table-owner rights (RLS applies)")
        self.assertEqual(seed_tx["statements"][0], ("SELECT set_config('app.iap_user_email', $1, true)", (who.email,)))
        self.assertEqual(len([s for s, _ in seed_tx["statements"] if s.startswith("INSERT")]), 3)
        events = run(cloud, who, files=files, import_mode="seed")
        self.assertEqual(cloud.rows[(rid, "items")], 1200, "second publish never duplicates seed rows")
        self.assertTrue(any("already imported" in n for n in events[-1]["notes"]))

    def test_seed_without_table_or_with_bad_columns(self):
        cloud, who = FakeCloud(), caller()
        events = run(cloud, who, files={**GOOD_APP, "seed/ghosts.jsonl": '{"a": 1}\n'}, import_mode="seed")
        self.assertEqual(events[-1]["http_status"], 422)
        cloud = FakeCloud()
        events = run(cloud, who, files={**GOOD_APP, "seed/items.jsonl": '{"title; DROP": 1}\n'}, import_mode="seed")
        self.assertEqual(events[-1]["http_status"], 422)

    def test_share_validation_happens_before_anything(self):
        for share in ("user:eve@evil.com", "allUsers", "user:bot@acme-vibe-housing.iam.gserviceaccount.com",
                      "domain:acme.com"):
            cloud = FakeCloud()
            events = run(cloud, caller(), share=share)
            with self.subTest(share):
                self.assertEqual(events[-1]["http_status"], 422)
                self.assertEqual(cloud.calls, [])

    def test_list_share_unpublish(self):
        cloud, alice, bob = FakeCloud(), caller(), caller("bob@acme.com")
        run(cloud, alice)
        run(cloud, bob, app="bobs-app")
        pub = Publisher(cloud, SETTINGS, today=lambda: TODAY + dt.timedelta(days=91))
        apps = asyncio.run(pub.list_apps(alice))
        self.assertEqual([a["app"] for a in apps], ["team-tracker"])
        self.assertTrue(apps[0]["stale"])
        res = asyncio.run(pub.share(alice, "team-tracker", "user:carol@acme.com"))
        self.assertEqual(res["shared_with"], "user:carol@acme.com")
        self.assertTrue(all(role == ACCESS_ROLES[0] for _, role in cloud.iap[names(alice).resource_id]))
        from vibe_publisher.pipeline import NotFoundError
        with self.assertRaises(NotFoundError):  # bob's app name resolves inside alice's namespace
            asyncio.run(pub.unpublish(alice, "bobs-app"))
        asyncio.run(pub.unpublish(alice, "team-tracker"))
        self.assertNotIn(names(alice).resource_id, cloud.services)
        self.assertIn(names(alice).resource_id, cloud.clusters, "unpublish keeps the database")


if __name__ == "__main__":
    unittest.main()
