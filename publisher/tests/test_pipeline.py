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
        from vibe_publisher.pipeline import STEP_MESSAGES

        self.assertEqual(PIPELINE_STEPS.index(DRY_RUN_LAST_STEP), len(READ_ONLY_STEPS) - 1)
        self.assertLess(PIPELINE_STEPS.index("lint_bundle"), PIPELINE_STEPS.index("claim_ownership"))
        self.assertEqual(set(PIPELINE_STEPS[:3]), READ_ONLY_STEPS)
        self.assertEqual(ACCESS_ROLES, ("roles/iap.httpsResourceAccessor",))
        self.assertEqual(set(STEP_MESSAGES), set(PIPELINE_STEPS))
        jargon = ("alloydb", "iap", "psc", "gcsfuse", "knative", "buildpack", "service account")
        for msg in STEP_MESSAGES.values():
            self.assertTrue(msg.strip())
            self.assertFalse(any(j in msg.lower() for j in jargon), msg)

    def test_happy_path(self):
        cloud, who = FakeCloud(), caller()
        events = run(cloud, who, share="team")
        self.assertEqual(events[-1]["status"], "done", events[-1])
        self.assertTrue(events[-1].get("message"))
        started = [e for e in events if e.get("status") == "start"]
        self.assertEqual(tuple(e["step"] for e in started), PIPELINE_STEPS)
        self.assertTrue(all(e.get("message") for e in started))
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

    def test_buildpacks_and_auto_rls_and_friendly_name(self):
        cloud, who = FakeCloud(), caller()
        no_docker = {
            "package.json": '{"name": "tracker", "scripts": {"start": "node server.js"}}',
            "server.js": "require('http').createServer((_, r) => r.end('ok')).listen(process.env.PORT || 8080);\n",
            "migrations/0001_init.sql": (
                "CREATE TABLE tasks (id bigint generated always as identity primary key, owner_email text, title text);\n"
                "CREATE TABLE statuses (code text primary key);\n"
            ),
        }
        dry = run(cloud, who, files=no_docker, app="Team Tracker!", dry_run=True)
        self.assertEqual(dry[-1]["status"], "dry_run_ok")
        self.assertEqual(dry[-1]["app"], "team-tracker")
        lint_ok = [e for e in dry if e.get("step") == "lint_bundle" and e.get("status") == "ok"][0]
        self.assertEqual(lint_ok["build"], "buildpacks")
        self.assertEqual(lint_ok["tables"], {"tasks": "private", "statuses": "shared"})
        self.assertTrue(any("shared tables" in n and "statuses" in n for n in dry[-1]["notes"]))

        cloud = FakeCloud()
        live = run(cloud, who, files=no_docker, app="Team Tracker!")
        self.assertEqual(live[-1]["status"], "done", live[-1])
        bcall = [kw for c, kw in cloud.calls if c == "build_image"][0]
        self.assertTrue(bcall["buildpacks"])
        tx = [kw for c, kw in cloud.calls if c == "tenant_transaction"][0]
        self.assertTrue(any("$vibe_owner$" in sql for sql, _ in tx["statements"]))

    def test_build_and_deploy_failures_surface_log_tails_as_422(self):
        cloud, who = FakeCloud(), caller()
        cloud.fail_build_logs = ['Step #1: npm ERR! Missing script: "start"']
        no_docker = {"package.json": "{}", "server.js": "x"}
        events = run(cloud, who, files=no_docker)
        self.assertEqual(events[-1]["step"], "build_image")
        self.assertEqual(events[-1]["http_status"], 422)
        self.assertIn('Step #1: npm ERR! Missing script: "start"', events[-1]["details"])
        self.assertTrue(any("buildpacks" in d for d in events[-1]["details"]))

        cloud = FakeCloud()
        cloud.fail_deploy_logs = ["ERROR: Error: listen EACCES 0.0.0.0:80"]
        events = run(cloud, who)
        self.assertEqual(events[-1]["step"], "deploy")
        self.assertEqual(events[-1]["http_status"], 422)
        self.assertIn("ERROR: Error: listen EACCES 0.0.0.0:80", events[-1]["details"])

    def test_app_info_and_owner_scoped_logs(self):
        cloud, alice, mallory = FakeCloud(), caller(), caller("mallory@acme.com")
        run(cloud, alice)
        rid = names(alice).resource_id
        cloud.logs[rid] = [{"time": "2026-12-04T00:00:00Z", "severity": "ERROR", "text": "boom"}]
        pub = Publisher(cloud, SETTINGS, today=lambda: TODAY)
        info = asyncio.run(pub.app_info(alice, "Team Tracker"))
        self.assertEqual(info["app"], "team-tracker")
        self.assertEqual([m["filename"] for m in info["migrations"]], ["0001_init.sql"])
        logs = asyncio.run(pub.logs(alice, "Team Tracker", since_minutes=30, limit=50))
        self.assertEqual(len(logs["lines"]), 1)

        from vibe_publisher.pipeline import NotFoundError, OwnershipError, PolicyError
        with self.assertRaises(NotFoundError):
            asyncio.run(pub.logs(mallory, "team-tracker"))
        m_rid = names(mallory).resource_id
        cloud.services[m_rid] = {"name": m_rid, "labels": {"vibe_owner_id": alice.owner_label}, "url": "https://x"}
        before = len([c for c in cloud.names() if c == "read_logs"])
        with self.assertRaises(OwnershipError):
            asyncio.run(pub.logs(mallory, "team-tracker"))
        self.assertEqual(len([c for c in cloud.names() if c == "read_logs"]), before)
        with self.assertRaises(PolicyError):
            asyncio.run(pub.logs(alice, "team-tracker", since_minutes=0))

    def test_no_inherit_grant_nullif_rls_and_concurrent_publish_lock(self):
        cloud, who = FakeCloud(), caller()
        events = run(cloud, who)
        self.assertEqual(events[-1]["status"], "done")
        rid = names(who).resource_id
        pt_sql = [sql for c, kw in cloud.calls if c == "platform_transaction" for sql, _ in kw["statements"]]
        self.assertTrue(any("WITH INHERIT FALSE, SET TRUE" in sql for sql in pt_sql), pt_sql)
        self.assertNotIn(rid, cloud.publish_locks, "publish lock released after migration")

        tx_sql = [sql for c, kw in cloud.calls if c == "tenant_transaction" for sql, _ in kw["statements"]]
        self.assertTrue(any("NULLIF(current_setting(" in sql for sql in tx_sql))

        # Simulate an in-flight concurrent publish holding the DB lock while a new migration arrives.
        cloud.publish_locks[rid] = "other-holder"
        v2 = {**GOOD_APP, "migrations/0002_next.sql": "ALTER TABLE items ADD COLUMN note text;\n"}
        conflict = run(cloud, who, files=v2)
        self.assertEqual(conflict[-1]["status"], "error")
        self.assertEqual(conflict[-1]["step"], "apply_migrations")
        self.assertEqual(conflict[-1]["http_status"], 409)
        self.assertEqual(cloud.publish_locks.get(rid), "other-holder", "in-flight holder's lock preserved")

    def test_seed_fk_topological_ordering(self):
        seeds = [
            ("answers", [{"id": 1}]),
            ("categories", [{"id": 1}]),
            ("questions", [{"id": 1}]),
            ("quizzes", [{"id": 1}]),
        ]
        # Reverse-alphabetical FK chain: answers -> questions -> quizzes, plus self-FK
        edges = [("answers", "questions"), ("questions", "quizzes"), ("categories", "categories")]
        ordered = [t for t, _ in Publisher._topo_order_seeds(seeds, edges)]
        self.assertLess(ordered.index("quizzes"), ordered.index("questions"))
        self.assertLess(ordered.index("questions"), ordered.index("answers"))
        self.assertEqual(set(ordered), {"answers", "categories", "questions", "quizzes"})

    def test_quota_exceeded_surfaces_http_429(self):
        from vibe_publisher.cloud import QuotaExceededError

        cloud, who = FakeCloud(), caller()

        async def quota_fail(_rid: str, _labels: dict):
            raise QuotaExceededError("Quota limit 'ClustersPerProjectPerRegion' exceeded. Limit: 5")

        cloud.create_cluster = quota_fail  # type: ignore[method-assign]
        events = run(cloud, who)
        self.assertEqual(events[-1]["status"], "error")
        self.assertEqual(events[-1]["http_status"], 429)
        self.assertIn("capacity limit", events[-1]["error"])
        self.assertNotIn("safe to retry", events[-1]["error"])
        self.assertTrue(any("ClustersPerProjectPerRegion" in d for d in events[-1]["details"]))

    def test_iap_prewarm_overlaps_build_and_skips_wait_on_republish(self):
        from dataclasses import replace

        wait_settings = replace(SETTINGS, iap_propagation_wait_s=0.12)
        cloud, who = FakeCloud(), caller()
        uid = "a" * 32
        cloud.objects[f"cloudbuild-staging/{who.owner_label}/{uid}.tgz"] = make_bundle(GOOD_APP)
        pub = Publisher(cloud, wait_settings, today=lambda: TODAY)

        async def collect(req: PublishRequest) -> list[dict]:
            return [ev async for ev in pub.run(who, req)]

        # 1. Brand-new app: prewarm_iap_service + grant_iap_access happen BEFORE build_image,
        # and grant_access probes edge readiness + waits the remaining propagation buffer.
        first = asyncio.run(collect(PublishRequest(app="team-tracker", upload_id=uid)))
        self.assertEqual(first[-1]["status"], "done")
        call_names = cloud.names()
        self.assertIn("prewarm_iap_service", call_names)
        self.assertLess(call_names.index("prewarm_iap_service"), call_names.index("build_image"))
        self.assertLess(call_names.index("grant_iap_access"), call_names.index("build_image"))
        self.assertIn("wait_iap_edge_ready", call_names)
        self.assertIn("wait_runtime_db_ready", call_names)
        self.assertLess(call_names.index("wait_runtime_db_ready"), call_names.index("deploy_service"))
        deploy_ok = [e for e in first if e.get("step") == "deploy" and e.get("status") == "ok"][0]
        grant_ok = [e for e in first if e.get("step") == "grant_access" and e.get("status") == "ok"][0]
        self.assertGreater(grant_ok.get("iap_waited_s", 0), 0)
        self.assertTrue(deploy_ok.get("db_iam_verified"))

        # 2. Re-publish of existing app (owner already granted, SA roles already set): NO prewarm, NO waits.
        cloud.calls.clear()
        cloud.objects[f"cloudbuild-staging/{who.owner_label}/{uid}.tgz"] = make_bundle(GOOD_APP)
        second = asyncio.run(collect(PublishRequest(app="team-tracker", upload_id=uid)))
        self.assertEqual(second[-1]["status"], "done")
        self.assertNotIn("prewarm_iap_service", cloud.names())
        self.assertNotIn("wait_iap_edge_ready", cloud.names())
        self.assertNotIn("wait_runtime_db_ready", cloud.names())
        deploy_ok2 = [e for e in second if e.get("step") == "deploy" and e.get("status") == "ok"][0]
        grant_ok2 = [e for e in second if e.get("step") == "grant_access" and e.get("status") == "ok"][0]
        self.assertNotIn("iap_waited_s", grant_ok2)
        self.assertNotIn("db_iam_verified", deploy_ok2)

        # 3. Failed build after prewarm does NOT leak a pre-warmed shell into list_apps().
        cloud2 = FakeCloud()
        cloud2.fail_build_logs = ["build error"]
        run(cloud2, who, app="broken-app")
        self.assertEqual(asyncio.run(Publisher(cloud2, SETTINGS, today=lambda: TODAY).list_apps(who)), [])


if __name__ == "__main__":
    unittest.main()
