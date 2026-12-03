import json
import unittest

from fakes import GOOD_APP, SETTINGS, FakeCloud, make_bundle, make_token

from fastapi.testclient import TestClient

from vibe_publisher.app import create_app


class AppTests(unittest.TestCase):
    def setUp(self):
        self.cloud = FakeCloud()
        self.client = TestClient(create_app(settings=SETTINGS, cloud=self.cloud))
        self.auth = {"Authorization": f"Bearer {make_token()}"}

    def test_healthz_and_auth(self):
        self.assertEqual(self.client.get("/healthz").status_code, 200)
        self.assertEqual(self.client.get("/v1/apps").status_code, 401)
        r = self.client.get("/v1/apps", headers={"Authorization": f"Bearer {make_token('eve@evil.com')}"})
        self.assertEqual(r.status_code, 403)

    def test_upload_then_publish_stream(self):
        r = self.client.post("/v1/uploads", headers=self.auth)
        self.assertEqual(r.status_code, 200, r.text)
        up = r.json()
        self.assertRegex(up["upload_id"], r"^[0-9a-f]{32}$")
        self.assertIn("x-goog-content-length-range", up["required_headers"])
        obj = [kw["path"] for c, kw in self.cloud.calls if c == "signed_url"][0]
        self.cloud.objects[obj] = make_bundle(GOOD_APP)
        r = self.client.post("/v1/publish", headers=self.auth,
                             json={"app": "team-tracker", "upload_id": up["upload_id"], "dry_run": True})
        events = [json.loads(line) for line in r.text.splitlines()]
        self.assertEqual(events[-1]["status"], "dry_run_ok")
        r = self.client.post("/v1/publish", headers=self.auth,
                             json={"app": "team-tracker", "upload_id": up["upload_id"]})
        events = [json.loads(line) for line in r.text.splitlines()]
        self.assertEqual(events[-1]["status"], "done", events[-1])
        apps = self.client.get("/v1/apps", headers=self.auth).json()["apps"]
        self.assertEqual([a["app"] for a in apps], ["team-tracker"])

    def test_identity_fields_in_body_are_rejected(self):
        r = self.client.post("/v1/publish", headers=self.auth,
                             json={"app": "team-tracker", "upload_id": "a" * 32, "owner": "victim@acme.com"})
        self.assertEqual(r.status_code, 422)
        self.assertEqual(self.cloud.calls, [])

    def test_share_and_unpublish_errors_map_to_http(self):
        r = self.client.post("/v1/apps/team-tracker/share", headers=self.auth, json={"share": "user:eve@evil.com"})
        self.assertEqual(r.status_code, 422)
        r = self.client.post("/v1/apps/team-tracker/unpublish", headers=self.auth)
        self.assertEqual(r.status_code, 404)


if __name__ == "__main__":
    unittest.main()
