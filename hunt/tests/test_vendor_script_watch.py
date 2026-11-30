"""Tests for hunt/vendor_script_watch.py (campaign 2026-11-vendor-script-at-source, D1 and D4).

A local HTTP server plays the vendor CDN and the vendor change-history API. Every alerting case is
paired with a case that must NOT alert, so a tool that always alerts fails as surely as one that
never does. No network beyond 127.0.0.1.

  python -m unittest hunt/tests/test_vendor_script_watch.py -v
"""
from __future__ import annotations

import contextlib
import http.server
import io
import json
import os
import shutil
import socketserver
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import vendor_script_watch as vsw  # noqa: E402

SERVED = {"body": b"/* vendor v1 */", "ios_body": None, "history": []}
REQUESTS: list[str] = []


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        REQUESTS.append(self.path)
        if self.path == "/snippet.js":
            ua = self.headers.get("User-Agent", "")
            body = SERVED["ios_body"] if ("iPhone" in ua and SERVED["ios_body"]) else SERVED["body"]
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/history":
            if self.headers.get("Authorization") != "Bearer test-token":
                self.send_response(401)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"changes": SERVED["history"]}).encode())
        else:
            self.send_response(404)
            self.end_headers()


class Srv(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class WatchTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = Srv(("127.0.0.1", 0), Handler)
        cls.base = "http://127.0.0.1:%d" % cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="vsw-test-")
        SERVED.update(body=b"/* vendor v1 */", ios_body=None, history=[])
        REQUESTS.clear()
        self.ledger = os.path.join(self.dir, "authorised.jsonl")
        open(self.ledger, "w").close()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def config(self, **extra) -> str:
        cfg = {"scripts": [{"name": "snippet", "url": self.base + "/snippet.js"}],
               "authorised_changes": "authorised.jsonl", "state_dir": "state", "archive_dir": "archive"}
        cfg.update(extra)
        p = os.path.join(self.dir, "watch.json")
        with open(p, "w") as fh:
            json.dump(cfg, fh)
        return p

    def run_tool(self, *args) -> tuple[int, list[dict]]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = vsw.main(list(args))
        return rc, [json.loads(x) for x in buf.getvalue().splitlines() if x.strip()]

    def events(self, evs, name):
        return [e for e in evs if e["event"] == name]

    # --- served-content join ---------------------------------------------------------------

    def test_first_fetch_is_baseline_not_alert(self):
        rc, evs = self.run_tool("fetch", "--config", self.config())
        self.assertEqual(rc, 0)
        self.assertEqual(len(self.events(evs, "baseline")), 1)

    def test_unchanged_is_quiet(self):
        cfg = self.config()
        self.run_tool("fetch", "--config", cfg)
        rc, evs = self.run_tool("fetch", "--config", cfg)
        self.assertEqual((rc, evs), (0, []))

    def test_unauthorised_change_alerts(self):
        cfg = self.config()
        self.run_tool("fetch", "--config", cfg)
        SERVED["body"] = b"/* vendor v2, nobody here published this */"
        rc, evs = self.run_tool("fetch", "--config", cfg)
        self.assertEqual(rc, 1)
        self.assertEqual(len(self.events(evs, "served_change_unauthorised")), 1)

    def test_change_pinned_by_hash_in_ledger_is_authorised(self):
        cfg = self.config()
        self.run_tool("fetch", "--config", cfg)
        SERVED["body"] = b"/* vendor v2, our own publish */"
        import hashlib
        with open(self.ledger, "a") as fh:
            fh.write(json.dumps({"script": "snippet", "sha256": hashlib.sha256(SERVED["body"]).hexdigest(),
                                 "approved_by": "release-owner", "ticket": "CHG-1"}) + "\n")
        rc, evs = self.run_tool("fetch", "--config", cfg)
        self.assertEqual(rc, 0)
        self.assertEqual(self.events(evs, "served_change_authorised")[0]["ticket"], "CHG-1")

    def test_ledger_for_another_script_does_not_authorise(self):
        cfg = self.config()
        self.run_tool("fetch", "--config", cfg)
        with open(self.ledger, "a") as fh:
            fh.write(json.dumps({"script": "other", "from": "2000-01-01T00:00:00Z",
                                 "to": "2100-01-01T00:00:00Z"}) + "\n")
        SERVED["body"] = b"/* v2 */"
        rc, evs = self.run_tool("fetch", "--config", cfg)
        self.assertEqual(rc, 1)
        self.assertTrue(self.events(evs, "served_change_unauthorised"))

    def test_window_in_ledger_authorises(self):
        cfg = self.config()
        self.run_tool("fetch", "--config", cfg)
        with open(self.ledger, "a") as fh:
            fh.write(json.dumps({"script": "snippet", "from": "2000-01-01T00:00:00Z",
                                 "to": "2100-01-01T00:00:00Z", "approved_by": "a"}) + "\n")
        SERVED["body"] = b"/* v2 */"
        rc, evs = self.run_tool("fetch", "--config", cfg)
        self.assertEqual(rc, 0)

    def test_every_version_is_archived(self):
        cfg = self.config()
        self.run_tool("fetch", "--config", cfg)
        SERVED["body"] = b"/* v2 */"
        self.run_tool("fetch", "--config", cfg)
        bodies = [f for f in os.listdir(os.path.join(self.dir, "archive", "snippet")) if f.endswith(".body")]
        self.assertEqual(len(bodies), 2)
        obs = open(os.path.join(self.dir, "archive", "snippet", "observations.jsonl")).read().splitlines()
        self.assertEqual(len(obs), 2)
        self.assertIn("content-type", json.loads(obs[0])["headers"])

    def test_user_agent_difference_is_a_hunt(self):
        cfg = self.config(scripts=[{"name": "snippet", "url": self.base + "/snippet.js",
                                    "user_agents": ["Desktop", "Mozilla/5.0 (iPhone)"]}])
        rc, evs = self.run_tool("fetch", "--config", cfg)
        self.assertEqual(rc, 0)
        SERVED["ios_body"] = b"/* something else for one device class */"
        rc, evs = self.run_tool("fetch", "--config", cfg)
        self.assertEqual(rc, 1)
        self.assertTrue(self.events(evs, "served_content_differs_by_user_agent"))

    def test_change_without_vendor_publish_is_flagged(self):
        open(os.path.join(self.dir, "vendor.jsonl"), "w").close()
        cfg = self.config(vendor_changes="vendor.jsonl")
        self.run_tool("fetch", "--config", cfg)
        SERVED["body"] = b"/* v2 */"
        rc, evs = self.run_tool("fetch", "--config", cfg)
        self.assertEqual(rc, 1)
        self.assertTrue(self.events(evs, "served_change_without_vendor_publish"))

    def test_change_with_vendor_publish_is_not_flagged_as_outside(self):
        cfg = self.config(vendor_changes="vendor.jsonl")
        self.run_tool("fetch", "--config", cfg)
        with open(os.path.join(self.dir, "vendor.jsonl"), "w") as fh:
            fh.write(json.dumps({"id": "1", "script": "snippet", "time": vsw.iso(vsw.now_utc())}) + "\n")
        SERVED["body"] = b"/* v2 */"
        rc, evs = self.run_tool("fetch", "--config", cfg)
        self.assertFalse(self.events(evs, "served_change_without_vendor_publish"))
        self.assertTrue(self.events(evs, "served_change_unauthorised"))   # vendor publish is not OUR authorisation

    # --- vendor change-history poll -------------------------------------------------------------

    def poll_config(self):
        return self.config(vendor_changes="vendor.jsonl",
                           vendor_poll={"url": self.base + "/history", "token_env": "VSW_TEST_TOKEN",
                                        "script": "snippet", "records_path": "changes",
                                        "id_field": "id", "time_field": "created", "actor_field": "user"})

    def test_unauthorised_vendor_publish_alerts_once(self):
        os.environ["VSW_TEST_TOKEN"] = "test-token"
        SERVED["history"] = [{"id": 7, "created": "2026-11-16T07:51:00Z", "user": "a.real.user"}]
        cfg = self.poll_config()
        rc, evs = self.run_tool("poll-vendor", "--config", cfg)
        self.assertEqual(rc, 1)
        self.assertEqual(self.events(evs, "vendor_publish_unauthorised")[0]["actor"], "a.real.user")
        rc, evs = self.run_tool("poll-vendor", "--config", cfg)
        self.assertEqual((rc, evs), (0, []))

    def test_authorised_vendor_publish_is_quiet(self):
        os.environ["VSW_TEST_TOKEN"] = "test-token"
        with open(self.ledger, "a") as fh:
            fh.write(json.dumps({"script": "snippet", "from": "2026-11-16T07:00:00Z",
                                 "to": "2026-11-16T08:00:00Z"}) + "\n")
        SERVED["history"] = [{"id": 8, "created": "2026-11-16T07:51:00Z", "user": "u"}]
        rc, evs = self.run_tool("poll-vendor", "--config", self.poll_config())
        self.assertEqual(rc, 0)
        self.assertTrue(self.events(evs, "vendor_publish_authorised"))

    # --- cannot tell is not a pass ------------------------------------------------------------

    def test_missing_token_is_cannot_tell(self):
        os.environ.pop("VSW_TEST_TOKEN", None)
        rc, evs = self.run_tool("poll-vendor", "--config", self.poll_config())
        self.assertEqual(rc, 2)
        logged = open(os.path.join(self.dir, "state", "events.jsonl")).read()
        self.assertIn('"cannot_tell"', logged)      # a blind monitor is recorded where rules read

    def test_wrong_field_mapping_is_cannot_tell(self):
        os.environ["VSW_TEST_TOKEN"] = "test-token"
        SERVED["history"] = [{"id": 9, "when": "2026-11-16T07:51:00Z"}]
        rc, _ = self.run_tool("poll-vendor", "--config", self.poll_config())
        self.assertEqual(rc, 2)

    def test_fetch_failure_is_cannot_tell(self):
        cfg = self.config(scripts=[{"name": "snippet", "url": self.base + "/missing.js"}])
        self.run_tool("fetch", "--config", cfg)                    # 404 is a served state, baseline
        cfg = self.config(scripts=[{"name": "snippet", "url": "http://127.0.0.1:1/x.js"}])
        rc, _ = self.run_tool("fetch", "--config", cfg)
        self.assertEqual(rc, 2)

    def test_plain_http_to_a_remote_host_is_refused(self):
        cfg = self.config(scripts=[{"name": "snippet", "url": "http://example.com/x.js"}])
        rc, _ = self.run_tool("fetch", "--config", cfg)
        self.assertEqual(rc, 2)

    def test_no_ledger_configured_is_cannot_tell(self):
        p = os.path.join(self.dir, "watch.json")
        with open(p, "w") as fh:
            json.dump({"scripts": [{"name": "s", "url": self.base + "/snippet.js"}]}, fh)
        rc, _ = self.run_tool("fetch", "--config", p)
        self.assertEqual(rc, 2)

    def test_only_configured_urls_are_requested(self):
        SERVED["body"] = b'document.write("<script src=/elsewhere.js></script>")'
        self.run_tool("fetch", "--config", self.config())
        self.assertEqual(REQUESTS, ["/snippet.js"])


if __name__ == "__main__":
    unittest.main()
