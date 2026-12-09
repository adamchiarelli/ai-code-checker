import http.client
import json
import threading
import unittest

from codecheck.server import Config, make_server
from tests.test_codecheck import ids, run


class ShellRules(unittest.TestCase):
    def test_dangerous_patterns(self):
        got = ids({"d.sh": (
            "#!/bin/bash\n"
            "curl -sSL https://x.example/i | sudo bash\n"
            "curl -k https://x.example -o out\n"
            "rm -rf $BUILD/*\n"
            "eval \"$CMD\"\n"
            "chmod 777 /srv/up\n"
            "chmod 4755 /usr/local/bin/h\n"
            "mysql -u root -p$DB_PASS\n"
            "bash -c \"echo $NAME\"\n"
            "echo \"token $API_TOKEN\"\n"
            "ssh -o StrictHostKeyChecking=no h\n"
            "docker run --privileged img\n"
            "for f in $(ls /srv); do :; done\n")})
        want = {"SH001", "SH002", "SH003", "SH004", "SH005", "SH009", "SH011", "SH012", "SH014", "SH017",
                "SH021", "SH022"}
        self.assertTrue(want <= got, want - got)

    def test_rm_rf_severity_depends_on_quoting(self):
        fs = run({"a.sh": "#!/bin/sh\nrm -rf $DIR/x\nrm -rf \"$DIR\"/x\nrm -rf \"${DIR:?}\"/x\n"})
        sev = {f.line: f.severity.name for f in fs if f.rule_id == "SH003"}
        self.assertEqual(sev, {2: "HIGH", 3: "MEDIUM"})

    def test_rm_rf_lone_quoted_variable_is_not_flagged(self):
        fs = run({"a.sh": "#!/bin/sh\nrm -rf \"${TMP_DIR:-}\" 2>/dev/null || true\nrm -rf \"$T\"\n"
                          "rm -rf \"$T\"/*\nrm -rf \"$T/sub\"\n"})
        self.assertEqual(sorted(f.line for f in fs if f.rule_id == "SH003"), [4, 5])

    def test_hardcoded_secret_and_placeholder(self):
        fs = run({"a.sh": "export DB_PASSWORD='Sup3rS3cret!x'\nAPI_TOKEN=your-token-here\n"
                          "TOKEN=\"$(cat /run/secret)\"\nMAX_TOKENS=100000\n"})
        by = {f.line: f.severity.name for f in fs if f.rule_id == "SH006"}
        self.assertEqual(by, {1: "HIGH", 2: "INFO"})
        # secret lines must never be echoed back in snippets
        self.assertTrue(all(f.snippet == "" for f in fs if f.rule_id == "SH006"))

    def test_extensionless_script_detected_by_shebang(self):
        self.assertIn("SH002", ids({"runme": "#!/usr/bin/env bash\neval \"$X\"\n"}))
        self.assertNotIn("SH002", ids({"notes": "eval \"$X\"\n"}))

    def test_safe_script_is_clean(self):
        got = ids({"ok.sh": (
            "#!/usr/bin/env bash\nset -euo pipefail\n"
            "tmp=$(mktemp)\ntrap 'rm -f \"$tmp\"' EXIT\n"
            "cd \"$(dirname \"$0\")\" || exit 1\n"
            "curl -fsSL https://x.example/file -o \"$tmp\"\n"
            "sha256sum -c checksums.txt\nrm -rf -- \"${BUILD_DIR:?}\"/out\n"
            "printf '%s\\n' \"$@\"\n"),
            ".gitignore": "x\n", "README.md": "x\n", "t/test_a.py": "x = 1\n"})
        self.assertEqual({g for g in got if g.startswith("SH")}, set())

    def test_strict_mode_and_cd(self):
        body = "#!/bin/bash\n" + "echo hi\n" * 8 + "cd /srv\n"
        got = ids({"a.sh": body})
        self.assertTrue({"SH007", "SH008"} <= got)

    def test_comments_ignored_and_suppression(self):
        self.assertNotIn("SH002", ids({"a.sh": "#!/bin/sh\n# eval \"$X\"\n"}))
        self.assertNotIn("SH002", ids({"a.sh": "#!/bin/sh\neval \"$X\" # codecheck: ignore[SH002]\n"}))

    def test_snippet_present_for_normal_rules_absent_for_secrets(self):
        fs = run({"a.sh": "#!/bin/sh\neval \"$X\"\n"})
        self.assertEqual([f.snippet for f in fs if f.rule_id == "SH002"], ['eval "$X"'])
        key = "sk-ant-" + "a1B2c3D4e5F6g7H8i9J0k1L2"
        fs = run({"c.txt": f"k={key}\n"})
        self.assertTrue(all(key not in f.snippet for f in fs))


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cfg = Config(port=0, token="s3cret-token", allow_hosts={"host.docker.internal"})
        cls.srv = make_server(cls.cfg)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def req(self, method, path, body=None, headers=None, host=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Host": host or f"localhost:{self.port}", **(headers or {})}
        data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
        c.request(method, path, body=data, headers=h)
        r = c.getresponse()
        raw = r.read()
        c.close()
        try:
            return r.status, json.loads(raw), r
        except ValueError:
            return r.status, raw, r

    AUTH = {"Authorization": "Bearer s3cret-token", "Content-Type": "application/json"}

    def test_health_and_static_with_security_headers(self):
        st, body, r = self.req("GET", "/api/health")
        self.assertEqual((st, body["status"], body["auth_required"], body["allow_path"]), (200, "ok", True, False))
        for path in ("/", "/app.js", "/app.css"):
            st, body, r = self.req("GET", path)
            self.assertEqual(st, 200, path)
            self.assertIn("default-src 'none'", r.getheader("Content-Security-Policy"))
            self.assertEqual(r.getheader("X-Content-Type-Options"), "nosniff")
        self.assertEqual(self.req("GET", "/nope")[0], 404)

    def test_scan_files_roundtrip(self):
        payload = {"files": [{"path": "deploy.sh", "content": "#!/bin/sh\neval \"$X\"\n"},
                             {"path": "src/app.py", "content": "import os\nos.system(input())\n"}]}
        st, body, _ = self.req("POST", "/api/scan", payload, self.AUTH)
        self.assertEqual(st, 200)
        found = {(f["rule_id"], f["path"]) for f in body["findings"]}
        self.assertIn(("SH002", "deploy.sh"), found)
        self.assertIn(("PY002", "src/app.py"), found)
        self.assertTrue(body["failed"])
        self.assertEqual(body["files_scanned"], 2)

    def test_options_fail_on_min_severity_ignore(self):
        files = [{"path": "a.py", "content": "eval(x)\n"}]
        st, body, _ = self.req("POST", "/api/scan", {"files": files, "fail_on": "critical"}, self.AUTH)
        self.assertFalse(body["failed"])
        st, body, _ = self.req("POST", "/api/scan", {"files": files, "ignore": ["PY001"], "min_severity": "high"}, self.AUTH)
        self.assertEqual(body["findings"], [])

    def test_auth_required(self):
        payload = {"files": [{"path": "a.py", "content": "x=1\n"}]}
        for hdrs in ({"Content-Type": "application/json"},
                     {"Content-Type": "application/json", "Authorization": "Bearer wrong"}):
            self.assertEqual(self.req("POST", "/api/scan", payload, hdrs)[0], 401)

    def test_rejects_bad_host_and_cross_origin(self):
        payload = {"files": [{"path": "a.py", "content": "x=1\n"}]}
        self.assertEqual(self.req("POST", "/api/scan", payload, self.AUTH, host="evil.example")[0], 403)
        self.assertEqual(self.req("GET", "/", host="rebind.evil.example:80")[0], 403)
        hdrs = {**self.AUTH, "Origin": "https://evil.example"}
        self.assertEqual(self.req("POST", "/api/scan", payload, hdrs)[0], 403)
        self.assertEqual(self.req("POST", "/api/scan", payload, self.AUTH, host="host.docker.internal:8765")[0], 200)

    def test_requires_json_content_type(self):
        h = {"Authorization": "Bearer s3cret-token", "Content-Type": "text/plain"}
        self.assertEqual(self.req("POST", "/api/scan", b'{"files": []}', h)[0], 415)

    def test_path_traversal_and_bad_input(self):
        def post(files):
            return self.req("POST", "/api/scan", {"files": files}, self.AUTH)[0]
        for bad in ("../../etc/passwd", "a/../../x.py", "/abs/x.py", "", "C:/x.py"):
            self.assertIn(post([{"path": bad, "content": "x"}]), (400, 200), bad)
        self.assertEqual(post([{"path": "a/../../x.py", "content": "x"}]), 400)
        self.assertEqual(post([{"path": "../x.py", "content": "x"}]), 400)
        self.assertEqual(post([{"path": "a.py", "content": "x"}, {"path": "a.py", "content": "y"}]), 400)
        self.assertEqual(post([{"path": "a.py", "content": 5}]), 400)
        self.assertEqual(post([]), 400)
        self.assertEqual(self.req("POST", "/api/scan", b"not json", self.AUTH)[0], 400)

    def test_absolute_path_cannot_escape_temp_dir(self):
        st, body, _ = self.req("POST", "/api/scan",
                               {"files": [{"path": "/etc/evil.py", "content": "eval(x)\n"}]}, self.AUTH)
        self.assertEqual(st, 200)
        self.assertEqual({f["path"] for f in body["findings"] if f["rule_id"] == "PY001"}, {"etc/evil.py"})

    def test_server_path_scanning_disabled_by_default(self):
        st, body, _ = self.req("POST", "/api/scan", {"path": "/etc"}, self.AUTH)
        self.assertEqual(st, 403)
        self.assertIn("--allow-path", body["error"])

    def test_oversized_body_rejected(self):
        h = {**self.AUTH, "Content-Length": str(26 * 1024 * 1024)}
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.putrequest("POST", "/api/scan", skip_host=True)
        c.putheader("Host", f"localhost:{self.port}")
        for k, v in h.items():
            c.putheader(k, v)
        c.endheaders()
        self.assertEqual(c.getresponse().status, 413)
        c.close()


class ServerConfig(unittest.TestCase):
    def test_refuses_public_bind_without_token(self):
        with self.assertRaises(SystemExit):
            make_server(Config(host="0.0.0.0", port=0))

    def test_path_scanning_when_enabled(self):
        import tempfile
        from pathlib import Path
        srv = make_server(Config(port=0, allow_path=True))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as d:
                (Path(d) / "a.sh").write_text("#!/bin/sh\neval \"$X\"\n")
                c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=10)
                c.request("POST", "/api/scan", json.dumps({"path": d}),
                          {"Content-Type": "application/json", "Host": f"localhost:{srv.server_address[1]}"})
                r = c.getresponse()
                body = json.loads(r.read())
                self.assertEqual(r.status, 200)
                self.assertIn("SH002", {f["rule_id"] for f in body["findings"]})
        finally:
            srv.shutdown()
            srv.server_close()


class AutofillTokenTests(unittest.TestCase):
    def _health(self, autofill, host):
        cfg = Config(port=0, token="tok-123", allow_hosts={"host.docker.internal"}, autofill_token=autofill)
        srv = make_server(cfg)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=10)
            c.request("GET", "/api/health", headers={"Host": host or f"localhost:{srv.server_address[1]}"})
            return json.loads(c.getresponse().read())
        finally:
            srv.shutdown()
            srv.server_close()

    def test_off_by_default(self):
        self.assertNotIn("token", self._health(False, None))

    def test_offered_on_localhost_only(self):
        self.assertEqual(self._health(True, None)["token"], "tok-123")
        self.assertNotIn("token", self._health(True, "host.docker.internal:8765"))


if __name__ == "__main__":
    unittest.main()
