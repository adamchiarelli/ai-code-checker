import base64
import contextlib
import http.client
import io
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from codecheck import webscan
from codecheck.cli import main
from codecheck.server import Config, make_server
from codecheck.webscan import FetchError, Response, scan_url

# Fake credentials are assembled at runtime so this file doesn't trip secret scanners itself.
FAKE_OPENAI = "sk-" + "a1B2c3D4" * 5


def jwt(payload: dict) -> str:
    b = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return f"{b({'alg': 'HS256'})}.{b(payload)}.{'s' * 20}"


class Site:
    """A throwaway local web server whose routes are {path: (status, [(header, value)], body)}."""

    def __init__(self, routes):
        site = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                site.hits.append((self.path, dict(self.headers)))
                status, headers, body = routes.get(self.path.split("?")[0], routes.get("*", (404, [], b"nope")))
                if isinstance(body, str):
                    body = body.encode()
                self.send_response(status)
                for k, v in headers:
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.hits = []
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


HTML = ("Content-Type", "text/html; charset=utf-8")


def titles(findings):
    return {f.title for f in findings}


def ids(findings):
    return {f.rule_id for f in findings}


def fake_response(headers, body=b"<html></html>", url="https://example.test/", private=False, tls=None):
    return Response(url, 200, headers, body if isinstance(body, bytes) else body.encode(), tls or {}, private, [])


class HeaderAnalysis(unittest.TestCase):
    def analyze(self, headers, **kw):
        out = []
        webscan._analyze_headers(fake_response([HTML] + headers, **kw), "https://example.test/", True, out)
        return out

    def test_bare_https_page(self):
        got = ids(self.analyze([]))
        self.assertTrue({"WWW006", "WWW007", "WWW009", "WWW010", "WWW011"} <= got)

    def test_well_configured_page_is_clean(self):
        out = self.analyze([
            ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
            ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
            ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
            ("Set-Cookie", "sid=abc; Secure; HttpOnly; SameSite=Lax"), ("Server", "nginx")])
        self.assertEqual(out, [])

    def test_weak_csp_variants(self):
        base = [("Strict-Transport-Security", "max-age=31536000")]
        self.assertIn("CSP allows inline scripts",
                      titles(self.analyze(base + [("Content-Security-Policy", "script-src 'self' 'unsafe-inline'")])))
        self.assertNotIn("CSP allows inline scripts", titles(self.analyze(
            base + [("Content-Security-Policy", "script-src 'nonce-abc' 'unsafe-inline' 'strict-dynamic'")])))
        self.assertIn("CSP allows scripts from anywhere",
                      titles(self.analyze(base + [("Content-Security-Policy", "script-src * ")])))
        self.assertIn("CSP does not restrict scripts",
                      titles(self.analyze(base + [("Content-Security-Policy", "img-src 'self'")])))

    def test_cookie_flags(self):
        out = self.analyze([("Set-Cookie", "session=SECRETVALUE123; Path=/")])
        f = [x for x in out if x.rule_id == "WWW014"][0]
        self.assertIn("session", f.title)
        self.assertEqual(f.severity.name, "MEDIUM")
        self.assertNotIn("SECRETVALUE123", json.dumps(f.to_dict()))  # never echo cookie values

    def test_cors_reflection_with_credentials(self):
        out = self.analyze([("Access-Control-Allow-Origin", webscan.CORS_PROBE_ORIGIN),
                            ("Access-Control-Allow-Credentials", "true")])
        self.assertIn("WWW013", ids(out))
        out = self.analyze([("Access-Control-Allow-Origin", "*")])
        self.assertNotIn("WWW013", ids(out))

    def test_disclosure_and_hsts(self):
        out = self.analyze([("Server", "Apache/2.4.41 (Ubuntu)"), ("X-Powered-By", "Express"),
                            ("Strict-Transport-Security", "max-age=300")])
        self.assertIn("WWW012", ids(out))
        self.assertIn("HSTS max-age is short", titles(out))

    def test_private_hosts_skip_transport_checks(self):
        out = self.analyze([], private=True)
        self.assertNotIn("WWW006", ids(out))


class HtmlAnalysis(unittest.TestCase):
    def analyze(self, html, https=True, url=None, private=False):
        url = url or ("https://example.test/" if https else "http://example.test/")
        out = []
        webscan._analyze_html(fake_response([HTML], html, url=url, private=private), url, https, out)
        return out

    def test_mixed_content_and_forms(self):
        out = self.analyze('<script src="http://cdn.test/a.js"></script><img src="http://x.test/i.png">'
                           '<form action="http://x.test/login"></form>')
        self.assertTrue({"WWW015", "WWW016"} <= ids(out))
        self.assertEqual({f.severity.name for f in out if f.rule_id == "WWW015"}, {"HIGH", "MEDIUM"})

    def test_password_over_http(self):
        self.assertIn("WWW016", ids(self.analyze('<input type="password">', https=False)))
        self.assertNotIn("WWW016", ids(self.analyze('<input type="password">', https=True)))

    def test_sri(self):
        out = self.analyze('<script src="https://cdn.test/a.js"></script>'
                           '<script src="https://cdn.test/b.js" integrity="sha384-x"></script>'
                           '<script src="/local.js"></script>')
        f = [x for x in out if x.rule_id == "WWW017"]
        self.assertEqual(len(f), 1)
        self.assertIn("1 script", f[0].message)

    def test_directory_listing_and_debug(self):
        self.assertIn("WWW020", ids(self.analyze("<title>Index of /backup</title>")))
        self.assertIn("WWW021", ids(self.analyze("<pre>Traceback (most recent call last):</pre>")))

    def test_secrets_in_inline_script(self):
        out = self.analyze(f"<script>const k='{FAKE_OPENAI}'</script>")
        self.assertIn("SEC004", ids(out))
        self.assertTrue(all(FAKE_OPENAI not in f.message for f in out))

    def test_service_role_jwt(self):
        self.assertIn("SEC011", ids(self.analyze(f"<script>k='{jwt({'role': 'service_role'})}'</script>")))
        self.assertNotIn("SEC011", ids(self.analyze(f"<script>k='{jwt({'role': 'anon'})}'</script>")))


class EndToEnd(unittest.TestCase):
    def test_bundle_secrets_sourcemap_and_script_limits(self):
        key = jwt({"role": "service_role"})
        site = Site({
            "/": (200, [HTML], '<html><script src="/app.js"></script><script src="https://cdn.test/x.js"></script>'),
            "/app.js": (200, [("Content-Type", "text/javascript")],
                        f"var a='{FAKE_OPENAI}',b='{key}';\n//# sourceMappingURL=app.js.map"),
            "/app.js.map": (200, [("Content-Type", "application/json")], '{"version":3,"sources":["a.ts"]}'),
        })
        try:
            findings, n = scan_url(site.url, allow_private=True)
        finally:
            site.close()
        got = ids(findings)
        self.assertTrue({"SEC004", "SEC011", "WWW019", "WWW007"} <= got, got)
        self.assertEqual(n, 2)  # page + app.js; external CDN script is never fetched
        self.assertFalse([p for p, _ in site.hits if "cdn" in p])
        self.assertTrue(all(FAKE_OPENAI not in json.dumps(f.to_dict()) for f in findings))
        origin = [h for p, h in site.hits if p == "/"][0]
        self.assertEqual(origin.get("Origin"), webscan.CORS_PROBE_ORIGIN)
        self.assertIn("codecheck-website-scan", origin["User-Agent"])

    def test_probe_is_opt_in_and_not_fooled_by_spa(self):
        spa = Site({"*": (200, [HTML], "<html>app shell</html>")})
        try:
            findings, _ = scan_url(spa.url, allow_private=True, probe=True)
            self.assertNotIn("WWW022", ids(findings))
        finally:
            spa.close()

        leaky = Site({"/": (200, [HTML], "<html></html>"),
                      "/.env": (200, [("Content-Type", "text/plain")], "DB_PASSWORD=hunter2hunter2\nAPI_KEY=abc\n"),
                      "/.git/HEAD": (200, [("Content-Type", "text/plain")], "ref: refs/heads/main\n")})
        try:
            scan_url(leaky.url, allow_private=True)
            self.assertEqual([p for p, _ in leaky.hits], ["/"])  # no probing without opt-in
            findings, _ = scan_url(leaky.url, allow_private=True, probe=True)
        finally:
            leaky.close()
        probe = {f.title: f for f in findings if f.rule_id == "WWW022"}
        self.assertEqual(probe["Exposed .env file"].severity.name, "CRITICAL")
        self.assertIn("Exposed .git directory", probe)
        self.assertTrue(all("hunter2" not in json.dumps(f.to_dict()) for f in findings))

    def test_redirects_are_followed_and_oversized_bodies_capped(self):
        site = Site({"/": (302, [("Location", "/home")], ""),
                     "/home": (200, [HTML], b"x" * (webscan.MAX_BODY + 5000))})
        try:
            r = webscan.fetch(site.url, allow_private=True)
        finally:
            site.close()
        self.assertEqual(r.url, site.url + "/home")
        self.assertEqual(len(r.body), webscan.MAX_BODY)
        self.assertEqual(r.chain[0][1], 302)

    def test_server_that_stalls_mid_body_keeps_headers_and_partial_body(self):
        import socket
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def serve():
            c, _ = srv.accept()
            c.recv(4096)
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5000\r\n\r\n<html>partial")
            threading.Event().wait(3)  # stall without finishing the body
            c.close()

        threading.Thread(target=serve, daemon=True).start()
        try:
            r = webscan.fetch(f"http://127.0.0.1:{port}/", allow_private=True, timeout=1)
        finally:
            srv.close()
        self.assertEqual(r.status, 200)
        self.assertEqual(r.body, b"<html>partial")

    def test_redirect_loop_stops(self):
        site = Site({"*": (302, [("Location", "/again")], "")})
        try:
            with self.assertRaises(FetchError):
                webscan.fetch(site.url, allow_private=True)
        finally:
            site.close()


class SsrfProtection(unittest.TestCase):
    def blocked(self, url):
        with self.assertRaises(FetchError) as cm:
            scan_url(url, allow_private=False)
        self.assertTrue(str(cm.exception).startswith("blocked"), str(cm.exception))

    def test_private_and_internal_targets_blocked(self):
        for url in ("http://127.0.0.1:8080/", "http://localhost/", "http://10.0.0.5/", "http://192.168.1.1/",
                    "http://169.254.169.254/latest/meta-data/", "http://[::1]/", "http://[::ffff:127.0.0.1]/",
                    "http://0.0.0.0/", "http://100.64.0.1/"):
            with self.subTest(url=url):
                self.blocked(url)

    def test_is_public(self):
        self.assertTrue(webscan._is_public("93.184.216.34"))
        self.assertFalse(webscan._is_public("::ffff:10.1.2.3"))
        self.assertFalse(webscan._is_public("fe80::1%lo0"))

    def test_bad_schemes_credentials_and_header_injection(self):
        for url in ("file:///etc/passwd", "ftp://example.com/", "gopher://x/", "http://user:pw@example.com/"):
            with self.subTest(url=url), self.assertRaises(FetchError):
                scan_url(url, allow_private=True)
        for raw in ("", "exa mple.com", "example.com\r\nX-Evil: 1", "a" * 3000):
            with self.subTest(raw=raw[:20]), self.assertRaises(FetchError):
                webscan.normalize_url(raw)
        self.assertEqual(webscan.normalize_url("example.com"), "https://example.com")

    def test_each_redirect_hop_is_revalidated(self):
        site = Site({"/secret": (200, [HTML], "internal")})  # stands in for an internal service
        site2 = Site({"/": (302, [("Location", f"http://127.0.0.1:{site.port}/secret")], "")})
        real = webscan._resolve

        def fake_resolve(host, port, allow_private):
            if host == "public.test":  # pretend this name is public but connect to our local server
                return ["127.0.0.1"], False
            return real(host, port, allow_private)

        try:
            with mock.patch.object(webscan, "_resolve", fake_resolve):
                with self.assertRaises(FetchError) as cm:
                    webscan.fetch(f"http://public.test:{site2.port}/", allow_private=False)
            self.assertTrue(str(cm.exception).startswith("blocked"))
            self.assertEqual([p for p, _ in site.hits], [])  # the internal target was never contacted
        finally:
            site.close()
            site2.close()

    def test_connects_to_the_validated_address(self):
        site = Site({"/": (200, [HTML], "ok")})
        calls = []
        real = webscan.socket.create_connection

        def spy(addr, *a, **k):
            calls.append(addr)
            return real(addr, *a, **k)

        try:
            with mock.patch.object(webscan.socket, "create_connection", spy):
                webscan.fetch(site.url, allow_private=True)
        finally:
            site.close()
        self.assertEqual(calls, [("127.0.0.1", site.port)])  # an IP, never a hostname that DNS could change


class ApiAndCli(unittest.TestCase):
    def post(self, cfg, body):
        srv = make_server(cfg)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=20)
            c.request("POST", "/api/scan", json.dumps(body),
                      {"Content-Type": "application/json", "Host": f"localhost:{srv.server_address[1]}"})
            r = c.getresponse()
            return r.status, json.loads(r.read())
        finally:
            srv.shutdown()
            srv.server_close()

    def test_api_blocks_private_by_default_and_allows_with_flag(self):
        site = Site({"/": (200, [HTML], "<html></html>")})
        try:
            st, body = self.post(Config(port=0), {"url": site.url})
            self.assertEqual(st, 400)
            self.assertTrue(body["error"].startswith("blocked"))
            st, body = self.post(Config(port=0, allow_private=True), {"url": site.url})
            self.assertEqual(st, 200)
            self.assertIn("WWW007", {f["rule_id"] for f in body["findings"]})
        finally:
            site.close()

    def test_api_probe_requires_authorization_flag(self):
        site = Site({"/": (200, [HTML], "<html></html>")})
        try:
            cfg = Config(port=0, allow_private=True)
            self.assertEqual(self.post(cfg, {"url": site.url, "probe": True})[0], 400)
            self.assertEqual(self.post(cfg, {"url": site.url, "probe": True, "authorized": True})[0], 200)
        finally:
            site.close()

    def test_api_error_codes(self):
        cfg = Config(port=0, allow_private=True)
        self.assertEqual(self.post(cfg, {"url": 5})[0], 400)
        self.assertEqual(self.post(cfg, {"url": "file:///etc/passwd"})[0], 400)
        self.assertEqual(self.post(cfg, {"url": "http://127.0.0.1:1/"})[0], 502)

    def test_cli_url_scan_and_probe_guard(self):
        site = Site({"/": (200, [HTML], "<html></html>")})
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main(["--url", site.url, "--format", "json", "--fail-on", "none"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out.getvalue())["target"], site.url)
            with contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(main(["--url", site.url, "--probe"]), 2)
            self.assertIn("--authorized", err.getvalue())
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["--url", "http://127.0.0.1:1/"]), 2)
        finally:
            site.close()


if __name__ == "__main__":
    unittest.main()
