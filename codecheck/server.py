"""Local web GUI + JSON API for codecheck (standard library only).

Security model: the server binds to loopback by default, rejects unexpected Host/Origin headers (DNS rebinding
and cross-site requests), requires application/json for POSTs, only scans a server-side path when started with
--allow-path, and refuses to listen on a non-loopback address without an API token.
"""
import hmac
import ipaddress
import json
import os
import shutil
import tempfile
import threading
import webbrowser
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

from . import __version__
from .engine import scan
from .webscan import FetchError, InvalidTarget, scan_url
from .models import Severity
from .report import to_prompt
from .tools import priority, suggest
from .toolrun import ToolError, run_tools

WEB_DIR = Path(__file__).parent / "web"
STATIC = {"/": ("index.html", "text/html; charset=utf-8"),
          "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/app.css": ("app.css", "text/css; charset=utf-8")}
MAX_BODY = 25 * 1024 * 1024
MAX_FILES = 3000
MAX_PATH_LEN = 400
LOOPBACK_NAMES = {"localhost", "127.0.0.1", "::1"}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


@dataclass
class Config:
    host: str = "127.0.0.1"
    port: int = 8765
    token: str = ""
    allow_path: bool = False
    allow_private: bool = False
    autofill_token: bool = False
    allow_hosts: set = field(default_factory=set)
    verbose: bool = False


def is_loopback(host: str) -> bool:
    if host in LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _hostname(host_header: str) -> str:
    h = host_header.strip().lower()
    if h.startswith("["):  # [::1]:8765
        return h[1:h.find("]")] if "]" in h else h
    return h.rsplit(":", 1)[0] if h.count(":") == 1 else h


def safe_relpath(raw) -> PurePosixPath:
    if not isinstance(raw, str) or not raw or len(raw) > MAX_PATH_LEN or "\0" in raw:
        raise ApiError(400, "each file needs a non-empty string 'path' (max 400 chars)")
    parts = [p for p in raw.replace("\\", "/").split("/") if p not in ("", ".")]
    if not parts or ".." in parts or any(p.endswith(":") for p in parts[:1]):
        raise ApiError(400, f"invalid file path: {raw[:80]!r}")
    return PurePosixPath(*parts)


def run_scan(cfg: Config, body: dict) -> dict:
    try:
        min_sev = Severity.parse(str(body.get("min_severity", "info")))
        fail_on = None if str(body.get("fail_on", "high")).lower() == "none" else Severity.parse(
            str(body.get("fail_on", "high")))
    except ValueError as e:
        raise ApiError(400, str(e))
    ignore = body.get("ignore", [])
    if not isinstance(ignore, list) or not all(isinstance(i, str) for i in ignore):
        raise ApiError(400, "'ignore' must be a list of rule IDs")
    ignore = frozenset(i.strip().upper() for i in ignore)

    files, path, url = body.get("files"), body.get("path"), body.get("url")
    tmp = None
    try:
        if url is not None:
            if not isinstance(url, str):
                raise ApiError(400, "'url' must be a string")
            probe = body.get("probe") is True
            if probe and body.get("authorized") is not True:
                raise ApiError(400, "probing sensitive paths requires \"authorized\": true (confirm you own the "
                                    "site or have permission to test it)")
            try:
                findings, scanned = scan_url(url, allow_private=cfg.allow_private, probe=probe)
            except InvalidTarget as e:
                raise ApiError(400, str(e))
            except FetchError as e:
                raise ApiError(502, str(e))
        elif files is not None:
            if not isinstance(files, list) or not files:
                raise ApiError(400, "'files' must be a non-empty list of {path, content}")
            if len(files) > MAX_FILES:
                raise ApiError(413, f"too many files (max {MAX_FILES})")
            tmp = Path(tempfile.mkdtemp(prefix="codecheck-"))
            seen = set()
            for f in files:
                if not isinstance(f, dict) or not isinstance(f.get("content"), str):
                    raise ApiError(400, "each file must be an object with string 'path' and 'content'")
                rel = safe_relpath(f.get("path"))
                if rel in seen:
                    raise ApiError(400, f"duplicate path: {rel}")
                seen.add(rel)
                dest = (tmp / rel).resolve()
                if not dest.is_relative_to(tmp.resolve()):
                    raise ApiError(400, f"invalid file path: {rel}")
                try:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_text(f["content"], encoding="utf-8", errors="replace")
                except (FileExistsError, NotADirectoryError, IsADirectoryError):
                    raise ApiError(400, f"conflicting paths (a file and a folder share a name): {rel}")
            target = str(tmp)
        elif path is not None:
            if not cfg.allow_path:
                raise ApiError(403, "scanning server-side paths is disabled; start the server with --allow-path "
                                    "or send file contents in 'files'")
            try:
                exists = isinstance(path, str) and Path(path).expanduser().exists()
            except (ValueError, OSError):  # NUL byte, name too long, ...
                exists = False
            if not exists:
                raise ApiError(400, "path does not exist")
            target = str(Path(path).expanduser())
        else:
            raise ApiError(400, "send 'files' ([{path, content}, ...]), 'url', or 'path'")
        if url is None:
            findings, scanned = scan(target, ignore)
        else:
            findings = [f for f in findings if f.rule_id not in ignore]
    finally:
        if tmp is not None:
            shutil.rmtree(tmp, ignore_errors=True)

    shown = [f for f in findings if f.severity >= min_sev]
    summary = {s.name: 0 for s in sorted(Severity, reverse=True)}
    for f in shown:
        summary[f.severity.name] += 1
    result = {"version": __version__, "files_scanned": scanned, "summary": summary,
              "failed": fail_on is not None and any(f.severity >= fail_on for f in shown),
              "findings": [dict(f.to_dict(), priority=priority(f)) for f in shown]}
    result["triage"] = {p: sum(1 for f in shown if priority(f) == p) for p in ("must", "should", "consider")}
    result["suggested_tools"] = suggest(shown, "url" if url is not None else "files")
    if body.get("include_prompt") is True:
        label = url if url is not None else (Path(path).expanduser().resolve().name if path is not None else ".")
        result["prompt"] = to_prompt(shown, scanned, label, kind="url" if url is not None else "files", portable=True)
    return result


def run_rescan(cfg: Config, body: dict) -> dict:
    """Run allow-listed passive tools (see toolrun.py) against a target or files and return their findings."""
    tools = body.get("tools")
    if not isinstance(tools, list) or not tools or not all(isinstance(t, str) for t in tools) or len(tools) > 6:
        raise ApiError(400, "'tools' must be a list of 1-6 tool ids")
    files, url = body.get("files"), body.get("url")
    if url is not None and not isinstance(url, str):
        raise ApiError(400, "'url' must be a string")
    if files is not None and (not isinstance(files, list) or len(files) > MAX_FILES
                              or not all(isinstance(f, dict) for f in files)):
        raise ApiError(400, "'files' must be a list of {path, content}")
    try:
        results = run_tools(tools, target=url, files=files, authorized=body.get("authorized") is True,
                            allow_private=cfg.allow_private)
    except ToolError as e:
        raise ApiError(400, str(e))
    findings = [f for r in results for f in r["findings"]]
    for f in findings:
        f["priority"] = "must" if f["severity"] in ("CRITICAL", "HIGH") else "should"
    return {"results": results, "findings": findings,
            "triage": {p: sum(1 for f in findings if f["priority"] == p) for p in ("must", "should")}}


def make_handler(cfg: Config):
    allowed = LOOPBACK_NAMES | {h.lower() for h in cfg.allow_hosts}

    class Handler(BaseHTTPRequestHandler):
        server_version = "codecheck"
        sys_version = ""

        def log_message(self, fmt, *args):
            if cfg.verbose:
                super().log_message(fmt, *args)

        # -- plumbing ----------------------------------------------------
        def _send(self, status: int, body: bytes, ctype: str):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", CSP)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, obj: dict):
            self._send(status, json.dumps(obj).encode(), "application/json")

        def _guard(self):
            host = self.headers.get("Host", "")
            if _hostname(host) not in allowed:
                raise ApiError(403, "unexpected Host header (use --allow-host to permit this name)")
            origin = self.headers.get("Origin")
            if origin and urlsplit(origin).netloc.lower() != host.lower():
                raise ApiError(403, "cross-origin requests are not allowed")

        def _auth(self):
            if not cfg.token:
                return
            given = self.headers.get("Authorization", "")
            given = given[7:] if given.lower().startswith("bearer ") else ""
            if not hmac.compare_digest(given.encode(), cfg.token.encode()):
                raise ApiError(401, "missing or invalid API token (Authorization: Bearer <token>)")

        def _dispatch(self, fn):
            try:
                self._guard()
                fn()
            except ApiError as e:
                self._json(e.status, {"error": e.message})
            except Exception as e:  # never leak a stack trace to the client
                if cfg.verbose:
                    raise
                self._json(500, {"error": f"internal error ({type(e).__name__})"})

        # -- routes ------------------------------------------------------
        def do_GET(self):
            self._dispatch(self._get)

        def do_POST(self):
            self._dispatch(self._post)

        def _get(self):
            route = urlsplit(self.path).path
            if route == "/api/health":
                health = {"status": "ok", "version": __version__, "auth_required": bool(cfg.token),
                          "allow_path": cfg.allow_path, "allow_private": cfg.allow_private}
                # Opt-in convenience for a loopback-only container: hand the token to the page so nobody has to copy
                # it. Only offered when the page was reached as localhost/127.0.0.1 (never via another host name).
                if cfg.autofill_token and cfg.token and _hostname(self.headers.get("Host", "")) in LOOPBACK_NAMES:
                    health["token"] = cfg.token
                return self._json(200, health)
            if route in STATIC:
                name, ctype = STATIC[route]
                return self._send(200, (WEB_DIR / name).read_bytes(), ctype)
            raise ApiError(404, "not found")

        def _post(self):
            route = urlsplit(self.path).path
            if route not in ("/api/scan", "/api/rescan"):
                raise ApiError(404, "not found")
            self._auth()
            if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
                raise ApiError(415, "Content-Type must be application/json")
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                raise ApiError(411, "Content-Length required")
            if length < 0 or length > MAX_BODY:
                raise ApiError(413, f"request too large (max {MAX_BODY // (1024 * 1024)} MB)")
            try:
                body = json.loads(self.rfile.read(length))
            except (json.JSONDecodeError, UnicodeDecodeError):
                raise ApiError(400, "body is not valid JSON")
            if not isinstance(body, dict):
                raise ApiError(400, "body must be a JSON object")
            self._json(200, run_rescan(cfg, body) if route == "/api/rescan" else run_scan(cfg, body))

    return Handler


def make_server(cfg: Config) -> ThreadingHTTPServer:
    if not is_loopback(cfg.host) and not cfg.token:
        raise SystemExit("codecheck: refusing to listen on a non-loopback address without --token "
                         "(or CODECHECK_TOKEN). Anyone who can reach the port could use the scanner.")
    server = ThreadingHTTPServer((cfg.host, cfg.port), make_handler(cfg))
    server.daemon_threads = True
    return server


def serve(cfg: Config, open_browser: bool = True) -> int:
    server = make_server(cfg)
    url = f"http://{'localhost' if is_loopback(cfg.host) else cfg.host}:{server.server_address[1]}/"
    print(f"codecheck {__version__} web UI: {url}   (Ctrl+C to stop)")
    if cfg.token:
        print("API token required for /api/scan (Authorization: Bearer <token>).")
    if cfg.allow_path:
        print("Warning: --allow-path lets API callers scan any directory this user can read.")
    if open_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        server.server_close()
    return 0


def config_from_args(args) -> Config:
    return Config(host=args.host, port=args.port, token=args.token or os.environ.get("CODECHECK_TOKEN", ""),
                  allow_path=args.allow_path, allow_private=args.allow_private,
                  autofill_token=args.autofill_token or os.environ.get("CODECHECK_AUTOFILL_TOKEN") == "1",
                  allow_hosts=set(args.allow_host or []))
