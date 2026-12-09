"""Passive website security checks.

What it does: loads the page like a browser (plus the page's own same-origin scripts), then analyses the HTTP
response, TLS, cookies, HTML and JavaScript. It sends no exploit payloads and does no crawling or fuzzing.
An optional, explicitly opt-in probe (`probe=True`) also requests a handful of well-known sensitive paths
(/.env, /.git/HEAD, ...) and only reports them if the response really looks like the file.

Safety: requests are SSRF-guarded. Unless `allow_private=True`, hostnames that resolve to loopback, private,
link-local or otherwise non-public addresses are refused. The address that was validated is the address that is
connected to (no second DNS lookup), and every redirect hop is validated again.
"""
import base64
import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
import zlib
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from . import __version__
from .models import Finding, Severity as S
from .rules_secrets import scan_blob

USER_AGENT = f"codecheck-website-scan/{__version__} (passive security check)"
MAX_BODY = 2_000_000
MAX_REDIRECTS = 5
MAX_SCRIPTS = 8
TOTAL_BUDGET_SECONDS = 45
CORS_PROBE_ORIGIN = "https://codecheck-cors-probe.invalid"


class FetchError(Exception):
    """Raised for invalid/blocked URLs and network failures. The message is safe to show to users."""


class InvalidTarget(FetchError):
    """The URL itself is unacceptable (malformed, unsupported, or blocked): the caller's mistake, not a network failure."""


@dataclass
class Response:
    url: str
    status: int
    headers: list
    body: bytes
    tls: dict
    private: bool
    chain: list = field(default_factory=list)  # [(url, status)] of redirects followed

    def header(self, name: str) -> str:
        name = name.lower()
        for k, v in self.headers:
            if k.lower() == name:
                return v
        return ""

    def header_all(self, name: str) -> list[str]:
        return [v for k, v in self.headers if k.lower() == name.lower()]

    @property
    def text(self) -> str:
        m = re.search(r"charset=([\w\-]+)", self.header("content-type"), re.I)
        try:
            return self.body.decode(m.group(1) if m else "utf-8", errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")


# ---------------------------------------------------------------- networking
def normalize_url(raw: str) -> str:
    raw = (raw or "").strip()
    if not raw or len(raw) > 2000 or any(c in raw for c in "\r\n\0 "):
        raise InvalidTarget("enter a valid URL")
    if "://" not in raw:
        raw = "https://" + raw
    return raw


def _join(base: str, ref: str) -> str:
    """urljoin that returns "" for a malformed reference (it comes from the scanned site, so it can be anything)."""
    try:
        return urljoin(base, ref)
    except ValueError:
        return ""


def _split(url: str):
    try:
        return urlsplit(url)
    except ValueError:
        return urlsplit("")


def _check_url(url: str):
    try:
        p = urlsplit(url)
    except ValueError:
        raise InvalidTarget("enter a valid URL")
    if p.scheme not in ("http", "https"):
        raise InvalidTarget("only http:// and https:// URLs are supported")
    if not p.hostname:
        raise InvalidTarget("the URL has no host name")
    if p.username or p.password:
        raise InvalidTarget("URLs with embedded credentials are not allowed")
    try:
        p.port
    except ValueError:
        raise InvalidTarget("the URL has an invalid port")
    return p


def _is_public(ip: str) -> bool:
    addr = ipaddress.ip_address(ip.split("%")[0])
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global


def _resolve(host: str, port: int, allow_private: bool) -> tuple[list[str], bool]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise FetchError(f"could not resolve {host}")
    ips = list(dict.fromkeys(i[4][0] for i in infos))
    if not ips:
        raise FetchError(f"could not resolve {host}")
    private = not all(_is_public(ip) for ip in ips)
    if private and not allow_private:
        raise InvalidTarget("blocked: that address is private or internal. Scanning local/internal sites is off by "
                         "default (use --allow-private if you run codecheck yourself)")
    return ips, private


def _wrap(sock, host: str, verify: bool):
    ctx = ssl.create_default_context()
    if not verify:
        # Only used after verification already failed (and was reported as a finding), so we can keep inspecting
        # the site. We send a plain GET with no credentials, so nothing sensitive is exposed to an interceptor.
        ctx.check_hostname = False  # codecheck: ignore[PY008]
        ctx.verify_mode = ssl.CERT_NONE  # codecheck: ignore[PY008]
    return ctx.wrap_socket(sock, server_hostname=host)


def _decompress(encoding: str, body: bytes, limit: int) -> bytes:
    enc = (encoding or "").lower()
    try:
        if enc == "gzip":
            return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(body, limit)
        if enc == "deflate":
            return zlib.decompressobj().decompress(body, limit)
    except zlib.error:
        pass
    return body


def _read_body(r, limit: int, deadline: float = float("inf")) -> bytes:
    """Read up to `limit` bytes. read1() returns whatever has arrived instead of blocking for a full buffer, so a
    server that stalls mid-body still gets its headers (and the partial body) analysed rather than failing the scan."""
    chunks, total = [], 0
    try:
        while total <= limit and time.monotonic() < deadline:
            chunk = r.read1(min(65536, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except TimeoutError:
        pass
    except http.client.IncompleteRead as e:
        chunks.append(e.partial)
    return b"".join(chunks)[:limit]


def fetch(url: str, *, allow_private: bool, timeout: float = 15, max_body: int = MAX_BODY,
          follow: bool = True, headers: dict | None = None, max_seconds: float = 30) -> Response:
    """`timeout` is per socket operation; `max_seconds` caps the whole call, redirects included."""
    chain: list = []
    deadline = time.monotonic() + max_seconds
    for _ in range(MAX_REDIRECTS + 1):
        if time.monotonic() >= deadline:
            raise FetchError("the site took too long to respond")
        p = _check_url(url)
        port = p.port or (443 if p.scheme == "https" else 80)
        ips, private = _resolve(p.hostname, port, allow_private)
        sock, err = None, None
        for ip in ips:  # connect to the address we validated, not a fresh DNS answer
            try:
                sock = socket.create_connection((ip, port), timeout)
                break
            except OSError as e:
                err = e
        if sock is None:
            raise FetchError(f"could not connect to {p.hostname}:{port} ({err.__class__.__name__})")
        tls: dict = {}
        try:
            if p.scheme == "https":
                try:
                    sock = _wrap(sock, p.hostname, verify=True)
                    cert = sock.getpeercert() or {}
                    if cert.get("notAfter"):
                        tls["days_left"] = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
                except ssl.SSLCertVerificationError as e:
                    tls["cert_error"] = e.verify_message or "certificate verification failed"
                    sock.close()
                    sock = _wrap(socket.create_connection((ip, port), timeout), p.hostname, verify=False)  # codecheck: ignore[PY008]
                tls["version"] = sock.version()
            conn = http.client.HTTPConnection(p.hostname, port, timeout=timeout)
            conn.sock = sock
            sock.settimeout(max(1.0, min(timeout, deadline - time.monotonic())))
            default_port = 443 if p.scheme == "https" else 80
            host = f"[{p.hostname}]" if ":" in p.hostname else p.hostname
            hdrs = {"Host": host if port == default_port else f"{host}:{port}",
                    "User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                    "Accept-Encoding": "identity", "Connection": "close", **(headers or {})}
            path = (p.path or "/") + (f"?{p.query}" if p.query else "")
            conn.request("GET", path, headers=hdrs)
            r = conn.getresponse()
            body = _read_body(r, max_body, deadline)
            body = _decompress(r.getheader("Content-Encoding"), body, max_body)
            resp = Response(url, r.status, r.getheaders(), body, tls, private, list(chain))
            conn.close()
        except ssl.SSLError as e:
            raise FetchError(f"TLS handshake failed: {getattr(e, 'reason', None) or e}")
        except (OSError, http.client.HTTPException) as e:
            raise FetchError(f"request to {p.hostname} failed ({e.__class__.__name__})")
        finally:
            try:
                sock.close()
            except OSError:
                pass
        loc = resp.header("location")
        if follow and resp.status in (301, 302, 303, 307, 308) and loc:
            chain.append((url, resp.status))
            url = _join(url, loc)
            if not url:
                raise FetchError("the site sent an invalid redirect")
            continue
        return resp
    raise FetchError("too many redirects")


# ---------------------------------------------------------------- HTML parsing
class _Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.scripts: list[tuple[str, str]] = []       # (src, integrity)
        self.styles: list[tuple[str, str]] = []
        self.media: list[tuple[str, str]] = []          # (tag, src)
        self.forms: list[str] = []
        self.password_field = False
        self.title = ""
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "script" and a.get("src"):
            self.scripts.append((a["src"], a.get("integrity", "")))
        elif tag == "link" and "stylesheet" in a.get("rel", "").lower() and a.get("href"):
            self.styles.append((a["href"], a.get("integrity", "")))
        elif tag in ("img", "audio", "video", "source", "embed", "iframe") and a.get("src"):
            self.media.append((tag, a["src"]))
        elif tag == "form":
            self.forms.append(a.get("action", ""))
        elif tag == "input" and a.get("type", "").lower() == "password":
            self.password_field = True
        elif tag == "title":
            self._in_title = True

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title and len(self.title) < 200:
            self.title += data


# ---------------------------------------------------------------- analysis helpers
def _f(rid, sev, title, msg, where, fix="", snippet="", cat="security"):
    return Finding(rid, sev, title, msg, where, 0, fix, cat, snippet)


def _jwt_service_role(text: str) -> bool:
    for m in re.finditer(r"eyJ[A-Za-z0-9_\-]{8,}\.(eyJ[A-Za-z0-9_\-]{8,})\.[A-Za-z0-9_\-]{8,}", text):
        payload = m.group(1)
        try:
            data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        except (ValueError, UnicodeDecodeError):
            continue
        if isinstance(data, dict) and data.get("role") == "service_role":
            return True
    return False


def _analyze_csp(csp: str, where: str, out: list):
    directives = {}
    for part in csp.split(";"):
        bits = part.strip().split()
        if bits:
            directives[bits[0].lower()] = bits[1:]
    script_src = directives.get("script-src") or directives.get("default-src")
    if script_src is None:
        out.append(_f("WWW008", S.MEDIUM, "CSP does not restrict scripts",
                      "The policy has no script-src or default-src, so it does not limit where scripts can load from.",
                      where, "Add script-src 'self' (plus nonces/hashes for any inline scripts).", snippet=csp[:200]))
        return
    toks = {t.lower() for t in script_src}
    strict = "'strict-dynamic'" in toks or any(t.startswith(("'nonce-", "'sha")) for t in toks)
    if "'unsafe-inline'" in toks and not strict:
        out.append(_f("WWW008", S.MEDIUM, "CSP allows inline scripts",
                      "'unsafe-inline' in script-src defeats most of CSP's protection against XSS.", where,
                      "Use nonces or hashes instead of 'unsafe-inline'.", snippet=csp[:200]))
    if toks & {"*", "https:", "http:", "data:"}:
        out.append(_f("WWW008", S.MEDIUM, "CSP allows scripts from anywhere",
                      "A wildcard or bare scheme in script-src lets attackers load script from any host.", where,
                      "List the specific origins you need.", snippet=csp[:200]))
    if "'unsafe-eval'" in toks:
        out.append(_f("WWW008", S.LOW, "CSP allows eval", "'unsafe-eval' permits string-to-code execution.", where,
                      "Remove it if you can; many bundlers need it only in development.", snippet=csp[:200]))


def _analyze_cookies(resp: Response, where: str, https: bool, out: list):
    for raw in resp.header_all("set-cookie"):
        parts = [x.strip() for x in raw.split(";")]
        name = parts[0].split("=", 1)[0].strip()
        attrs = {x.split("=", 1)[0].lower() for x in parts[1:]}
        missing, sev = [], S.LOW
        sensitive = bool(re.search(r"sess|auth|token|jwt|sid|login|user", name, re.I))
        if https and "secure" not in attrs:
            missing.append("Secure")
            sev = S.MEDIUM
        if "httponly" not in attrs:
            missing.append("HttpOnly")
            sev = S.MEDIUM if sensitive else sev
        if "samesite" not in attrs:
            missing.append("SameSite")
        if missing:
            out.append(_f("WWW014", sev, f"Cookie '{name}' missing {'/'.join(missing)}",
                          "Without these flags the cookie can be read by scripts, sent over plain HTTP, or sent on "
                          "cross-site requests.", where,
                          "Set Secure; HttpOnly; SameSite=Lax (or Strict) on session and auth cookies.",
                          snippet=f"Set-Cookie: {name}=…; {'; '.join(sorted(attrs)) or '(no attributes)'}"))


def _analyze_headers(resp: Response, where: str, https: bool, out: list):
    is_html = "html" in resp.header("content-type").lower()
    csp = resp.header("content-security-policy")
    if is_html:
        if not csp:
            out.append(_f("WWW007", S.MEDIUM, "No Content-Security-Policy",
                          "CSP is the main browser-side defense against XSS, and it is absent.", where,
                          "Start with: Content-Security-Policy: default-src 'self'; frame-ancestors 'none'"))
        else:
            _analyze_csp(csp, where, out)
        if "frame-ancestors" not in csp.lower() and not resp.header("x-frame-options"):
            out.append(_f("WWW009", S.MEDIUM, "Clickjacking protection missing",
                          "Other sites can embed this page in an invisible frame and trick users into clicking.",
                          where, "Send X-Frame-Options: DENY or CSP frame-ancestors 'none'."))
        if not resp.header("referrer-policy"):
            out.append(_f("WWW011", S.LOW, "No Referrer-Policy",
                          "Full URLs (which may contain tokens or IDs) can leak to other sites via the Referer header.",
                          where, "Send Referrer-Policy: strict-origin-when-cross-origin."))
    if resp.header("x-content-type-options").lower() != "nosniff":
        out.append(_f("WWW010", S.LOW, "No X-Content-Type-Options: nosniff",
                      "Browsers may guess content types, which can turn uploaded files into executable script.",
                      where, "Send X-Content-Type-Options: nosniff."))
    hsts = resp.header("strict-transport-security")
    if https and not resp.private:
        if not hsts:
            out.append(_f("WWW006", S.MEDIUM, "No HSTS header",
                          "Without Strict-Transport-Security, browsers can be downgraded to HTTP on first visit or "
                          "by a network attacker.", where,
                          "Send Strict-Transport-Security: max-age=31536000; includeSubDomains"))
        else:
            m = re.search(r"max-age=(\d+)", hsts, re.I)
            if not m or int(m.group(1)) < 15552000:
                out.append(_f("WWW006", S.LOW, "HSTS max-age is short",
                              "Short HSTS lifetimes leave a window where downgrade attacks work.", where,
                              "Use at least 15552000 (180 days); 31536000 is typical.", snippet=hsts[:120]))
    for hname in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        if resp.header(hname):
            out.append(_f("WWW012", S.LOW, "Technology disclosure",
                          f"The {hname} header tells attackers which framework and version you run.", where,
                          "Remove the header (e.g. app.disable('x-powered-by') in Express).",
                          snippet=f"{hname}: {resp.header(hname)[:80]}"))
    srv = resp.header("server")
    if re.search(r"\d+\.\d+", srv):
        out.append(_f("WWW012", S.LOW, "Server version disclosure",
                      "The Server header reveals an exact software version, which makes targeted attacks easier.",
                      where, "Configure the server to hide its version (e.g. server_tokens off;).",
                      snippet=f"Server: {srv[:80]}"))
    acao, acac = resp.header("access-control-allow-origin"), resp.header("access-control-allow-credentials")
    if acao == CORS_PROBE_ORIGIN and acac.lower() == "true":
        out.append(_f("WWW013", S.HIGH, "CORS reflects any origin with credentials",
                      "The server echoed an arbitrary Origin and allowed credentials, so any website can make "
                      "authenticated requests as the visitor and read the responses.", where,
                      "Allow only an explicit list of trusted origins; never reflect the Origin header.",
                      snippet=f"Access-Control-Allow-Origin: {acao}"))
    elif acao == "*" and acac.lower() == "true":
        out.append(_f("WWW013", S.MEDIUM, "CORS wildcard with credentials",
                      "Wildcard origin combined with credentials is a misconfiguration (browsers ignore it, but it "
                      "signals the policy was not thought through).", where, "Use an explicit origin list."))
    _analyze_cookies(resp, where, https, out)


def _analyze_html(resp: Response, final_url: str, https: bool, out: list) -> _Page:
    page = _Page()
    try:
        page.feed(resp.text)
    except (AssertionError, ValueError, RecursionError):  # malformed HTML must never abort the scan
        pass
    host = _split(final_url).netloc.lower()
    if https:
        active = [u for u, _ in page.scripts + page.styles if u.lower().startswith("http://")] + [
            u for t, u in page.media if t == "iframe" and u.lower().startswith("http://")]
        passive = [u for t, u in page.media if t != "iframe" and u.lower().startswith("http://")]
        if active:
            out.append(_f("WWW015", S.HIGH, "Mixed content: scripts/styles loaded over HTTP",
                          "An HTTPS page loads active content over plain HTTP, so a network attacker can replace it "
                          "and take over the page.", final_url, "Load every resource over https://.",
                          snippet=active[0][:150]))
        if passive:
            out.append(_f("WWW015", S.MEDIUM, "Mixed content: media loaded over HTTP",
                          f"{len(passive)} image/media resource(s) load over plain HTTP.", final_url,
                          "Load every resource over https://.", snippet=passive[0][:150]))
        for action in page.forms:
            if action.lower().startswith("http://"):
                out.append(_f("WWW016", S.HIGH, "Form submits over HTTP",
                              "A form on an HTTPS page posts its data to an http:// URL, exposing it in transit.",
                              final_url, "Point the form at an https:// endpoint.", snippet=action[:150]))
    elif page.password_field and not resp.private:
        out.append(_f("WWW016", S.HIGH, "Login form served over HTTP",
                      "A password field on a plain-HTTP page sends credentials in clear text.", final_url,
                      "Serve the whole site over HTTPS and redirect HTTP to HTTPS."))
    external = [u for u, integ in page.scripts + page.styles
                if not integ and _split(_join(final_url, u)).netloc.lower() not in ("", host)]
    if external:
        out.append(_f("WWW017", S.LOW, "External resources without Subresource Integrity",
                      f"{len(external)} script/style file(s) from other origins have no integrity attribute, so a "
                      "compromised CDN can inject code into your site.", final_url,
                      "Add integrity=\"sha384-…\" crossorigin=\"anonymous\", or self-host the files.",
                      snippet=external[0][:150]))
    text = resp.text
    if re.search(r"<title>\s*Index of /", text, re.I):
        out.append(_f("WWW020", S.MEDIUM, "Directory listing enabled",
                      "The server lists directory contents, which can expose backups, source and config files.",
                      final_url, "Disable autoindex/directory listing."))
    if re.search(r"Traceback \(most recent call last\)|Werkzeug Debugger|DEBUG = True|Whoops! There was an error|"
                 r"django\.core\.exceptions|<b>Fatal error</b>:|Stack trace:|at [\w.$]+\([\w./\\-]+:\d+:\d+\)", text):
        out.append(_f("WWW021", S.HIGH, "Debug output or stack trace visible",
                      "The page shows internal error details (debug mode or an unhandled exception).", final_url,
                      "Turn debug mode off in production and show a generic error page."))
    out += [_public_key_note(Finding(f.rule_id, f.severity, f.title, f.message, final_url, 0, f.fix, f.category),
                             final_url)
            for f in scan_blob(final_url, text)]
    if _jwt_service_role(text):
        out.append(_f("SEC011", S.CRITICAL, "Supabase service_role key in page",
                      "A JWT with role=service_role bypasses all row-level security. Anyone viewing the page can read "
                      "and modify your whole database.", final_url,
                      "Rotate the key immediately; use only the anon key in the browser and enforce RLS."))
    return page


def _public_key_note(f: Finding, where: str) -> Finding:
    """Google API keys for Maps/Firebase are routinely public: report them the same way wherever they appear."""
    if f.rule_id != "SEC008":
        return f
    return Finding(f.rule_id, S.LOW, "Google API key in client code",
                   "Google API keys for Maps/Firebase are meant to be public, but they must be restricted by "
                   "HTTP referrer and API in the Google Cloud console.", where, 0,
                   "Add referrer and API restrictions to the key.", f.category)


def _analyze_script(url: str, resp: Response, out: list, allow_private: bool):
    text = resp.text
    out += [_public_key_note(f, url) for f in scan_blob(url, text)]
    if _jwt_service_role(text):
        out.append(_f("SEC011", S.CRITICAL, "Supabase service_role key in client JavaScript",
                      "A JWT with role=service_role bypasses all row-level security. Anyone who opens the site can "
                      "extract it and read or modify your whole database.", url,
                      "Rotate the key immediately; use only the anon key in the browser and enforce RLS."))
    m = re.search(r"//[#@]\s*sourceMappingURL=([^\s'\"]+)", text[-2000:])
    if m and not m.group(1).startswith("data:"):
        map_url = _join(url, m.group(1))
        if not map_url:
            return
        try:
            mr = fetch(map_url, allow_private=allow_private, max_body=200_000)
        except FetchError:
            return
        if mr.status == 200 and mr.body.lstrip()[:1] == b"{" and b'"sources"' in mr.body[:200_000]:
            out.append(_f("WWW019", S.MEDIUM, "Source maps are publicly downloadable",
                          "Anyone can download your original, unminified source code (and any comments or secrets "
                          "in it) from the .map file.", map_url,
                          "Don't deploy .map files publicly (or upload them to your error tracker instead)."))


PROBES = [
    ("/.env", "Exposed .env file", S.CRITICAL,
     lambda r: r.status == 200 and "html" not in r.header("content-type").lower()
     and re.search(rb"^[A-Z][A-Z0-9_]{2,}=.+", r.body, re.M) is not None,
     "Environment files hold API keys and database passwords. Block dotfiles in the web server and rotate every "
     "secret in it."),
    ("/.git/HEAD", "Exposed .git directory", S.HIGH,
     lambda r: r.status == 200 and r.body.startswith(b"ref:"),
     "Attackers can download the full repository, including history and secrets. Block /.git and rotate any "
     "credentials that were ever committed."),
    ("/.git/config", "Exposed .git directory", S.HIGH,
     lambda r: r.status == 200 and b"[core]" in r.body[:2000],
     "Attackers can download the full repository, including history and secrets. Block /.git."),
    ("/.DS_Store", "Exposed .DS_Store file", S.LOW,
     lambda r: r.status == 200 and r.body.startswith(b"\x00\x00\x00\x01Bud1"),
     "macOS metadata reveals file and folder names. Delete it and block dotfiles."),
    ("/phpinfo.php", "Exposed phpinfo()", S.HIGH,
     lambda r: r.status == 200 and b"phpinfo()" in r.body[:200_000],
     "phpinfo output reveals configuration and paths. Remove the file."),
]


def _probe(base: str, allow_private: bool, deadline: float, out: list) -> int:
    n, seen = 0, set()
    for path, title, sev, check, fix in PROBES:
        if time.monotonic() > deadline:
            break
        try:
            r = fetch(_join(base, path), allow_private=allow_private, max_body=64_000, follow=False)
        except FetchError:
            continue
        n += 1
        if check(r) and title not in seen:
            seen.add(title)
            out.append(_f("WWW022", sev, title, f"{path} is publicly readable.", _join(base, path), fix))
    return n


def scan_url(url: str, allow_private: bool = False, probe: bool = False) -> tuple[list[Finding], int]:
    """Scan a website. Returns (findings, number_of_requests_analysed). Raises FetchError."""
    deadline = time.monotonic() + TOTAL_BUDGET_SECONDS
    url = normalize_url(url)
    out: list[Finding] = []
    resp = fetch(url, allow_private=allow_private, headers={"Origin": CORS_PROBE_ORIGIN})
    fetched = 1
    final = resp.url
    https = _split(final).scheme == "https"
    where = final

    if not resp.private:
        if not https:
            out.append(_f("WWW001", S.HIGH, "Site is not served over HTTPS",
                          "Traffic, logins and cookies are sent in clear text and can be read or modified.", where,
                          "Install a TLS certificate (Let's Encrypt is free) and redirect all HTTP to HTTPS."))
        if any(_split(u).scheme == "https" for u, _ in resp.chain) and not https:
            out.append(_f("WWW003", S.HIGH, "Redirect downgrades from HTTPS to HTTP",
                          "The site redirects an HTTPS request to plain HTTP.", where,
                          "Redirect only to https:// URLs."))
    if resp.tls.get("cert_error"):
        out.append(_f("WWW004", S.LOW if resp.private else S.HIGH, "TLS certificate is not trusted",
                      f"Browsers will warn visitors: {resp.tls['cert_error']}. Attackers can impersonate the site.",
                      where, "Install a valid certificate for this exact host name (Let's Encrypt is free)."))
    elif resp.tls.get("days_left") is not None and resp.tls["days_left"] < 14:
        out.append(_f("WWW005", S.MEDIUM, "TLS certificate expires soon",
                      f"The certificate expires in {resp.tls['days_left']} day(s); the site will show security "
                      "errors afterwards.", where, "Renew now and set up automatic renewal."))

    _analyze_headers(resp, where, https, out)

    if https and not resp.private and _split(url).scheme == "https":
        p = _split(final)
        if p.port in (None, 443):
            try:
                hr = fetch(f"http://{p.hostname}/", allow_private=allow_private, timeout=4, follow=False,
                           max_body=10_000)
                fetched += 1
                if not (hr.status in (301, 302, 303, 307, 308) and hr.header("location").lower().startswith("https://")):
                    out.append(_f("WWW002", S.MEDIUM, "HTTP does not redirect to HTTPS",
                                  "Visitors who type the bare domain or follow an old http:// link stay on an "
                                  "unencrypted connection.", f"http://{p.hostname}/",
                                  "Redirect all HTTP (port 80) requests to HTTPS with a 301."))
            except FetchError:
                pass  # port 80 closed is fine

    if "html" in resp.header("content-type").lower():
        page = _analyze_html(resp, final, https, out)
        origin = _split(final).netloc.lower()
        seen = set()
        for src, _ in page.scripts:
            if len(seen) >= MAX_SCRIPTS or time.monotonic() > deadline:
                break
            full = _join(final, src)
            if (not full or _split(full).netloc.lower() != origin or _split(full).scheme not in ("http", "https")
                    or full in seen):
                continue
            seen.add(full)
            try:
                sr = fetch(full, allow_private=allow_private)
            except FetchError:
                continue
            fetched += 1
            if sr.status == 200:
                _analyze_script(full, sr, out, allow_private)

    if probe:
        fetched += _probe(final, allow_private, deadline, out)

    seen_keys, result = set(), []
    for f in out:
        key = (f.rule_id, f.path, f.title, f.snippet)
        if key not in seen_keys:
            seen_keys.add(key)
            result.append(f)
    result.sort(key=lambda f: (-f.severity, f.rule_id, f.path))
    return result, fetched
