"""Regex-based rules for JavaScript / TypeScript / HTML / Vue / Svelte files."""
import re

from .models import Finding, Severity as S

R = re.compile
# (rule_id, severity, title, message, fix, regex, category)
RULES = [
    ("WEB001", S.HIGH, "eval / new Function",
     "Evaluating strings as code turns any injected text into code execution (XSS on the client, RCE on a server).",
     "Parse data with JSON.parse and replace dynamic code with explicit functions.",
     R(r"(?<![\w.])eval\s*\(|new\s+Function\s*\("), "security"),
    ("WEB002", S.MEDIUM, "Unsafe HTML injection sink",
     "innerHTML / document.write / dangerouslySetInnerHTML / v-html render raw HTML; with user data this is XSS.",
     "Use textContent or your framework's normal escaped rendering; sanitize with DOMPurify if HTML is unavoidable.",
     R(r"\.(?:innerHTML|outerHTML)\s*(?:\+)?=(?!=)|insertAdjacentHTML\s*\(|document\.write(?:ln)?\s*\(|"
       r"dangerouslySetInnerHTML|\bv-html\s*=|\{@html\b"), "security"),
    ("WEB003", S.HIGH, "Command injection via exec",
     "A shell command is built from a template string or concatenation.",
     "Use execFile/spawn with an argument array and no shell.",
     R(r"\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+|\w+\s*\+)"), "security"),
    ("WEB004", S.MEDIUM, "Predictable randomness for a secret",
     "Math.random() is not cryptographically secure.",
     "Use crypto.randomUUID() / crypto.getRandomValues() (browser) or crypto.randomBytes() (Node).",
     R(r"(?i)(?:token|secret|password|session|api_?key|nonce|otp)\w*[^\n]{0,60}Math\.random\s*\(|"
       r"Math\.random\s*\([^\n]{0,60}(?:token|secret|password|session|api_?key|nonce|otp)"), "security"),
    ("WEB005", S.HIGH, "TLS verification disabled",
     "Certificate checking is turned off, which allows man-in-the-middle attacks.",
     "Remove the override and fix the certificate chain instead.",
     R(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*[\"']?0"), "security"),
    ("WEB006", S.MEDIUM, "CORS allows any origin",
     "A wildcard origin lets any website call this API from a visitor's browser.",
     "Allow only the origins you control.",
     R(r"origin\s*:\s*[\"']\*[\"']|Access-Control-Allow-Origin[\"']?\s*[,:]\s*[\"']?\*|\bcors\(\s*\)"), "security"),
    ("WEB007", S.MEDIUM, "Auth token stored in web storage",
     "localStorage/sessionStorage is readable by any script on the page, so one XSS bug leaks the session.",
     "Prefer httpOnly, Secure, SameSite cookies set by the server.",
     R(r"(?i)(?:local|session)Storage\.setItem\(\s*[\"'][^\"']*(?:token|jwt|auth|session|secret)[^\"']*[\"']"), "security"),
    ("WEB008", S.HIGH, "JWT 'none' algorithm",
     "Unsigned tokens can be forged by anyone.", "Use a real signing algorithm and pin it in verify().",
     R(r"(?i)algorithms?\s*:\s*\[?\s*[\"']none[\"']"), "security"),
    ("WEB009", S.HIGH, "SQL built from strings",
     "Query text is built with template strings or concatenation, which allows SQL injection.",
     "Use parameterized queries (placeholders) or your ORM's query builder.",
     R(r"(?i)\b(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*(?:`[^`]*\$\{[^`]*`|"
       r"[\"'](?:select|insert|update|delete)\b[^\"']*[\"']\s*\+)"), "security"),
    ("WEB010", S.LOW, "target=_blank without rel=noopener",
     "The opened page can access window.opener (older browsers) and receives the Referer.",
     "Add rel=\"noopener noreferrer\".",
     R(r"<\w+\b(?![^>]*\brel\s*=)[^>]*\btarget\s*=\s*[\"']_blank[\"']"), "best-practice"),
    ("WEB011", S.LOW, "Insecure http:// URL",
     "Plain HTTP traffic can be read and modified in transit.", "Use https://.",
     R(r"(?:src|href|action|url|fetch\(|axios[.\w]*\()\s*[=:(]?\s*[\"']http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|"
       r"www\.w3\.org|schemas\.)"), "security"),
    ("WEB013", S.LOW, "Cookie without httpOnly",
     "Without httpOnly, scripts can read the cookie, so XSS can steal the session.",
     "Set { httpOnly: true, secure: true, sameSite: 'lax' }.",
     R(r"res\.cookie\s*\((?!(?:[^()]|\([^()]*\))*httpOnly)(?:[^()]|\([^()]*\))*\)"), "security"),
    ("WEB015", S.MEDIUM, "Secret written to console",
     "Console output ends up in browser devtools and server logs.", "Remove it or mask the value.",
     R(r"(?i)console\.\w+\([^)]*(?:password|passwd|secret|token|api_?key)"), "security"),
    ("WEB017", S.MEDIUM, "LLM API called directly",
     "If this runs in the browser, the API key is visible to every visitor.",
     "Proxy the request through your own server endpoint that holds the key.",
     R(r"https://api\.(?:openai\.com|anthropic\.com)|generativelanguage\.googleapis\.com"), "security"),
    ("WEB018", S.LOW, "console.log left in code",
     "Debug logging is common in generated code and noisy/leaky in production.",
     "Use a logger with levels, or remove it.",
     R(r"console\.log\("), "best-practice"),
]

COMMENT_LINE = re.compile(r"^\s*(//|\*|/\*|#|<!--)")


def scan_web(path: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    console_logs = 0
    first_console = 0
    for lineno, line in enumerate(text.splitlines(), 1):
        if len(line) > 2000 or COMMENT_LINE.match(line):  # minified bundles / comments
            continue
        for rid, sev, title, msg, fix, rx, cat in RULES:
            if not rx.search(line):
                continue
            if rid == "WEB018":  # report once per file, only if it's chatty
                console_logs += 1
                first_console = first_console or lineno
                continue
            out.append(Finding(rid, sev, title, msg, path, lineno, fix, cat))
    if console_logs >= 5:
        out.append(Finding("WEB018", S.LOW, "console.log left in code",
                           f"{console_logs} console.log calls in this file.", path, first_console,
                           "Use a logger with levels, or remove debug output.", "best-practice"))
    return out
