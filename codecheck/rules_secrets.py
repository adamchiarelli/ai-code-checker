"""Hardcoded-secret detection. Runs on every text file."""
import re

from .models import Finding, Severity

# (rule_id, label, severity, compiled regex)
PATTERNS = [
    ("SEC001", "AWS access key ID", Severity.CRITICAL, re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("SEC002", "Private key", Severity.CRITICAL,
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----")),
    ("SEC003", "Anthropic API key", Severity.CRITICAL, re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("SEC004", "OpenAI API key", Severity.CRITICAL,
     re.compile(r"\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_\-]{32,}")),
    ("SEC005", "GitHub token", Severity.CRITICAL, re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("SEC006", "Slack token", Severity.HIGH, re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}")),
    ("SEC007", "Stripe live secret key", Severity.CRITICAL, re.compile(r"\bsk_live_[A-Za-z0-9]{20,}")),
    ("SEC008", "Google API key", Severity.HIGH, re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("SEC009", "Database URL with embedded credentials", Severity.HIGH,
     re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/'\"]+:[^@\s'\"]{3,}@")),
]

# Secrets baked into client bundles via framework public-env prefixes.
PUBLIC_ENV = re.compile(
    r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|PUBLIC|EXPO_PUBLIC)_\w*"
    r"(?:SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|API_KEY|TOKEN)\w*"
)
STRONG_KEYWORDS = ("SECRET", "PRIVATE", "SERVICE_ROLE", "PASSWORD")

# Short words ("xxx", "todo") only count when they stand alone or as a long run, so a real random key that happens
# to contain them is not dismissed.
PLACEHOLDER = re.compile(r"(your[_\-]|<.*>|x{6,}|(?<![a-z0-9])(?:xxx|todo)(?![a-z0-9])|changeme|example|placeholder|"
                         r"\.\.\.)", re.I)


def _redact(s: str) -> str:
    return s[:4] + "…" + "*" * 6


def scan_secrets(path: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for rid, label, sev, rx in PATTERNS:  # fixed-format tokens: safe to look for even on very long lines
            m = next((x for x in rx.finditer(line) if not PLACEHOLDER.search(x.group(0))), None)  # skip placeholders, keep looking
            if m:
                out.append(Finding(
                    rid, sev, f"Hardcoded secret: {label}",
                    f"Found what looks like a {label} ({_redact(m.group(0))}). "
                    "Anything committed to a repo should be treated as leaked.",
                    path, lineno,
                    "Revoke/rotate the credential now, then load it from an environment "
                    "variable or secret manager and keep it out of git history.",
                ))
        m = PUBLIC_ENV.search(line) if len(line) <= 2000 else None  # long = minified/generated: too noisy
        if m:
            sev = Severity.HIGH if any(k in m.group(0) for k in STRONG_KEYWORDS) else Severity.MEDIUM
            out.append(Finding(
                "SEC010", sev, "Secret-looking variable exposed to the browser",
                f"{m.group(0)} uses a public env prefix, so its value is bundled into client "
                "JavaScript and readable by every visitor.",
                path, lineno,
                "Keep real secrets server-side and call them through your own API route. "
                "(Publishable keys such as Stripe pk_ or Firebase config are fine.)",
            ))
    return out


def scan_blob(path: str, text: str) -> list[Finding]:
    """Scan a whole document (e.g. a minified JS bundle where one 'line' is the entire file)."""
    out: list[Finding] = []
    for rid, label, sev, rx in PATTERNS:
        for m in rx.finditer(text):
            if PLACEHOLDER.search(m.group(0)):
                continue
            out.append(Finding(
                rid, sev, f"Hardcoded secret: {label}",
                f"Found what looks like a {label} ({_redact(m.group(0))}). "
                "Anything shipped to a browser or committed to a repo should be treated as leaked.",
                path, 0,
                "Revoke/rotate the credential now, then keep it server-side (environment variable or "
                "secret manager) and call it through your own backend."))
            break  # one finding per pattern per document is enough
    return out
