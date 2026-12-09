"""Catalog of external security tools (from the A-poc RedTeam-Tools / BlueTeam-Tools lists), the logic that suggests
which ones fit a scan's findings, and the must-fix / should-fix split.

Only names, links and short descriptions written for this project are stored here, not text copied from those lists.
Nothing in this module executes anything; see toolrun.py for the small allow-listed runner.
"""
from .models import Finding, Severity

RED = "https://github.com/A-poc/RedTeam-Tools"
BLUE = "https://github.com/A-poc/BlueTeam-Tools"

# id -> entry. runnable=True means toolrun.py can run it (passive/defensive allow-list); everything else is suggest-only.
CATALOG: dict[str, dict] = {
    "nmap": {"name": "Nmap", "url": "https://nmap.org", "list": "blue", "list_url": BLUE, "runnable": True,
             "applies": ["url"], "summary": "Port and service discovery: shows what is reachable from outside.",
             "run": "nmap -sV -Pn --top-ports 100 <host>"},
    "nuclei": {"name": "Nuclei", "url": "https://github.com/projectdiscovery/nuclei", "list": "blue",
               "list_url": BLUE, "runnable": False, "applies": ["url"],
               "summary": "Template-based vulnerability scanner for known misconfigurations and CVEs. Active: only "
                          "run it on systems you own or may test.",
               "run": "nuclei -u <url> -severity medium,high,critical"},
    "openvas": {"name": "OpenVAS (Greenbone)", "url": "https://openvas.org/", "list": "blue", "list_url": BLUE,
                "runnable": False, "applies": ["url", "host"],
                "summary": "Full vulnerability management scanner for hosts and networks.", "run": ""},
    "lynis": {"name": "Lynis", "url": "https://github.com/cisofy/lynis", "list": "blue", "list_url": BLUE,
              "runnable": False, "applies": ["host", "files"],
              "summary": "Hardening audit for Linux/Unix hosts; run it on the server that runs the code.",
              "run": "sudo lynis audit system"},
    "canarytokens": {"name": "Canary Tokens", "url": "https://canarytokens.org/nest/", "list": "blue",
                     "list_url": BLUE, "runnable": False, "applies": ["files"],
                     "summary": "Plant decoy credentials so a leaked key being used raises an alert. Not a "
                                "substitute for rotating the real key.", "run": ""},
    "trufflehog": {"name": "truffleHog", "url": "https://github.com/dxa4481/truffleHog", "list": "red",
                   "list_url": RED, "runnable": True, "applies": ["files"],
                   "summary": "Searches code and git history for secrets, including ones deleted from the latest "
                              "commit.", "run": "trufflehog filesystem <dir>"},
    "semgrep": {"name": "Semgrep", "url": "https://semgrep.dev", "list": "blue", "list_url": BLUE, "runnable": True,
                "applies": ["files"],
                "summary": "Rule-based code analysis for many languages (injection, unsafe APIs, misconfigurations). "
                           "Downloads community rules from the Semgrep registry; your code is analysed locally.",
                "run": "semgrep scan --config p/default --metrics=off <dir>"},
    "bandit": {"name": "Bandit", "url": "https://bandit.readthedocs.io", "list": "blue", "list_url": BLUE,
               "runnable": True, "applies": ["files"],
               "summary": "Security linter for Python code: unsafe calls, weak crypto, shell injection, hardcoded passwords.",
               "run": "bandit -r <dir>"},
    "gitleaks": {"name": "Gitleaks", "url": "https://github.com/gitleaks/gitleaks", "list": "blue",
                 "list_url": BLUE, "runnable": True, "applies": ["files"],
                 "summary": "Fast secret scanner for files and git history (API keys, tokens, private keys).",
                 "run": "gitleaks dir <dir>   # or: gitleaks git <repo> to include history"},
    "dnsrecon": {"name": "dnsrecon", "url": "https://www.kali.org/tools/dnsrecon/", "list": "red",
                 "list_url": RED, "runnable": True, "applies": ["url"],
                 "summary": "Standard DNS record checks for a domain (NS, MX, TXT, zone transfer attempt).",
                 "run": "dnsrecon -d <domain> -t std"},
    "spoofcheck": {"name": "spoofcheck", "url": "https://github.com/BishopFox/spoofcheck", "list": "red",
                   "list_url": RED, "runnable": False, "applies": ["url"],
                   "summary": "Checks whether a domain's SPF/DMARC allow email spoofing.",
                   "run": "python spoofcheck.py <domain>"},
}

# Rules that mean a real credential is exposed.
_SECRET_RULES = {"PY012", "SH006", "DKR004"}
_EXPOSURE_TITLES = ("exposed", "debug", "directory listing", "source map", "stack trace", "version")


def _is_secret(f: Finding) -> bool:
    return f.rule_id.startswith("SEC") or f.rule_id in _SECRET_RULES


def suggest(findings: list[Finding], kind: str) -> list[dict]:
    """Return tools worth running next, most useful first. kind is 'url' or 'files'."""
    why: dict[str, list[str]] = {}

    def add(tool: str, reason: str):
        why.setdefault(tool, [])
        if reason not in why[tool]:
            why[tool].append(reason)

    if kind == "files":
        add("semgrep", "second opinion on the code with community security rules")
        add("gitleaks", "look for committed secrets across every file")
        if any(f.rule_id.startswith("PY") for f in findings):
            add("bandit", "Python-specific security checks to confirm and extend these findings")
    if kind == "url":
        add("nmap", "see what else is reachable on this host")
        add("dnsrecon", "check DNS records for the domain")
        add("spoofcheck", "check email spoofing protection for the domain")
        add("nuclei", "check for known vulnerabilities and misconfigurations")
    for f in findings:
        if _is_secret(f):
            add("trufflehog", f"{f.rule_id}: look for the same secret elsewhere, including git history")
            add("canarytokens", f"{f.rule_id}: get alerted if a leaked credential is used")
        elif f.rule_id.startswith("WWW"):
            add("nmap", f"{f.rule_id}: confirm what is exposed")
            add("nuclei", f"{f.rule_id}: verify {f.title.lower()} with template checks")
            if any(t in f.title.lower() for t in _EXPOSURE_TITLES):
                add("openvas", f"{f.rule_id}: broader exposure check")
        elif f.rule_id.startswith(("SH", "DKR", "PRJ")):
            add("lynis", f"{f.rule_id}: harden the host that runs this")
        elif f.rule_id.startswith(("PY", "WEB")) and kind == "files":
            add("trufflehog", f"{f.rule_id}: also scan history for leaked secrets")
    order = {k: i for i, k in enumerate(CATALOG)}
    out = []
    for tool in sorted(why, key=lambda t: (-len(why[t]), order[t])):
        e = CATALOG[tool]
        if kind not in e["applies"] and not (kind == "url" and "host" in e["applies"]):
            continue
        out.append({"id": tool, "name": e["name"], "url": e["url"], "list": e["list"], "list_url": e["list_url"],
                    "runnable": e["runnable"], "summary": e["summary"], "run": e["run"], "why": why[tool][:5]})
    return out


def priority(f: Finding) -> str:
    """must: fix before anything ships. should: fix soon. consider: informational / hygiene."""
    if f.severity >= Severity.HIGH or _is_secret(f):
        return "must"
    if f.severity >= Severity.MEDIUM:
        return "should"
    if f.severity == Severity.LOW:
        return "should"
    return "consider"
