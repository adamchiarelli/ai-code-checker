"""Small allow-listed runner for passive/defensive tools (nmap service scan, dnsrecon standard checks, trufflehog
filesystem scan, plus Semgrep, Bandit and Gitleaks on uploaded files). Used by /api/rescan.

Safety: only tools listed in RUNNERS can run; arguments are built as lists (no shell); the host is validated and
resolved here with the same SSRF guard as the website scanner, and the scan targets the validated IP; every run needs
an explicit authorization flag from the caller; output is size- and time-limited; a missing tool is reported, not an
error. No exploitation, brute-force, payload or C2 tools are included on purpose.
"""
import ipaddress
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from .models import Finding, Severity
from .webscan import FetchError, InvalidTarget, _resolve, normalize_url

TIMEOUT = 120
MAX_OUTPUT = 20_000
HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")

# Open ports that should rarely face the internet.
RISKY_PORTS = {21: "FTP", 23: "Telnet", 445: "SMB", 1433: "SQL Server", 2375: "Docker API (unauthenticated)",
               3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch",
               11211: "Memcached", 27017: "MongoDB"}


class ToolError(Exception):
    pass


def _host_from(target: str) -> str:
    try:
        host = urlsplit(normalize_url(target)).hostname or ""
    except (InvalidTarget, ValueError):
        raise ToolError("enter a valid host name, IP address or URL")
    host = host.strip(".")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not HOST_RE.match(host) or ".." in host:
            raise ToolError("enter a valid host name, IP address or URL")
    return host


def _validated_ip(host: str, allow_private: bool) -> str:
    try:
        ips, _ = _resolve(host, 443, allow_private)
    except InvalidTarget as e:
        raise ToolError(str(e))
    except FetchError as e:
        raise ToolError(str(e))
    return ips[0]


def _run(argv: list[str], *, timeout: int = TIMEOUT, limit: int = MAX_OUTPUT, stdout_only: bool = False) -> str:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, shell=False, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        raise ToolError(f"{argv[0]} timed out after {timeout}s")
    out = p.stdout or ""
    if p.returncode and p.stderr and not stdout_only:
        out += "\n" + p.stderr
    return out[:limit]


def _finding(rule: str, sev: Severity, title: str, msg: str, where: str, fix: str) -> dict:
    return Finding(rule, sev, title, msg, where, 0, fix, "security").to_dict()


def _parse_nmap(out: str, where: str) -> list[dict]:
    findings = []
    for m in re.finditer(r"^(\d+)/tcp\s+open\s+(\S+)\s*(.*)$", out, re.M):
        port = int(m.group(1))
        if port in RISKY_PORTS:
            findings.append(_finding(
                "TOOL-NMAP-001", Severity.HIGH, f"{RISKY_PORTS[port]} port {port} is open to the internet",
                f"Nmap found {RISKY_PORTS[port]} reachable on port {port} ({m.group(3).strip()[:80] or m.group(2)}).",
                where, "Close the port at the firewall or bind the service to localhost / a private network."))
    return findings


def _run_nmap(host: str, allow_private: bool, **_):
    ip = _validated_ip(host, allow_private)
    out = _run(["nmap", "-sV", "-Pn", "--top-ports", "100", "-T3", "--open", ip])
    return out, _parse_nmap(out, host)


def _run_dnsrecon(host: str, allow_private: bool, **_):
    try:
        ipaddress.ip_address(host)
        raise ToolError("dnsrecon needs a domain name, not an IP address")
    except ValueError:
        pass
    _validated_ip(host, allow_private)  # same guard: do not point tools at internal names
    return _run(["dnsrecon", "-d", host, "-t", "std"]), []


def _write_files(tmp: Path, files: list) -> None:
    from .server import safe_relpath  # same path rules as the scan endpoint
    for f in files:
        dest = (tmp / safe_relpath(f.get("path"))).resolve()
        if not dest.is_relative_to(tmp.resolve()):
            raise ToolError("invalid file path")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(f.get("content", ""), encoding="utf-8", errors="replace")


def _with_files(tool: str, files: list, fn):
    """Write the uploaded files to a private temp dir, call fn(dir), always clean up."""
    if not files:
        raise ToolError(f"{tool} needs 'files' to scan")
    tmp = Path(tempfile.mkdtemp(prefix=f"codecheck-{tool}-"))
    try:
        _write_files(tmp, files)
        return fn(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _rel(tmp: Path, name: str) -> str:
    try:
        return Path(name).resolve().relative_to(tmp.resolve()).as_posix()
    except (ValueError, OSError):
        return Path(name).name


def _json(out: str, tool: str):
    try:
        return json.loads(out)
    except ValueError:
        raise ToolError(f"{tool} did not return readable results: {out.strip()[:300] or 'no output'}")


MAX_TOOL_FINDINGS = 50


def _summary(findings: list[dict], total: int) -> str:
    lines = [f"{f['path']}:{f['line']}  {f['title']}" for f in findings]
    if total > len(findings):
        lines.append(f"... {total - len(findings)} more not shown")
    return "\n".join(lines) or "No issues reported."


def _run_trufflehog(files: list, **_):
    out = _with_files("trufflehog", files, lambda tmp: _run(
        ["trufflehog", "filesystem", str(tmp), "--no-update", "--no-verification"]))
    n = len(re.findall(r"Detector Type:", out))
    findings = []
    if n:
        findings.append(_finding("TOOL-TRUFFLEHOG-001", Severity.CRITICAL, "truffleHog found secret-like values",
                                 f"truffleHog reported {n} potential secret(s). Values are not shown here.", "files",
                                 "Revoke and rotate each credential, then load it from the environment."))
    return re.sub(r"(Raw result:|Raw:)\s*\S+", r"\1 [hidden]", out), findings


SEMGREP_SEV = {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM, "INFO": Severity.LOW}
BANDIT_SEV = {"HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}


def _run_semgrep(files: list, **_):
    # Community rules (p/default) are downloaded from the Semgrep registry on each run; metrics are turned off and
    # nothing but the rule request leaves the machine (your code is analysed locally).
    def go(tmp: Path):
        out = _run(["semgrep", "scan", "--config", "p/default", "--json", "--metrics=off", "--quiet",
                    "--disable-version-check", "--timeout", "20", str(tmp)],
                   timeout=300, limit=5_000_000, stdout_only=True)
        data = _json(out, "semgrep")
        hits = data.get("results", [])
        findings = []
        for r in hits[:MAX_TOOL_FINDINGS]:
            extra = r.get("extra", {})
            rule = str(r.get("check_id", "rule")).rsplit(".", 1)[-1]
            f = Finding("TOOL-SEMGREP-001", SEMGREP_SEV.get(str(extra.get("severity")).upper(), Severity.MEDIUM),
                        f"Semgrep: {rule}", str(extra.get("message", ""))[:400], _rel(tmp, r.get("path", "")),
                        int(r.get("start", {}).get("line", 0) or 0),
                        "Follow the rule's guidance in the message; see the rule id in the title at semgrep.dev/r.",
                        "security")
            findings.append(f.to_dict())
        errs = len(data.get("errors", []))
        text = _summary(findings, len(hits)) + (f"\n({errs} file(s) could not be fully analysed)" if errs else "")
        return text, findings
    return _with_files("semgrep", files, go)


def _run_bandit(files: list, **_):
    def go(tmp: Path):
        out = _run(["bandit", "-r", str(tmp), "-f", "json", "-q"], timeout=180, limit=5_000_000, stdout_only=True)
        data = _json(out, "bandit")
        hits = data.get("results", [])
        findings = []
        for r in hits[:MAX_TOOL_FINDINGS]:
            f = Finding("TOOL-BANDIT-001", BANDIT_SEV.get(str(r.get("issue_severity")).upper(), Severity.MEDIUM),
                        f"Bandit {r.get('test_id', '')}: {r.get('test_name', 'issue')}".strip(),
                        str(r.get("issue_text", ""))[:400], _rel(tmp, r.get("filename", "")),
                        int(r.get("line_number", 0) or 0),
                        "See the Bandit test id in the title for the recommended replacement.", "security")
            findings.append(f.to_dict())
        return _summary(findings, len(hits)), findings
    return _with_files("bandit", files, go)


def _run_gitleaks(files: list, **_):
    def go(tmp: Path):
        report = tmp.parent / (tmp.name + ".report.json")
        try:
            _run(["gitleaks", "dir", str(tmp), "--report-format", "json", "--report-path", str(report),
                  "--redact", "--no-banner", "--exit-code", "0"], timeout=120)
            data = _json(report.read_text() or "[]", "gitleaks") if report.exists() else []
        finally:
            report.unlink(missing_ok=True)
        findings = []
        for r in data[:MAX_TOOL_FINDINGS]:
            f = Finding("TOOL-GITLEAKS-001", Severity.HIGH, f"Gitleaks: {r.get('Description') or r.get('RuleID')}",
                        f"Gitleaks rule {r.get('RuleID', '?')} matched. The value is not shown here.",
                        _rel(tmp, r.get("File", "")), int(r.get("StartLine", 0) or 0),
                        "Revoke and rotate the credential, then load it from the environment.", "security")
            findings.append(f.to_dict())
        return _summary(findings, len(data)), findings
    return _with_files("gitleaks", files, go)


RUNNERS = {"nmap": ("nmap", _run_nmap, "url"), "dnsrecon": ("dnsrecon", _run_dnsrecon, "url"),
           "trufflehog": ("trufflehog", _run_trufflehog, "files"), "semgrep": ("semgrep", _run_semgrep, "files"),
           "bandit": ("bandit", _run_bandit, "files"), "gitleaks": ("gitleaks", _run_gitleaks, "files")}


def run_tools(tools: list[str], *, target: str | None, files: list | None, authorized: bool,
              allow_private: bool) -> list[dict]:
    if authorized is not True:
        raise ToolError('running tools requires "authorized": true (confirm you own the target or may test it)')
    results = []
    for tid in dict.fromkeys(tools):
        if tid not in RUNNERS:
            results.append({"tool": tid, "ran": False, "reason": "not an allowed runnable tool", "findings": []})
            continue
        binary, fn, needs = RUNNERS[tid]
        if shutil.which(binary) is None:
            results.append({"tool": tid, "ran": False, "reason": f"{binary} is not installed on the codecheck server",
                            "findings": []})
            continue
        try:
            if needs == "url":
                if not target:
                    raise ToolError("this tool needs a 'url' target")
                out, findings = fn(_host_from(target), allow_private=allow_private)
            else:
                out, findings = fn(files=files)
            results.append({"tool": tid, "ran": True, "output": out, "findings": findings})
        except ToolError as e:
            results.append({"tool": tid, "ran": False, "reason": str(e), "findings": []})
    return results
