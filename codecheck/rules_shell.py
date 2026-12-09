"""Rules for shell scripts (.sh/.bash/.zsh/.ksh and extensionless files with a shell shebang)."""
import re

from .models import Finding, Severity as S
from .rules_python import NOT_SECRET, PLACEHOLDER, SECRET_NAME, WEAK_SECRETS

R = re.compile
SHELL_EXT = {".sh", ".bash", ".zsh", ".ksh"}
SHEBANG = R(r"^#!\s*(?:/usr/bin/env\s+(?:-S\s+)?|/\S*/)?(?:ba|z|da|k|a)?sh\b")

# (rule_id, severity, title, message, fix, regex, category)
RULES = [
    ("SH001", S.HIGH, "Downloads and runs code in one step",
     "Piping a download into a shell (or sourcing it) runs whatever the server returns, with your privileges.",
     "Download to a file, verify a checksum or signature, read it, then run it.",
     R(r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+(?:-\w+\s+)*)?(?:ba|z|da|k)?sh\b|"
       r"\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)|(?:\bsource|(?<![\w.])\.)\s+<\(\s*(?:curl|wget)"), "security"),
    ("SH002", S.HIGH, "eval on a variable",
     "eval re-parses its input as shell code, so any untrusted text in the variable becomes command injection.",
     "Avoid eval; use arrays, case statements, or printf %q to quote values.",
     R(r"(?<![\w-])eval\s+[^#\n]*\$"), "security"),
    ("SH004", S.MEDIUM, "World-writable permissions",
     "chmod 777/666 lets any local user modify the file or directory.",
     "Use the least permissive mode that works (e.g. 750, 640).",
     R(r"\bchmod\s+(?:-\w+\s+)*(?:0?777|0?666|a\+rwx|ugo\+rwx|o\+w)\b"), "security"),
    ("SH005", S.HIGH, "TLS verification disabled",
     "Certificate checking is turned off, so downloads and API calls can be intercepted or replaced.",
     "Remove the flag and fix the certificate chain; add the CA to the trust store if you use a private CA.",
     R(r"\bcurl\b[^\n#]*\s(?:-k|--insecure)(?:\s|$)|\bwget\b[^\n#]*--no-check-certificate|"
       r"http\.sslVerify\s*=?\s*false|NODE_TLS_REJECT_UNAUTHORIZED=0|\bpip3?\s[^\n#]*--trusted-host"), "security"),
    ("SH009", S.MEDIUM, "Variable interpolated into sh -c",
     "A double-quoted `sh -c` string expands variables before the inner shell parses it, which allows injection.",
     "Pass values as arguments: sh -c 'cmd \"$1\"' _ \"$value\".",
     R(r"\b(?:ba|z|da)?sh\s+-c\s+\"[^\"]*\$[\w{(]"), "security"),
    ("SH011", S.HIGH, "setuid/setgid bit set",
     "Setuid files run with their owner's privileges, which is a classic privilege-escalation path.",
     "Avoid setuid; use sudoers rules or capabilities for the specific need.",
     R(r"\bchmod\s+(?:-\w+\s+)*(?:[ugoa]*\+[rwxX]*s|[2467][0-7]{3})\b"), "security"),
    ("SH012", S.MEDIUM, "Password passed on the command line",
     "Command-line arguments are visible to every user via `ps` and end up in shell history and logs.",
     "Use a credentials file, an environment variable the tool supports, or --password-stdin.",
     R(r"\bsshpass\s+-p|\bmysql\w*\s[^\n#]*\s-p[\"']?\$|--(?:password|passwd|pass)[= ][\"']?[^\s\"'-]|"
       r"\bcurl\b[^\n#]*\s-u\s+[^\s:]+:[^\s]+"), "security"),
    ("SH013", S.MEDIUM, "Disables a system security feature",
     "Turning off the firewall, SELinux/AppArmor or macOS protections removes a layer of defense.",
     "Configure the specific rule you need instead of disabling the protection.",
     R(r"\bsetenforce\s+0|\bufw\s+disable|\bsystemctl\s+(?:stop|disable)\s+(?:firewalld|ufw|apparmor)|"
       r"\biptables\s+-F\b|\bcsrutil\s+disable|\bspctl\s+--master-disable"), "security"),
    ("SH014", S.MEDIUM, "SSH host key checking disabled",
     "Without host key verification, SSH connections can be silently redirected to an attacker.",
     "Pre-populate known_hosts (ssh-keyscan with a verified fingerprint) instead.",
     R(r"StrictHostKeyChecking[= ]+(?:no|off)|UserKnownHostsFile[= ]+/dev/null"), "security"),
    ("SH015", S.MEDIUM, "Destructive disk operation",
     "Writing to raw devices or formatting disks destroys data if the target variable is wrong.",
     "Double-check the target, require explicit confirmation, and never script it against variable input.",
     R(r"\bdd\b[^\n#]*\bof=/dev/|\bmkfs(?:\.\w+)?\s|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"), "security"),
    ("SH019", S.MEDIUM, "Download over plain HTTP",
     "http:// downloads can be modified in transit, which matters most when the result is executed or installed.",
     "Use https:// and verify a checksum.",
     R(r"\b(?:curl|wget)\b[^\n#]*\bhttp://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)"), "security"),
    ("SH021", S.MEDIUM, "Secret printed to output",
     "Echoing a secret variable puts it in terminal scrollback, CI logs and log files.",
     "Don't print it; log a masked value or a boolean (\"token set\").",
     R(r"\b(?:echo|printf)\b[^\n#|]*\$\{?\w*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY)\w*"), "security"),
    ("SH022", S.MEDIUM, "Container with host-level access",
     "--privileged or mounting the Docker socket gives the container (and anything in it) control of the host.",
     "Drop --privileged; grant only the specific capabilities or devices needed.",
     R(r"docker\s+run\b[^\n#]*--privileged|-v\s+/var/run/docker\.sock"), "security"),
    ("SH016", S.LOW, "Unquoted $@ or $*",
     "Unquoted, arguments containing spaces or wildcards are split and expanded unexpectedly.",
     "Use \"$@\".",
     R(r"(?<![\"'\\$])\$(?:@|\*)(?![\"'\w])"), "best-practice"),
    ("SH017", S.LOW, "Looping over `ls` output",
     "Parsing ls breaks on filenames with spaces and newlines.",
     "Use a glob: for f in ./*; do ... done (or find -print0 | while read -r -d '').",
     R(r"\bfor\s+\w+\s+in\s+(?:\$\(\s*ls\b|`ls\b)"), "best-practice"),
]

ASSIGN = R(r"^\s*(?:export\s+|readonly\s+|declare\s+(?:-x\s+)?)?([A-Za-z_]\w*)=([\"']?)([^\s\"'$`(][^\s\"']*)\2")
RM_RF = R(r"\brm\s+(?:-\w+\s+)*(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)\b(.*)")
LONE_QUOTED_VAR = R(r'(?<!\S)"\$\{?\w+(?::-)?\}?"(?!\S)')
RM_ARGS_END = R(r"\s(?:\d?>|&>|\|\||&&|;|\|)")
QUOTED = R(r"\"[^\"]*\"|'[^']*'")
STRICT = R(r"^\s*set\s+-[a-zA-Z]*[eu]|set\s+-o\s+(?:errexit|nounset|pipefail)", re.M)
BARE_CD = R(r"^\s*cd\s+[^\n|&;]+\s*$")


def _in_double_quotes(line: str, pos: int) -> bool:
    """True if `pos` sits inside a "..." string (so "a $@ b" is already quoted and safe)."""
    inside = False
    for i, ch in enumerate(line[:pos]):
        if ch == '"' and (i == 0 or line[i - 1] != "\\"):
            inside = not inside
    return inside


def is_shell(name: str, suffix: str, text: str) -> bool:
    if suffix in SHELL_EXT:
        return True
    return suffix == "" and not name.startswith(".") and bool(SHEBANG.match(text[:200]))


def scan_shell(path: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    lines = text.splitlines()
    uses_mktemp = "mktemp" in text
    code_lines = 0
    bare_cd: list[int] = []
    for lineno, line in enumerate(lines, 1):
        if len(line) > 2000 or not line.strip() or line.lstrip().startswith("#"):
            continue
        code_lines += 1
        for rid, sev, title, msg, fix, rx, cat in RULES:
            if rid == "SH016":
                hit = any(not _in_double_quotes(line, m.start()) for m in rx.finditer(line))
            else:
                hit = rx.search(line)
            if hit:
                out.append(Finding(rid, sev, title, msg, path, lineno, fix, cat))

        m = RM_RF.search(line)
        # A fully-quoted lone variable ("$X", "${X:-}") that is empty becomes `rm -rf ""`, which deletes nothing.
        # It is only dangerous when combined with a prefix/suffix/glob, e.g. "$X"/* or "$X/sub".
        rm_args = LONE_QUOTED_VAR.sub("", RM_ARGS_END.split(" " + m.group(1))[0]) if m else ""
        if m and "$" in rm_args and ":?" not in m.group(1):
            unquoted = "$" in QUOTED.sub("", rm_args)
            out.append(Finding(
                "SH003", S.HIGH if unquoted else S.MEDIUM, "rm -rf with a variable",
                "If the variable is empty or unset this can delete far more than intended"
                + (" (and the unquoted value is also word-split and glob-expanded)." if unquoted else "."),
                path, lineno,
                "Guard it: rm -rf -- \"${DIR:?must be set}\"/subdir, and quote every expansion."))

        m = ASSIGN.match(line)
        if m:
            name, _, value = m.groups()
            if SECRET_NAME.search(name) and not NOT_SECRET.search(name) and len(value) >= 4:
                classes = sum(bool(re.search(rx, value)) for rx in (r"[a-z]", r"[A-Z]", r"\d", r"[^\w\s]"))
                if PLACEHOLDER.search(value):
                    out.append(Finding("SH006", S.INFO, "Placeholder credential left in script",
                                       f"`{name}` is set to a placeholder value.", path, lineno,
                                       "Read it from the environment and fail if missing: "
                                       "${NAME:?set NAME}.", "completeness"))
                elif value.lower() in WEAK_SECRETS or (len(value) >= 8 and classes >= 2):
                    out.append(Finding("SH006", S.HIGH, "Hardcoded credential",
                                       f"`{name}` is assigned a literal value. Secrets in scripts end up in git "
                                       "history, backups and process listings.", path, lineno,
                                       "Load it from the environment or a secret manager and rotate this value."))

        if not uses_mktemp and re.search(
                r"(?:>>?|\btee\b|\bcp\b|\bmv\b|\btouch\b|\bmkdir\b|\bln\s+-\w+|\s-o|\s-O)\s+[\"']?/tmp/[\w.\-${}]+", line):
            out.append(Finding("SH010", S.LOW, "Predictable temp file",
                               "A fixed name in /tmp can be pre-created or symlinked by another local user.",
                               path, lineno, "Use mktemp (and trap to clean up): tmp=$(mktemp).", "security"))
        if BARE_CD.match(line):
            bare_cd.append(lineno)

    strict = bool(STRICT.search(text))
    if code_lines >= 8 and not strict:
        out.append(Finding("SH007", S.LOW, "No strict mode (set -euo pipefail)",
                           "Without it the script keeps running after failures and treats unset variables as "
                           "empty strings, which is how `rm -rf \"$DIR/\"` turns into `rm -rf /`.",
                           path, 1, "Add `set -euo pipefail` near the top.", "best-practice"))
    if bare_cd and not strict:
        out.append(Finding("SH008", S.LOW, "cd without error handling",
                           f"{len(bare_cd)} `cd` command(s) don't check for failure, so later commands may run "
                           "in the wrong directory.", path, bare_cd[0],
                           "Use `cd dir || exit 1` (or set -e).", "best-practice"))
    return out
