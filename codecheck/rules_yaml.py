"""Rules for YAML config: docker-compose, Kubernetes manifests and GitHub Actions workflows (plus a few generic checks).

Line-based on purpose (the project has no dependencies, so no YAML parser). That is enough for the mistakes these
files usually contain, but deeply nested or unusual YAML (anchors, flow style, multi-line scalars) can be missed.
"""
import re

from .models import Finding, Severity as S
from .rules_python import NOT_SECRET, PLACEHOLDER, SECRET_NAME, WEAK_SECRETS

R = re.compile
YAML_EXT = {".yml", ".yaml"}

COMPOSE_NAME = R(r"^(?:docker-)?compose(?:[.\-].*)?\.ya?ml$", re.I)
WORKFLOW_PATH = R(r"(?:^|/)\.github/(?:workflows|actions)/")
KEY_VALUE = R(r"^\s*(?:-\s+)?[\"']?([A-Za-z_][\w.\-]*)[\"']?\s*:\s*(.*?)\s*$")
DB_PORTS = {"5432", "3306", "6379", "27017", "9200", "9300", "11211", "5984", "1433", "1521", "2379", "9042", "7000"}
# Parts of the GitHub event that an outsider controls (issue/PR titles, branch names, commit messages...).
UNTRUSTED = R(r"\$\{\{\s*(?:github\.event\.(?:issue|pull_request|comment|review|review_comment|discussion|"
              r"head_commit|commits|pages|workflow_run)\b[^}]*?\.(?:title|body|name|label|message|email|ref|"
              r"head_ref|default_branch|page_name|display_title|login)|github\.head_ref)\b[^}]*\}\}")
SHA_PIN = R(r"@[0-9a-f]{40}\b")


def classify(path: str, text: str) -> set[str]:
    name = path.rsplit("/", 1)[-1]
    top = {m.group(1) for m in re.finditer(r"^([A-Za-z_][\w\-]*)\s*:", text, re.M)}
    kinds = set()
    if COMPOSE_NAME.match(name) or "services" in top and not ("apiVersion" in top and "kind" in top):
        kinds.add("compose")
    if {"apiVersion", "kind"} <= top:
        kinds.add("k8s")
    if WORKFLOW_PATH.search(path) or {"on", "jobs"} <= top or {"true", "jobs"} <= top:
        kinds.add("workflow")
    return kinds


def _f(rid, sev, title, msg, path, lineno, fix, cat="security") -> Finding:
    return Finding(rid, sev, title, msg, path, lineno, fix, cat)


def _scalar(value: str) -> str:
    value = value.split(" #")[0].strip()
    return value[1:-1] if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'" else value


def scan_yaml(path: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    kinds = classify(path, text)
    lines = text.splitlines()
    has_build = bool(re.search(r"^\s*build\s*:", text, re.M))
    tab_reported = False
    in_run_col = -1  # column of the `run:` key whose block we are inside, or -1

    for lineno, line in enumerate(lines, 1):
        if len(line) > 2000 or not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if line[indent:indent + 1] == "\t" and not tab_reported:
            tab_reported = True
            out.append(_f("YML008", S.MEDIUM, "Tab used for YAML indentation",
                          "YAML does not allow tabs for indentation, so parsers reject the file or read it wrongly.",
                          path, lineno, "Indent with spaces only (two per level is the convention).", "best-practice"))

        # --- track `run:` blocks in workflows so injection checks only fire where the shell sees the text
        if "workflow" in kinds:
            m = R(r"^(\s*)(-\s+)?run\s*:\s*(.*)$").match(line)
            if m:
                in_run_col = len(m.group(1)) + (len(m.group(2)) if m.group(2) else 0)
                inline = m.group(3)
                if inline and not inline.startswith(("|", ">")):
                    _workflow_run_line(out, path, lineno, inline)
                continue
            if in_run_col >= 0:
                if indent > in_run_col:
                    _workflow_run_line(out, path, lineno, line)
                    continue
                in_run_col = -1

        m = KEY_VALUE.match(line)
        key, value = (m.group(1), _scalar(m.group(2))) if m else ("", "")
        if not m:  # compose list style:  - DB_PASSWORD=hunter2
            em = R(r"^\s*-\s+[\"']?([A-Za-z_]\w*)=(.*?)[\"']?\s*$").match(line)
            if em:
                key, value = em.group(1), em.group(2).strip()

        # --- generic: apply to every YAML file
        if "docker.sock" in line:
            out.append(_f("YML002", S.HIGH, "Docker socket exposed to a container",
                          "Anything that can talk to docker.sock controls the host: it can start privileged containers "
                          "and read every other container's data.", path, lineno,
                          "Remove the mount, or put a restricted socket proxy in front of it."))
        if key and value and SECRET_NAME.search(key) and not NOT_SECRET.search(key):
            if not re.match(r"^(\$|\{\{|<|!|null$|~$|\[|\{|\||>)", value) and "${" not in value and len(value) >= 4:
                classes = sum(bool(re.search(rx, value)) for rx in (r"[a-z]", r"[A-Z]", r"\d", r"[^\w\s]"))
                if PLACEHOLDER.search(value):
                    pass
                elif value.lower() in WEAK_SECRETS or (len(value) >= 8 and classes >= 2):
                    out.append(_f("YML005", S.HIGH, "Hardcoded credential in YAML",
                                  f"`{key}` is set to a literal value. Config files get committed, so the secret ends up "
                                  "in git history and in every copy of the repo.", path, lineno,
                                  "Reference an environment variable or secret instead and rotate this value."))
        if re.match(r"^(?:DEBUG|FLASK_DEBUG|APP_DEBUG|DJANGO_DEBUG)$", key, re.I) and value.lower() in {
                "true", "1", "yes", "on"}:
            out.append(_f("YML007", S.MEDIUM, "Debug mode enabled in config",
                          "Debug mode exposes stack traces and sometimes an interactive console to anyone who can reach the app.",
                          path, lineno, "Set it to false for anything deployed, and drive it from the environment."))

        # --- containers (compose + Kubernetes)
        if kinds & {"compose", "k8s"}:
            if key == "privileged" and value.lower() == "true":
                out.append(_f("YML001", S.HIGH, "Privileged container",
                              "A privileged container has almost full access to the host, so a break-in inside it is a "
                              "break-in on the machine.", path, lineno,
                              "Remove privileged: true and add only the specific capability you need."))
            if key in {"network_mode", "pid", "ipc"} and value == "host" or key in {
                    "hostNetwork", "hostPID", "hostIPC"} and value.lower() == "true" or (
                    re.match(r"^\s*-\s*[\"']?(?:SYS_ADMIN|ALL)[\"']?\s*$", line) and _under(lines, lineno, "cap_add")):
                out.append(_f("YML006", S.MEDIUM, "Container shares the host's network/processes or has broad capabilities",
                              "Host namespaces and powerful capabilities (SYS_ADMIN, ALL) remove the isolation "
                              "containers are meant to give.", path, lineno,
                              "Use the default bridge network and add only the specific capabilities required."))
            m2 = R(r"^\s*(?:-\s+)?image\s*:\s*[\"']?([^\s\"'#]+)").match(line)
            if m2 and "$" not in m2.group(1) and not (has_build and "k8s" not in kinds):  # local build: tag is yours
                img = m2.group(1)
                last = img.rsplit("/", 1)[-1]
                if "@sha256:" not in img and (last.endswith(":latest") or (":" not in last and (
                        "k8s" in kinds or not has_build))):
                    out.append(_f("YML004", S.MEDIUM, "Image is not pinned to a version",
                                  f"`{img}` uses the moving `latest` tag, so a rebuild can silently pull different code.",
                                  path, lineno, "Pin a specific version tag, or better a digest (image@sha256:...).",
                                  "best-practice"))
        if "compose" in kinds:
            pm = R(r"^\s*-\s*[\"']?(?:(?P<ip>[\d.]+|\[[\da-f:]+\]):)?(?:\d+(?:-\d+)?:)?(?P<port>\d+)(?:-\d+)?(?:/\w+)?"
                   r"[\"']?\s*$").match(line)
            if pm and _under(lines, lineno, "ports") and pm.group("port") in DB_PORTS \
                    and pm.group("ip") not in {"127.0.0.1", "[::1]"}:
                out.append(_f("YML003", S.MEDIUM, "Database or cache port published to every network interface",
                              f"Port {pm.group('port')} is reachable from outside this machine, and databases are often "
                              "left with weak or default passwords.", path, lineno,
                              'Publish it on loopback only ("127.0.0.1:5432:5432") or do not publish it and let other '
                              "services reach it over the compose network."))
        if "k8s" in kinds:
            if (key == "runAsNonRoot" and value.lower() == "false") or (key == "runAsUser" and value == "0") or (
                    key == "allowPrivilegeEscalation" and value.lower() == "true"):
                out.append(_f("YML011", S.MEDIUM, "Container may run as root or escalate privileges",
                              "Running as root (or allowing privilege escalation) makes a compromised container far "
                              "more dangerous.", path, lineno,
                              "Set runAsNonRoot: true, a non-zero runAsUser, and allowPrivilegeEscalation: false."))
            if key == "kind" and value == "Secret" and re.search(r"^(?:data|stringData)\s*:\s*\n\s+[\w.\-]+\s*:\s*\S",
                                                                  text, re.M):
                out.append(_f("YML013", S.HIGH, "Kubernetes Secret committed with its values",
                              "base64 is encoding, not encryption: anyone with the file can read the values.",
                              path, lineno, "Do not commit the values. Use sealed-secrets, SOPS or an external secret "
                                            "manager, and rotate what was committed."))

        # --- GitHub Actions
        if "workflow" in kinds:
            um = R(r"^\s*(?:-\s+)?uses\s*:\s*[\"']?([^\s\"'#]+)").match(line)
            if um:
                ref = um.group(1)
                owner = ref.split("/", 1)[0]
                if not ref.startswith(("./", "docker://")) and "@" in ref and not SHA_PIN.search(ref) \
                        and owner not in {"actions", "github"}:
                    out.append(_f("YML020", S.MEDIUM, "Third-party action not pinned to a commit",
                                  f"`{ref}` follows a tag or branch that its owner can move, so a compromised "
                                  "action runs inside your pipeline with your secrets.", path, lineno,
                                  "Pin to the full 40-character commit SHA (keep the version in a comment).",
                                  "best-practice"))
            if key == "permissions" and value == "write-all":
                out.append(_f("YML023", S.MEDIUM, "Workflow grants write access to everything",
                              "write-all gives every step, including third-party actions, write access to the repo, "
                              "packages and more.", path, lineno,
                              "Set permissions: contents: read and add only the scopes a job needs."))

    if "workflow" in kinds:
        out += _workflow_file_checks(path, text, lines)
    return out


def _under(lines: list[str], lineno: int, parent_key: str) -> bool:
    """True if the list item on `lineno` belongs to `parent_key:` (the nearest non-sibling line above it)."""
    cur = lines[lineno - 1]
    cur_indent = len(cur) - len(cur.lstrip(" "))
    for i in range(lineno - 2, -1, -1):
        prev = lines[i]
        if not prev.strip() or prev.lstrip().startswith("#"):
            continue
        ind = len(prev) - len(prev.lstrip(" "))
        if prev.lstrip().startswith("- ") and ind >= cur_indent:
            continue  # a sibling list item
        return ind <= cur_indent and prev.strip() == parent_key + ":"
    return False


def _workflow_run_line(out: list[Finding], path: str, lineno: int, text: str) -> None:
    if UNTRUSTED.search(text):
        out.append(_f("YML022", S.HIGH, "Untrusted GitHub input interpolated into a shell command",
                      "Text like an issue title, PR branch name or commit message is pasted into the script before it "
                      "runs, so a crafted value can run commands in your pipeline (script injection).", path, lineno,
                      "Pass it through an env: variable and use \"$VAR\" in the script instead of ${{ ... }}."))
    if re.search(r"\becho\b[^\n]*\$\{\{\s*secrets\.", text):
        out.append(_f("YML024", S.MEDIUM, "Secret written to the build log",
                      "Echoing a secret can leak it through logs, artifacts or transformed copies the masking misses.",
                      path, lineno, "Do not print secrets; pass them to the tool through an env: variable."))


def _workflow_file_checks(path: str, text: str, lines: list[str]) -> list[Finding]:
    out = []
    if not re.search(r"^\s*permissions\s*:", text, re.M):
        out.append(_f("YML025", S.LOW, "Workflow does not restrict token permissions",
                      "Without a permissions: block the GITHUB_TOKEN gets the repository's default scope, which may "
                      "include write access.", path, 1,
                      "Add `permissions: contents: read` at the top and grant more per job only where needed.",
                      "best-practice"))
    prt = next((i for i, l in enumerate(lines, 1) if re.match(r"^\s*(?:-\s+)?pull_request_target\b", l)), 0)
    if prt and re.search(r"github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref", text) and \
            re.search(r"actions/checkout", text):
        out.append(_f("YML021", S.HIGH, "pull_request_target checks out the pull request's code",
                      "This trigger runs with secrets and write access, and here it also runs code from an outside "
                      "contributor's branch, which lets a stranger's PR take over the pipeline.", path, prt,
                      "Use pull_request instead, or split it: build untrusted code in one workflow with no secrets "
                      "and act on the result in a second workflow."))
    return out
