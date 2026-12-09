"""Project-level checks: repo hygiene, dependencies, Dockerfiles."""
import json
import os
import re
import sys
import tomllib
from pathlib import Path

from .models import Finding, Severity as S

# import name -> distribution name, where they differ
IMPORT_ALIASES = {
    "pil": "pillow", "cv2": "opencv_python", "yaml": "pyyaml", "sklearn": "scikit_learn",
    "bs4": "beautifulsoup4", "dotenv": "python_dotenv", "jwt": "pyjwt", "dateutil": "python_dateutil",
    "mysqldb": "mysqlclient", "attr": "attrs", "serial": "pyserial", "jose": "python_jose",
    "magic": "python_magic", "docx": "python_docx", "fitz": "pymupdf", "psycopg2": "psycopg2_binary",
    "google": None, "markdown": "markdown", "flask_cors": "flask_cors", "skimage": "scikit_image",
    "openpyxl": "openpyxl", "pptx": "python_pptx", "slugify": "python_slugify", "git": "gitpython",
    "crypto": "pycryptodome", "nacl": "pynacl", "ldap": "python_ldap", "usb": "pyusb",
    "zmq": "pyzmq", "lxml": "lxml", "socks": "pysocks", "wx": "wxpython", "gi": "pygobject",
}

DEP_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)")


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "_", name.strip().lower())


# Skipped at any depth: dependencies, caches, VCS data, tool folders.
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".next", ".nuxt", ".tox", ".mypy_cache",
             ".pytest_cache", ".idea", ".vscode", "site-packages", "vendor", ".svelte-kit", ".turbo", ".cache"}
# Skipped only at the project root: build output there, but real source packages when nested (src/build/, app/env/).
SKIP_ROOT_DIRS = {"env", "dist", "build", "target", "coverage"}
MANIFEST_NAMES = {"Pipfile", "setup.py", "setup.cfg", "environment.yml", "environment.yaml", "pyproject.toml"}


def walk_files(root: Path):
    """Yield every regular file under root, sorted, without descending into SKIP_DIRS / root-level SKIP_ROOT_DIRS (or following symlinks)."""
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        at_root = Path(dirpath) == root
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not (at_root and d in SKIP_ROOT_DIRS))
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if not p.is_symlink():
                yield p


def _read_text(p: Path) -> str:
    try:
        return p.read_text(errors="ignore")
    except OSError:  # unreadable file, or a directory that happens to be named like a manifest
        return ""


def _is_manifest(name: str) -> bool:
    return (name in MANIFEST_NAMES or (name.startswith(("requirements", "constraints")) and name.endswith(".txt")))


def declared_python_deps(root: Path) -> tuple[set[str], bool]:
    """Return (normalized dependency names, whether any manifest exists)."""
    deps: set[str] = set()
    found = False
    for p in walk_files(root):
        if not _is_manifest(p.name):
            continue
        found = True
        text = _read_text(p)
        if p.name == "pyproject.toml":
            try:
                data = tomllib.loads(text)
            except tomllib.TOMLDecodeError:
                continue
            proj = data.get("project", {})
            specs = list(proj.get("dependencies", []))
            for group in proj.get("optional-dependencies", {}).values():
                specs += group
            for group in data.get("dependency-groups", {}).values():
                specs += [s for s in group if isinstance(s, str)]
            poetry = data.get("tool", {}).get("poetry", {})
            specs += list(poetry.get("dependencies", {}).keys())
            for g in poetry.get("group", {}).values():
                specs += list(g.get("dependencies", {}).keys())
            for s in specs:
                m = DEP_NAME.match(s)
                if m:
                    deps.add(_norm(m.group(1)))
        elif p.name.endswith(".txt"):
            for line in text.splitlines():
                line = line.split("#")[0].strip()
                m = DEP_NAME.match(line) if line and not line.startswith(("-", "git+", "http")) else None
                if m:
                    deps.add(_norm(m.group(1)))
        else:
            for tok in re.findall(r"[A-Za-z0-9][A-Za-z0-9._\-]+", text):
                deps.add(_norm(tok))
    return deps, found


def local_module_names(root: Path, py_files: list[Path]) -> set[str]:
    names = set()
    for p in py_files:
        names.add(_norm(p.stem))
        rel = p.relative_to(root)
        for part in rel.parts[:-1]:
            names.add(_norm(part))
    return names


def check_python_imports(root: Path, py_files: list[Path], imports_by_file: dict[str, list[tuple[str, int]]]):
    out: list[Finding] = []
    deps, has_manifest = declared_python_deps(root)
    local = local_module_names(root, py_files)
    stdlib = {_norm(n) for n in sys.stdlib_module_names}
    third_party: dict[str, tuple[str, int]] = {}
    for path, imps in imports_by_file.items():
        for name, line in imps:
            n = _norm(name)
            if n in stdlib or n in local or n == "__future__":
                continue
            third_party.setdefault(n, (path, line))
    if not third_party:
        return out
    if not has_manifest:
        names = ", ".join(sorted(third_party)[:8])
        out.append(Finding(
            "PRJ005", S.MEDIUM, "No dependency manifest",
            f"The code imports third-party packages ({names}) but there is no requirements.txt / "
            "pyproject.toml, so nobody can reproduce or audit the dependencies.",
            ".", 0, "Add a requirements.txt (pip freeze) or pyproject.toml with pinned versions.",
            "best-practice"))
        return out
    for n, (path, line) in sorted(third_party.items()):
        alias = IMPORT_ALIASES.get(n, n)
        if alias is None or n in deps or alias in deps:
            continue
        out.append(Finding(
            "PRJ006", S.LOW, "Import not declared in dependencies",
            f"`{n}` is imported but not listed in your dependency files. It is either missing from the "
            "manifest or a package name that doesn't exist (AI tools sometimes invent them, and "
            "attackers register those names).",
            path, line, "Verify the package exists on PyPI, then add it with a pinned version.",
            "best-practice"))
    return out


def check_repo(root: Path, files: list[Path]) -> list[Finding]:
    out: list[Finding] = []
    rel = {str(f.relative_to(root)) for f in files}
    gitignore = (root / ".gitignore")
    ignored = _read_text(gitignore) if gitignore.exists() else ""
    if not gitignore.exists():
        out.append(Finding("PRJ001", S.LOW, "No .gitignore",
                           "Without one, .env files, virtualenvs and build output are easy to commit by accident.",
                           ".", 0, "Add a .gitignore (e.g. from github.com/github/gitignore).", "best-practice"))
    for f in files:
        name = f.name
        if name == ".env" or (name.startswith(".env.") and not name.endswith(
                (".example", ".sample", ".template", ".dist"))):
            if not re.search(r"^\s*/?\.env", ignored, re.M):
                out.append(Finding("PRJ002", S.HIGH, f"{name} is not git-ignored",
                                   "Environment files usually hold secrets and will be committed.",
                                   str(f.relative_to(root)), 0,
                                   "Add `.env*` (except .env.example) to .gitignore; rotate anything already pushed."))
    has_tests = any(re.search(r"(^|/)(tests?|__tests__|spec)/|(^|/)test_[^/]+\.py$|_test\.py$|\.(test|spec)\.[jt]sx?$", r)
                    for r in rel)
    has_code = any(r.endswith((".py", ".js", ".ts", ".jsx", ".tsx")) for r in rel)
    if has_code and not has_tests:
        out.append(Finding("PRJ003", S.LOW, "No tests found",
                           "Generated code needs tests the most: they are how you learn what it really does.",
                           ".", 0, "Add tests for the paths that handle auth, money and user data first.",
                           "best-practice"))
    if has_code and not any(r.lower().startswith("readme") for r in rel):
        out.append(Finding("PRJ004", S.INFO, "No README", "No README describes how to run or deploy this.",
                           ".", 0, "Add a README with setup and run instructions.", "best-practice"))
    # unpinned python deps
    for f in files:
        if re.fullmatch(r"requirements[\w.\-]*\.txt", f.name):
            unpinned, first = [], 0
            for i, line in enumerate(_read_text(f).splitlines(), 1):
                s = line.split("#")[0].strip()
                if s and not s.startswith(("-", "git+", "http")) and not re.search(r"(==|~=|===|@)", s):
                    unpinned.append(s)
                    first = first or i
            if unpinned:
                out.append(Finding("PRJ007", S.LOW, "Unpinned dependencies",
                                   f"{len(unpinned)} requirement(s) have no exact version "
                                   f"({', '.join(unpinned[:6])}{'…' if len(unpinned) > 6 else ''}), so builds "
                                   "change underneath you and a compromised release is picked up automatically.",
                                   str(f.relative_to(root)), first,
                                   "Pin with == (and use a lockfile or hashes).", "best-practice"))
    # package.json
    for f in files:
        if f.name == "package.json" and "node_modules" not in f.parts:
            try:
                pkg = json.loads(_read_text(f))
            except json.JSONDecodeError:
                continue
            if not isinstance(pkg, dict):
                continue
            relp = str(f.relative_to(root))
            alld = {}
            for key in ("dependencies", "devDependencies"):
                if isinstance(pkg.get(key), dict):
                    alld.update(pkg[key])
            for dep, ver in alld.items():
                if str(ver).strip() in ("*", "latest", ""):
                    out.append(Finding("PRJ008", S.LOW, "Unpinned npm dependency",
                                       f"`{dep}` is set to `{ver}`.", relp, 0,
                                       "Use a specific semver range and commit the lockfile.", "best-practice"))
            try:
                siblings = {p.name for p in f.parent.iterdir()}
            except OSError:
                siblings = set()
            if alld and not siblings & {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock"}:
                out.append(Finding("PRJ009", S.LOW, "No lockfile", "Without a lockfile installs are not reproducible.",
                                   relp, 0, "Commit package-lock.json / yarn.lock / pnpm-lock.yaml.", "best-practice"))
            if "express" in alld and "helmet" not in alld:
                out.append(Finding("PRJ010", S.LOW, "Express without helmet",
                                   "helmet sets security headers (CSP, HSTS, X-Frame-Options) with one line.",
                                   relp, 0, "npm i helmet && app.use(helmet()).", "security"))
    return out


def check_dockerfile(path: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    lines = text.splitlines()
    has_user = False
    stages: set[str] = set()  # names of earlier build stages: `FROM builder` is not an external image
    for i, raw in enumerate(lines, 1):
        line = raw.strip()
        up = line.upper()
        if up.startswith("USER ") and len(line.split()) > 1:
            has_user = line.split()[1].split(":")[0] not in ("root", "0")  # the last USER of the final stage wins
        if up.startswith("FROM "):
            has_user = False  # a new stage starts as root again; only the final stage is shipped
            parts = line.split()
            args = [t for t in parts[1:] if not t.startswith("--")]  # drop flags like --platform=...
            image = args[0] if args else ""
            if len(args) >= 3 and args[1].upper() == "AS":
                stages.add(args[2].lower())
            if not image or image.lower() == "scratch" or image.lower() in stages:
                continue
            if ":" not in image.split("/")[-1] and "@" not in image and "$" not in image:
                out.append(Finding("DKR001", S.LOW, "Unpinned base image", f"`{image}` has no tag (defaults to latest).",
                                   path, i, "Pin a specific version tag or digest.", "best-practice"))
            elif image.endswith(":latest"):
                out.append(Finding("DKR001", S.LOW, "Base image uses :latest", "Builds are not reproducible.",
                                   path, i, "Pin a specific version tag or digest.", "best-practice"))
        if re.search(r"(curl|wget)[^|\n]*\|\s*(sudo\s+)?(ba)?sh", line):
            out.append(Finding("DKR002", S.MEDIUM, "Pipes a download into a shell",
                               "Whatever the URL serves runs as root during the build.", path, i,
                               "Download, verify a checksum/signature, then run."))
        if re.match(r"(COPY|ADD)\s+.*\.env(?!\.(?:example|sample|template|dist)\b)(?![\w.\-]*/)\b", line, re.I):
            out.append(Finding("DKR003", S.HIGH, "Secrets file copied into image",
                               "Anyone who can pull the image can read the .env file.", path, i,
                               "Pass config at runtime (env vars / secrets) and add .env to .dockerignore."))
        if re.match(r"(ENV|ARG)\s+\w*(PASSWORD|SECRET|TOKEN|API_?KEY)\w*[= ]\s*\S{4,}", line, re.I):
            out.append(Finding("DKR004", S.HIGH, "Secret baked into image layer",
                               "ENV/ARG values are stored in the image history.", path, i,
                               "Use BuildKit secrets or runtime environment variables."))
    if any(l.strip().upper().startswith("FROM ") for l in lines) and not has_user:
        out.append(Finding("DKR005", S.MEDIUM, "Container runs as root",
                           "No non-root USER is set, so a container escape or app bug has root powers.",
                           path, 0, "Create an unprivileged user and add `USER app`.", "best-practice"))
    return out
