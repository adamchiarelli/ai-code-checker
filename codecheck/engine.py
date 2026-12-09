import re
from pathlib import Path

import dataclasses

from . import rules_project, rules_python, rules_secrets, rules_shell, rules_web, rules_yaml
from .models import Finding, Severity

SKIP_DIRS = rules_project.SKIP_DIRS
SKIP_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock", "uv.lock",
              "bun.lockb", "composer.lock", "Cargo.lock", "go.sum"}
SKIP_SUFFIXES = (".min.js", ".min.css", ".map", ".svg")
BINARY_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".tar", ".woff",
                   ".woff2", ".ttf", ".eot", ".mp3", ".mp4", ".mov", ".pyc", ".so", ".dylib", ".exe", ".db",
                   ".sqlite", ".sqlite3", ".bin", ".parquet", ".pkl"}
WEB_EXT = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".html", ".htm", ".vue", ".svelte"}
MAX_BYTES = 1_000_000
# Rules that are noise in test code (fixtures use fake credentials, stubs, etc.).
TEST_NOISE = {"PY004", "PY009", "PY010", "PY012", "PY018", "PY021", "WEB018", "WEB015"}
# Findings whose source line would contain the secret itself: never echo those lines back.
NO_SNIPPET = {"PY012", "SH006", "SH012", "DKR004", "YML005"}
SUPPRESS = re.compile(r"codecheck:\s*ignore(?:\[([A-Z0-9_,\s]+)\])?|#\s*nosec\b")


_ODD_BREAKS = re.compile("[\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]")


def _walk(root: Path):
    for p in rules_project.walk_files(root):  # prunes SKIP_DIRS instead of descending into them
        if p.name in SKIP_FILES or p.name.endswith(SKIP_SUFFIXES) or p.suffix.lower() in BINARY_SUFFIXES:
            continue
        yield p


def _read(p: Path):
    try:
        if p.stat().st_size > MAX_BYTES:
            return None
        data = p.read_bytes()
    except OSError:
        return None
    if b"\0" in data[:2048]:
        return None
    text = data.decode("utf-8-sig", errors="replace")  # -sig: a BOM is not part of the code
    # str.splitlines() also breaks on form feed, \x1c-\x1e, \x85, U+2028/9, but Python and editors count only \n and
    # \r. Blank them out so every rule's line numbers agree with the real ones.
    return _ODD_BREAKS.sub(" ", text)


def _suppressed(f: Finding, lines: list[str]) -> bool:
    if f.line < 1 or f.line > len(lines):
        return False
    m = SUPPRESS.search(lines[f.line - 1])
    if not m:
        return False
    ids = m.group(1)
    return True if not ids else f.rule_id in {i.strip() for i in ids.split(",")}


def scan(target: str, ignore: frozenset = frozenset()) -> tuple[list[Finding], int]:
    """Scan a file or directory. Returns (findings, number_of_files_scanned)."""
    tp = Path(target).resolve()
    single = tp.is_file()
    root = tp.parent if single else tp
    files = [tp] if single else list(_walk(root))
    findings: list[Finding] = []
    py_files: list[Path] = []
    imports_by_file: dict[str, list] = {}
    texts: dict[str, list[str]] = {}
    scanned = 0

    for p in files:
        text = _read(p)
        if text is None:
            continue
        scanned += 1
        rel = p.relative_to(root).as_posix()
        texts[rel] = text.splitlines()
        try:
            findings += rules_secrets.scan_secrets(rel, text)
            suffix = p.suffix.lower()
            if suffix == ".py":
                py_files.append(p)
                fs, imps = rules_python.analyze(rel, text)
                findings += fs
                imports_by_file[rel] = imps
            elif suffix in WEB_EXT:
                findings += rules_web.scan_web(rel, text)
            elif suffix in rules_yaml.YAML_EXT:
                findings += rules_yaml.scan_yaml(rel, text)
            elif rules_shell.is_shell(p.name, suffix, text):
                findings += rules_shell.scan_shell(rel, text)
            if p.name == "Dockerfile" or p.name.startswith("Dockerfile.") or suffix == ".dockerfile":
                findings += rules_project.check_dockerfile(rel, text)

        except Exception as e:  # one bad file (e.g. RecursionError on a huge expression) must not abort the scan
            findings.append(Finding("ENG001", Severity.INFO, "File could not be analysed",
                                    f"A rule failed on this file ({type(e).__name__}), so it was only partly checked.",
                                    rel, category="completeness"))

    if not single:
        findings += rules_project.check_repo(root, files)
        if py_files:
            findings += rules_project.check_python_imports(root, py_files, imports_by_file)

    seen, result = set(), []
    for f in findings:
        key = (f.rule_id, f.path, f.line, f.title, f.message)
        if key in seen or f.rule_id in ignore:
            continue
        seen.add(key)
        if rules_python.TEST_PATH.search(f.path) and f.rule_id in TEST_NOISE:
            continue
        if _suppressed(f, texts.get(f.path, [])):
            continue
        lines = texts.get(f.path, [])
        if 0 < f.line <= len(lines) and not f.rule_id.startswith("SEC") and f.rule_id not in NO_SNIPPET:
            f = dataclasses.replace(f, snippet=lines[f.line - 1].strip()[:200])
        result.append(f)
    result.sort(key=lambda f: (-f.severity, f.path, f.line, f.rule_id))
    return result, scanned
