"""Scan -> copy -> let Claude Code fix the COPY -> re-scan -> report.

The original project is only ever read. Claude Code runs non-interactively inside the copy with a narrow tool
allow-list (read/edit files and run syntax checks; no network, no rm, no git commit/push). Running the project's own
tests is opt-in (run_tests), because tests execute project code with the user's privileges. The copy
leaves out anything that could make Claude Code run project-supplied code or settings (.claude/, .mcp.json,
CLAUDE.md) as well as .git, virtualenvs and build output.
"""
import difflib
import os
import re
import shutil
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path, PurePosixPath

from . import engine
from .models import Finding, Severity
from .report import to_prompt
from .rules_secrets import PATTERNS, PLACEHOLDER

# Never copied, at any depth: dependencies, caches, VCS data and Claude settings.
COPY_SKIP_DIRS = {"node_modules", ".venv", "venv", "__pycache__", ".mypy_cache", ".pytest_cache", ".tox", ".next",
                  ".nuxt", ".turbo", ".cache", ".svelte-kit", ".git", ".claude"}
# Skipped only at the project root: these names are build output there but can be real source packages deeper down.
COPY_SKIP_ROOT_DIRS = {"env", "dist", "build", "target", "coverage"}
COPY_SKIP_FILES = {".mcp.json", "CLAUDE.md", "CLAUDE.local.md", ".DS_Store"}
MAX_COPY_BYTES = 500 * 1024 * 1024
MAX_COPY_FILES = 50_000
MAX_DIFF_BYTES = 300_000

# These only read or parse files; none of them execute the scanned project's code.
ALLOWED_TOOLS = [
    "Read", "Edit", "Write", "Glob", "Grep",
    "Bash(python3 -m py_compile:*)", "Bash(node --check:*)", "Bash(bash -n:*)", "Bash(shellcheck:*)",
]
# Test runners execute conftest.py, test files and package.json scripts from the project, with network access
# (the deny rules below only restrict Claude's own commands). Only enabled with --fix-run-tests.
TEST_RUNNER_TOOLS = [
    "Bash(python3 -m pytest:*)", "Bash(python -m pytest:*)", "Bash(pytest:*)", "Bash(python3 -m unittest:*)",
    "Bash(npm test:*)", "Bash(npm run test:*)", "Bash(npx jest:*)", "Bash(npx vitest:*)",
]
DISALLOWED_TOOLS = ["WebFetch", "WebSearch", "Bash(curl:*)", "Bash(wget:*)", "Bash(rm:*)", "Bash(sudo:*)",
                    "Bash(git push:*)", "Bash(git commit:*)"]


class FixError(Exception):
    """A problem the user can act on (message is safe to print)."""


def is_env_file(name: str) -> bool:
    """.env and .env.production etc. hold real secrets; .env.example and friends are templates."""
    return name == ".env" or (name.startswith(".env.") and not name.endswith((".example", ".sample", ".template", ".dist")))


def is_left_out(rel: str) -> bool:
    """True if a scanned file (path relative to the project) is deliberately not put in the copy."""
    parts = PurePosixPath(rel).parts
    if not parts:
        return False
    return (_skip(parts[-1], False) or any(_skip(d, True, i == 0) for i, d in enumerate(parts[:-1])))


def _skip(name: str, is_dir: bool, at_root: bool = False) -> bool:
    if is_dir:
        return name in COPY_SKIP_DIRS or (at_root and name in COPY_SKIP_ROOT_DIRS)
    return name in COPY_SKIP_FILES or is_env_file(name)


def unsafe_link(p: Path, root: Path) -> bool:
    """A symlink that would let an edit made in the copy land outside it: absolute, or resolving outside `root`.
    (An absolute link into the original project would still point at the original after copying.)"""
    if not p.is_symlink():
        return False
    if os.path.isabs(os.readlink(p)):
        return True
    return not Path(os.path.realpath(p)).is_relative_to(Path(os.path.realpath(root)))


def _copy_ignore(root: Path):
    def ignore(directory, names):
        at_root = Path(directory) == root
        out = []
        for n in names:
            p = Path(directory) / n
            if unsafe_link(p, root) or _skip(n, p.is_dir() and not p.is_symlink(), at_root):
                out.append(n)
        return out
    return ignore


def _walk_files(root: Path):
    """Yield (relative path, absolute path) of the files that would be copied; symlinks are listed, never followed."""
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        at_root = Path(dirpath) == root
        dirnames[:] = sorted(d for d in dirnames if not _skip(d, True, at_root))
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if not _skip(fn, False) and not unsafe_link(p, root):
                yield p.relative_to(root).as_posix(), p
        for d in list(dirnames):  # a symlink to a directory shows up in dirnames; treat it as a file entry
            p = Path(dirpath) / d
            if p.is_symlink():
                dirnames.remove(d)
                if not unsafe_link(p, root):
                    yield p.relative_to(root).as_posix(), p


def plan_destination(src: Path, copy_to: str | None) -> Path:
    src = src.resolve()  # compare like with like: macOS /var -> /private/var etc.
    if copy_to:
        dest = Path(copy_to).expanduser().resolve()
        if dest.exists():
            raise FixError(f"{dest} already exists; choose a new folder for --copy-to")
    elif src.is_dir():
        dest = src.parent / f"{src.name}-codecheck-fixed"
    else:  # single file: a folder beside the file's folder, so the project itself stays uncluttered
        dest = src.parent.parent / f"{src.stem}-codecheck-fixed"
    if not copy_to and dest.exists():
        dest = dest.with_name(f"{dest.name}-{time.strftime('%Y%m%d-%H%M%S')}")
    if dest == src or (src.is_dir() and src in dest.parents):
        raise FixError("the copy must be outside the project folder")
    return dest


def make_copy(src: Path, dest: Path) -> int:
    """Copy the project (minus skipped items). Symlinks stay symlinks. Returns the number of files copied."""
    if src.is_file():
        dest.mkdir(parents=True)
        shutil.copy2(src, dest / src.name)
        return 1
    total, count = 0, 0
    for _, p in _walk_files(src):
        count += 1
        if not p.is_symlink():
            try:
                total += p.stat().st_size
            except OSError:
                pass
        if total > MAX_COPY_BYTES or count > MAX_COPY_FILES:
            raise FixError("this project is too large to copy automatically (over 500 MB or 50,000 files). "
                           "Copy the part you want fixed by hand and point codecheck at that.")
    shutil.copytree(src, dest, symlinks=True, ignore=_copy_ignore(src), ignore_dangling_symlinks=True)
    return count


def claude_command(claude_bin: str, budget: float, run_tests: bool = False) -> list[str]:
    return [claude_bin, "-p", "--permission-mode", "acceptEdits",
            # Ignore the project's own .claude settings/hooks: print mode skips the workspace-trust prompt.
            "--setting-sources", "user", "--no-session-persistence", "--output-format", "text",
            "--max-budget-usd", f"{budget:g}",
            "--allowedTools", ",".join(ALLOWED_TOOLS + (TEST_RUNNER_TOOLS if run_tests else [])), "--disallowedTools", ",".join(DISALLOWED_TOOLS)]


def changed_files(src: Path, dest: Path) -> list[tuple[str, str]]:
    a = dict(_walk_files(src)) if src.is_dir() else {src.name: src}
    b = dict(_walk_files(dest))
    out = []
    for rel in sorted(set(a) | set(b)):
        if rel not in b:
            out.append(("deleted", rel))
        elif rel not in a:
            out.append(("added", rel))
        else:
            pa, pb = a[rel], b[rel]
            if pa.is_symlink() or pb.is_symlink():
                same = pa.is_symlink() and pb.is_symlink() and os.readlink(pa) == os.readlink(pb)
            else:
                same = pa.read_bytes() == pb.read_bytes()
            if not same:
                out.append(("modified", rel))
    return out


HUNK = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)")


def _redact_diff(rel: str, text: str, secret_lines: set[tuple[str, int]]) -> str:
    """Blank out diff lines that hold a secret: removed lines that codecheck flagged in the original, and any line
    (removed or added) that looks like a known credential format. The report must never carry a secret value."""
    out, old, in_hunk = [], 0, False
    for line in text.splitlines(keepends=True):
        m = HUNK.match(line)
        if m:
            old, in_hunk = int(m.group(1)), True
        elif not in_hunk:  # the two "---"/"+++" file headers come before the first hunk; inside a hunk every
            pass           # "-"/"+" line is content, even one that starts with "--" (a SQL comment, YAML "---")
        elif line.startswith("-"):
            if (rel, old) in secret_lines or _looks_secret(line[1:]):
                line = "-<redacted: this line held a secret>\n"
            old += 1
        elif line.startswith("+"):
            if _looks_secret(line[1:]):
                line = "+<redacted: this line holds a secret>\n"
        elif line.startswith(" "):
            old += 1
        out.append(line)
    return "".join(out)


def _looks_secret(text: str) -> bool:
    return any(rx.search(text) and not PLACEHOLDER.search(rx.search(text).group(0)) for _, _, _, rx in PATTERNS)


def unified_diff(src: Path, dest: Path, changes: list[tuple[str, str]],
                 secret_lines: set[tuple[str, int]] = frozenset()) -> str:
    chunks, size = [], 0
    for status, rel in changes:
        sp = (src if src.is_dir() else src.parent) / rel
        old = sp.read_text(errors="replace").splitlines(keepends=True) if status != "added" and not sp.is_symlink() else []
        dp = dest / rel
        new = dp.read_text(errors="replace").splitlines(keepends=True) if status != "deleted" and not dp.is_symlink() else []
        text = _redact_diff(rel, "".join(difflib.unified_diff(old, new, f"original/{rel}", f"fixed/{rel}")),
                            set(secret_lines))
        if size + len(text) > MAX_DIFF_BYTES:
            chunks.append(f"\n... diff truncated; compare the two folders for the rest ({rel} onwards)\n")
            break
        size += len(text)
        chunks.append(text)
    return "".join(chunks)


def _counts(findings: list[Finding]) -> str:
    c = Counter(f.severity for f in findings)
    return ", ".join(f"{c[s]} {s.name.lower()}" for s in sorted(c, reverse=True)) or "none"


def _key_counts(findings: list[Finding]) -> Counter:
    return Counter((f.rule_id, f.path) for f in findings)


def run(path: str, *, min_severity: Severity = Severity.MEDIUM, ignore: frozenset = frozenset(),
        copy_to: str | None = None, assume_yes: bool = False, claude_bin: str | None = None,
        no_claude: bool = False, budget: float = 5.0, timeout_minutes: float = 30, run_tests: bool = False,
        out=print, confirm=None) -> int:
    src = Path(path).expanduser().resolve()
    if not src.exists():
        raise FixError(f"no such path: {path}")
    findings, scanned = engine.scan(str(src), ignore)
    candidates = [f for f in findings if f.severity >= min_severity]
    # Files left out of the copy can't be fixed there, and must not later look "resolved" just because they are gone.
    not_copied = [f for f in candidates if f.path != "." and is_left_out(f.path)]
    to_fix = [f for f in candidates if f not in not_copied]
    out(f"Scanned {scanned} files in {src}: {len(findings)} findings ({_counts(findings)}).")
    if not_copied:
        out(f"{len(not_copied)} finding(s) are in files that are never copied (.env files, Claude settings such as "
            ".mcp.json / CLAUDE.md). Fix those by hand and rotate any credentials in them.")
    if not to_fix:
        out(f"Nothing at or above {min_severity.name.lower()} severity to fix in the copyable files; no copy made.")
        return 0
    out(f"To fix (>= {min_severity.name.lower()}): {len(to_fix)} findings ({_counts(to_fix)}).")

    claude = None if no_claude else (claude_bin or shutil.which("claude"))
    dest = plan_destination(src, copy_to)
    if claude:
        out(f"\nClaude Code will read and edit files in a COPY at:\n  {dest}\n"
            "The contents of those files are sent to Anthropic as part of that session. Your original is not touched.\n"
            "Left out of the copy: .env files (real secrets), dependency folders, caches, .git, and build output "
            "(top-level build/, dist/, env/, target/, coverage/).")
        if not assume_yes:
            ask = confirm or (lambda msg: input(msg).strip().lower() in ("y", "yes") if sys.stdin.isatty() else None)
            answer = ask("Continue? [y/N] ")
            if answer is None:
                raise FixError("not running interactively; pass --yes to confirm")
            if not answer:
                out("Cancelled. Nothing was copied.")
                return 0

    nfiles = make_copy(src, dest)
    out(f"\nCopied {nfiles} files to {dest}")
    prompt = to_prompt(to_fix, scanned, ".", kind="files", rescan_note=True, run_tests=run_tests)
    prompt_file = dest.parent / f"{dest.name}.codecheck-prompt.md"
    prompt_file.write_text(prompt, encoding="utf-8")

    if not claude:
        out(f"\n{'Skipped running Claude (--no-claude).' if no_claude else 'The `claude` command was not found.'}"
            f"\nPrompt saved to {prompt_file}\nTo run the fixes yourself:\n  cd \"{dest}\" && claude\n"
            f"then paste the contents of that prompt file.")
        return 0

    out("\nClaude Code is working on the copy (this can take several minutes)...")
    status_note, ok = "", True
    try:
        r = subprocess.run(claude_command(claude, budget, run_tests), input=prompt, text=True, capture_output=True,
                           cwd=dest, timeout=timeout_minutes * 60)
        claude_text = (r.stdout or "").strip()
        if r.returncode != 0:
            ok = False
            status_note = f"Claude Code exited with status {r.returncode}: {(r.stderr or '').strip()[:500]}"
    except subprocess.TimeoutExpired:
        ok, claude_text = False, ""
        status_note = f"Claude Code did not finish within {timeout_minutes:g} minutes and was stopped."
    except OSError as e:
        ok, claude_text = False, ""
        status_note = f"Could not start Claude Code: {e}"

    # Compare like with like: a single-file target is scanned as a file, which skips project-level checks.
    after, _ = engine.scan(str(dest / src.name) if src.is_file() else str(dest), ignore)
    after_fix = [f for f in after if f.severity >= min_severity]
    changes = changed_files(src, dest)
    secret_lines = {(f.path, f.line) for f in findings if f.rule_id.startswith("SEC") or f.rule_id in engine.NO_SNIPPET}
    before_k, after_k = _key_counts(to_fix), _key_counts(after_fix)
    fixed = sum((before_k - after_k).values())
    new = sum((after_k - before_k).values())

    report = dest.parent / f"{dest.name}.codecheck-report.md"
    lines = [f"# codecheck fix report: {src.name}", "",
             f"- Original (untouched): `{src}`", f"- Fixed copy: `{dest}`",
             f"- Before (>= {min_severity.name.lower()}): {len(to_fix)} findings ({_counts(to_fix)})",
             f"- After: {len(after_fix)} findings ({_counts(after_fix)})",
             f"- Resolved: {fixed}; new findings introduced: {new}", f"- Files changed: {len(changes)}"]
    if not_copied:
        lines += ["", "## Not copied: fix these by hand",
                  "These findings are in files that are never copied or sent to Claude (`.env` files, `.mcp.json`, `CLAUDE.md`, "
                  "`.claude/`):"] + [
            f"- [{f.severity.name}] {f.title} ({f.rule_id}) in `{f.path}`" for f in not_copied]
    if status_note:
        lines += ["", f"**Warning:** {status_note}"]
    if after_fix:
        lines += ["", "## Still open"] + [
            f"- [{f.severity.name}] {f.title} ({f.rule_id}) in `{f.path}`" + (f":{f.line}" if f.line else "")
            for f in after_fix]
    lines += ["", "## Needs you: rotate credentials",
              "Any secret that appeared in these files must be revoked and replaced in the provider's dashboard; "
              "removing it from the code does not un-leak it."]
    lines += ["", "## Files changed"] + [f"- {s}: `{rel}`" for s, rel in changes]
    if claude_text:
        lines += ["", "## Claude's summary", "", claude_text]
    lines += ["", "## Diff", "", "```diff", unified_diff(src, dest, changes, secret_lines).rstrip(), "```"]
    report.write_text("\n".join(lines) + "\n", encoding="utf-8")

    out(f"\nBefore: {len(to_fix)} findings ({_counts(to_fix)})\nAfter:  {len(after_fix)} findings "
        f"({_counts(after_fix)})   resolved {fixed}, new {new}, files changed {len(changes)}")
    if status_note:
        out(f"Warning: {status_note}")
    out(f"\nFixed copy: {dest}\nReport + diff: {report}\nYour original was not modified. Review the diff, then copy "
        "over the changes you want. Rotate any credentials that were exposed.")
    return 0 if ok else 1
