import argparse
import sys
from pathlib import Path

from . import __version__
from .engine import scan
from .models import Severity
from .report import to_json, to_prompt, to_text


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="codecheck",
        description="Security and best-practice scanner for Python, JS/TS/HTML and project config, "
                    "tuned for the mistakes common in AI-generated code.")
    ap.add_argument("path", nargs="?", default=".", help="file or directory to scan (default: .)")
    ap.add_argument("--format", choices=["text", "json", "prompt"], default="text",
                    help="prompt = a Markdown brief you can paste into a Claude Code session to fix the findings")
    ap.add_argument("--fail-on", default="high", metavar="LEVEL",
                    help="exit 1 if any finding is at or above LEVEL: info|low|medium|high|critical|none "
                         "(default: high)")
    ap.add_argument("--min-severity", default="info", metavar="LEVEL", help="hide findings below LEVEL")
    ap.add_argument("--ignore", default="", metavar="IDS", help="comma-separated rule IDs to skip, e.g. PY009,WEB018")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--explain", action="store_true",
                    help="show step-by-step fixes with copy-paste code examples for each finding")
    ap.add_argument("--save-brief", nargs="?", const="codecheck-fix-brief.md", metavar="FILE",
                    help="also write a self-contained Markdown fix brief (default: ./codecheck-fix-brief.md) that anyone "
                         "can paste into their own Claude Code session")
    fix = ap.add_argument_group("fix on a copy (uses your Claude Code)")
    fix.add_argument("--fix-copy", action="store_true",
                     help="copy the project, have Claude Code fix the COPY, re-scan and write a before/after report. "
                          "The original is never modified")
    fix.add_argument("--fix-min-severity", default="medium", metavar="LEVEL",
                     help="only fix findings at or above LEVEL (default: medium)")
    fix.add_argument("--copy-to", metavar="DIR", help="where to put the copy (default: <project>-codecheck-fixed)")
    fix.add_argument("--yes", action="store_true", help="skip the confirmation prompt")
    fix.add_argument("--no-claude", action="store_true",
                     help="only make the copy and save the prompt; don't run Claude Code")
    fix.add_argument("--claude-bin", metavar="PATH", help="path to the claude command (default: found on PATH)")
    fix.add_argument("--fix-run-tests", action="store_true",
                     help="let Claude run the project's own tests (pytest, npm test...); they execute the project's code")
    fix.add_argument("--fix-budget", type=float, default=5.0, metavar="USD", help="spend cap for the Claude run (default: 5)")
    fix.add_argument("--fix-timeout", type=float, default=30, metavar="MIN", help="minutes before the run is stopped (default: 30)")
    site = ap.add_argument_group("website scan")
    site.add_argument("--url", metavar="URL", help="scan a live website instead of files (passive checks)")
    site.add_argument("--probe", action="store_true",
                      help="also request well-known sensitive paths (/.env, /.git/HEAD, ...); needs --authorized")
    site.add_argument("--authorized", action="store_true",
                      help="confirm you own the site or have permission to test it (required for --probe)")
    web = ap.add_argument_group("web UI / API (use with --serve)")
    web.add_argument("--serve", action="store_true", help="start the local web UI and JSON API instead of scanning")
    web.add_argument("--host", default="127.0.0.1", help="address to bind (default: 127.0.0.1; non-loopback needs --token)")
    web.add_argument("--port", type=int, default=8765)
    web.add_argument("--token", default="", help="require this bearer token on /api/scan (or set CODECHECK_TOKEN)")
    web.add_argument("--allow-path", action="store_true",
                     help="let API callers scan server-side directories (default: only uploaded file contents)")
    web.add_argument("--allow-host", action="append", metavar="NAME",
                     help="extra Host header to accept, e.g. host.docker.internal (repeatable)")
    web.add_argument("--autofill-token", action="store_true",
                     help="let the web page fetch the API token automatically (only when reached as localhost). Only for "
                          "a server that is published on loopback, e.g. the Docker setup (or CODECHECK_AUTOFILL_TOKEN=1)")
    web.add_argument("--allow-private", action=argparse.BooleanOptionalAction, default=True,
                     help="let the web UI/API scan private/local addresses such as localhost (default: on; "
                          "use --no-allow-private to block them, e.g. if the server is reachable by others)")
    web.add_argument("--no-browser", action="store_true", help="don't open a browser tab")
    ap.add_argument("--version", action="version", version=f"codecheck {__version__}")
    args = ap.parse_args(argv)

    if args.serve:
        from .server import config_from_args, serve
        return serve(config_from_args(args), open_browser=not args.no_browser)

    try:
        min_sev = Severity.parse(args.min_severity)
        fail_on = None if args.fail_on.lower() == "none" else Severity.parse(args.fail_on)
    except ValueError as e:
        print(f"codecheck: {e}", file=sys.stderr)
        return 2
    if args.fix_copy:
        from .fixrun import FixError, run as fix_run
        if args.url:
            print("codecheck: --fix-copy works on a local folder, not --url", file=sys.stderr)
            return 2
        try:
            return fix_run(args.path, min_severity=Severity.parse(args.fix_min_severity),
                           ignore=frozenset(i.strip().upper() for i in args.ignore.split(",") if i.strip()),
                           copy_to=args.copy_to, assume_yes=args.yes, claude_bin=args.claude_bin,
                           no_claude=args.no_claude, budget=args.fix_budget, timeout_minutes=args.fix_timeout,
                           run_tests=args.fix_run_tests)
        except (FixError, ValueError) as e:
            print(f"codecheck: {e}", file=sys.stderr)
            return 2
    if args.url:
        from .webscan import FetchError, scan_url
        if args.probe and not args.authorized:
            print("codecheck: --probe requests sensitive paths on the target; add --authorized to confirm you "
                  "own the site or have permission to test it", file=sys.stderr)
            return 2
        label = args.url
    else:
        target = Path(args.path)
        if not target.exists():
            print(f"codecheck: no such path: {args.path}", file=sys.stderr)
            return 2
        label = args.path

    ignore = frozenset(i.strip().upper() for i in args.ignore.split(",") if i.strip())
    if args.url:
        try:
            # The user typed this target on their own machine, so local/private addresses are allowed here.
            findings, scanned = scan_url(args.url, allow_private=True, probe=args.probe)
        except FetchError as e:
            print(f"codecheck: {e}", file=sys.stderr)
            return 2
        findings = [f for f in findings if f.rule_id not in ignore]
    else:
        findings, scanned = scan(args.path, ignore)
    shown = [f for f in findings if f.severity >= min_sev]

    if args.save_brief:
        if not shown:
            print("codecheck: no findings, so no fix brief was written", file=sys.stderr)
        else:
            name = args.url if args.url else Path(args.path).resolve().name  # no paths from this machine in a shared file
            brief = Path(args.save_brief)
            brief.write_text(to_prompt(shown, scanned, name, kind="url" if args.url else "files", portable=True),
                             encoding="utf-8")
            print(f"codecheck: fix brief saved to {brief}. Paste it into any Claude Code session opened in the project "
                  f"folder. It contains code snippets (never secret values), so share it like you would the code.",
                  file=sys.stderr)

    if args.format == "prompt":
        label_for_prompt = args.url if args.url else str(Path(args.path).resolve())
        print(to_prompt(shown, scanned, label_for_prompt, kind="url" if args.url else "files"))
    elif args.format == "json":
        print(to_json(shown, scanned, label))
    else:
        print(to_text(shown, scanned, label, color=sys.stdout.isatty() and not args.no_color, explain=args.explain))

    return 1 if fail_on is not None and any(f.severity >= fail_on for f in shown) else 0


if __name__ == "__main__":
    sys.exit(main())
