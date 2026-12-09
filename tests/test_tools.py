import json
import unittest
from pathlib import Path
from unittest import mock

from codecheck import toolrun, tools
from codecheck.models import Finding, Severity
from codecheck.server import ApiError, Config, run_rescan, run_scan


def finding(rule, sev=Severity.HIGH, title="t"):
    return Finding(rule, sev, title, "m", "x.py", 1, "fix", "security")


class SuggestTests(unittest.TestCase):
    def test_secret_finding_suggests_trufflehog_for_files(self):
        ids = [t["id"] for t in tools.suggest([finding("SEC001", Severity.CRITICAL)], "files")]
        self.assertIn("trufflehog", ids)
        self.assertNotIn("nmap", ids)  # nmap only applies to websites

    def test_url_scan_always_suggests_network_checks(self):
        ids = [t["id"] for t in tools.suggest([], "url")]
        self.assertIn("nmap", ids)
        self.assertIn("nuclei", ids)

    def test_every_suggestion_links_to_its_source_list(self):
        for t in tools.suggest([finding("WWW001", title="debug page")], "url"):
            self.assertTrue(t["url"].startswith("https://"))
            self.assertIn("github.com/A-poc/", t["list_url"])

    def test_priority_buckets(self):
        self.assertEqual(tools.priority(finding("PY001", Severity.CRITICAL)), "must")
        self.assertEqual(tools.priority(finding("SEC003", Severity.MEDIUM)), "must")  # leaked secret is always must
        self.assertEqual(tools.priority(finding("PY002", Severity.MEDIUM)), "should")
        self.assertEqual(tools.priority(finding("PY003", Severity.INFO)), "consider")

    def test_only_allow_listed_tools_are_runnable(self):
        runnable = {k for k, v in tools.CATALOG.items() if v["runnable"]}
        self.assertEqual(runnable, set(toolrun.RUNNERS))
        for banned in ("hydra", "sqlmap", "msfvenom", "responder", "empire"):
            self.assertNotIn(banned, tools.CATALOG)


class ScanResponseTests(unittest.TestCase):
    def test_scan_returns_priority_triage_and_suggestions(self):
        r = run_scan(Config(), {"files": [{"path": "a.py", "content": "import os\nos.system(input())\n"}]})
        self.assertTrue(all("priority" in f for f in r["findings"]))
        self.assertEqual(sum(r["triage"].values()), len(r["findings"]))
        self.assertIsInstance(r["suggested_tools"], list)


class RescanTests(unittest.TestCase):
    def test_requires_authorization(self):
        with self.assertRaises(ApiError) as cm:
            run_rescan(Config(), {"tools": ["nmap"], "url": "https://example.com"})
        self.assertEqual(cm.exception.status, 400)

    def test_rejects_bad_tool_lists(self):
        for bad in (None, [], "nmap", [1], ["a"] * 7):
            with self.assertRaises(ApiError):
                run_rescan(Config(), {"tools": bad, "authorized": True})

    def test_unknown_tool_is_not_run(self):
        r = run_rescan(Config(), {"tools": ["hydra"], "url": "https://example.com", "authorized": True})
        self.assertFalse(r["results"][0]["ran"])

    def test_missing_binary_is_reported_not_raised(self):
        with mock.patch("codecheck.toolrun.shutil.which", return_value=None):
            r = run_rescan(Config(), {"tools": ["nmap"], "url": "https://example.com", "authorized": True})
        self.assertFalse(r["results"][0]["ran"])
        self.assertIn("not installed", r["results"][0]["reason"])

    def test_private_target_is_blocked_before_running(self):
        with mock.patch("codecheck.toolrun.shutil.which", return_value="/usr/bin/nmap"), \
                mock.patch("codecheck.toolrun._run") as run:
            r = run_rescan(Config(), {"tools": ["nmap"], "url": "http://127.0.0.1", "authorized": True})
        run.assert_not_called()
        self.assertFalse(r["results"][0]["ran"])

    def test_bad_host_names_are_rejected(self):
        for bad in ("exa mple.com; rm -rf /", "-oN/tmp/x", "a" * 300 + ".com"):
            with self.assertRaises(toolrun.ToolError):
                toolrun._host_from(bad)

    def test_nmap_output_flags_risky_ports(self):
        out = "PORT     STATE SERVICE VERSION\n22/tcp   open  ssh     OpenSSH 9\n6379/tcp open  redis   Redis 7\n"
        found = toolrun._parse_nmap(out, "host")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "HIGH")
        self.assertIn("6379", found[0]["title"])

    def test_nmap_runs_against_validated_ip_with_list_args(self):
        with mock.patch("codecheck.toolrun.shutil.which", return_value="/usr/bin/nmap"), \
                mock.patch("codecheck.toolrun._resolve", return_value=(["93.184.216.34"], False)), \
                mock.patch("codecheck.toolrun._run", return_value="") as run:
            r = run_rescan(Config(), {"tools": ["nmap"], "url": "https://example.com", "authorized": True})
        argv = run.call_args[0][0]
        self.assertEqual(argv[0], "nmap")
        self.assertEqual(argv[-1], "93.184.216.34")
        self.assertTrue(r["results"][0]["ran"])

    def _run_with(self, tool, output, files=None, report=None):
        files = files or [{"path": "app.py", "content": "x = 1\n"}]
        def fake_run(argv, **_):
            if report is not None:  # gitleaks writes its report to a file
                Path(argv[argv.index("--report-path") + 1]).write_text(report)
            return output
        with mock.patch("codecheck.toolrun.shutil.which", return_value="/usr/bin/x"), \
                mock.patch("codecheck.toolrun._run", side_effect=fake_run):
            return run_rescan(Config(), {"tools": [tool], "files": files, "authorized": True})["results"][0]

    def test_semgrep_results_are_parsed_with_relative_paths(self):
        out = json.dumps({"results": [{"check_id": "python.lang.x.subprocess-shell-true", "path": "/tmp/zz/app.py",
                                       "start": {"line": 6}, "extra": {"severity": "ERROR", "message": "shell=True"}}],
                          "errors": []})
        r = self._run_with("semgrep", out)
        self.assertTrue(r["ran"])
        self.assertEqual((r["findings"][0]["severity"], r["findings"][0]["line"]), ("HIGH", 6))
        self.assertEqual(r["findings"][0]["path"], "app.py")

    def test_bandit_results_are_parsed(self):
        out = json.dumps({"results": [{"filename": "/tmp/zz/app.py", "line_number": 7, "issue_severity": "MEDIUM",
                                       "issue_text": "md5 is weak", "test_id": "B324", "test_name": "hashlib"}]})
        r = self._run_with("bandit", out)
        self.assertEqual(r["findings"][0]["severity"], "MEDIUM")
        self.assertIn("B324", r["findings"][0]["title"])

    def test_gitleaks_findings_never_contain_the_secret(self):
        report = json.dumps([{"RuleID": "github-pat", "Description": "GitHub token", "File": "/tmp/zz/cfg.env",
                              "StartLine": 1, "Secret": "ghp_REALVALUE", "Match": "TOKEN=ghp_REALVALUE"}])
        r = self._run_with("gitleaks", "", files=[{"path": "cfg.env", "content": "x"}], report=report)
        self.assertEqual(len(r["findings"]), 1)
        self.assertNotIn("REALVALUE", json.dumps(r))

    def test_unreadable_tool_output_is_reported_not_raised(self):
        r = self._run_with("semgrep", "Traceback: boom")
        self.assertFalse(r["ran"])
        self.assertIn("readable", r["reason"])

    def test_new_tools_are_suggested_for_file_scans(self):
        got = {t["id"] for t in tools.suggest([Finding("PY001", Severity.HIGH, "t", "m", "a.py", 1)], "files")}
        self.assertTrue({"semgrep", "gitleaks", "bandit"} <= got)


if __name__ == "__main__":
    unittest.main()
