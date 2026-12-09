import ast
import contextlib
import io
import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from codecheck import fixes
from codecheck.cli import main
from tests.test_codecheck import run

PKG = Path(__file__).resolve().parent.parent / "codecheck"
RULE_ID = re.compile(r'"((?:PY|WEB|SEC|SH|PRJ|DKR|WWW|YML)\d{3})"')


def emitted_rule_ids() -> set[str]:
    ids = set()
    for p in PKG.glob("*.py"):
        if p.name != "fixes.py":
            ids |= set(RULE_ID.findall(p.read_text()))
    return ids


def all_examples():
    for rid, g in fixes.GUIDES.items():
        for e in g["examples"]:
            yield rid, e


class Coverage(unittest.TestCase):
    def test_every_rule_has_a_guide(self):
        missing = sorted(emitted_rule_ids() - set(fixes.GUIDES))
        self.assertEqual(missing, [], f"rules without fix guidance: {missing}")

    def test_no_guides_for_unknown_rules(self):
        self.assertEqual(sorted(set(fixes.GUIDES) - emitted_rule_ids()), [])

    def test_guide_shape(self):
        for rid, g in fixes.GUIDES.items():
            with self.subTest(rule=rid):
                self.assertTrue(g["steps"], "needs at least one step")
                self.assertTrue(all(isinstance(s, str) and s.strip() for s in g["steps"]))
                if g["learn_more"]:
                    self.assertTrue(g["learn_more"].startswith("https://"))
                for e in g["examples"]:
                    self.assertTrue(e["title"].strip() and e["code"].strip() and e["lang"])

    def test_header_guides_cover_common_stacks(self):
        for rid in ("WWW006", "WWW007", "WWW009", "WWW010", "WWW011"):
            titles = {e["title"] for e in fixes.GUIDES[rid]["examples"]}
            for stack in ("nginx", "Apache", "Express (Node)", "Flask", "Netlify (_headers file)"):
                self.assertIn(stack, titles, rid)


class ExampleSyntax(unittest.TestCase):
    """Fix advice that doesn't even parse is worse than none."""

    def test_python_examples_parse(self):
        for rid, e in all_examples():
            if e["lang"] == "python":
                with self.subTest(rule=rid, title=e["title"]):
                    ast.parse(e["code"])

    def test_json_examples_parse(self):
        for rid, e in all_examples():
            if e["lang"] == "json":
                with self.subTest(rule=rid, title=e["title"]):
                    json.loads(e["code"])

    @unittest.skipUnless(shutil.which("bash"), "bash not available")
    def test_bash_examples_parse(self):
        for rid, e in all_examples():
            if e["lang"] == "bash":
                with self.subTest(rule=rid, title=e["title"]):
                    r = subprocess.run(["bash", "-n"], input=e["code"], text=True, capture_output=True)
                    self.assertEqual(r.returncode, 0, r.stderr)

    @unittest.skipUnless(shutil.which("node"), "node not available")
    def test_javascript_examples_parse(self):
        with tempfile.TemporaryDirectory() as d:
            for i, (rid, e) in enumerate(x for x in all_examples() if x[1]["lang"] == "javascript"):
                with self.subTest(rule=rid, title=e["title"]):
                    f = Path(d) / f"ex{i}.mjs"  # .mjs: ES modules, top-level await allowed
                    f.write_text(e["code"])
                    r = subprocess.run(["node", "--check", str(f)], capture_output=True, text=True)
                    self.assertEqual(r.returncode, 0, r.stderr)


class Surfaces(unittest.TestCase):
    def test_json_findings_include_how_to_fix(self):
        f = [x for x in run({"a.py": "import os\nos.system(input())\n"}) if x.rule_id == "PY002"][0]
        d = f.to_dict()
        self.assertTrue(d["how_to_fix"]["steps"])
        self.assertTrue(any("subprocess.run" in e["code"] for e in d["how_to_fix"]["examples"]))
        json.dumps(d)  # serializable

    def test_cli_explain(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "a.py").write_text("import os\nos.system(input())\nos.system(input())\n")

            def go(*args):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    main([d, "--no-color", "--fail-on", "none", *args])
                return out.getvalue()

            plain, explained = go(), go("--explain")
        self.assertIn("Tip: add --explain", plain)
        self.assertNotIn("How to fix:", plain)
        self.assertIn("How to fix:", explained)
        self.assertIn("subprocess.run", explained)
        self.assertEqual(explained.count("How to fix: same as"), 1)  # second hit doesn't repeat the full guide

    def test_secret_guides_never_contain_real_looking_keys(self):
        for rid, g in fixes.GUIDES.items():
            blob = json.dumps(g)
            self.assertFalse(re.search(r"sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}", blob), rid)


if __name__ == "__main__":
    unittest.main()
