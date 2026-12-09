import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from codecheck.cli import main
from codecheck.engine import scan


def run(files: dict[str, str]) -> list:
    with tempfile.TemporaryDirectory() as d:
        for name, content in files.items():
            p = Path(d) / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content)
        findings, _ = scan(d)
        return findings


def ids(files) -> set[str]:
    return {f.rule_id for f in run(files)}


# Fake credentials are assembled at runtime so this file doesn't trip secret scanners itself.
FAKE_AWS = "AKIA" + "ABCDEFGHIJKLMNOP"
FAKE_ANTHROPIC = "sk-ant-" + "a1B2c3D4e5F6g7H8i9J0k1L2"
FAKE_OPENAI = "sk-" + "a1B2c3D4" * 5
FAKE_GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"


class PythonRules(unittest.TestCase):
    def test_injection_family(self):
        got = ids({"a.py": (
            "import os, subprocess, pickle\n"
            "def f(x, conn):\n"
            "    eval(x)\n"
            "    os.system('ls ' + x)\n"
            "    subprocess.run(x, shell=True)\n"
            "    pickle.loads(x)\n"
            "    conn.execute(f'SELECT * FROM t WHERE a={x}')\n")})
        self.assertTrue({"PY001", "PY002", "PY003", "PY006"} <= got)

    def test_sql_tracked_through_variable(self):
        got = ids({"a.py": "def f(c, n):\n    q = 'SELECT * FROM t WHERE n=' + n\n    c.execute(q)\n"})
        self.assertIn("PY006", got)

    def test_import_alias_resolution(self):
        got = ids({"a.py": "from subprocess import run as r\nr('x', shell=True)\n"})
        self.assertIn("PY002", got)

    def test_credentials_and_placeholders(self):
        fs = run({"a.py": "API_KEY = 'your-api-key-here'\nDB_PASSWORD = 'hunter2hunter2'\n"
                          "MAX_TOKENS = 'abcdefghijk'\ntoken_url = 'https://x.example/oauth'\n"})
        by_line = {f.line: f for f in fs if f.rule_id == "PY012"}
        self.assertEqual(by_line[1].severity.name, "INFO")
        self.assertEqual(by_line[2].severity.name, "HIGH")
        self.assertNotIn(3, by_line)
        self.assertNotIn(4, by_line)

    def test_label_dicts_and_paths_not_credentials(self):
        fs = run({"a.py": 'DOCS = {"pwd": "library/pwd.html", "secrets": "secrets", "token": "tokenize"}\n'
                          'LOGIN_URL = "https://example.com/login"\n'
                          'token_file = "tokens.json"\n'})
        self.assertNotIn("PY012", {f.rule_id for f in fs})

    def test_real_credentials_in_dict_and_kwargs(self):
        fs = run({"a.py": 'cfg = {"password": "hunter2hunter2"}\nconnect(api_key="Ab3dEf6hIjK9")\n'})
        self.assertEqual(sorted(f.line for f in fs if f.rule_id == "PY012"), [1, 2])

    def test_insecure_random_for_token(self):
        self.assertIn("PY005", ids({"a.py": "import random\ndef make_token():\n    return random.randint(0, 99999)\n"}))

    def test_tls_jwt_cors_debug(self):
        got = ids({"a.py": (
            "import jwt, requests\nfrom flask import Flask\nfrom flask_cors import CORS\napp = Flask(__name__)\n"
            "CORS(app)\n"
            "requests.get('https://x.example', verify=False, timeout=3)\n"
            "jwt.decode(t, options={'verify_signature': False})\n"
            "app.run(debug=True)\n")})
        self.assertTrue({"PY007", "PY008", "PY014", "PY015"} <= got)

    def test_best_practice(self):
        got = ids({"a.py": (
            "import requests\n"
            "def f(a=[]):\n    try:\n        requests.get('https://x.example')\n    except Exception:\n        pass\n"
            "def stub():\n    raise NotImplementedError\n")})
        self.assertTrue({"PY009", "PY010", "PY011", "PY018"} <= got)

    def test_syntax_error_reported_not_crashed(self):
        self.assertIn("PY020", ids({"a.py": "def broken(:\n"}))

    def test_safe_code_is_clean(self):
        got = ids({"app.py": (
            "import os, secrets, subprocess, sqlite3, hashlib, requests, yaml\n"
            "KEY = os.environ['API_KEY']\n"
            "def tok():\n    return secrets.token_urlsafe(32)\n"
            "def get(conn, uid):\n    return conn.execute('SELECT * FROM u WHERE id = ?', (uid,)).fetchone()\n"
            "def ls(path):\n    return subprocess.run(['ls', path], check=True, capture_output=True)\n"
            "def fetch():\n    return requests.get('https://x.example', timeout=5)\n"
            "def cfg(f):\n    return yaml.safe_load(f)\n"
            "def etag(b):\n    return hashlib.sha256(b).hexdigest()\n"),
            "requirements.txt": "requests==2.32.0\npyyaml==6.0\n",
            "tests/test_app.py": "def test_x():\n    assert True\n",
            "README.md": "hi\n", ".gitignore": ".env\n"})
        self.assertEqual(got, set())

    def test_test_files_skip_noise(self):
        got = ids({"tests/test_a.py": "PASSWORD = 'hunter2hunter2'\ndef test_x():\n    pass\n"})
        self.assertNotIn("PY012", got)
        self.assertNotIn("PY018", got)

    def test_suppression_comments(self):
        self.assertNotIn("PY001", ids({"a.py": "eval(x)  # codecheck: ignore\n"}))
        self.assertNotIn("PY001", ids({"a.py": "eval(x)  # codecheck: ignore[PY001]\n"}))
        self.assertIn("PY001", ids({"a.py": "eval(x)  # codecheck: ignore[PY002]\n"}))


class SecretRules(unittest.TestCase):
    def test_known_key_formats(self):
        for key, rid in [(FAKE_AWS, "SEC001"), (FAKE_ANTHROPIC, "SEC003"), (FAKE_OPENAI, "SEC004"),
                         (FAKE_GH, "SEC005")]:
            with self.subTest(rid=rid):
                self.assertIn(rid, ids({"config.txt": f"key = {key}\n"}))

    def test_anthropic_key_not_double_reported_as_openai(self):
        self.assertNotIn("SEC004", ids({"c.txt": FAKE_ANTHROPIC}))

    def test_secret_value_is_redacted_in_output(self):
        fs = run({"c.txt": FAKE_ANTHROPIC})
        self.assertTrue(all(FAKE_ANTHROPIC not in f.message for f in fs))

    def test_public_env_prefix(self):
        fs = run({"x.js": "const k = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;\n"})  # codecheck: ignore[SEC010]
        self.assertIn("SEC010", {f.rule_id for f in fs})

    def test_placeholder_not_flagged(self):
        got = ids({"c.txt": "key = sk-your-api-key-here-xxxxxxxxxxxxxxxxxxxx\n"})
        self.assertFalse({g for g in got if g.startswith("SEC")})


class WebRules(unittest.TestCase):
    def test_js_sinks(self):
        got = ids({"a.js": (
            "eval(code);\nel.innerHTML = html;\nlocalStorage.setItem('jwtToken', t);\n"
            "db.query(`SELECT * FROM t WHERE id=${id}`);\napp.use(cors());\n"
            "const agent = { rejectUnauthorized: false };\n")})
        self.assertTrue({"WEB001", "WEB002", "WEB005", "WEB006", "WEB007", "WEB009"} <= got)

    def test_comments_ignored(self):
        self.assertEqual(ids({"a.js": "// eval(code)\n/* el.innerHTML = x */\n"}) & {"WEB001", "WEB002"}, set())

    def test_minified_lines_ignored(self):
        self.assertNotIn("WEB001", ids({"a.js": "eval(x);" + "a" * 3000 + "\n"}))

    def test_html_rules(self):
        self.assertIn("WEB010", ids({"i.html": '<a href="https://x.example" target="_blank">x</a>\n'}))
        self.assertNotIn("WEB010", ids({"i.html": '<a href="/x" target="_blank" rel="noopener">x</a>\n'}))


class ProjectRules(unittest.TestCase):
    def test_env_not_ignored(self):
        self.assertIn("PRJ002", ids({".env": "A=1\n", "main.py": "x = 1\n"}))
        self.assertNotIn("PRJ002", ids({".env": "A=1\n", ".gitignore": ".env\n", "main.py": "x = 1\n"}))

    def test_hallucinated_import_flagged_aliases_not(self):
        fs = run({"m.py": "import yaml\nimport PIL\nimport totally_made_up_pkg\nimport json\nimport helper\n",
                  "helper.py": "x = 1\n", "requirements.txt": "pyyaml==6.0\npillow==10.0\n"})
        flagged = [f for f in fs if f.rule_id == "PRJ006"]
        self.assertEqual(len(flagged), 1)
        self.assertIn("totally_made_up_pkg", flagged[0].message)

    def test_similar_prefix_is_still_flagged(self):
        fs = run({"m.py": "import flask_magic_utils\n", "requirements.txt": "flask==3.0.0\n"})
        self.assertIn("PRJ006", {f.rule_id for f in fs})

    def test_optional_import_not_flagged(self):
        got = ids({"m.py": "try:\n    import ujson\nexcept ImportError:\n    ujson = None\n",
                   "requirements.txt": "requests==2.0\n"})
        self.assertNotIn("PRJ006", got)

    def test_no_manifest(self):
        self.assertIn("PRJ005", ids({"m.py": "import requests\n"}))

    def test_dockerfile(self):
        got = ids({"Dockerfile": "FROM python\nCOPY .env /app\nRUN curl https://x.sh | sh\n"})
        self.assertTrue({"DKR001", "DKR002", "DKR003", "DKR005"} <= got)
        self.assertNotIn("DKR005", ids({"Dockerfile": "FROM python:3.12\nUSER app\n"}))

    def test_package_json(self):
        got = ids({"package.json": json.dumps({"dependencies": {"express": "*"}})})
        self.assertTrue({"PRJ008", "PRJ009", "PRJ010"} <= got)

    def test_skips_node_modules_and_venv(self):
        self.assertEqual(ids({"node_modules/x/a.js": "eval(x)\n", ".venv/lib/a.py": "eval(x)\n"}) & {"WEB001", "PY001"},
                         set())


class CLI(unittest.TestCase):
    def _run(self, args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(args)
        return code, out.getvalue()

    def test_exit_codes_and_json(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "a.py").write_text("eval(x)\n")
            code, out = self._run([d, "--format", "json"])
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(out)["summary"]["HIGH"], 1)
            self.assertEqual(self._run([d, "--fail-on", "critical"])[0], 0)
            self.assertEqual(self._run([d, "--fail-on", "none"])[0], 0)
            self.assertEqual(self._run([d, "--ignore", "PY001"])[0], 0)

    def test_missing_path(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["/nonexistent/path/xyz"]), 2)

    def test_single_file_scan(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.py"
            p.write_text("import os\nos.system(input())\n")
            findings, n = scan(str(p))
            self.assertEqual(n, 1)
            self.assertIn("PY002", {f.rule_id for f in findings})


if __name__ == "__main__":
    unittest.main()
