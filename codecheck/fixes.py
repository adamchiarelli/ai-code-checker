"""Step-by-step fix guidance for every rule.

Each guide is {"steps": [...], "examples": [{"title", "lang", "code"}], "learn_more": url | None}. Everything here is
static text bundled with the tool: nothing is sent anywhere. Python/JSON/bash examples are syntax-checked by the tests.
"""
import json

OWASP = "https://cheatsheetseries.owasp.org/cheatsheets/"
MDN = "https://developer.mozilla.org/en-US/docs/Web/"


def ex(title: str, lang: str, code: str) -> dict:
    return {"title": title, "lang": lang, "code": code.strip("\n")}


def G(steps, examples=None, learn=None) -> dict:
    return {"steps": list(steps), "examples": list(examples or []), "learn_more": learn}


def header_examples(name: str, value: str, express: str | None = None, django: str | None = None) -> list[dict]:
    """The same response header, expressed for the stacks people actually deploy on."""
    vercel = json.dumps({"headers": [{"source": "/(.*)", "headers": [{"key": name, "value": value}]}]}, indent=2)
    return [
        ex("nginx", "nginx", f'add_header {name} "{value}" always;'),
        ex("Apache", "apache", f'Header always set {name} "{value}"'),
        ex("Express (Node)", "javascript", express or (
            f'app.use((req, res, next) => {{\n  res.setHeader("{name}", "{value}");\n  next();\n}});')),
        ex("Flask", "python", f'@app.after_request\ndef set_security_headers(resp):\n'
                              f'    resp.headers["{name}"] = "{value}"\n    return resp'),
        *([ex("Django", "python", django)] if django else []),
        ex("Netlify (_headers file)", "text", f"/*\n  {name}: {value}"),
        ex("Vercel (vercel.json)", "json", vercel),
        ex("Next.js (next.config.js)", "javascript",
           f'module.exports = {{\n  async headers() {{\n    return [{{\n      source: "/(.*)",\n'
           f'      headers: [{{ key: "{name}", value: "{value}" }}],\n    }}];\n  }},\n}};'),
    ]


ROTATE = ("Treat the secret as compromised: revoke or rotate it in the provider's dashboard first, before cleaning "
          "up the code.")
HISTORY = ("If it was ever committed, rotating is what protects you; deleting it from git history (git filter-repo) "
           "only reduces further spread.")
HISTORY_URL = ("https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/"
               "removing-sensitive-data-from-a-repository")
ENV_LOAD = ex("Load it from the environment", "python",
              'import os\n\nAPI_KEY = os.environ["API_KEY"]  # raises KeyError at startup if it is not set')
CSP_STARTER = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
               "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")

GUIDES: dict[str, dict] = {}

# --------------------------------------------------------------------------- secrets
for _rid, _provider, _steps in [
    ("SEC001", "AWS access key", ["In the AWS console open IAM > Users > Security credentials, make the key "
                                  "Inactive, then create a new one.",
                                  "Check CloudTrail for activity you don't recognize while the key was exposed.",
                                  "Prefer IAM roles (no long-lived keys) for anything running on AWS."]),
    ("SEC003", "Anthropic API key", ["In the Anthropic Console delete this key and create a new one.",
                                     "Check usage/billing for calls you didn't make."]),
    ("SEC004", "OpenAI API key", ["In the OpenAI dashboard revoke this key and create a new one.",
                                  "Check usage/billing for calls you didn't make, and set a monthly spend limit."]),
    ("SEC005", "GitHub token", ["In GitHub: Settings > Developer settings > Personal access tokens, delete it.",
                                "Create a replacement with the minimum scopes (fine-grained token, one repo)."]),
    ("SEC006", "Slack token", ["In your Slack app settings revoke or regenerate the token.",
                               "Reinstall the app if needed so it gets a fresh token."]),
    ("SEC007", "Stripe live key", ["In the Stripe dashboard use Developers > API keys > Roll key.",
                                   "Review recent payments and webhooks for anything suspicious.",
                                   "Use restricted keys with only the permissions each service needs."]),
    ("SEC008", "Google API key", ["In Google Cloud Console > APIs & Services > Credentials, restrict the key by "
                                  "HTTP referrer (browser keys) or IP (server keys) and by API.",
                                  "If it is unrestricted and was exposed, create a new key and delete this one."]),
    ("SEC009", "database URL with a password", ["Change the database user's password now, then update the "
                                                "connection string where it is configured.",
                                                "Create a dedicated least-privilege database user for the app."]),
]:
    GUIDES[_rid] = G([ROTATE, *_steps, "Load the replacement from an environment variable or secret manager, never "
                      "from source code.", HISTORY],
                     [ENV_LOAD, ex("Keep it out of git", "text", ".env\n.env.*\n!.env.example")],
                     "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html")
GUIDES["SEC002"] = G([
    "Generate a new key pair; the old private key is compromised.",
    "Replace the public key everywhere it was trusted (authorized_keys, cloud consoles, certificates) and remove "
    "the old one.", "Store private keys outside the repo (ssh-agent, a secret manager) with 600 permissions.", HISTORY],
    [ex("Create a new key and lock it down", "bash",
        'ssh-keygen -t ed25519 -C "deploy@your-app" -f ~/.ssh/your-app\nchmod 600 ~/.ssh/your-app')],
    HISTORY_URL)
GUIDES["SEC010"] = G([
    "Anything with a public env prefix (NEXT_PUBLIC_, VITE_, REACT_APP_, ...) is copied into the browser bundle. "
    "Real secrets must not use these prefixes.",
    "Rename it without the prefix, read it only in server code, and call the third-party service from your own "
    "API route.", ROTATE],
    [ex("Next.js route handler that holds the key server-side", "javascript",
        '// app/api/chat/route.js (runs only on the server)\n'
        'export async function POST(request) {\n'
        '  const { prompt } = await request.json();\n'
        '  const res = await fetch("https://api.openai.com/v1/chat/completions", {\n'
        '    method: "POST",\n'
        '    headers: {\n'
        '      "Content-Type": "application/json",\n'
        '      Authorization: `Bearer ${process.env.OPENAI_API_KEY}`, // no public prefix\n'
        '    },\n'
        '    body: JSON.stringify({ model: "gpt-4o-mini", messages: [{ role: "user", content: prompt }] }),\n'
        '  });\n'
        '  return Response.json(await res.json());\n'
        '}')],
    "https://nextjs.org/docs/app/guides/environment-variables")
GUIDES["SEC011"] = G([
    "This key bypasses Row Level Security: anyone who can view the page can read and change every table. Treat the "
    "database as exposed and check for tampering.",
    "In the Supabase dashboard rotate the JWT secret / API keys, then redeploy with the new anon key in the "
    "browser.",
    "Keep the service_role key only in server-side code (edge functions, backend), never in a frontend bundle.",
    "Turn on RLS for every table and add policies, otherwise the anon key can read everything too."],
    [ex("Enable RLS and add a per-user policy", "sql",
        'alter table public.notes enable row level security;\n\n'
        'create policy "users read own notes" on public.notes\n'
        '  for select using (auth.uid() = user_id);\n\n'
        'create policy "users write own notes" on public.notes\n'
        '  for insert with check (auth.uid() = user_id);')],
    "https://supabase.com/docs/guides/database/postgres/row-level-security")

# --------------------------------------------------------------------------- python
GUIDES["PY001"] = G([
    "Never pass user-influenced text to eval/exec.",
    "For data, parse it: ast.literal_eval for Python literals, json.loads for JSON.",
    "For behaviour, map allowed names to functions instead of building code from strings."],
    [ex("Instead of eval(user_text)", "python",
        'import ast\n\nvalue = ast.literal_eval(user_text)  # only literals: numbers, strings, lists, dicts'),
     ex("Instead of exec(f\"{action}()\")", "python",
        'ACTIONS = {"start": start, "stop": stop}\n\nhandler = ACTIONS.get(action)\n'
        'if handler is None:\n    raise ValueError("unknown action")\nhandler()')],
    "https://docs.python.org/3/library/ast.html#ast.literal_eval")
GUIDES["PY002"] = G([
    "Pass the command as a list of arguments and leave shell=False (the default); the OS then never interprets "
    "special characters in your values.",
    "Validate values against an allow-list or strict pattern before using them (e.g. ipaddress for IPs).",
    "If you truly need a shell, quote every value with shlex.quote()."],
    [ex("Instead of os.system(\"ping \" + host)", "python",
        'import ipaddress\nimport subprocess\n\nipaddress.ip_address(host)  # raises ValueError for anything but an IP\n'
        'result = subprocess.run(\n    ["ping", "-c", "1", host],\n    check=True, capture_output=True, text=True, timeout=10,\n)')],
    OWASP + "OS_Command_Injection_Defense_Cheat_Sheet.html")
GUIDES["PY003"] = G([
    "pickle, marshal and yaml.load can run code embedded in the data, so never use them on anything from outside "
    "your control (uploads, requests, caches others can write to).",
    "Use JSON for data exchange and yaml.safe_load for YAML.",
    "If you must unpickle your own data, sign it (hmac) and verify the signature first."],
    [ex("YAML", "python", 'import yaml\n\nconfig = yaml.safe_load(text)'),
     ex("Data exchange", "python", 'import json\n\ndata = json.loads(payload)')],
    OWASP + "Deserialization_Cheat_Sheet.html")
GUIDES["PY004"] = G([
    "Passwords: use a slow, salted password hash (bcrypt, scrypt or argon2), never MD5/SHA-1/SHA-256 alone.",
    "Integrity or fingerprinting: use SHA-256 or better.",
    "Non-security uses (cache keys, ETags) are fine if you say so with usedforsecurity=False."],
    [ex("Passwords with bcrypt (pip install bcrypt)", "python",
        'import bcrypt\n\nhashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())\n'
        'ok = bcrypt.checkpw(candidate.encode(), hashed)'),
     ex("Fingerprint, not a password", "python",
        'import hashlib\n\ndigest = hashlib.sha256(data).hexdigest()\n'
        'cache_key = hashlib.md5(data, usedforsecurity=False).hexdigest()  # non-security use')],
    OWASP + "Password_Storage_Cheat_Sheet.html")
GUIDES["PY005"] = G([
    "The random module is predictable. For tokens, passwords, reset links and session IDs use the secrets module."],
    [ex("Tokens and codes", "python",
        'import secrets\n\ntoken = secrets.token_urlsafe(32)\n'
        'pin = "".join(secrets.choice("0123456789") for _ in range(6))')],
    "https://docs.python.org/3/library/secrets.html")
GUIDES["PY006"] = G([
    "Never build SQL with f-strings, %, + or .format(). Send the query and the values separately so the database "
    "treats values as data.",
    "Table and column names can't be parameters; check them against an allow-list instead.",
    "Or use your ORM's query API (SQLAlchemy, Django ORM), which parameterizes for you."],
    [ex("sqlite3", "python", 'row = conn.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchone()'),
     ex("psycopg / MySQL drivers", "python",
        'cur.execute("SELECT * FROM users WHERE name = %s AND active = %s", (name, True))'),
     ex("SQLAlchemy", "python",
        'from sqlalchemy import text\n\nrows = conn.execute(text("SELECT * FROM users WHERE name = :name"), {"name": name})'),
     ex("Dynamic column name (allow-list)", "python",
        'ALLOWED_SORT = {"name", "created_at"}\nif sort not in ALLOWED_SORT:\n    raise ValueError("bad sort column")\n'
        'rows = conn.execute(f"SELECT * FROM users ORDER BY {sort}").fetchall()  # safe: value is allow-listed')],
    OWASP + "SQL_Injection_Prevention_Cheat_Sheet.html")
GUIDES["PY007"] = G([
    "Debug mode shows an interactive console and stack traces to visitors. Turn it off outside your own machine.",
    "Drive it from an environment variable that defaults to off, and run a real server (gunicorn/uvicorn) in "
    "production instead of the dev server.",
    "Bind to 127.0.0.1 unless you deliberately want other machines to connect."],
    [ex("Flask", "python", 'import os\n\napp.run(debug=os.environ.get("FLASK_DEBUG") == "1")'),
     ex("Django settings", "python",
        'import os\n\nDEBUG = os.environ.get("DJANGO_DEBUG") == "1"\nALLOWED_HOSTS = ["example.com", "www.example.com"]'),
     ex("Production server", "bash", 'gunicorn --workers 4 --bind 127.0.0.1:8000 app:app')],
    "https://flask.palletsprojects.com/en/stable/deploying/")
GUIDES["PY008"] = G([
    "Don't turn off certificate checking: it removes the protection HTTPS gives you.",
    "If a server uses a private or self-signed CA, point verify at that CA bundle instead.",
    "Fix the real problem (expired, wrong-host or incomplete certificate chain) on the server."],
    [ex("Trust a private CA", "python", 'import requests\n\nresp = requests.get(url, verify="/etc/ssl/certs/my-company-ca.pem", timeout=10)'),
     ex("Standard TLS context", "python", 'import ssl\n\nctx = ssl.create_default_context()  # verifies certificates and host names')])
GUIDES["PY009"] = G([
    "Always set a timeout; requests waits forever by default, so one slow server can freeze your app.",
    "Use a (connect, read) tuple, and consider retries with backoff for flaky services."],
    [ex("Timeout", "python", 'resp = requests.get(url, timeout=(3.05, 10))  # 3s to connect, 10s to read')],
    "https://requests.readthedocs.io/en/latest/user/advanced/#timeouts")
GUIDES["PY010"] = G([
    "Catch the specific exceptions you expect and handle them meaningfully.",
    "At minimum log the error; if you can't recover, re-raise so the failure is visible.",
    "Avoid bare except: it also swallows Ctrl+C and sys.exit()."],
    [ex("Handle, log, re-raise", "python",
        'import logging\n\nlogger = logging.getLogger(__name__)\n\ntry:\n    value = int(raw)\n'
        'except (TypeError, ValueError) as exc:\n    logger.warning("invalid number %r: %s", raw, exc)\n    raise')])
GUIDES["PY011"] = G([
    "Default to None and create the list/dict inside the function; a mutable default is shared by every call."],
    [ex("Fix", "python", 'def add_item(item, items=None):\n    items = [] if items is None else items\n    items.append(item)\n    return items')])
GUIDES["PY012"] = G([
    "Remove the value from the code and read it from the environment (or a secret manager in production).",
    "Rotate the credential, because it is already in your files and probably in git history.",
    "For local development use a .env file that is git-ignored (python-dotenv), and commit a .env.example with "
    "empty values.", HISTORY],
    [ENV_LOAD,
     ex("Local development (pip install python-dotenv)", "python",
        'from dotenv import load_dotenv\nimport os\n\nload_dotenv()  # reads .env, which is git-ignored\nSECRET_KEY = os.environ["SECRET_KEY"]'),
     ex("Generate a strong secret", "bash", 'python3 -c "import secrets; print(secrets.token_urlsafe(48))"')],
    "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html")
GUIDES["PY013"] = G(["Use tempfile functions that create the file atomically with safe permissions."],
                    [ex("Fix", "python", 'import tempfile\n\nwith tempfile.NamedTemporaryFile("w", suffix=".txt") as f:\n    f.write(data)\n    f.flush()')],
                    "https://docs.python.org/3/library/tempfile.html")
GUIDES["PY014"] = G([
    "Always verify the signature and pin the algorithms you accept; never accept 'none'.",
    "Require an expiry claim and check audience/issuer where you can."],
    [ex("Verify properly (pip install pyjwt)", "python",
        'import jwt\n\nclaims = jwt.decode(\n    token, key=SECRET, algorithms=["HS256"],\n    options={"require": ["exp"]},\n)')],
    "https://pyjwt.readthedocs.io/en/stable/usage.html")
GUIDES["PY015"] = G([
    "List the exact origins that should be able to call your API instead of allowing everyone.",
    "Never combine 'allow all origins' with credentials."],
    [ex("Flask-CORS", "python", 'from flask_cors import CORS\n\nCORS(app, origins=["https://app.example.com"])'),
     ex("FastAPI", "python",
        'from fastapi.middleware.cors import CORSMiddleware\n\napp.add_middleware(\n    CORSMiddleware,\n'
        '    allow_origins=["https://app.example.com"],\n    allow_methods=["GET", "POST"],\n    allow_headers=["Authorization", "Content-Type"],\n)')],
    MDN + "HTTP/CORS")
GUIDES["PY016"] = G([
    "Archives can contain paths like ../../etc/cron.d/x. Validate every member's destination, or use the built-in "
    "extraction filter."],
    [ex("tarfile (Python 3.12+)", "python", 'import tarfile\n\nwith tarfile.open(path) as tar:\n    tar.extractall(dest, filter="data")'),
     ex("zipfile / older Python", "python",
        'import os\nimport zipfile\n\ndest = os.path.realpath(dest)\nwith zipfile.ZipFile(path) as zf:\n'
        '    for member in zf.namelist():\n        target = os.path.realpath(os.path.join(dest, member))\n'
        '        if not target.startswith(dest + os.sep):\n            raise ValueError(f"unsafe path in archive: {member}")\n'
        '    zf.extractall(dest)')],
    "https://docs.python.org/3/library/tarfile.html#extraction-filters")
GUIDES["PY017"] = G([
    "Keep templates as files and pass user data in as variables; never build template source from user input.",
    "Keep autoescaping on, and don't mark user data as safe (Markup, |safe)."],
    [ex("Flask", "python", 'from flask import render_template\n\nreturn render_template("hello.html", name=name)'),
     ex("Escape before marking safe", "python", 'from markupsafe import escape\n\nsafe_html = escape(user_text)'),
     ex("Jinja2 environment", "python", 'from jinja2 import Environment, select_autoescape\n\nenv = Environment(autoescape=select_autoescape())')],
    OWASP + "Cross_Site_Scripting_Prevention_Cheat_Sheet.html")
GUIDES["PY018"] = G([
    "Either implement the function now or delete it. Half-built functions that silently do nothing are how "
    "features appear to work but don't.",
    "If it is a placeholder for later, raise NotImplementedError so it fails loudly instead of passing silently."],
    [ex("Fail loudly", "python", 'def sync_users():\n    raise NotImplementedError("sync_users is not implemented yet")')])
GUIDES["PY019"] = G(["Give files the least permissive mode that works: owner-only for secrets, 0o755 for programs."],
                    [ex("Fix", "python", 'import os\n\nos.chmod(path, 0o600)  # owner read/write only')])
GUIDES["PY020"] = G([
    "Run `python3 -m py_compile yourfile.py` to see the exact error location.",
    "Check for text cut off at the end (common with copy-pasted AI output), mismatched brackets or indentation, or "
    "Python 2 syntax (print statements).",
    "Until it parses, security and style tools can't analyse the file."],
    [ex("Find the syntax error", "bash", 'python3 -m py_compile yourfile.py')])
GUIDES["PY021"] = G([
    "Never log passwords, tokens or keys. Log a user ID, or a masked value.",
    "Remove debugging prints before shipping."],
    [ex("Log an identifier instead", "python",
        'logger.info("login succeeded for user_id=%s", user.id)\n\n'
        'def mask(secret: str) -> str:\n    return secret[:4] + "..." if len(secret) > 8 else "***"')])

# --------------------------------------------------------------------------- web (javascript / html)
GUIDES["WEB001"] = G([
    "Don't evaluate strings as code. Parse data with JSON.parse; replace dynamic code with explicit functions or a "
    "lookup table."],
    [ex("Instead of eval(text)", "javascript", 'const data = JSON.parse(text);'),
     ex("Instead of eval(`${name}()`)", "javascript", 'const actions = { start, stop };\nactions[name]?.();')],
    OWASP + "Nodejs_Security_Cheat_Sheet.html")
GUIDES["WEB002"] = G([
    "Insert untrusted text with textContent (it is never parsed as HTML); frameworks like React/Vue/Svelte do this "
    "by default.",
    "If you must render HTML from users, sanitize it first with DOMPurify, and consider a CSP as a second layer."],
    [ex("Plain text", "javascript", 'el.textContent = userInput;'),
     ex("Untrusted HTML (npm i dompurify)", "javascript", 'import DOMPurify from "dompurify";\n\nel.innerHTML = DOMPurify.sanitize(userHtml);')],
    OWASP + "Cross_Site_Scripting_Prevention_Cheat_Sheet.html")
GUIDES["WEB003"] = G([
    "Use execFile/spawn with an argument array; no shell means no injection.",
    "Validate inputs against an allow-list."],
    [ex("Fix", "javascript",
        'import { execFile } from "node:child_process";\n\n'
        'execFile("ping", ["-c", "1", host], { timeout: 10_000 }, (err, stdout) => {\n  if (err) throw err;\n  console.log(stdout);\n});')],
    OWASP + "OS_Command_Injection_Defense_Cheat_Sheet.html")
GUIDES["WEB004"] = G(["Use the platform's cryptographic random source for tokens, IDs and secrets."],
                     [ex("Browser or Node 19+", "javascript",
                         'const id = crypto.randomUUID();\nconst bytes = crypto.getRandomValues(new Uint8Array(32));'),
                      ex("Node", "javascript", 'import { randomBytes } from "node:crypto";\n\nconst token = randomBytes(32).toString("hex");')])
GUIDES["WEB005"] = G([
    "Remove the override. Fix the actual certificate problem (expired, wrong host, missing intermediate).",
    "For a private CA, trust that CA explicitly instead of disabling checks."],
    [ex("Trust a private CA in Node", "bash", 'NODE_EXTRA_CA_CERTS=/etc/ssl/certs/my-company-ca.pem node app.js')])
GUIDES["WEB006"] = G([
    "Allow only the origins you control, and never combine a wildcard with credentials."],
    [ex("Express (npm i cors)", "javascript",
        'import cors from "cors";\n\napp.use(cors({ origin: ["https://app.example.com"], credentials: true }));')],
    MDN + "HTTP/CORS")
GUIDES["WEB007"] = G([
    "Scripts can read web storage, so a single XSS bug leaks every token in it.",
    "Have the server set the session in an httpOnly, Secure, SameSite cookie that JavaScript cannot read."],
    [ex("Express", "javascript",
        'res.cookie("session", token, {\n  httpOnly: true,\n  secure: true,\n  sameSite: "lax",\n  maxAge: 1000 * 60 * 60 * 8,\n});')],
    MDN + "HTTP/Headers/Set-Cookie")
GUIDES["WEB008"] = G(["Pin the algorithms you accept and use a real signing algorithm; never 'none'."],
                     [ex("jsonwebtoken", "javascript",
                         'import jwt from "jsonwebtoken";\n\nconst claims = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ["HS256"] });')])
GUIDES["WEB009"] = G([
    "Pass values as parameters, never inside the SQL string. Use placeholders ($1, ?) or your ORM."],
    [ex("node-postgres", "javascript", 'const { rows } = await pool.query("SELECT * FROM users WHERE id = $1", [id]);'),
     ex("mysql2", "javascript", 'const [rows] = await conn.execute("SELECT * FROM users WHERE id = ?", [id]);'),
     ex("Prisma", "javascript", 'const rows = await prisma.$queryRaw`SELECT * FROM "User" WHERE id = ${id}`; // tagged template is parameterized')],
    OWASP + "SQL_Injection_Prevention_Cheat_Sheet.html")
GUIDES["WEB010"] = G(["Add rel=\"noopener noreferrer\" to links that open a new tab."],
                     [ex("Fix", "html", '<a href="https://example.com" target="_blank" rel="noopener noreferrer">Example</a>')])
GUIDES["WEB011"] = G(["Use https:// for every external URL; plain HTTP can be read and altered in transit."],
                     [ex("Fix", "html", '<script src="https://cdn.example.com/lib.js"></script>')],
                     MDN + "Security/Mixed_content")
GUIDES["WEB013"] = G(["Mark session cookies httpOnly, secure and sameSite."],
                     [ex("Express", "javascript", 'res.cookie("session", token, { httpOnly: true, secure: true, sameSite: "lax" });')],
                     MDN + "HTTP/Headers/Set-Cookie")
GUIDES["WEB015"] = G(["Remove the log statement, or log a non-sensitive identifier or masked value instead."],
                     [ex("Fix", "javascript", 'console.log("login succeeded for user", user.id);')])
GUIDES["WEB017"] = G([
    "Never call an LLM provider directly from browser code: the key ships to every visitor and can be used (and "
    "billed) by anyone.",
    "Call your own server endpoint, which holds the key, checks who is asking, and applies rate limits.",
    "If a key was already in a browser bundle, rotate it."],
    [ex("Browser calls your endpoint", "javascript",
        'const res = await fetch("/api/chat", {\n  method: "POST",\n  headers: { "Content-Type": "application/json" },\n'
        '  body: JSON.stringify({ prompt }),\n});'),
     ex("Express endpoint that holds the key", "javascript",
        'app.post("/api/chat", requireLogin, rateLimit, async (req, res) => {\n'
        '  const r = await fetch("https://api.openai.com/v1/chat/completions", {\n'
        '    method: "POST",\n'
        '    headers: { "Content-Type": "application/json", Authorization: `Bearer ${process.env.OPENAI_API_KEY}` },\n'
        '    body: JSON.stringify({ model: "gpt-4o-mini", messages: [{ role: "user", content: String(req.body.prompt).slice(0, 4000) }] }),\n'
        '  });\n  res.json(await r.json());\n});')])
GUIDES["WEB018"] = G(["Use a logger with levels so debug output can be switched off in production.",
                      "Enforce it with an ESLint rule so it doesn't creep back."],
                     [ex("ESLint", "json", json.dumps({"rules": {"no-console": "warn"}}, indent=2))])

# --------------------------------------------------------------------------- shell
GUIDES["SH001"] = G([
    "Download the script to a file, verify a published checksum or signature, read it, and only then run it.",
    "Prefer your package manager (apt, brew, pip) where one exists."],
    [ex("Download, verify, inspect, run", "bash",
        'curl -fsSLo install.sh https://example.com/install.sh\n'
        'echo "<expected-sha256>  install.sh" | sha256sum -c -\nless install.sh\nbash install.sh')])
GUIDES["SH002"] = G([
    "Avoid eval. Use arrays for command building and case statements for choices."],
    [ex("Build commands with arrays", "bash", 'cmd=(rsync -a --delete "$src/" "$dest/")\n"${cmd[@]}"'),
     ex("Choose with case", "bash", 'case "$action" in\n  start) start_service ;;\n  stop)  stop_service ;;\n  *)     echo "unknown action" >&2; exit 2 ;;\nesac')],
    "https://mywiki.wooledge.org/BashFAQ/048")
GUIDES["SH003"] = G([
    "If the variable is empty or unset, rm -rf can delete the parent directory. Make the script abort in that case "
    "with ${VAR:?message}.",
    "Quote every expansion, and use -- so names starting with - aren't treated as options."],
    [ex("Safe delete", "bash", 'rm -rf -- "${BUILD_DIR:?BUILD_DIR must be set}"/*')],
    "https://www.shellcheck.net/wiki/SC2115")
GUIDES["SH004"] = G(["Use the least permissive mode that works: 750 or 640 for most files, 755 only for public programs."],
                    [ex("Fix", "bash", 'chmod 750 /srv/app/uploads\nchown appuser:appgroup /srv/app/uploads')])
GUIDES["SH005"] = G([
    "Remove -k/--insecure/--no-check-certificate. Fix the certificate instead.",
    "For a private CA, pass it explicitly."],
    [ex("Trust a specific CA", "bash", 'curl --cacert /etc/ssl/certs/my-company-ca.pem https://internal.example.com/data')])
GUIDES["SH006"] = G([
    "Take the secret from the environment (or a secret manager) and abort if it is missing.",
    "Rotate the value that was in the script. " + HISTORY],
    [ex("Require it from the environment", "bash", ': "${DB_PASSWORD:?set DB_PASSWORD in the environment}"')],
    "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html")
GUIDES["SH007"] = G([
    "Add strict mode near the top so the script stops at the first error instead of carrying on in a broken state.",
    "-e exits on errors, -u treats unset variables as errors, pipefail catches failures inside pipes."],
    [ex("Top of the script", "bash", '#!/usr/bin/env bash\nset -euo pipefail')],
    "https://mywiki.wooledge.org/BashFAQ/105")
GUIDES["SH008"] = G(["Check that cd succeeded before running anything that depends on the directory."],
                    [ex("Fix", "bash", 'cd /srv/app || exit 1')],
                    "https://www.shellcheck.net/wiki/SC2164")
GUIDES["SH009"] = G(["Pass values as positional arguments to the inner shell instead of interpolating them into the string."],
                    [ex("Fix", "bash", 'bash -c \'echo "$1"\' _ "$name"')])
GUIDES["SH010"] = G(["Use mktemp for unpredictable names, and clean up with a trap."],
                    [ex("Fix", "bash", 'tmp=$(mktemp)\ntrap \'rm -f "$tmp"\' EXIT\ncurl -fsS https://example.com/data -o "$tmp"')])
GUIDES["SH011"] = G([
    "Avoid setuid/setgid. Grant the specific privilege another way: a narrow sudoers rule, a capability, or a "
    "small root-owned service."],
    [ex("Narrow sudoers rule (edit with visudo)", "text", 'appuser ALL=(root) NOPASSWD: /usr/local/bin/restart-app')])
GUIDES["SH012"] = G([
    "Command-line arguments are visible to every user (ps) and are saved in shell history. Pass secrets through a "
    "protected file or stdin instead."],
    [ex("Docker login via stdin", "bash", 'printf %s "$REGISTRY_TOKEN" | docker login --username me --password-stdin registry.example.com'),
     ex("MySQL option file (chmod 600)", "bash", 'mysql --defaults-extra-file="$HOME/.my-app.cnf" -e "select 1"')])
GUIDES["SH013"] = G(["Don't disable the protection; open or allow only what you need."],
                    [ex("Allow one port instead of disabling the firewall", "bash", 'sudo ufw allow 443/tcp')])
GUIDES["SH014"] = G(["Record the server's real host key once, verified out-of-band, and let SSH check it."],
                    [ex("Fix", "bash", 'ssh-keyscan -H host.example.com >> ~/.ssh/known_hosts\nssh-keygen -lf ~/.ssh/known_hosts  # compare the fingerprint with the provider\'s')])
GUIDES["SH015"] = G(["Destructive disk commands should never take unchecked variable input.",
                     "Print the target and require explicit confirmation, and double-check the device."],
                    [ex("Confirm first", "bash", 'read -r -p "Erase ${DEVICE:?}? Type the device name to confirm: " answer\n[ "$answer" = "$DEVICE" ] || exit 1')])
GUIDES["SH016"] = G(["Quote \"$@\" so arguments with spaces stay intact."],
                    [ex("Fix", "bash", 'run_tool "$@"')], "https://www.shellcheck.net/wiki/SC2068")
GUIDES["SH017"] = G(["Loop over a glob; parsing ls output breaks on spaces and newlines."],
                    [ex("Fix", "bash", 'for f in /srv/*; do\n  [ -e "$f" ] || continue\n  echo "$f"\ndone')],
                    "https://mywiki.wooledge.org/BashPitfalls#for_f_in_.24.28ls_.2A.mp3.29")
GUIDES["SH019"] = G(["Use https:// and verify a checksum of what you download."],
                    [ex("Fix", "bash", 'curl -fsSLO https://example.com/tool.tar.gz\necho "<expected-sha256>  tool.tar.gz" | sha256sum -c -')])
GUIDES["SH021"] = G(["Don't print secrets. Log that a value is set, or a masked version."],
                    [ex("Fix", "bash", 'echo "API token is set: ${API_TOKEN:+yes}"')])
GUIDES["SH022"] = G([
    "--privileged and the Docker socket give the container control of the host. Drop them and add only the specific "
    "capability or device the program needs."],
    [ex("Least privilege", "bash", 'docker run --cap-drop ALL --cap-add NET_BIND_SERVICE --read-only my-image')],
    OWASP + "Docker_Security_Cheat_Sheet.html")

# --------------------------------------------------------------------------- project / docker
GUIDES["PRJ001"] = G(["Add a .gitignore before your first commit so secrets and build output never get tracked."],
                     [ex("Starter .gitignore", "text", '.env\n.env.*\n!.env.example\n__pycache__/\n*.pyc\n.venv/\nnode_modules/\ndist/\nbuild/\n.DS_Store')],
                     "https://github.com/github/gitignore")
GUIDES["PRJ002"] = G([
    "Add the file to .gitignore and stop tracking it. If it was ever committed, assume every secret in it leaked and "
    "rotate them.",
    "Commit a .env.example with the variable names and no values."],
    [ex("Stop tracking and ignore it", "bash", 'echo ".env" >> .gitignore\ngit rm --cached .env\ngit commit -m "Stop tracking .env"')],
    HISTORY_URL)
GUIDES["PRJ003"] = G(["Start with tests for the code that handles logins, money and user data. A few tests catch "
                      "most AI-generated regressions."],
                     [ex("pytest example (pip install pytest)", "python",
                         'def test_rejects_negative_amount():\n    assert not is_valid_amount(-5)\n\n'
                         'def test_accepts_normal_amount():\n    assert is_valid_amount(25)')])
GUIDES["PRJ004"] = G(["Write down how to install, configure and run the project; future you needs it too."],
                     [ex("README skeleton", "text", '# Project name\n\nWhat it does in one sentence.\n\n## Setup\n1. Install: ...\n2. Copy .env.example to .env and fill it in\n3. Run: ...\n\n## Deploy\n...')])
GUIDES["PRJ005"] = G([
    "Record your dependencies so the project can be rebuilt and audited.",
    "Generate the file from your working environment, then pin versions."],
    [ex("Create requirements.txt", "bash", 'python3 -m pip freeze > requirements.txt')],
    "https://pip.pypa.io/en/stable/user_guide/#requirements-files")
GUIDES["PRJ006"] = G([
    "Check that the package really exists and is the one you mean: `pip index versions NAME`, or search pypi.org. "
    "AI tools sometimes invent package names, and attackers register those names with malware.",
    "If it is real, add it to your dependency file with a pinned version.",
    "If it isn't, replace the import with the real library or remove the code."],
    [ex("Verify, then pin", "bash", 'python3 -m pip index versions NAME\necho "NAME==1.2.3" >> requirements.txt')])
GUIDES["PRJ007"] = G(["Pin exact versions so every install is identical and a compromised new release isn't "
                      "picked up automatically.",
                      "For stronger guarantees use pip-tools or uv to generate a lockfile (with hashes)."],
                     [ex("Pin from your environment", "bash", 'python3 -m pip freeze > requirements.txt'),
                      ex("Lock with hashes (pip install pip-tools)", "bash", 'pip-compile --generate-hashes requirements.in')])
GUIDES["PRJ008"] = G(["Replace * or latest with a specific semver range, then commit the lockfile."],
                     [ex("package.json", "json", json.dumps({"dependencies": {"express": "^4.19.2"}}, indent=2))])
GUIDES["PRJ009"] = G(["Commit the lockfile so installs are reproducible, and use `npm ci` in CI and deploys."],
                     [ex("Create and use it", "bash", 'npm install        # creates package-lock.json; commit it\nnpm ci             # exact, clean install for CI/deploy')])
GUIDES["PRJ010"] = G(["helmet sets sensible security headers (CSP, HSTS, X-Frame-Options, nosniff) in one line."],
                     [ex("Express", "javascript", 'import helmet from "helmet";\n\napp.use(helmet());')],
                     "https://helmetjs.github.io/")
GUIDES["DKR001"] = G(["Pin the base image to a specific version (or digest) so builds are reproducible."],
                     [ex("Fix", "dockerfile", 'FROM python:3.12-slim')])
GUIDES["DKR002"] = G(["Download first, verify a checksum, then run. Piping into a shell runs whatever the server sends."],
                     [ex("Fix", "dockerfile",
                         'RUN curl -fsSLo /tmp/install.sh https://example.com/install.sh \\\n && echo "<expected-sha256>  /tmp/install.sh" | sha256sum -c - \\\n && sh /tmp/install.sh \\\n && rm /tmp/install.sh')])
GUIDES["DKR003"] = G(["Don't bake .env into an image; anyone who can pull the image can read it.",
                      "Pass configuration at runtime, and add .env to .dockerignore."],
                     [ex(".dockerignore", "text", '.env\n.env.*\n.git\nnode_modules'),
                      ex("Pass at runtime", "bash", 'docker run --env-file .env my-image')],
                     OWASP + "Docker_Security_Cheat_Sheet.html")
GUIDES["DKR004"] = G(["ENV and ARG values stay in the image history. Use BuildKit secrets for build-time "
                      "secrets, and runtime environment variables for run-time ones.", ROTATE],
                     [ex("BuildKit secret", "dockerfile", 'RUN --mount=type=secret,id=npm_token \\\n    NPM_TOKEN=$(cat /run/secrets/npm_token) npm ci'),
                      ex("Build command", "bash", 'docker build --secret id=npm_token,src=./npm_token.txt .')],
                     "https://docs.docker.com/build/building/secrets/")
GUIDES["DKR005"] = G(["Create an unprivileged user and switch to it so a bug in your app can't act as root."],
                     [ex("Fix", "dockerfile", 'RUN useradd --create-home --uid 10001 app\nUSER app')],
                     OWASP + "Docker_Security_Cheat_Sheet.html")

# --------------------------------------------------------------------------- website
_NGINX_REDIRECT = ex("nginx", "nginx", 'server {\n  listen 80;\n  server_name example.com www.example.com;\n  return 301 https://$host$request_uri;\n}')
_CERTBOT = ex("Free certificate (Let's Encrypt)", "bash", 'sudo certbot --nginx -d example.com -d www.example.com\nsudo certbot renew --dry-run   # confirm auto-renewal works')
GUIDES["WWW001"] = G([
    "Get a TLS certificate (free from Let's Encrypt) and serve the whole site over HTTPS.",
    "Redirect all HTTP to HTTPS. Most hosts (Vercel, Netlify, Cloudflare, Caddy) do this automatically; turn on "
    "'Always use HTTPS' there."], [_CERTBOT, _NGINX_REDIRECT], "https://letsencrypt.org/getting-started/")
GUIDES["WWW002"] = G([
    "Make port 80 answer with a permanent redirect to the HTTPS version. Then add HSTS so browsers skip HTTP next "
    "time."], [_NGINX_REDIRECT,
               ex("Apache", "apache", '<VirtualHost *:80>\n  ServerName example.com\n  Redirect permanent / https://example.com/\n</VirtualHost>'),
               ex("Caddy (HTTPS and redirect are automatic)", "text", 'example.com {\n  respond "ok"\n}')])
GUIDES["WWW003"] = G(["Redirect only to https:// URLs. Check the redirect rules in your server, CDN and app "
                      "(a hard-coded http:// base URL is a common cause)."], [_NGINX_REDIRECT])
GUIDES["WWW004"] = G([
    "The certificate is expired, issued for a different host name, self-signed, or missing intermediate "
    "certificates. Visitors see a warning and attackers can impersonate the site.",
    "Issue a valid certificate that lists this exact host name (including www if you use it) and install the full "
    "chain (fullchain.pem)."], [_CERTBOT], "https://letsencrypt.org/getting-started/")
GUIDES["WWW005"] = G(["Renew now, then set up automatic renewal and an expiry alert so it doesn't happen again."],
                     [ex("Renew", "bash", 'sudo certbot renew\nsudo systemctl list-timers | grep certbot   # confirm the renewal timer exists')])
GUIDES["WWW006"] = G([
    "HSTS tells browsers to only ever use HTTPS for your site. Send it on every HTTPS response.",
    "Start with a short max-age while testing, then use a year (31536000). Add includeSubDomains only if every "
    "subdomain supports HTTPS."],
    header_examples("Strict-Transport-Security", "max-age=31536000; includeSubDomains",
                    express='import helmet from "helmet";\n\napp.use(helmet.hsts({ maxAge: 31536000, includeSubDomains: true }));',
                    django='SECURE_HSTS_SECONDS = 31536000\nSECURE_HSTS_INCLUDE_SUBDOMAINS = True\nSECURE_SSL_REDIRECT = True'),
    MDN + "HTTP/Headers/Strict-Transport-Security")
GUIDES["WWW007"] = G([
    "CSP limits where scripts, styles and images can load from, which blunts XSS. Start with the policy below and "
    "loosen only what breaks.",
    "Roll it out with the header name Content-Security-Policy-Report-Only first to see what it would block "
    "without breaking the site.",
    "Inline <script> blocks need a nonce or hash; avoid 'unsafe-inline'."],
    header_examples("Content-Security-Policy", CSP_STARTER,
                    express='import helmet from "helmet";\n\napp.use(helmet({\n  contentSecurityPolicy: {\n    directives: {\n'
                            '      defaultSrc: ["\'self\'"],\n      scriptSrc: ["\'self\'"],\n      imgSrc: ["\'self\'", "data:"],\n'
                            '      frameAncestors: ["\'none\'"],\n    },\n  },\n}));'),
    MDN + "HTTP/Headers/Content-Security-Policy")
GUIDES["WWW008"] = G([
    "Remove 'unsafe-inline' and wildcard sources from script-src. Use a per-request nonce (or hashes) for the inline "
    "scripts you need, and list specific hosts instead of * or https:.",
    "Remove 'unsafe-eval' once your build no longer needs it (often only a dev-mode requirement)."],
    [ex("Nonce for inline scripts (Express)", "javascript",
        'import crypto from "node:crypto";\n\napp.use((req, res, next) => {\n  res.locals.nonce = crypto.randomBytes(16).toString("base64");\n'
        '  res.setHeader(\n    "Content-Security-Policy",\n    `script-src \'self\' \'nonce-${res.locals.nonce}\'; object-src \'none\'; base-uri \'self\'`,\n  );\n  next();\n});'),
     ex("Use it in the page", "html", '<script nonce="<%= nonce %>">/* inline code */</script>')],
    MDN + "HTTP/Headers/Content-Security-Policy")
GUIDES["WWW009"] = G([
    "Stop other sites from putting yours in an invisible frame. CSP frame-ancestors is the modern control; send "
    "X-Frame-Options as well for old browsers."],
    header_examples("X-Frame-Options", "DENY",
                    express='import helmet from "helmet";\n\napp.use(helmet.frameguard({ action: "deny" }));',
                    django="X_FRAME_OPTIONS = \"DENY\""),
    MDN + "HTTP/Headers/X-Frame-Options")
GUIDES["WWW010"] = G(["Tell browsers not to guess content types, which stops uploaded files being run as script."],
                     header_examples("X-Content-Type-Options", "nosniff",
                                     express='import helmet from "helmet";\n\napp.use(helmet.noSniff());',
                                     django="SECURE_CONTENT_TYPE_NOSNIFF = True"),
                     MDN + "HTTP/Headers/X-Content-Type-Options")
GUIDES["WWW011"] = G(["Limit what is sent in the Referer header when visitors follow links off your site."],
                     header_examples("Referrer-Policy", "strict-origin-when-cross-origin",
                                     express='import helmet from "helmet";\n\napp.use(helmet.referrerPolicy({ policy: "strict-origin-when-cross-origin" }));',
                                     django='SECURE_REFERRER_POLICY = "strict-origin-when-cross-origin"'),
                     MDN + "HTTP/Headers/Referrer-Policy")
GUIDES["WWW012"] = G(["Hide software names and versions from response headers; it gives attackers a head start."],
                     [ex("nginx", "nginx", 'server_tokens off;'),
                      ex("Apache", "apache", 'ServerTokens Prod\nServerSignature Off'),
                      ex("Express", "javascript", 'app.disable("x-powered-by");   // or app.use(helmet())'),
                      ex("PHP (php.ini)", "ini", 'expose_php = Off'),
                      ex("ASP.NET (web.config)", "text", '<httpRuntime enableVersionHeader="false" />')])
GUIDES["WWW013"] = G([
    "Never reflect the request's Origin header back. Check it against an explicit allow-list and only then echo "
    "that specific origin.",
    "Only allow credentials for origins you trust."],
    [ex("Express", "javascript",
        'import cors from "cors";\n\nconst allowed = new Set(["https://app.example.com"]);\n'
        'app.use(cors({\n  origin: (origin, cb) => cb(null, !origin || allowed.has(origin)),\n  credentials: true,\n}));'),
     ex("Flask-CORS", "python", 'from flask_cors import CORS\n\nCORS(app, origins=["https://app.example.com"], supports_credentials=True)')],
    MDN + "HTTP/CORS")
GUIDES["WWW014"] = G([
    "Set Secure (HTTPS only), HttpOnly (hidden from scripts) and SameSite (not sent on cross-site requests) on "
    "session and login cookies."],
    [ex("Raw header", "text", 'Set-Cookie: session=<value>; Path=/; Secure; HttpOnly; SameSite=Lax'),
     ex("Express", "javascript", 'res.cookie("session", token, { httpOnly: true, secure: true, sameSite: "lax" });'),
     ex("Flask", "python", 'app.config.update(\n    SESSION_COOKIE_SECURE=True,\n    SESSION_COOKIE_HTTPONLY=True,\n    SESSION_COOKIE_SAMESITE="Lax",\n)'),
     ex("Django", "python", 'SESSION_COOKIE_SECURE = True\nCSRF_COOKIE_SECURE = True\nSESSION_COOKIE_HTTPONLY = True\nSESSION_COOKIE_SAMESITE = "Lax"')],
    MDN + "HTTP/Headers/Set-Cookie")
GUIDES["WWW015"] = G([
    "Change every http:// resource URL on your pages to https:// (or a relative path). Browsers block or warn on "
    "mixed content.",
    "As a stopgap, the CSP directive upgrade-insecure-requests makes browsers fetch those URLs over HTTPS."],
    [ex("Fix", "html", '<script src="https://cdn.example.com/lib.js"></script>\n<img src="/images/logo.png" alt="Logo">'),
     ex("Stopgap header", "nginx", 'add_header Content-Security-Policy "upgrade-insecure-requests" always;')],
    MDN + "Security/Mixed_content")
GUIDES["WWW016"] = G([
    "Serve every page, especially anything with a password field, over HTTPS, and point forms at https:// "
    "endpoints. Then redirect HTTP to HTTPS."],
    [ex("Form", "html", '<form action="https://example.com/login" method="post">\n  <input type="password" name="password" autocomplete="current-password">\n</form>'),
     _NGINX_REDIRECT])
GUIDES["WWW017"] = G([
    "Add an integrity hash so the browser refuses a file that was changed (for example by a hacked CDN), or host "
    "the file yourself.",
    "Generate the hash from the exact file you intend to use."],
    [ex("Tag", "html", '<script src="https://cdn.example.com/lib.min.js"\n        integrity="sha384-<base64-hash>"\n        crossorigin="anonymous"></script>'),
     ex("Generate the hash", "bash", 'curl -s https://cdn.example.com/lib.min.js | openssl dgst -sha384 -binary | openssl base64 -A')],
    MDN + "Security/Subresource_Integrity")
GUIDES["WWW019"] = G([
    "Don't publish .map files. Either turn source maps off in your build, or upload them privately to your error "
    "tracker and delete them from the deployed folder.",
    "After removing them, treat anything sensitive in your original source as exposed."],
    [ex("Vite", "javascript", 'export default { build: { sourcemap: false } };'),
     ex("Next.js", "javascript", 'module.exports = { productionBrowserSourceMaps: false };'),
     ex("Webpack", "javascript", 'module.exports = { devtool: false };'),
     ex("Block them in nginx", "nginx", 'location ~* \\.map$ {\n  return 404;\n}')])
GUIDES["WWW020"] = G(["Turn off directory listings and make sure only the files you intend to publish are in the web root."],
                     [ex("nginx", "nginx", 'autoindex off;'), ex("Apache", "apache", 'Options -Indexes')])
GUIDES["WWW021"] = G([
    "Turn debug mode off in production and show a generic error page; send detailed errors to your logs instead."],
    [ex("Flask", "python", 'app.run(debug=False)  # and run under gunicorn in production'),
     ex("Django", "python", 'DEBUG = False'),
     ex("Node/Express", "bash", 'NODE_ENV=production node server.js'),
     ex("PHP (php.ini)", "ini", 'display_errors = Off\nlog_errors = On')])
GUIDES["WWW022"] = G([
    "Remove the file from the web root and block dotfiles. Deploy only your build output, never the whole project "
    "folder.",
    "Assume everything in it was read: rotate every key and password it contained. For .git, anything ever "
    "committed (including old commits) was downloadable.", HISTORY],
    [ex("nginx: block dotfiles", "nginx", 'location ~ /\\.(?!well-known) {\n  deny all;\n  return 404;\n}'),
     ex("Apache", "apache", '<FilesMatch "^\\.">\n  Require all denied\n</FilesMatch>')],
    HISTORY_URL)


# ---- YAML (docker-compose, Kubernetes, GitHub Actions) ----
GUIDES["YML001"] = G([
    "Remove `privileged: true`. If the container needs one specific power, grant just that capability.",
    "Re-test: most apps never needed privileged mode."],
    [ex("Grant one capability instead (compose)", "yaml",
        "services:\n  app:\n    image: myapp:1.4.2\n    cap_add:\n      - NET_ADMIN"),
     ex("Kubernetes securityContext", "yaml",
        "securityContext:\n  privileged: false\n  allowPrivilegeEscalation: false\n  capabilities:\n    drop: [ALL]")],
    OWASP + "Docker_Security_Cheat_Sheet.html")
GUIDES["YML002"] = G([
    "Do not mount /var/run/docker.sock into application containers.",
    "If a tool really needs the Docker API, put a socket proxy that allows only the calls it needs in front of it, and mount the socket read-only into the proxy."],
    [ex("Restricted socket proxy", "yaml",
        "services:\n  docker-proxy:\n    image: tecnativa/docker-socket-proxy:0.1.2\n    environment:\n      CONTAINERS: 1\n"
        "    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock:ro")],
    OWASP + "Docker_Security_Cheat_Sheet.html")
GUIDES["YML003"] = G([
    "Publish database and cache ports on loopback only, or not at all.",
    "Other services in the same compose file reach it by service name (db:5432) without publishing anything.",
    "If it was ever exposed, change its password and check its logs for logins you do not recognise."],
    [ex("Loopback only", "yaml", 'services:\n  db:\n    image: postgres:16.4\n    ports:\n      - "127.0.0.1:5432:5432"'),
     ex("Not published at all", "yaml", "services:\n  db:\n    image: postgres:16.4\n    expose:\n      - 5432")])
GUIDES["YML004"] = G([
    "Pin every image to a specific version tag; for production, pin the digest.",
    "Update the pin on purpose (Dependabot or Renovate can open the PRs)."],
    [ex("Version tag", "yaml", "image: postgres:16.4"),
     ex("Digest", "yaml", "image: postgres@sha256:<digest-from-your-registry>")])
GUIDES["YML005"] = G([
    ROTATE,
    "Replace the literal with a reference: an env var in compose, a Secret in Kubernetes, `${{ secrets.NAME }}` in GitHub Actions.",
    "Keep real values in an untracked .env file or the platform's secret store. " + HISTORY],
    [ex("docker-compose with an .env file", "yaml",
        "services:\n  db:\n    image: postgres:16.4\n    environment:\n      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?set it in .env}"),
     ex("Kubernetes secretKeyRef", "yaml",
        "env:\n  - name: DB_PASSWORD\n    valueFrom:\n      secretKeyRef:\n        name: db-credentials\n        key: password"),
     ex("GitHub Actions secret", "yaml", "env:\n  API_TOKEN: ${{ secrets.API_TOKEN }}")],
    HISTORY_URL)
GUIDES["YML006"] = G([
    "Use the default isolated network and namespaces; publish only the ports you need.",
    "Replace `cap_add: ALL` / SYS_ADMIN with the one capability required (and drop the rest)."],
    [ex("Drop everything, add one", "yaml", "cap_drop:\n  - ALL\ncap_add:\n  - NET_BIND_SERVICE")])
GUIDES["YML007"] = G([
    "Set debug to false in anything that is deployed.",
    "Read it from the environment so development keeps it on without editing the file."],
    [ex("Off by default", "yaml", "environment:\n  DEBUG: ${DEBUG:-false}")])
GUIDES["YML008"] = G([
    "Replace tab characters at the start of lines with spaces.",
    "Set your editor to insert spaces for .yml/.yaml files."],
    [ex("Convert tabs in a file", "bash", "expand -t 2 file.yml > file.fixed.yml && mv file.fixed.yml file.yml")])
GUIDES["YML011"] = G([
    "Run the container as a non-root user and block privilege escalation.",
    "If the image needs root only at start-up, fix the image rather than the pod."],
    [ex("Hardened securityContext", "yaml",
        "securityContext:\n  runAsNonRoot: true\n  runAsUser: 10001\n  allowPrivilegeEscalation: false\n  readOnlyRootFilesystem: true")])
GUIDES["YML013"] = G([
    ROTATE,
    "Remove the values from the manifest and git history; keep only a reference.",
    "Use sealed-secrets, SOPS, or the External Secrets Operator so only encrypted or referenced data is committed."],
    [ex("Create the Secret out-of-band", "bash",
        "kubectl create secret generic db-credentials --from-literal=password=\"$DB_PASSWORD\"")])
GUIDES["YML020"] = G([
    "Pin third-party actions to the full commit SHA of a release you have reviewed.",
    "Let Dependabot update the pin (`package-ecosystem: github-actions`)."],
    [ex("Pinned action", "yaml", "- uses: owner/some-action@<full-40-char-commit-sha>  # v2.3.1")],
    "https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions")
GUIDES["YML021"] = G([
    "Do not check out and run pull-request code in a pull_request_target workflow.",
    "Use the `pull_request` trigger for building and testing; use a separate `workflow_run` workflow for anything that needs secrets."],
    [ex("Safe trigger for tests", "yaml", "on:\n  pull_request:\n    branches: [main]")],
    "https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/")
GUIDES["YML022"] = G([
    "Never put ${{ github.event... }} text straight into a `run:` script.",
    "Assign it to an env var and use the shell variable, which the shell treats as data, not code."],
    [ex("Through an env var", "yaml",
        "- name: Greet\n  env:\n    TITLE: ${{ github.event.pull_request.title }}\n  run: echo \"PR: $TITLE\"")],
    "https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions")
GUIDES["YML023"] = G([
    "Replace `write-all` with the minimum scopes.",
    "Set `contents: read` at the top level and widen per job."],
    [ex("Least privilege", "yaml", "permissions:\n  contents: read\n  pull-requests: write")])
GUIDES["YML024"] = G([
    "Do not echo secrets. GitHub masks exact matches, but transformed values (base64, substrings) slip through.",
    "Pass the secret to the tool as an env var and let the tool read it."],
    [ex("Env var instead of echo", "yaml", "env:\n  API_TOKEN: ${{ secrets.API_TOKEN }}\nrun: ./deploy.sh")])
GUIDES["YML025"] = G([
    "Add a top-level `permissions:` block so the token starts read-only.",
    "Grant extra scopes only to the job that needs them."],
    [ex("Read-only default", "yaml", "permissions:\n  contents: read")])


def guide_for(rule_id: str) -> dict | None:
    return GUIDES.get(rule_id)
