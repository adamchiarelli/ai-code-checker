"""AST-based Python security and best-practice rules."""
import ast
import re

from .models import Finding, Severity as S

SECRET_NAME = re.compile(
    r"(password|passwd|pwd|secret|api[_-]?key|apikey|token|private[_-]?key|access[_-]?key)", re.I)
TOKEN_CONTEXT = re.compile(r"(token|secret|password|passwd|otp|session|api_?key|salt|nonce|reset)", re.I)
NOT_SECRET = re.compile(
    r"((_url|_uri|_path|_field|_header|_name|_label|_file|_env|_var|_type|_endpoint|_prefix|"
    r"count|len|length|size|usage|used|limit|expire|expiry|ttl|tokens)s?$|^(max|min|num|total|n)_)", re.I)
# "xxx" and "todo" only count when they stand alone (or as a long run of x), so a real random value that happens to
# contain them is not dismissed as a placeholder.
PLACEHOLDER = re.compile(
    r"(your[_\- ]|<.*>|x{6,}|(?<![a-z0-9])(?:xxx|todo)(?![a-z0-9])|changeme|change[_\-]me|example|placeholder|"
    r"insert[_\- ]|replace[_\- ]|\.\.\.)", re.I)
STRICT_SECRET_KEY = re.compile(
    r"(password|passwd|secret|secret_?key|client_?secret|api_?key|apikey|auth_?token|access_?token|"
    r"private_?key|access_?key|token)", re.I)
WEAK_SECRETS = {"secret", "password", "admin", "123456", "12345678", "changeme", "default", "test",
                "dev", "supersecret", "secretkey", "mysecret", "secret_key", "passw0rd", "letmein"}
SQL_RX = re.compile(
    r"\b(select|insert\s+into|update|delete\s+from|drop\s+table)\b.*\b(from|into|set|where|values|table)\b",
    re.I | re.S)
LOG_METHODS = {"debug", "info", "warning", "warn", "error", "exception", "critical", "log"}
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__)/|(^|/)test_[^/]*\.py$|_test\.py$|(^|/)conftest\.py$")


def _is_dynamic(node: ast.AST) -> bool:
    """True if the expression builds a string from non-constant parts."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return any(isinstance(n, (ast.Name, ast.Attribute, ast.Call, ast.Subscript)) for n in ast.walk(node))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


def _const_text(node: ast.AST) -> str:
    return " ".join(n.value for n in ast.walk(node)
                    if isinstance(n, ast.Constant) and isinstance(n.value, str))


def _is_const(node, value) -> bool:
    return isinstance(node, ast.Constant) and node.value == value and type(node.value) is type(value)


def _body_is_stub(body: list) -> bool:
    stmts = [s for s in body
             if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant)
                     and isinstance(s.value.value, str))]
    if len(stmts) != 1:
        return not stmts and len(body) == 0
    s = stmts[0]
    if isinstance(s, ast.Pass):
        return True
    if isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and s.value.value is Ellipsis:
        return True
    if isinstance(s, ast.Raise) and s.exc is not None:
        exc = s.exc.func if isinstance(s.exc, ast.Call) else s.exc
        return isinstance(exc, ast.Name) and exc.id == "NotImplementedError"
    return False


def _handler_names(t) -> set[str]:
    """Exception class names named by an `except` clause: `X`, `mod.X`, or a tuple of those. {"*"} for a bare except."""
    if t is None:
        return {"*"}
    if isinstance(t, ast.Tuple):
        return set().union(*(_handler_names(e) for e in t.elts)) if t.elts else set()
    if isinstance(t, ast.Name):
        return {t.id}
    if isinstance(t, ast.Attribute):
        return {t.attr}
    return set()


class _Visitor(ast.NodeVisitor):
    def __init__(self, path: str, tree: ast.Module):
        self.path = path
        self.findings: list[Finding] = []
        self.imports: list[tuple[str, int]] = []
        self.aliases: dict[str, str] = {}
        self.dyn_scopes: list[set[str]] = [set()]  # names holding dynamically built SQL, one set per function scope
        self.sql_scopes: list[set[str]] = [set()]  # names holding any SQL text (constant or built)
        self.class_stack: list[ast.ClassDef] = []
        self.random_lines: set[int] = set()  # lines already reported as PY005, so one defect is reported once
        self.is_settings = "settings" in path.rsplit("/", 1)[-1].lower()
        self.optional_imports: set[int] = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.Try):
                catches = set().union(*(_handler_names(h.type) for h in n.handlers)) if n.handlers else set()
                if catches & {"ImportError", "ModuleNotFoundError", "Exception", "*"}:
                    for s in n.body:
                        for sub in ast.walk(s):
                            if isinstance(sub, (ast.Import, ast.ImportFrom)):
                                self.optional_imports.add(id(sub))
            elif isinstance(n, ast.Import):
                for a in n.names:
                    self.aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
                for a in n.names:
                    self.aliases[a.asname or a.name] = f"{n.module}.{a.name}"

    # -- helpers ---------------------------------------------------------
    def add(self, rid, sev, title, msg, line, fix="", cat="security"):
        self.findings.append(Finding(rid, sev, title, msg, self.path, line, fix, cat))

    def qual(self, node) -> str:
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(self.aliases.get(node.id, node.id))
            return ".".join(reversed(parts))
        return ""

    @staticmethod
    def kw(call: ast.Call, name: str):
        for k in call.keywords:
            if k.arg == name:
                return k.value
        return None

    def check_cred(self, name: str, value, line: int, strict: bool = False):
        """strict=True is used for dict keys, where names like "pwd" or "secrets" are often just labels."""
        if not name or not SECRET_NAME.search(name) or NOT_SECRET.search(name):
            return
        if strict and not STRICT_SECRET_KEY.fullmatch(name):
            return
        if not (isinstance(value, ast.Constant) and isinstance(value.value, str)):
            return
        v = value.value.strip()
        if len(v) < 4 or re.fullmatch(r"[A-Z][A-Z0-9_]+", v):  # empty / env-var-name-looking
            return
        if v.startswith(("http://", "https://", "/", "./", "../", "~")) or (
                "/" in v and len(v) < 24) or re.fullmatch(r"[\w.\-]+\.\w{2,4}", v):  # URL / path / filename
            return
        if PLACEHOLDER.search(v):
            self.add("PY012", S.INFO, "Placeholder credential left in code",
                     f"`{name}` is set to a placeholder string. AI-generated code often leaves these in.",
                     line, "Read the value from an environment variable and fail loudly if it's missing.",
                     "completeness")
        elif v.lower() in WEAK_SECRETS:
            self.add("PY012", S.HIGH, "Hardcoded weak/default credential",
                     f"`{name}` is set to a well-known default value.", line,
                     "Generate a strong random value and load it from the environment.")
        elif len(v) >= 8 and " " not in v:
            classes = sum(bool(re.search(rx, v)) for rx in (r"[a-z]", r"[A-Z]", r"\d", r"[^\w\s]"))
            if strict and classes < 2:
                return
            self.add("PY012", S.HIGH if classes >= 2 else S.MEDIUM, "Hardcoded credential",
                     f"`{name}` is assigned a string literal. Secrets in source end up in git history, "
                     "logs and screenshots.",
                     line, "Use os.environ[\"NAME\"] (or a secret manager) and rotate this value.")

    # -- imports ---------------------------------------------------------
    def visit_Import(self, node):
        if id(node) not in self.optional_imports:
            for a in node.names:
                self.imports.append((a.name.split(".")[0], node.lineno))

    def visit_ImportFrom(self, node):
        if node.module and not node.level and id(node) not in self.optional_imports:
            self.imports.append((node.module.split(".")[0], node.lineno))

    @staticmethod
    def _weak_random(q: str) -> bool:
        """A `random.*` call that produces a value (not seeding/shuffling, and not the SystemRandom class)."""
        return (q.startswith("random.") and not q.startswith("random.SystemRandom")
                and q not in ("random.seed", "random.shuffle", "random.setstate", "random.getstate"))

    # -- assignments -----------------------------------------------------
    def _assign(self, targets, value, line):
        names = []
        for t in targets:
            if isinstance(t, ast.Name):
                names.append(t.id)
            elif isinstance(t, ast.Attribute):
                names.append(t.attr)
            elif (isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant)
                  and isinstance(t.slice.value, str)):
                names.append(t.slice.value)
        if value is None:
            return
        for n in names:
            self.check_cred(n, value, line)
            if TOKEN_CONTEXT.search(n) and not NOT_SECRET.search(n):
                for sub in ast.walk(value):
                    if isinstance(sub, ast.Call):
                        q = self.qual(sub.func)
                        if self._weak_random(q) and sub.lineno not in self.random_lines:
                            self.random_lines.add(sub.lineno)
                            self.add("PY005", S.MEDIUM, "Predictable randomness for a secret",
                                     f"`{n}` is built with the `random` module, which is not "
                                     "cryptographically secure.", sub.lineno,
                                     "Use the `secrets` module (secrets.token_urlsafe, secrets.choice).")
                            break
        is_sql = bool(SQL_RX.search(_const_text(value)))
        if is_sql:
            self.sql_scopes[-1].update(names)
        else:
            self.sql_scopes[-1].difference_update(names)
        if _is_dynamic(value) and is_sql:
            self.dyn_scopes[-1].update(names)
        else:  # reassigned to something else: the name no longer holds built SQL
            self.dyn_scopes[-1].difference_update(names)
        for t in targets:
            if isinstance(t, ast.Attribute):
                if t.attr == "check_hostname" and _is_const(value, False):
                    self.add("PY008", S.HIGH, "TLS hostname check disabled",
                             "`check_hostname = False` allows man-in-the-middle attacks.", line,
                             "Leave hostname verification on; fix the certificate instead.")
                if t.attr == "verify_mode" and self.qual(value) == "ssl.CERT_NONE":
                    self.add("PY008", S.HIGH, "TLS certificate verification disabled",
                             "`verify_mode = ssl.CERT_NONE` accepts any certificate.", line,
                             "Use ssl.CERT_REQUIRED (the default for create_default_context).")
        if self.is_settings and len(targets) == 1 and isinstance(targets[0], ast.Name):
            n = targets[0].id
            if n == "DEBUG" and _is_const(value, True):
                self.add("PY007", S.MEDIUM, "DEBUG = True in settings",
                         "Debug mode leaks stack traces, settings and SQL to visitors.", line,
                         "Drive DEBUG from an environment variable that defaults to False.")
            if n == "ALLOWED_HOSTS" and isinstance(value, (ast.List, ast.Tuple)) and any(
                    _is_const(e, "*") for e in value.elts):
                self.add("PY007", S.MEDIUM, "ALLOWED_HOSTS allows every host",
                         "A wildcard disables Django's Host header protection.", line,
                         "List your real domains.")

    def visit_Assign(self, node):
        self._assign(node.targets, node.value, node.lineno)
        self.generic_visit(node)

    def visit_AugAssign(self, node):
        # `sql += " WHERE x = '%s'" % v` turns a constant query into a built one
        if isinstance(node.op, ast.Add) and isinstance(node.target, ast.Name) and _is_dynamic(node.value):
            name = node.target.id
            if any(name in sc for sc in self.sql_scopes) or SQL_RX.search(_const_text(node.value)):
                self.dyn_scopes[-1].add(name)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        self._assign([node.target], node.value, node.lineno)
        self.generic_visit(node)

    def visit_Dict(self, node):
        for k, v in zip(node.keys, node.values):
            if isinstance(k, ast.Constant) and isinstance(k.value, str):
                self.check_cred(k.value, v, k.lineno, strict=True)
        self.generic_visit(node)

    # -- functions / classes --------------------------------------------
    def visit_ClassDef(self, node):
        self.class_stack.append(node)
        self.generic_visit(node)
        self.class_stack.pop()

    def visit_FunctionDef(self, node):
        defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
        for d in defaults:
            if isinstance(d, (ast.List, ast.Dict, ast.Set)) or (
                    isinstance(d, ast.Call) and isinstance(d.func, ast.Name)
                    and d.func.id in ("list", "dict", "set")):
                self.add("PY011", S.LOW, "Mutable default argument",
                         f"`{node.name}` has a mutable default that is shared across calls.",
                         d.lineno, "Default to None and create the object inside the function.",
                         "best-practice")
        decorators = " ".join(ast.unparse(d) for d in node.decorator_list)
        abstract_cls = any(
            isinstance(b, (ast.Name, ast.Attribute)) and ast.unparse(b).split(".")[-1] in ("ABC", "Protocol")
            for c in self.class_stack for b in c.bases)
        if (_body_is_stub(node.body) and not abstract_cls
                and not re.search(r"abstract|overload|property", decorators)
                and not (node.name.startswith("__") and node.name.endswith("__"))):
            self.add("PY018", S.INFO, "Unfinished function",
                     f"`{node.name}` has no real implementation (pass / ... / NotImplementedError).",
                     node.lineno, "Implement it or remove it; stubs often hide missing features.",
                     "completeness")
        if TOKEN_CONTEXT.search(node.name) and not NOT_SECRET.search(node.name):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call):
                    q = self.qual(sub.func)
                    if self._weak_random(q) and sub.lineno not in self.random_lines:
                        self.random_lines.add(sub.lineno)
                        self.add("PY005", S.MEDIUM, "Predictable randomness for a secret",
                                 f"`{node.name}` uses the `random` module, which is not "
                                 "cryptographically secure.", sub.lineno,
                                 "Use the `secrets` module (secrets.token_urlsafe, secrets.choice).")
                        break
        self.dyn_scopes.append(set())
        self.sql_scopes.append(set())
        self.generic_visit(node)
        self.dyn_scopes.pop()
        self.sql_scopes.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ExceptHandler(self, node):
        broad = bool(_handler_names(node.type) & {"*", "Exception", "BaseException"})
        swallowed = all(isinstance(s, (ast.Pass, ast.Continue)) or (
            isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant)) for s in node.body)
        if broad and swallowed:
            self.add("PY010", S.MEDIUM, "Errors silently swallowed",
                     "A broad `except` that does nothing hides bugs and security failures.",
                     node.lineno, "Catch the specific exception and log or re-raise it.", "best-practice")
        elif node.type is None:
            self.add("PY010", S.LOW, "Bare except",
                     "A bare `except:` also catches KeyboardInterrupt and SystemExit.",
                     node.lineno, "Use `except Exception:` or something narrower.", "best-practice")
        self.generic_visit(node)

    # -- calls -----------------------------------------------------------
    def visit_Call(self, node):
        q = self.qual(node.func)
        attr = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        arg0 = node.args[0] if node.args else None
        line = node.lineno

        for k in node.keywords:
            if k.arg:
                self.check_cred(k.arg, k.value, k.value.lineno)

        # eval / exec
        if q in ("eval", "exec"):
            dyn = arg0 is not None and not isinstance(arg0, ast.Constant)
            self.add("PY001", S.HIGH if dyn else S.LOW, f"Use of {q}()",
                     f"`{q}()` runs arbitrary code; with user-influenced input it is remote code execution.",
                     line, "Use ast.literal_eval for data, or a dispatch table for behaviour.")

        # shell execution
        if q in ("os.system", "os.popen") or q.startswith("subprocess.") and q.split(".")[-1] in (
                "getoutput", "getstatusoutput"):
            sev = S.CRITICAL if arg0 is not None and _is_dynamic(arg0) else S.HIGH
            self.add("PY002", sev, "Shell command execution",
                     f"`{q}` goes through the shell, so metacharacters in any interpolated value "
                     "become command injection.", line,
                     "Use subprocess.run([...], shell=False) with a list of arguments.")
        elif q.startswith("subprocess.") and q.split(".")[-1] in (
                "run", "call", "Popen", "check_output", "check_call"):
            if _is_const(self.kw(node, "shell"), True):
                sev = S.CRITICAL if arg0 is not None and not isinstance(arg0, ast.Constant) else S.HIGH
                self.add("PY002", sev, "subprocess with shell=True",
                         "shell=True turns any untrusted text in the command into command injection.",
                         line, "Pass a list of arguments and drop shell=True.")

        # deserialization
        if q in ("pickle.load", "pickle.loads", "pickle.Unpickler", "cPickle.load", "cPickle.loads",
                 "dill.load", "dill.loads", "marshal.load", "marshal.loads", "jsonpickle.decode"):
            self.add("PY003", S.HIGH, "Unsafe deserialization",
                     f"`{q}` can execute arbitrary code embedded in the data.", line,
                     "Use JSON or another data-only format for anything that crosses a trust boundary.")
        if q in ("yaml.load", "yaml.load_all"):
            loader = self.kw(node, "Loader") or (node.args[1] if len(node.args) > 1 else None)
            if not (loader is not None and "Safe" in self.qual(loader)):
                self.add("PY003", S.HIGH, "yaml.load without SafeLoader",
                         "Default YAML loading can construct arbitrary Python objects.", line,
                         "Use yaml.safe_load().")

        # weak hashes
        if q in ("hashlib.md5", "hashlib.sha1") and not _is_const(self.kw(node, "usedforsecurity"), False):
            self.add("PY004", S.MEDIUM, f"Weak hash ({q.split('.')[-1]})",
                     "MD5/SHA-1 are broken for security use and fast to brute-force as password hashes.",
                     line, "Use SHA-256+ for integrity and bcrypt/argon2/scrypt for passwords.")

        # SQL injection
        sql_arg = None
        if attr in ("execute", "executemany", "executescript", "raw", "read_sql", "read_sql_query") \
                or q == "sqlalchemy.text":
            sql_arg = arg0
        if sql_arg is not None and (
                _is_dynamic(sql_arg) or (isinstance(sql_arg, ast.Name) and any(sql_arg.id in sc for sc in self.dyn_scopes))):
            self.add("PY006", S.HIGH, "SQL built from strings",
                     "Query text is assembled with f-strings, %, + or .format(), which allows SQL injection.",
                     line, "Use parameterized queries: cursor.execute(\"... WHERE id = %s\", (value,)).")

        # debug / bind-all
        if attr == "run":
            if _is_const(self.kw(node, "debug"), True):
                self.add("PY007", S.HIGH, "Debug server enabled",
                         "debug=True exposes an interactive debugger (code execution) if reachable.",
                         line, "Never enable debug outside local development; use a production server.")
            if _is_const(self.kw(node, "host"), "0.0.0.0"):
                self.add("PY007", S.LOW, "Binds to all interfaces",
                         "host='0.0.0.0' exposes the dev server to the whole network.", line,
                         "Bind to 127.0.0.1 locally, and put a real server/proxy in front in production.")

        # TLS verification
        if _is_const(self.kw(node, "verify"), False):
            self.add("PY008", S.HIGH, "TLS verification disabled",
                     "verify=False accepts any certificate, enabling man-in-the-middle attacks.", line,
                     "Remove verify=False; supply a CA bundle if you use a private CA.")
        if q == "ssl._create_unverified_context":
            self.add("PY008", S.HIGH, "TLS verification disabled",
                     "An unverified SSL context accepts any certificate.", line,
                     "Use ssl.create_default_context().")

        # requests without timeout
        if q.startswith("requests.") and q.split(".")[-1] in (
                "get", "post", "put", "delete", "patch", "head", "request") \
                and self.kw(node, "timeout") is None:
            self.add("PY009", S.LOW, "HTTP request without timeout",
                     "requests waits forever by default, so one slow server can hang your app.",
                     line, "Pass timeout=(connect, read), e.g. timeout=10.", "best-practice")

        # tempfile / chmod / archive
        if q == "tempfile.mktemp":
            self.add("PY013", S.MEDIUM, "Insecure temp file (mktemp)",
                     "mktemp is vulnerable to race conditions and symlink attacks.", line,
                     "Use tempfile.NamedTemporaryFile or mkstemp.")
        if q == "os.chmod" and len(node.args) > 1 and isinstance(node.args[1], ast.Constant) \
                and node.args[1].value in (0o777, 0o666):
            self.add("PY019", S.MEDIUM, "World-writable permissions",
                     f"chmod {oct(node.args[1].value)} lets any local user modify the file.", line,
                     "Use the least permissive mode that works (e.g. 0o600 / 0o755).")
        if attr == "extractall" and self.kw(node, "filter") is None:
            self.add("PY016", S.MEDIUM, "Archive extraction without validation",
                     "extractall() on an untrusted archive can write outside the target directory.",
                     line, "Validate member paths, or for tarfile pass filter='data' (Python 3.12+).")

        # JWT
        if q in ("jwt.decode", "jwt.encode"):
            opts = self.kw(node, "options")
            if isinstance(opts, ast.Dict) and any(
                    _is_const(k, "verify_signature") and _is_const(v, False)
                    for k, v in zip(opts.keys, opts.values)):
                self.add("PY014", S.HIGH, "JWT signature verification disabled",
                         "Tokens are accepted without checking who signed them.", line,
                         "Remove verify_signature=False and pin algorithms=[...].")
            algs = self.kw(node, "algorithms") or self.kw(node, "algorithm")
            if algs is not None and any(_is_const(c, "none") or (
                    isinstance(c, ast.Constant) and str(c.value).lower() == "none")
                    for c in ast.walk(algs)):
                self.add("PY014", S.HIGH, "JWT 'none' algorithm",
                         "The 'none' algorithm means tokens are unsigned and can be forged.", line,
                         "Use a real algorithm such as HS256 or RS256.")

        # CORS
        if q.endswith("CORS") or (attr == "add_middleware" and arg0 is not None
                                  and self.qual(arg0).endswith("CORSMiddleware")):
            origins = (self.kw(node, "origins") or self.kw(node, "allow_origins")
                       or self.kw(node, "resources"))
            wild = origins is not None and any(_is_const(c, "*") for c in ast.walk(origins))
            default_all = q.endswith("CORS") and origins is None
            if wild or default_all:
                creds = _is_const(self.kw(node, "allow_credentials")
                                  or self.kw(node, "supports_credentials"), True)
                self.add("PY015", S.HIGH if creds else S.MEDIUM, "CORS allows any origin",
                         "Any website can call this API from a visitor's browser"
                         + (", with their credentials." if creds else "."), line,
                         "List the exact origins you trust.")

        # templates / XSS
        if q.endswith("render_template_string") and arg0 is not None and not isinstance(arg0, ast.Constant):
            self.add("PY017", S.HIGH, "Server-side template injection",
                     "Rendering a non-constant template string lets users inject template code.",
                     line, "Use render_template with a file, and pass user data as variables.")
        if q in ("jinja2.Template",) and arg0 is not None and not isinstance(arg0, ast.Constant):
            self.add("PY017", S.HIGH, "Server-side template injection",
                     "Building a Template from dynamic text allows template injection.", line,
                     "Keep templates static and pass data as context.")
        if q in ("jinja2.Environment",) and _is_const(self.kw(node, "autoescape"), False):
            self.add("PY017", S.MEDIUM, "Jinja2 autoescape disabled",
                     "Without autoescape, user data rendered into HTML is an XSS risk.", line,
                     "Use autoescape=select_autoescape() or True.")
        if (q == "Markup" or q.endswith(".Markup")) and arg0 is not None and not isinstance(arg0, ast.Constant):
            self.add("PY017", S.MEDIUM, "Markup() on dynamic data",
                     "Markup marks text as already-safe HTML; unescaped user data becomes XSS.", line,
                     "Escape the value first (markupsafe.escape) or let the template autoescape.")

        # logging secrets
        is_log = q == "print" or q.startswith("logging.") or (
            attr in LOG_METHODS and isinstance(node.func.value, ast.Name)
            and re.search(r"log", node.func.value.id, re.I))
        if is_log:
            for a in node.args:
                for sub in ast.walk(a):
                    nm = sub.id if isinstance(sub, ast.Name) else sub.attr if isinstance(sub, ast.Attribute) else ""
                    if nm and SECRET_NAME.search(nm) and not NOT_SECRET.search(nm):
                        self.add("PY021", S.MEDIUM, "Secret written to logs/stdout",
                                 f"`{nm}` is printed or logged; log files are widely readable.", line,
                                 "Log an identifier, or mask the value.")
                        break
                else:
                    continue
                break

        self.generic_visit(node)


def analyze(path: str, text: str):
    """Return (findings, imports) for one Python file."""
    try:
        tree = ast.parse(text, filename=path)
    except SyntaxError as e:
        return [Finding("PY020", S.LOW, "File does not parse",
                        f"Syntax error: {e.msg}. Often a sign of truncated or half-edited generated code, "
                        "or Python 2 syntax.", path, e.lineno or 0,
                        "Fix the syntax so linters and scanners can analyse the file.",
                        "completeness")], []
    v = _Visitor(path, tree)
    v.visit(tree)
    return v.findings, v.imports
