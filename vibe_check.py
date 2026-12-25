"""Finds the mistakes AI-built apps ship with most: open databases, exposed keys, missing logins. Reads only."""
import argparse
import ast
import base64
import fnmatch
import json
import os
import re
import subprocess
import sys
from pathlib import Path

FIX, LOOK = "fix now", "look at"

# id: (level, title, why it matters, how to fix it)
RULES = {
    "open-firebase": (FIX, "Anyone can change your Firebase data",
        "The rules allow writing without any condition, so a stranger can edit or delete everything.",
        "Allow writes only for signed-in users, and only on their own data: if request.auth.uid == userId."),
    "public-firebase": (LOOK, "Anyone can read your Firebase data",
        "The rules allow reading without any condition.",
        "Fine for public content. If there is anything personal in it, require request.auth."),
    "no-rls": (FIX, "Supabase table without row level security",
        "Your public key is in the browser. Without row level security, that key opens the whole table.",
        "Add: alter table <name> enable row level security; then a policy for each thing users may do."),
    "open-policy": (FIX, "Supabase policy lets anyone change data",
        "A policy of (true) means every visitor passes.",
        "Compare with the user instead, like: using (auth.uid() = user_id)."),
    "public-s3-write": (FIX, "Anyone can upload to or delete from your S3 bucket",
        "The bucket policy lets every visitor write, so a stranger can fill the bucket, replace files or delete them.",
        "Remove the public Principal \"*\" from write actions. Let only your own account or signed-in users upload, for example with pre-signed URLs from your server."),
    "secret-in-browser": (FIX, "Secret with a public name",
        "Variables with this prefix are copied into the page, where every visitor can read them.",
        "Remove the public prefix, use the value only on the server, and replace the key, because it may be known."),
    "ai-key-in-browser": (FIX, "AI key used in the browser",
        "dangerouslyAllowBrowser sends your key to every visitor. They can spend your money.",
        "Call the AI from a server route and let the page call that route."),
    "service-role": (FIX, "Supabase service_role key in the code",
        "This key ignores all row level security.",
        "Create a new key in Supabase, delete this one, and keep the new one in a server-side variable."),
    "env-in-git": (FIX, ".env file is in git",
        "Everyone who can see the repo can read the values, also in old commits.",
        "Run: git rm --cached <file>. Add it to .gitignore, then change every key that was in it."),
    "password-in-code": (FIX, "Password written in the code",
        "Anyone who opens the code or the page source can read it.",
        "Check passwords on the server against a hash, or use a login service."),
    "secret-key-in-code": (FIX, "Secret key written in the code",
        "With this key someone can fake a login session.",
        "Read it from an environment variable and use a new value."),
    "sql-injection": (FIX, "Text is glued into a database query",
        "A visitor can type SQL into a form and read or delete your data.",
        "Pass values as parameters: execute('... WHERE id = ?', (id,))."),
    "jwt-not-checked": (FIX, "Login token is read but not verified",
        "Anyone can write their own token and become any user.",
        "Verify the signature with your key before you trust the content."),
    "shell-injection": (LOOK, "Text is glued into a shell command",
        "If any part comes from a user, they can run commands on your server.",
        "Pass a list instead: subprocess.run(['tool', name])."),
    "no-login-check": (LOOK, "No login check found",
        "This code changes data, and nothing in the file looks like a login or permission check.",
        "If it isn't meant for everyone, check the user first, then check that the data belongs to them."),
    "cors": (LOOK, "Any website may call this with the user's cookies",
        "Another site could act as your logged-in user.",
        "List your own web addresses instead of allowing all."),
    "debug": (LOOK, "Debug mode is on",
        "Error pages can show your code and settings to visitors.",
        "Turn it on with an environment variable, only on your computer."),
    "tls-off": (LOOK, "Certificate check is turned off",
        "Someone on the same network could read or change the traffic.",
        "Remove verify=False."),
    "eval": (LOOK, "Runs text as code",
        "If a user can influence that text, they control your app.",
        "Use json.loads / JSON.parse, or a list of allowed actions."),
    "missing-code": (LOOK, "The AI left out a piece of code",
        "A comment says the rest goes here, so something is probably missing.",
        "Compare with an older version, or ask for the complete file."),
    "placeholder": (LOOK, "Placeholder value still in the code",
        "This feature can't work until a real value is there.",
        "Read the value from an environment variable."),
}

SKIP = re.compile(r"(^|/)(node_modules|vendor|dist|build|\.next|venv|\.venv|site-packages|_*tests?_*|spec|e2e|fixtures?|examples?|docs?)/"
                  r"|(^|/)(test_[^/]*|[^/]*_test\.\w+|conftest\.py)$|\.(test|spec|min|bundle|stories)\.\w+$")
JS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".html")
ENV_FILE = re.compile(r"(^|/)\.env(\.(?!example|sample|template|dist|test|ci)\w+)*$")
SECRET_LINE = re.compile(r"^[ \t]*(?:export[ \t]+)?(?!(?:NEXT_PUBLIC|VITE|REACT_APP)_)\w*(?:KEY|SECRET|TOKEN|PASSWORD|PASS|DATABASE_URL|DB_URL|DSN)\w*[ \t]*=[ \t]*[\"']?[^\s\"'#]", re.M | re.I)
LOGIN = re.compile(r"auth|login|session|token|permission|current_?\w*user|getuser|verify|signature|webhook|api_?key|secret|password|clerk|captcha", re.I)
SQL = re.compile(r"\b(select\s.+\sfrom|insert\s+into|update\s.+\sset|delete\s+from)\b", re.I | re.S)
HOLE = "\0"  # stands for a piece of text that isn't fixed
# A hole where a value goes: name = '\0', LIKE '%\0, IN (\0, VALUES (\0. Table names and whole clauses are left out:
# they are nearly always built by the app itself.
VALUE_HOLE = re.compile(rf"(?:[=<>]|\blike|\bin\s*\(|\bvalues\s*\([^)]*)\s*['\"%]*{HOLE}", re.I)
SAFE_CALL = re.compile(r"^(int|float|len|bool)$|escape|quote", re.I)
IGNORE = "vibe-check: ignore"
MAX_SIZE = 1_000_000


def blank_comments(text):
    """Replace // and /* */ comments with spaces, so line numbers stay right. Strings are kept."""
    pattern = r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|`(?:\\.|[^`\\])*`|(?<!:)//[^\n]*|/\*.*?\*/|<!--.*?-->'
    keep = lambda m: m[0] if m[0][0] in "\"'`" else re.sub(r"[^\n]", " ", m[0])
    return re.sub(pattern, keep, text, flags=re.S)


def unsafe_sql(text):
    return SQL.search(text) and VALUE_HOLE.search(text)


def each(pattern, text, flags=0):
    for m in re.finditer(pattern, text, flags):
        yield text.count("\n", 0, m.start()) + 1, m


# ---- database rules ----

def check_firebase(text):
    text = blank_comments(text)
    for line, m in each(r"\ballow\s+([a-z,\s]+?)\s*(?::\s*if\s+true\s*)?;", text):
        writes = re.search(r"write|create|update|delete", m[1])
        yield line, "open-firebase" if writes else "public-firebase"


def check_firebase_json(text):
    for line, m in each(r'"\.(read|write)"\s*:\s*(?:true|"\s*true\s*")', blank_comments(text)):
        yield line, "open-firebase" if m[1] == "write" else "public-firebase"



def check_s3(text):
    """Yield (line, rule) for bucket policies that let everyone write.

    Only a parsed JSON policy counts: a public Principal ("*" or
    {"AWS": "*"}), Effect Allow, and an action that can write
    (s3:PutObject, s3:DeleteObject, s3:* ...). Public read-only policies,
    account-scoped principals, Deny statements and conditions that scope
    who may call (source account, organisation, IP range ...) are left
    alone, because a scanner with many false alarms gets ignored.
    """
    if '"Principal"' not in text or "s3:" not in text.lower():
        return
    try:
        policy = json.loads(text)
    except ValueError:
        return
    statements = policy.get("Statement") if isinstance(policy, dict) else None
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        return
    scoped = ("sourcearn", "sourceaccount", "principalorgid", "principalarn",
              "principalorgpaths", "sourceip", "sourcevpc", "sourcevpce",
              "username", "userid", "principaltype")
    principals = (m.start() for m in re.finditer(r'"Principal"', text))
    for statement in statements:
        at = next(principals, 0) if isinstance(statement, dict) and "Principal" in statement else 0
        if not at or "NotAction" in statement:
            continue
        if str(statement.get("Effect", "")).lower() != "allow":
            continue
        principal = statement.get("Principal")
        if isinstance(principal, dict):
            principal = principal.get("AWS", [])
        if principal != "*" and "*" not in (principal if isinstance(principal, list) else []):
            continue
        actions = statement.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        writes = any(
            isinstance(a, str) and any(
                fnmatch.fnmatchcase(target, a.lower())
                for target in ("s3:putobject", "s3:deleteobject"))
            for a in actions)
        if not writes:
            continue
        condition = statement.get("Condition")
        if isinstance(condition, dict) and any(
                key.rsplit(":", 1)[-1].lower() in scoped
                # "everyone except account X" is still everyone
                for operator, test in condition.items() if isinstance(test, dict) and "not" not in operator.lower()
                for key, value in test.items() if "0.0.0.0/0" not in str(value)):
            continue
        yield text.count("\n", 0, at) + 1, "public-s3-write"


def check_supabase(files):
    """files: [(path, text)] of every .sql file, in order. Yields (path, line, rule, detail)."""
    name = r'((?:"?\w+"?\.)?"?\w+"?)'
    clean = lambda n: n.replace('"', "").lower().removeprefix("public.")
    tables = {}
    for path, text in files:
        text = re.sub(r"--[^\n]*|/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m[0]), text, flags=re.S)
        events = [(m.start(), "create", m) for m in re.finditer(rf"(?<!')\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?{name}\s*\(", text, re.I)]
        events += [(m.start(), "drop", m) for m in re.finditer(rf"drop\s+table\s+(?:if\s+exists\s+)?{name}", text, re.I)]
        events += [(m.start(), "rls", m) for m in re.finditer(rf"alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?{name}\s+enable\s+row\s+level", text, re.I)]
        for start, kind, m in sorted(events, key=lambda e: e[0]):
            table = clean(m[1])
            if kind == "create" and "." not in table:
                tables.setdefault(table, (path, text.count("\n", 0, start) + 1))
            elif kind == "rls":
                tables[table] = None
            elif kind == "drop":
                tables.pop(table, None)
        for line, m in each(r"create\s+policy\b[^;]*;", text, re.I):
            if re.search(r"\bfor\s+(select|insert)\b|\bto\s+service_role\b|'service_role'", m[0], re.I):
                continue
            if re.search(r"(?:using|with\s+check)\s*\(\s*true\s*\)", m[0], re.I):
                yield path, line, "open-policy", ""
    for table, where in tables.items():
        if where:
            yield *where, "no-rls", table


# ---- JavaScript, TypeScript, HTML ----

PUBLIC_SECRET = (r"(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY)_\w*"
                 r"(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|PASSWORD|(?:OPENAI|ANTHROPIC|GEMINI|GROQ)\w*KEY)\w*")


def check_js(path, text, login_elsewhere):
    code = blank_comments(text)
    for line, m in each(r"dangerouslyAllowBrowser\s*:\s*true", code):
        yield line, "ai-key-in-browser"
    for line, m in each(r"\.(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe)\(\s*`([^`]*)`", code):
        # ${TABLE} in capitals is a constant, not something a user typed
        if unsafe_sql(re.sub(r"\$\{\s*[A-Z][A-Z0-9_]*\s*\}", "X", m[1]).replace("${", HOLE)):
            yield line, "sql-injection"
    for line, m in each(r"""(?i)(?:(?:password|passcode|passwd)(?:\.value)?|(?:password|passcode|passwd|\b(?:pw|pwd|pass|pin))(?:["']\))?\.value(?:\.trim\(\))?)\s*={2,3}\s*(["'])((?:(?!\1).){3,})\1""", code):
        if m[2].lower() not in ("undefined", "string", "password", "null", "true", "false"):
            yield line, "password-in-code"
    if not re.search(r"\bverify\w*\(", code):
        for line, m in each(r"\bjwt\.decode\(|\bjwtDecode\(|\bjwt_decode\(", code):
            if re.search(r"(^|/)(api|server|routes?|middleware)[/.]", path):
                yield line, "jwt-not-checked"
    for line, m in each(r"\bcors\(\s*\{([^}]*)\}", code):
        if re.search(r"origin\s*:\s*(true|[\"']\*[\"'])", m[1]) and re.search(r"credentials\s*:\s*true", m[1]):
            yield line, "cors"
    for line, m in each(r"(?<![\w.$])eval\((?!\s*(?:[\"')]|\w+\??\s*:))", code):
        yield line, "eval"
    next_route = re.search(r"(^|/)app/.*route\.[jt]sx?$", path)
    if next_route and not login_elsewhere and not LOGIN.search(code):
        for line, m in each(r"export\s+(?:async\s+)?(?:function|const)\s+(POST|PUT|PATCH|DELETE)\b", code):
            yield line, "no-login-check"
            break


# ---- Python ----

def fill(pattern, text, parts):
    parts = iter(parts)
    return re.sub(pattern, lambda m: template(next(parts, None)), text)


def template(node):
    """The text an expression builds, with a HOLE for every part that isn't fixed."""
    if isinstance(node, ast.Constant):
        return str(node.value)
    if isinstance(node, ast.Name) and (node.id.isupper() or "placeholder" in node.id):
        return node.id
    if isinstance(node, ast.JoinedStr):
        return "".join(template(v) for v in node.values)
    if isinstance(node, ast.FormattedValue):
        return template(node.value)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return template(node.left) + template(node.right)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        parts = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
        return fill(r"%(\(\w+\))?[sdr]", template(node.left), parts)
    if isinstance(node, ast.Call):
        name = getattr(node.func, "attr", getattr(node.func, "id", ""))
        if name == "format" and isinstance(node.func, ast.Attribute):
            return fill(r"\{[^{}]*\}", template(node.func.value), node.args)
        if SAFE_CALL.search(name):
            return "0"
    return HOLE


def is_true(node):
    return isinstance(node, ast.Constant) and node.value is True


def check_python(path, text):
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return
    nodes = list(ast.walk(tree))
    imports = {(getattr(n, "module", None) or "").split(".")[0] for n in nodes if isinstance(n, ast.ImportFrom)}
    imports |= {a.name.split(".")[0] for n in nodes if isinstance(n, ast.Import) for a in n.names}
    web = imports & {"flask", "fastapi", "starlette", "quart", "sanic"}
    asked = not web or bool(LOGIN.search(text))
    for n in nodes:
        if isinstance(n, ast.Call):
            name = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")
            owner = getattr(getattr(n.func, "value", None), "id", "")
            kw = {k.arg: k.value for k in n.keywords if k.arg}
            first = n.args[0] if n.args else None
            if name in ("execute", "executemany", "executescript", "raw") and isinstance(first, (ast.JoinedStr, ast.BinOp, ast.Call)) and unsafe_sql(template(first)):
                yield n.lineno, "sql-injection"
            if (owner == "os" and name in ("system", "popen") or owner == "subprocess" and is_true(kw.get("shell"))) and isinstance(first, (ast.JoinedStr, ast.BinOp, ast.Call)) and HOLE in template(first).lstrip(HOLE):
                yield n.lineno, "shell-injection"
            if owner == "jwt" and name == "decode" and "verify_signature" in ast.dump(n):
                options = kw.get("options")
                if isinstance(options, ast.Dict) and any(getattr(k, "value", "") == "verify_signature" and getattr(v, "value", True) is False
                                                         for k, v in zip(options.keys, options.values)):
                    yield n.lineno, "jwt-not-checked"
            if name == "run" and is_true(kw.get("debug")) and web:
                yield n.lineno, "debug"
            if owner in ("requests", "httpx", "session") and getattr(kw.get("verify"), "value", True) is False:
                yield n.lineno, "tls-off"
            if isinstance(n.func, ast.Name) and name in ("eval", "exec") and first is not None and not isinstance(first, ast.Constant):
                yield n.lineno, "eval"
            if is_true(kw.get("allow_credentials")) and "'*'" in ast.dump(kw.get("allow_origins", ast.Constant(0))):
                yield n.lineno, "cors"
        elif isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant):
            target = n.targets[0]
            key = getattr(target, "id", getattr(target, "attr", getattr(getattr(target, "slice", None), "value", "")))
            if path.endswith("settings.py") and key == "DEBUG" and n.value.value is True:
                yield n.lineno, "debug"
            if str(key).lower() == "secret_key" and isinstance(n.value.value, str) and n.value.value and (web or path.endswith("settings.py")):
                yield n.lineno, "secret-key-in-code"
        elif isinstance(n, ast.Compare) and isinstance(n.ops[0], ast.Eq) and web:
            left, right = n.left, n.comparators[0]
            if re.search(r"password|passcode", ast.unparse(left), re.I) and isinstance(right, ast.Constant) and isinstance(right.value, str) and len(right.value) > 2:
                yield n.lineno, "password-in-code"
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and not asked:
            for d in n.decorator_list:
                if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and (
                        d.func.attr in ("post", "put", "patch", "delete")
                        or d.func.attr == "route" and re.search(r"'(POST|PUT|PATCH|DELETE)'", ast.dump(d))):
                    yield n.lineno, "no-login-check"
                    asked = True
                    break


# ---- any file ----

def check_text(path, text):
    if re.search("PUBLIC_|VITE_|REACT_APP_|GATSBY_", text):
        # only where the value is set or used, not where a message mentions the name
        for line, m in each(rf"(?m)(?:^[ \t]*(?:export[ \t]+)?|\benv\.|\benv\[[\"'])({PUBLIC_SECRET})", text):
            yield line, "secret-in-browser", m[1]
    for line, m in each(r"\beyJ[\w-]{10,}\.(eyJ[\w-]{10,})\.[\w-]{10,}", text) if "eyJ" in text else ():
        try:
            payload = json.loads(base64.urlsafe_b64decode(m[1] + "=" * (-len(m[1]) % 4)))
        except ValueError:
            continue
        if isinstance(payload, dict) and payload.get("role") == "service_role" and payload.get("iss") != "supabase-demo":  # the same key in every local copy
            yield line, "service-role", ""
    if path.endswith(JS + (".py",)):
        for line, m in each(r"(?im)^\s*(?://|#|/\*|<!--|\{/\*)\s*\.\.\.\s*\(?(?:the\s+)?(?:rest|existing|other|remaining|previous|same)\b.*$", text) if "..." in text else ():
            yield line, "missing-code", ""
        for line, m in each(r"(?i)[\"'](?:<?your[-_ ](?:api|secret|openai|supabase|firebase|stripe)[-_ ](?:\w+[-_ ])?key(?:[-_ ]here)?>?)[\"']", text):
            yield line, "placeholder", ""


def git_files(root, *flags):
    out = subprocess.run(["git", "ls-files", "-z", *flags], cwd=root, capture_output=True, text=True, encoding="utf-8")
    return [p for p in out.stdout.split("\0") if p] if out.returncode == 0 else None


def scan(root):
    """[{rule, file, line, detail}], most serious first."""
    root = Path(root)
    tracked = git_files(root)
    if tracked is not None:
        paths = tracked + git_files(root, "-o", "--exclude-standard")
    else:
        paths = [p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() and ".git" not in p.parts]
    texts = {}
    for p in sorted(set(paths)):
        kind = p.endswith(JS + (".py", ".sql", ".rules", ".json")) or "/.env" in "/" + p
        if SKIP.search(p) or not kind:
            continue
        try:
            if (root / p).stat().st_size < MAX_SIZE:
                texts[p] = (root / p).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
    found = [("env-in-git", p, 1, "") for p in tracked or [] if ENV_FILE.search(p) and SECRET_LINE.search(texts.get(p, ""))]
    # one login check for all Next.js routes
    login_elsewhere = any(re.search(r"(^|/)(middleware|proxy)\.[jt]s$", p) and LOGIN.search(t) for p, t in texts.items())
    for p, text in texts.items():
        found += [(rule, p, line, detail) for line, rule, detail in check_text(p, text)]
        hits = ()
        if p.endswith(".rules.json"):
            hits = check_firebase_json(text)
        elif p.endswith(".json"):
            hits = check_s3(text)
        elif p.endswith(".rules"):
            hits = check_firebase(text)
        elif p.endswith(".py"):
            hits = check_python(p, text)
        elif p.endswith(JS):
            hits = check_js(p, text, login_elsewhere)
        found += [(rule, p, line, "") for line, rule in hits]
    if any(re.search(r"(^|/)supabase/", p) for p in paths):
        sql = [(p, t) for p, t in texts.items() if p.endswith(".sql")]
        found += [(rule, p, line, detail) for p, line, rule, detail in check_supabase(sql)]
    lines = {p: t.split("\n") for p, t in texts.items()}
    keep = [f for f in dict.fromkeys(found) if f[1] not in lines or IGNORE not in lines[f[1]][f[2] - 1]]
    order = list(RULES)
    keep.sort(key=lambda f: (RULES[f[0]][0] != FIX, order.index(f[0]), f[1], f[2]))
    return [dict(zip(("rule", "file", "line", "detail"), f)) for f in keep]


def score(found):
    """100 minus 20 for each kind of serious problem and 5 for each kind to look at."""
    rules = {f["rule"] for f in found}
    return max(0, 100 - sum(20 if RULES[r][0] == FIX else 5 for r in rules))


def grouped(found):
    groups = {}
    for f in found:
        groups.setdefault(f["rule"], []).append(f)
    return groups


def place(f):
    return f"{f['file']}:{f['line']}" + (f"  ({f['detail']})" if f["detail"] else "")


def report(found, limit=5):
    out = []
    for rule, hits in grouped(found).items():
        level, title, why, fix = RULES[rule]
        out.append(f"{level.upper()}  {title}")
        out += [f"    {place(f)}" for f in hits[:limit]]
        if len(hits) > limit:
            out.append(f"    and {len(hits) - limit} more")
        out += [f"  Why: {why}", f"  Fix: {fix}", ""]
    serious = len({f["rule"] for f in found if RULES[f["rule"]][0] == FIX})
    end = f"Score {score(found)}/100."
    if not found:
        end += " Nothing found. That doesn't prove the app is safe, it only means these mistakes aren't there."
    elif serious:
        end += f" Fix the {serious} serious problem{'s' if serious > 1 else ''} before you share the link."
    return "\n".join(out + [end])


def fix_prompt(found):
    if not found:
        return "Nothing to fix."
    out = ["Fix these problems in my project, one at a time. For each one: read the code first, tell me if it's a",
           "false alarm, make the smallest change that fixes it, and check that the app still works.",
           "Never print or repeat a secret value. If a key was exposed, tell me to replace it myself.", ""]
    for i, (rule, hits) in enumerate(grouped(found).items(), 1):
        _, title, why, fix = RULES[rule]
        out += [f"{i}. {title}. {why}", f"   Suggested fix: {fix}"] + [f"   - {place(f)}" for f in hits]
    return "\n".join(out)


def main(argv=None):
    p = argparse.ArgumentParser(prog="vibe-check", description="Find the mistakes AI-built apps ship with most.")
    p.add_argument("folder", nargs="?", default=".")
    p.add_argument("--prompt", action="store_true", help="print a prompt you can paste into your AI to fix everything")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    if not os.path.isdir(a.folder):
        p.error(f"{a.folder} is not a folder")
    found = scan(a.folder)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    if a.json:
        print(json.dumps({"score": score(found), "found": [{**f, "level": RULES[f["rule"]][0]} for f in found]}, indent=2))
    else:
        print(fix_prompt(found) if a.prompt else report(found))
    return int(any(RULES[f["rule"]][0] == FIX for f in found))


if __name__ == "__main__":
    sys.exit(main())
