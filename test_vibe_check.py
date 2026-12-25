import base64
import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import vibe_check as v


def token(role):
    part = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return ".".join([part({"alg": "HS256"}), part({"role": role, "iss": "supabase"}), "signature123"])


# rule: [(file, code that must be found)], [(file, code that must be left alone)]
CASES = {
    "open-firebase": (
        [("firestore.rules", "match /a/{x} { allow read, write: if true; }"), ("storage.rules", "allow write;"),
         ("database.rules.json", '{"rules": {".write": true}}')],
        [("firestore.rules", "allow write: if request.auth.uid == x;\n// allow write: if true;"),
         ("firestore.rules", "allow read: if true;"), ("database.rules.json", '{"rules": {".write": "auth != null"}}')]),
    "public-firebase": (
        [("firestore.rules", "allow read: if true;"), ("firestore.rules", "allow get, list;")],
        [("firestore.rules", "allow read: if request.auth != null;")]),
    "no-rls": (
        [("supabase/a.sql", "create table public.notes (id int);"),
         ("supabase/a.sql", "drop table if exists notes;\ncreate table notes (id int);")],
        [("supabase/a.sql", 'create table "public"."notes" (id int);\nALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;'),
         ("supabase/a.sql", "create table notes (id int);\ndrop table notes;"),
         ("supabase/a.sql", "create table private.notes (id int);"),
         ("supabase/a.sql", "execute 'create table notes (id int)';"),
         ("db/a.sql", "create table notes (id int);")]),
    "open-policy": (
        [("supabase/a.sql", 'create policy "x" on notes for all using (true);'),
         ("supabase/a.sql", 'create policy "x" on notes for delete to authenticated using ( TRUE );')],
        [("supabase/a.sql", 'create policy "x" on notes for select using (true);'),
         ("supabase/a.sql", 'create policy "x" on notes for update using (auth.uid() = user_id);'),
         ("supabase/a.sql", 'create policy "x" on notes for all to service_role using (true);'),
         ("supabase/a.sql", "create policy x on notes for all using (auth.role() = 'service_role') with check (true);")]),
    "public-s3-write": (
        [("bucket-policy.json", '{"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:PutObject", "Resource": "arn:aws:s3:::b/*"}]}'),
         ("policy.json", '{"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": ["s3:GetObject", "s3:DeleteObject"]}]}'),
         ("policy.json", '{"Statement": {"Effect": "Allow", "Principal": {"AWS": ["arn:aws:iam::123456789012:root", "*"]}, "Action": "s3:*"}}'),
         ("policy.json", '{"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:PutObject", "Condition": {"StringLike": {"aws:Referer": "https://example.com/*"}}}]}'),
         ("policy.json", '{"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:PutObject", "Condition": {"StringNotEquals": {"aws:SourceAccount": "1"}}}]}'),
         ("policy.json", '{"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:PutObject", "Condition": {"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}}}]}')],
        [("bucket-policy.json", '{"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}]}'),
         ("policy.json", '{"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:root"}, "Action": "s3:PutObject"}]}'),
         ("policy.json", '{"Statement": [{"Effect": "Deny", "Principal": "*", "Action": "s3:PutObject"}]}'),
         ("policy.json", '{"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:PutObject", "Condition": {"StringEquals": {"aws:SourceAccount": "123456789012"}}}]}'),
         ("policy.json", '{"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:PutObject", "Condition": {"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}}}]}'),
         ("package.json", '{"name": "app", "scripts": {"put": "s3:PutObject"}}')]),
    "secret-in-browser": (
        [(".env.example", "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY="), ("src/a.ts", "import.meta.env.VITE_OPENAI_API_KEY"),
         ("src/a.ts", "process.env['REACT_APP_DB_PASSWORD']")],
        [(".env.example", "NEXT_PUBLIC_SUPABASE_ANON_KEY=\nOPENAI_API_KEY="), ("src/a.ts", "import.meta.env.VITE_API_URL"),
         ("src/a.ts", "console.error('Remove VITE_OPENAI_API_KEY')"), (".env.example", "# VITE_OPENAI_API_KEY=")]),
    "ai-key-in-browser": (
        [("src/a.ts", "new OpenAI({ apiKey, dangerouslyAllowBrowser: true })")],
        [("src/a.ts", "new OpenAI({ apiKey }) // never dangerouslyAllowBrowser: true")]),
    "service-role": (
        [("src/a.js", f"const key = '{token('service_role')}'")],
        [("src/a.js", f"const key = '{token('anon')}'")]),
    "password-in-code": (
        [("index.html", "<script>if (input.value === 'x' || password === 'letmein') go()</script>"),
         ("index.html", "<script>if (document.getElementById('password').value.trim() === 'letmein') go()</script>"),
         ("index.html", "<script>if ($('pw').value==='letmein') go()</script>"),
         ("app.py", "import flask\nif request.form['password'] == 'letmein': pass")],
        [("src/a.ts", "if (type === 'password') x()"), ("src/a.ts", "if (password === confirm) x()"),
         ("src/a.ts", "if (result.pass === 'skipped' || $('pw').value === $('pw2').value) x()"),
         ("src/a.ts", "if (passwordScreen === 'verify') x()"),
         ("src/a.ts", "if (typeof password === 'string') x()"), ("tests/a.ts", "password === 'letmein'")]),
    "secret-key-in-code": (
        [("app.py", "from flask import Flask\napp.config['SECRET_KEY'] = 'dev123'"), ("site/settings.py", "SECRET_KEY = 'abc'")],
        [("app.py", "from flask import Flask\napp.secret_key = os.environ['SECRET_KEY']")]),
    "sql-injection": (
        [("a.py", "db.execute(f\"SELECT * FROM users WHERE name = '{name}'\")"),
         ("a.py", "db.execute('DELETE FROM users WHERE id = ' + uid)"), ("a.py", "db.execute('SELECT a FROM b WHERE c = %s' % c)"),
         ("a.py", "db.execute('SELECT a FROM b WHERE c LIKE \"%{}%\"'.format(c))"),
         ("a.py", "db.execute(f'INSERT INTO a (b, c) VALUES (1, {c})')"),
         ("a.js", "db.query(`SELECT * FROM users WHERE id = ${id}`)")],
        [("a.py", "db.execute('SELECT * FROM users WHERE id = ?', (uid,))"),
         ("a.py", "db.execute(f'SELECT * FROM {TABLE} WHERE id = ?', (uid,))"),
         ("a.py", "db.execute(f'SELECT {cols} FROM {quote(table)} WHERE {where} LIMIT {int(n)}', args)"),
         ("a.py", "db.execute('SELECT * FROM a WHERE b = {}'.format(int(n)))"),
         ("a.py", "db.execute(f'SELECT a FROM b WHERE c IN ({placeholders})', ids)"),
         ("a.js", "db.query(`SELECT * FROM users WHERE id = $1`, [id])"), ("a.js", "sql`SELECT * FROM users WHERE id = ${id}`")]),
    "jwt-not-checked": (
        [("a.py", "import jwt\njwt.decode(t, options={'verify_signature': False})"), ("api/me.js", "const user = jwt.decode(token)")],
        [("a.py", "import jwt\njwt.decode(t, key, algorithms=['HS256'], options={'verify_signature': True})"),
         ("api/me.js", "jwt.verify(token, key); jwt.decode(token)"), ("src/profile.js", "jwtDecode(token).name")]),
    "shell-injection": (
        [("a.py", "import os\nos.system(f'convert {name}')"), ("a.py", "import subprocess\nsubprocess.run('ls ' + d, shell=True)")],
        [("a.py", "import subprocess\nsubprocess.run(['ls', d])"), ("a.py", "import os\nos.system('cls')")]),
    "no-login-check": (
        [("app/api/posts/route.ts", "export async function DELETE(req) { await db.remove(req.id) }"),
         ("a.py", "from fastapi import FastAPI\n@app.post('/x')\ndef x(): pass"),
         ("a.py", "from flask import Flask\n@app.route('/x', methods=['POST'])\ndef x(): pass")],
        [("app/api/posts/route.ts", "export async function GET() {}"),
         ("app/api/posts/route.ts", "export async function POST() { const s = await getSession() }"),
         ("a.py", "from fastapi import FastAPI\n@app.post('/x')\ndef x(user=Depends(current_user)): pass"),
         ("a.py", "@thing.post('/x')\ndef x(): pass")]),
    "cors": (
        [("a.js", "app.use(cors({ origin: '*', credentials: true }))"),
         ("a.py", "app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True)")],
        [("a.js", "app.use(cors({ origin: 'https://me.com', credentials: true }))"),
         ("a.py", "app.add_middleware(CORSMiddleware, allow_origins=['*'])")]),
    "debug": (
        [("app.py", "from flask import Flask\napp.run(debug=True)"), ("site/settings.py", "DEBUG = True")],
        [("app.py", "from flask import Flask\napp.run()"), ("site/settings.py", "DEBUG = env('DEBUG')"), ("a.py", "DEBUG = True")]),
    "tls-off": (
        [("a.py", "import requests\nrequests.get(u, verify=False)")], [("a.py", "import requests\nrequests.get(u, verify=True)")]),
    "eval": (
        [("a.py", "eval(text)"), ("a.js", "const x = eval(text)")],
        [("a.py", "model.eval()\nast.literal_eval(x)"), ("a.js", "page.eval(x); // eval(x)"), ("a.ts", "interface R { eval(\n script: string): void }")]),
    "missing-code": (
        [("a.js", "function x() {\n  // ... rest of the code\n}"), ("a.py", "x = 1\n# ... existing code ...")],
        [("a.js", "// the rest of the list is sorted\nconst y = {...rest}")]),
    "placeholder": (
        [("a.js", "const key = 'YOUR_API_KEY'"), ("a.py", "key = 'your-openai-api-key-here'")],
        [("a.js", "const key = process.env.API_KEY // your api key")]),
}


class Rules(unittest.TestCase):
    def scan(self, files, git=False):
        with tempfile.TemporaryDirectory() as tmp:
            for name, text in files:
                path = Path(tmp, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            if git:
                subprocess.run(["git", "init", "-q"], cwd=tmp, check=True)
                subprocess.run(["git", "add", "-f", "."], cwd=tmp, check=True, capture_output=True)
            return v.scan(tmp)

    def test_every_rule_has_both_kinds_of_example(self):
        self.assertEqual(set(CASES) | {"env-in-git"}, set(v.RULES))

    def test_finds_the_bad_ones(self):
        for rule, (bad, _) in CASES.items():
            for file, code in bad:
                with self.subTest(rule=rule, code=code):
                    self.assertIn(rule, [f["rule"] for f in self.scan([(file, code)])])

    def test_leaves_the_good_ones_alone(self):
        for rule, (_, good) in CASES.items():
            for file, code in good:
                with self.subTest(rule=rule, code=code):
                    self.assertNotIn(rule, [f["rule"] for f in self.scan([(file, code)])])

    def test_env_file_in_git(self):
        found = self.scan([(".env", "API_KEY=x1"), ("web/.env.local", "export DB_PASSWORD='a'"),
                           ("b/.env", "PORT=80\nSECRET=\nVITE_ANON_KEY=x"), (".env.example", "KEY=x")], git=True)
        self.assertEqual([(f["rule"], f["file"]) for f in found], [("env-in-git", ".env"), ("env-in-git", "web/.env.local")])

    def test_rls_in_a_later_file_counts(self):
        self.assertEqual(self.scan([("supabase/1.sql", "create table a (id int);"),
                                    ("supabase/2.sql", "alter table a enable row level security;")]), [])

    def test_line_numbers_and_ignore(self):
        code = "/* one\ntwo */\nconst a = eval(b)\nconst c = eval(d) // vibe-check: ignore\n"
        self.assertEqual([(f["rule"], f["line"]) for f in self.scan([("a.js", code)])], [("eval", 3)])

    def test_s3_line_after_other_statements(self):
        policy = {"Statement": [{"Effect": "Deny", "NotPrincipal": "a", "Action": "s3:*"},
                                {"Effect": "Allow", "Principal": "*", "Action": "s3:PutObject"}]}
        self.assertEqual([f["line"] for f in self.scan([("policy.json", json.dumps(policy, indent=1))])], [10])

    def test_never_prints_a_secret(self):
        key = token("service_role")
        found = self.scan([("a.js", f"k = '{key}'; if (password === 'hunter22') {{}}")])
        for text in (v.report(found), v.fix_prompt(found), json.dumps(found)):
            self.assertNotIn(key[:20], text)
            self.assertNotIn("hunter22", text)

    def test_score_and_exit_code(self):
        self.assertEqual(v.score([]), 100)
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()) as out:
            self.assertEqual(v.main([tmp]), 0)
            Path(tmp, "a.js").write_text("eval(x)")
            self.assertEqual(v.main([tmp]), 0)  # "look at" doesn't fail a build
            Path(tmp, "b.js").write_text("db.query(`DELETE FROM a WHERE b = ${c}`)")
            self.assertEqual(v.main([tmp, "--json"]), 1)
        self.assertIn('"score": 75', out.getvalue())


if __name__ == "__main__":
    unittest.main()
