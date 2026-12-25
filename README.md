# vibe-check

[![test](https://github.com/nabilaraf41/vibe-check/actions/workflows/test.yml/badge.svg)](https://github.com/nabilaraf41/vibe-check/actions/workflows/test.yml)

You built an app with AI and it works. Before you share the link, check that a stranger can't open your database.

![vibe-check finds five serious problems in a small example app](docs/report.png)

I ran it on 18 public apps made with an AI app builder. **3 of them had what look like real database passwords or master keys in their public code.** Three more had a login written in the page or weak keys in git.

## Use it

```
pip install git+https://github.com/nabilaraf41/vibe-check
vibe-check            # this folder
vibe-check --prompt   # a prompt you can paste into your AI to fix everything
vibe-check --json     # for scripts
```

It runs on your computer, only reads files, and sends nothing anywhere. No account, no AI, no dependencies. Python 3.10+. Secrets are never printed.

Try it on the [broken example](examples/broken-app): `vibe-check examples/broken-app`

### In Claude Code

```
/plugin marketplace add nabilaraf41/vibe-check
/plugin install vibe-check@vibe-check
/vibe-check
```

### On every push

```yaml
- run: pip install git+https://github.com/nabilaraf41/vibe-check && vibe-check .
```

The build fails only for "fix now" problems.

## What it finds

| Fix now | Look at |
|---|---|
| Firebase rules that let anyone write | Firebase rules that let anyone read |
| Supabase tables without row level security | Routes that change data with no login check |
| Supabase policies that are always true | Any website allowed, with cookies |
| Secrets in `VITE_` / `NEXT_PUBLIC_` variables | Debug mode left on |
| AI keys used in the browser | Certificate check turned off |
| `service_role` key in the code | `eval` on changing text |
| `.env` with secrets in git | Text glued into a shell command |
| Passwords and secret keys in the code | `// ... rest of the code` left by the AI |
| Text glued into SQL | `YOUR_API_KEY` still there |
| Login tokens read but not verified | |
| S3 buckets where anyone can upload or delete | |

The score starts at 100. Each kind of serious problem takes 20, each kind to look at takes 5.

If a finding is wrong, add `vibe-check: ignore` in a comment on that line. And please [open an issue](https://github.com/nabilaraf41/vibe-check/issues), so I can fix the rule.

## What it can't do

- **100 doesn't mean safe.** It means these mistakes aren't there. It can't see if user A can open user B's page.
- It reads JavaScript, TypeScript, Python, SQL, Firebase rules and S3 bucket policies. Other languages are skipped.
- It only sees rules that are in your repo. If you changed them in the Firebase or Supabase website, check there too.
- For passwords and API keys in old commits, use [secret-sweeper](https://github.com/nabilaraf41/secret-sweeper).

For a shop, or anything with health or money data, let a person who knows security look at it too.

## Licence

MIT
