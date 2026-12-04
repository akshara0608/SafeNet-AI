# CI/CD

`.github/workflows/ci-cd.yml` runs on every pull request, on every push
to `main`, and on demand (Actions tab, **CI/CD**, **Run workflow**).

## What runs

| Job | When | What it checks |
| --- | --- | --- |
| App tests (sqlite) | every run | `tests/test_multiuser.py`: sign-up, login, per-user data, tokens, CSRF, rate limits, account deletion |
| App tests (postgres) | every run | the same tests against PostgreSQL 16, like Supabase in production |
| Model smoke test | every run | `tests/test_model_smoke.py`: the real model loads and scores a phishing URL high and a known site low |
| Extension checks | every run | `manifest.json` is valid, the JavaScript parses, `config.js` points at production |
| Deploy to Vercel production | push to `main` or manual run on `main`, only if all of the above pass | see below |

## How a deploy works

1. `vercel deploy --prod --skip-domain` builds a production deployment
   without giving it the public domain, so users still see the old one.
2. The workflow checks that deployment through Vercel's protection
   bypass (`vercel curl`): the model loads, `/privacy` opens and a
   phishing URL scores 70 or more.
3. Only then `vercel promote` moves https://safenet-ai-rosy.vercel.app to
   the new deployment, and the workflow checks the live site.

If step 2 fails, the live site is not touched. If the live check in
step 3 fails, roll back in Vercel: **Deployments**, open the previous
production deployment, **Promote**.

Pull requests are tested but not deployed.

The model is stored with Git LFS. The workflow caches it, so the 119 MB
download from GitHub happens only when the model changes.

## One-time setup

Only one secret is needed: a Vercel access token.

1. Sign in to Vercel as the account that owns the `safenet-ai` project.
2. Open https://vercel.com/account/settings/tokens.
3. Create a token:
   - Name: `github-actions-safenet`
   - Scope: the `team-safe-net` team
   - Expiration: your choice (when it expires, deploys fail until you
     add a new one)
4. Copy the token. It is shown only once.
5. In GitHub, open the repository, **Settings**, **Secrets and
   variables**, **Actions**, **New repository secret**.
   - Name: `VERCEL_TOKEN`
   - Secret: the token

Or with the GitHub CLI (it prompts for the value, so the token is not
saved in your shell history):

```bash
gh secret set VERCEL_TOKEN --repo akshara0608/SafeNet-AI
```

The Vercel team and project IDs are in the workflow file. They are
identifiers, not secrets.

Setting a secret needs admin access to the repository.

## Protection bypass

`vercel curl` adds a **Protection Bypass for Automation** secret to the
Vercel project the first time it runs. It lets the workflow open a
deployment that is still behind Vercel Authentication. To see or revoke
it: Vercel project, **Settings**, **Deployment Protection**.

## Running the tests locally

```bash
python tests/test_multiuser.py
```

```bash
python tests/test_model_smoke.py
```

Both use a fresh SQLite database when `SAFENET_DB_PATH` points to a new
file, or PostgreSQL when `DATABASE_URL` is set. Use an empty database:
the tests create fixed accounts.
