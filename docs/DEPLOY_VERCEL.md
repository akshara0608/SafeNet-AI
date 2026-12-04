# Deploying SafeNet AI on Vercel (free)

| Piece | Service |
| --- | --- |
| Backend, dashboard, sign-in pages | Vercel Hobby (one Python function) |
| Database | Supabase free project (`docs/SUPABASE.md`) |
| Code and model file | GitHub with Git LFS |
| Browser extension | Loaded unpacked in Chrome |

The Hobby plan is for personal, non-commercial use only. A project that
earns money or serves a client needs Vercel Pro.

## How it is wired

- `index.py` at the project root is the entrypoint Vercel detects. It
  puts `backend/` and `ml/` on the import path and exposes the Flask
  `app` from `backend/app.py`. Every route, pages included, is served by
  that one function.
- `.python-version` pins Python 3.12 (Vercel supports 3.12 to 3.14).
- `vercel.json`:
  - `buildCommand` runs `scripts/fetch_model.py` (fails the build if the
    model is still a Git LFS pointer and `MODEL_URL` is not set) and
    `scripts/fetch_tranco.py` (checks the domain list).
  - `excludeFiles` keeps the 56 MB training dataset, the extension,
    docs and scripts out of the function bundle.
  - Security headers on every response.
- The app detects Vercel through the `VERCEL` environment variable:
  - trusts `X-Forwarded-For` for the client IP and sets `Secure` cookies;
  - sends webhook alerts before responding, because a function instance
    can be frozen as soon as the response is sent.

Estimated function size: about 280 MB of packages (Linux wheels of
numpy, scipy, pandas, scikit-learn, psycopg), 114 MB of model and 12 MB
of app code and data, so roughly 406 MB against Vercel's 500 MB limit
for Python. If a future dependency pushes it over, new projects can use
Vercel's large functions (beta, up to 5 GB).

## 1. Push to GitHub

1. Create a GitHub repository (private works when Git LFS is enabled on
   Vercel; it must be public only if you rely on `MODEL_URL`).
2. Install Git LFS (`git lfs install`) and make sure `.gitattributes`
   still tracks `ml/model/safenet_model_v2.pkl`.
3. Commit and push. On GitHub the model file should show as "Stored
   with Git LFS" and about 114 MB.

## 2. Create the Supabase database

Follow `docs/SUPABASE.md` and copy the **Transaction pooler** string
(port 6543).

## 3. Import the project into Vercel

1. In Vercel, **Add New**, **Project**, import the repository. Vercel
   detects Flask; leave the root directory as the repository root.
2. Before the first deploy, open **Settings**, **Git** and turn on
   **Git Large File Storage (LFS)**. Without it the build sees a pointer
   and stops (unless `MODEL_URL` is set).
3. **Settings**, **Environment Variables** (Production and Preview):

| Key | Value |
| --- | --- |
| `DATABASE_URL` | Supabase Transaction pooler string |
| `SAFENET_SECRET_KEY` | a long random string, e.g. the output of `python3 -c "import secrets; print(secrets.token_hex(32))"` |
| `SAFENET_ALLOW_SIGNUP` | `1` until your accounts exist, then `0` |
| `MODEL_URL` | optional: release asset link, only if not using Git LFS |

   Keep `SAFENET_SECRET_KEY` the same across deploys, or everyone is
   signed out.

4. Optional: **Settings**, **Functions**, set the function region to
   the one nearest your Supabase region.
5. Deploy.

## 4. Check the deployment

1. Build log: `Model OK` (or `Model downloaded:`) and `Tranco list OK`.
2. `https://<project>.vercel.app/api/health` returns 200 with
   `"model_loaded": true`. A 503 means the model did not load: check the
   function logs.
3. The function logs on first request show
   `Model loaded in Ns. Peak memory N MB`. Vercel Hobby functions have
   2 GB.
4. `/` redirects to `/login`. Create your account, scan
   `https://google.com` (Low) and
   `http://suspicious-banking-update.xyz/login.php` (High or Critical).
5. `curl https://<project>.vercel.app/api/threats` without signing in
   returns 401.

Vercel does not check `/api/health` before promoting a deploy. Deploy
from a branch first to get a Preview URL, run the checks there, then
merge to the production branch. If production breaks, use **Instant
Rollback** on the previous deployment.

## 5. Point the extension at it

1. Set `SAFENET_API_BASE` in `extension/config.js` to
   `https://<project>.vercel.app`. `manifest.json` already allows
   `https://*.vercel.app/*`; a custom domain needs its own entry.
2. `chrome://extensions`, Developer mode, **Load unpacked**, pick the
   `extension` folder.
3. In the dashboard, Integrations, **Generate token**, paste it in the
   popup's Account token section, and scan a page. The popup should say
   "Saved to your dashboard".

## Free plan limits

- Hobby includes 1,000,000 function invocations and 4 hours of active
  CPU a month. Waiting on the database does not count. A scan uses tens
  of milliseconds; each cold start (a new instance importing
  scikit-learn and loading the model) uses a few seconds. If a limit is
  exceeded, Hobby pauses that feature until the 30-day window resets.
- Function instances shut down when idle, so the first scan after a
  quiet period waits a few seconds for a cold start. No keep-awake
  pinger is needed (and pinging would only spend CPU hours).
- Rate limits and the result cache live in memory per function
  instance, so limits are approximate when several instances run.
- Supabase free projects pause after 1 week without database activity.

## Local development

```bash
pip install -r requirements.txt
```

```bash
python backend/app.py
```

Without `DATABASE_URL` the app uses SQLite in `backend/safenet.db`.

On macOS, AirPlay Receiver holds port 5000. Either turn it off in
System Settings, General, AirDrop & Handoff, or pick another port:

```bash
PORT=5055 python backend/app.py
```

With another port, set `SAFENET_API_BASE` in `extension/config.js` to
match and add that port to `host_permissions` in `manifest.json`.

Measured locally with the real model (Python 3.12): model load 0.7 s,
peak memory 423 MB, well inside Vercel Hobby's 2 GB.
`vercel dev` also works (Vercel CLI 48.2.10 or newer).
