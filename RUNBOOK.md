# RUNBOOK.md

## Start locally

1. `npm ci`
2. Make a Python venv and install `ml/requirements.txt` and `api/requirements.txt`.
3. Terminal 1: `uvicorn api.index:app --reload --port 8000`
4. Terminal 2: `npm run dev`, then open http://localhost:3000

## Stop

Press Ctrl+C in both terminals.

## Deploy

Vercel deploys `main` on push. Preview deploys build for every branch.
The Python function is `api/index.py`. `vercel.json` sets its timeout and the cron.

## Roll back

In the Vercel dashboard, open the project, pick the last good deployment and choose Promote to Production.
In git, revert the bad merge commit on `main` and push.

## Check health

- `GET /api/health` returns model status, `supabase_configured` and `fetches_submitted_urls: false`.
- `POST /scan` with `{"url": "https://github.com/python/cpython"}` returns a verdict.
- CI job "Live deployment checks" runs `ml/tests/test_live_deployment.py` after each push to `main`.

## Rotate a key (owner steps)

1. Make the new value in the provider (Supabase dashboard, or a new random string for `CRON_SECRET` and `IP_HASH_SALT`).
2. Set it in Vercel under Project Settings, Environment Variables.
3. Set it in GitHub repo secrets if the keep-alive workflow uses it (`SUPABASE_URL`, `SUPABASE_ANON_KEY`).
4. Redeploy. Then revoke the old value.
5. Note: a new `IP_HASH_SALT` breaks grouping of old log rows by IP. That is expected.

## Common errors

- `/scan` returns 401 HTML: the gateway called a protected deployment URL. See SECURITY.md, Host header finding.
- `/scan` returns 429: the rate limit was hit. Through the gateway all users share the gateway function IP bucket. A per user limit needs the real client IP forwarded by the gateway.
- Build fails on bundle size: the Python bundle is near the Vercel 250 MB limit. Run the bundle size script.
- Model fails to load: scikit-learn or numpy versions differ between `api/` and `ml/` requirements.
