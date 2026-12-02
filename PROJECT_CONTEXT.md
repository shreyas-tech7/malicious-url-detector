# PROJECT_CONTEXT.md

## Purpose

A web app that scores a URL string for phishing or malware risk with a small ML model.
It also checks a file hash and a few header bytes against a known bad hash list.
It never fetches the submitted URL and never takes a file upload.

## Stack

- Next.js 16 App Router (UI and gateway routes), TypeScript, Tailwind 3.
- Python 3.12 FastAPI function on Vercel for inference (scikit-learn HistGradientBoosting).
- Supabase (optional) for the prediction log, the hash corpus and a shared rate limit counter.
- Vercel hosting with a daily cron for `/api/refresh-hashes`.

## Where things live

- UI and gateway: `app/`, `lib/inference.ts`.
- Inference API: `api/index.py`.
- ML code, tests and model: `ml/`.
- Database schema: `supabase/schema.sql`.
- Security write up: `SECURITY.md`. Privacy notes: `PRIVACY.md`. Model notes: `MODEL_CARD.md`.

## Current state (2026-12-02)

- Build, lint and typecheck pass. 123 Python unit tests pass.
- Last production deploy on Vercel: 2026-09-29. A preview build on 2026-10-19 failed.
- The Supabase variables on Vercel point to no project in the current Supabase org. The app runs without Supabase (local rate limit, no logging).
- 17 open Dependabot PRs. See the cleanup PR and RESULT.md for the merge or close list.

## Next work

1. Forward the real client IP from the gateway to the Python function so `/scan` users do not share one rate limit bucket.
2. Bump scikit-learn, numpy and scipy together in both requirement files and re-verify the model.
3. Decide whether to reconnect Supabase or remove its env vars and the keep-alive workflow.
