# AGENTS.md

Every agent (Claude Code, Cowork, Codex, Hermes) reads this file before it does anything.
Confirm with this first line in your reply: "Read AGENTS.md (version <date>)."

AGENT-RULES START (version 2026-11-30)
These are stand-in rules. The agents-kit installer replaces everything between the
START and END lines with the current shared rules. Do not edit this block by hand.

1. Do not ask questions. If something is not clear, write your assumption and continue.
2. Do not stop until you have a deliverable result.
3. Use free tools and free tiers only. Do not spend money.
4. Skip any step that needs a key, a sign-in or a payment. List it under "Manual steps".
5. Never commit secrets. Keys go in .env (git ignored). List every key in .env.example.
6. Ask before you delete files, rewrite history or change anything you cannot undo.
7. Write the least code that works. Test each step before the next step.
8. Record each real choice (stack, service, data model) in DECISIONS.md.
9. Keep README.md and PROJECT_CONTEXT.md true when setup or commands change.
10. End with a plain recap: what works, what is left, Manual steps.
AGENT-RULES END

## Project notes

Put rules that are only for this project below this line. The installer keeps them.

- Read PROJECT_CONTEXT.md next, then DECISIONS.md and SECURITY.md.
- The service classifies the URL string only. Never add code that fetches, resolves or renders a submitted URL.
- The scikit-learn, numpy and scipy pins in `api/requirements.txt` and `ml/requirements.txt` must match. Bump them together and re-verify the model.
- Validation lives in two places on purpose: `lib/inference.ts` and `api/index.py`. Change both.

### Commands

| Job | Command |
| --- | --- |
| Install (Node) | `npm ci` |
| Install (Python) | `python -m venv ml/.venv && ml/.venv/bin/pip install -r ml/requirements.txt -r api/requirements.txt httpx` |
| Lint | `npm run lint` |
| Typecheck | `npm run typecheck` |
| Test | `ml/.venv/bin/python -m pytest ml/tests -q --ignore=ml/tests/test_live_deployment.py` |
| Live checks | `LIVE_BASE_URL=https://... pytest ml/tests/test_live_deployment.py` |
| Build | `npm run build` |
| Bundle size | `node scripts/check-bundle-size.mjs --threshold-mb 230` |
| Run locally | `uvicorn api.index:app --port 8000` then `npm run dev` |

### Folder map

- `app/`: Next.js UI and the gateway routes `/scan` and `/check`.
- `lib/inference.ts`: gateway validation and the backend host allow list.
- `api/index.py`: FastAPI inference function served at `/api/*` on Vercel.
- `ml/`: features, training, evaluation, signatures, tests and the committed model in `ml/artifacts/`.
- `supabase/schema.sql`: tables, RLS policies and RPC functions.
- `scripts/`: bundle size check.
- `.github/workflows/`: CI and the Supabase keep-alive.
