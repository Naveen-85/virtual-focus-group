# Virtual Focus Group Tool — Python + Groq edition

A full-stack marketing tool that assembles a virtual focus group of up to 15
AI personas and gathers structured feedback on campaign creatives. This build
uses a **Python (FastAPI) backend**, a self-contained **HTML/JS frontend**, and
**Microsoft Entra ID (Azure AD) SSO**.

It adds **reproducibility guardrails** so a run shown to a colleague today gives
the same result when re-run in two days.

---

## What changed from the Node version

- Backend rewritten in **FastAPI** (`backend/main.py`). The HTTP contract is
  unchanged (`POST /api/feedback`, `GET /api/me`), so the HTML frontend works
  as before — plus new session endpoints.
- **Reproducibility**, three layers:
  1. **Deterministic prompts** — `temperature` pinned to `0` and the model
     version locked via `GROQ_MODEL`.
  2. **Fixed seed** — each run picks (or you enter) a session seed. The backend
     derives a stable per-persona seed from it (`sha256(seed:persona_id)`) and
     sends it to the API, so each member stays consistent across runs while
     differing from one another.
  3. **Save & replay** — a completed run is saved with its full inputs and
     outputs. Reloading it returns the stored result **verbatim** — no
     regeneration. This is the bulletproof guarantee.

> Note on limits: even with `temperature 0` and a seed, model APIs treat the
> seed as best-effort, so fresh re-runs are *highly stable* but not guaranteed
> bit-for-bit. The **save & replay** layer is what makes a repeat viewing
> exactly identical. The UI shows a "Reload" button for any saved session.

---

## Geography

Yes — geography is supported. Every persona has a `loc` field (e.g. New York,
London, Tokyo) editable in the per-card editor, and location is fed into each
member's prompt so it influences their feedback.

---

## Project structure

```
focus-group-tool/
├── backend/
│   ├── main.py            FastAPI app: auth + Groq proxy + sessions
│   ├── requirements.txt
│   └── .env.example
├── frontend-html/
│   ├── index.html         Self-contained HTML/JS app with MSAL + reproducibility UI
│   └── personas.json      Editable persona library (includes location)
└── infra/
    └── main.bicep         Azure infra (Key Vault + App Service Python 3.12 + Static Web App)
```

---

## Quick public demo with ngrok

For a fast public test (e.g. showing a colleague), run the app locally and
tunnel it with ngrok. The backend serves the HTML frontend on the same port,
so you only need **one tunnel**.

```bash
export GROQ_API_KEY=gsk_...
./run-ngrok.sh
```

The script:
1. Starts the FastAPI backend in **dev mode** (`AUTH_DISABLED=true`), which
   bypasses Microsoft SSO and serves the frontend at `/`.
2. Opens an ngrok tunnel **protected with basic auth** (it prints the username
   and password) so only people you share the credentials with can reach it.

Open the `https://…ngrok-free.app` URL ngrok prints, enter the basic-auth
credentials, and the tool loads straight into the build step — no login.

### Why dev mode, and the safety rule

ngrok hands you a public URL. With SSO bypassed, `/api/feedback` (and the
Groq key behind it) would be open to anyone who has the URL — which is why
the script wraps the tunnel in ngrok basic auth, and why the backend **refuses
to start** if `AUTH_DISABLED=true` is ever combined with
`ENVIRONMENT=production`. Use dev mode for testing only.

### Keeping SSO on instead

If you want to test the real login flow over ngrok, leave `AUTH_DISABLED` unset
and, each time ngrok gives you a URL, add it as a redirect URI in your Entra app
registration (`https://…ngrok-free.app`). A reserved ngrok domain (paid) avoids
re-adding the URI on every restart.

---



### Backend

```bash
cd backend
cp .env.example .env
# Fill in GROQ_API_KEY, AZURE_TENANT_ID, AZURE_CLIENT_ID
pip install -r requirements.txt
uvicorn main:app --reload --port 3001
# Runs on http://localhost:3001  (health: /health)
```

### HTML frontend

```bash
cd frontend-html
npx serve .
# Open http://localhost:3000
# In the browser console or a small <script>, set:
#   window.ENV_CLIENT_ID, window.ENV_TENANT_ID, window.API_BASE_URL
```

---

## Deploy to Azure

```bash
az group create --name focus-group-rg --location eastus

az deployment group create \
  --resource-group focus-group-rg \
  --template-file infra/main.bicep \
  --parameters \
    tenantId="<TENANT_ID>" \
    clientId="<CLIENT_ID>" \
    groqApiKey="<GROQ_KEY>"
```

Provisions Key Vault (with the Groq key as a secret), a Linux App Service
running **Python 3.12** with a managed identity + Key Vault reference, and a
Static Web App. Saved sessions persist under `/home/sessions` (the `/home`
mount survives restarts).

### Deploy the backend

```bash
cd backend
zip -r ../backend.zip . -x ".env*" "sessions/*"
az webapp deploy \
  --resource-group focus-group-rg \
  --name focus-group-tool-api \
  --src-path ../backend.zip --type zip
```

The App Service builds from `requirements.txt`
(`SCM_DO_BUILD_DURING_DEPLOYMENT=true`) and starts via the configured
`uvicorn main:app` command.

---

## API

| Method | Path                    | Auth | Purpose |
|--------|-------------------------|------|---------|
| GET    | `/health`               | no   | Liveness check |
| GET    | `/api/config`           | no   | Tells frontend whether SSO is required |
| POST   | `/api/feedback`         | yes  | Proxy to Groq (accepts `session_seed`, `persona_id`, `temperature`) |
| GET    | `/api/me`               | yes  | Caller profile from token |
| POST   | `/api/sessions`         | yes  | Save a completed session |
| GET    | `/api/sessions`         | yes  | List caller's saved sessions |
| GET    | `/api/sessions/{id}`    | yes  | Reload one session verbatim |

Sessions are namespaced per user (by token `oid`), so one user can't read
another's saved runs.

---

## Security notes

- The Groq API key never reaches the browser — it lives in Key Vault and
  is injected via managed identity.
- All `/api/*` routes require a valid Microsoft JWT, validated via JWKS.
- CORS locked to `ALLOWED_ORIGINS`; rate limit 50 req / 15 min per IP on
  `/api/feedback`.
- Security headers (`X-Content-Type-Options`, `X-Frame-Options`, HSTS in prod).
