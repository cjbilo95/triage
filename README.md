# Sign-In & Access Log Triage Workbench

An **AI-assisted cybersecurity portfolio project** for triaging synthetic sign-in and access logs against a human-readable Markdown escalation playbook. It ships with both an **interactive SOC web workbench** (React + Express + Node.js 22) and a **standalone Python CLI** (`analyze_logs.py`) implementing the exact same detection logic and safety guardrails.

- **Live Demo:** [https://sign-in-log-triage-cli.ai.studio](https://sign-in-log-triage-cli.ai.studio)
- **Portfolio & Synthetic Data Notice:** This is an AI-assisted demonstration project designed **exclusively for synthetic security data** (such as the bundled `sample_logs.json`). Do not upload production credentials, personal data, or live corporate logs without completing your organization's security review.
- **Advisory Only:** Strictly decision-support for human analysts. It **never** executes automated account lockouts, password resets, token revocations, or IAM/security policy changes.

---

## Features

### Interactive Web Workbench
- **Alerts to Review Queue:** Incidents sorted by preliminary severity, with clear separation between **Incident Severity** and **Investigation Status**.
- **Full SOC Incident View:** Displays triggered detection rules, supporting evidence timestamps, missing information, interactive investigation checklist with beginner-friendly fix guides, advisory-only escalation actions, analyst notes, event timeline, and sanitized AI prompt previews.
- **Manual Analyst Controls:** Analysts can manually override investigation status and add notes per incident (saved in browser `localStorage` and automatically reflected in exported Markdown reports).
- **Sign-In Logs, Playbook & Known People Editors:** Upload/edit JSON or CSV logs, inspect redacted fields and dropped routine noise, edit `playbook.md`, and inspect `known_context.csv` user profiles.
- **Report Export & Self-Tests:** Generates a live Markdown `threat_brief.md` report and runs 9 automated pipeline verification checks inside the UI.
- **Graceful No-Key Demo Mode:** Deterministic rule filtering, analyst controls, report export, and all 9 checks work immediately without any API key.
- **Production Hardening:** React `ErrorBoundary`, safe HTTP/JSON response handling, `/api/health` endpoint, JSON `404` handling for unknown `/api/*` paths, bounded IP rate limiting on live AI reviews, and Node.js 22 `Dockerfile`.

### Standalone Python CLI
- **Zero-dependency Stage 1 Mode:** Runs deterministic pre-filtering, secret redaction, report generation, and unit tests using Python 3.10+ stdlib only.
- **Optional Stage 2 AI Assessment:** Supports OpenAI (`gpt-4o-mini`) or Gemini (`gemini-3.5-flash-lite`) via `requirements.txt` and environment variables.
- **Full Feature Parity:** Uses the exact same escalation playbook, severity/status separation, missing-context guardrail, and report format as the web application.

---

## Technical Architecture

```text
Sign-In Logs (JSON / CSV) + known_context.csv + playbook.md
                    │
                    ▼
   ┌──────────────────────────────────────────┐
   │  Stage 1: Deterministic Engine           │
   │  • Python CLI: analyze_logs.py           │
   │  • Web API:    triagePipeline.ts (Node)  │
   │  - Normalize fields & strip secrets      │
   │  - Escape XML / delimit untrusted data   │
   │  - Two-axis & per-user anomaly rules     │
   │  - Overlapping context lookback          │
   │  - Preliminary severity & initial status │
   └──────────────────────────────────────────┘
                    │
                    ▼
   ┌──────────────────────────────────────────┐
   │  Stage 2: Optional AI Assessment         │
   │  - Full playbook.md (no RAG/chunking)    │
   │  - Matching known_context.csv rows       │
   │  - Structured JSON schema output         │
   │  - Rate-limited public AI endpoint       │
   └──────────────────────────────────────────┘
                    │
                    ▼
   ┌──────────────────────────────────────────┐
   │  Programmatic Guardrails                 │
   │  - Validate evidence IDs & playbook refs │
   │  - Non-empty missing_facts sets status   │
   │    to "Needs Additional Context"         │
   │    WITHOUT downgrading incident severity │
   └──────────────────────────────────────────┘
                    │
                    ▼
   Web UI (React + Vite + Tailwind v4) / threat_brief.md
```

### Repository Structure
- `src/` — React 19 + TypeScript + Tailwind CSS v4 frontend (`App.tsx`, `IncidentDetail.tsx`, `ErrorBoundary.tsx`, `MarkdownView.tsx`, `PersonProfileCard.tsx`, `taskRunner.ts`).
- `server.ts` — Express API server (`GET /api/health`, `GET /api/workspace`, `POST /api/run-stage1`, `POST /api/run-stage2`, `POST /api/report`, `POST /api/run-tests`) running directly on Node.js 22 with zero Python runtime dependency.
- `triagePipeline.ts` — Native TypeScript mirror of `analyze_logs.py` and the 9-test verification suite for the web backend.
- `analyze_logs.py` — Standalone Python 3.10+ CLI implementing the full advisory triage pipeline.
- `test_pipeline.py` — Python stdlib `unittest` suite (9 tests).
- `playbook.md` — Human-readable Markdown escalation playbook (Rules 1–5 + No-Guessing Policy).
- `known_context.csv` — Synthetic directory of user roles, home timezones, home countries, known devices, and corporate VPN exit IPs.
- `sample_logs.json` — Synthetic 25-event log dataset containing routine logins, a 6-user password spray, a cross-midnight MFA takeover sequence, an after-hours admin login, embedded fake secrets, and a prompt-injection attempt.
- `threat_brief.md` — Example generated Stage 1 Markdown report.
- `Dockerfile` & `.dockerignore` — Multi-stage Node 22 Alpine container configuration for standalone public deployment.
- `requirements.txt` — Optional Python SDK dependencies (`openai`, `google-genai`).

---

## Detection Logic & SOC Workflow

### Separated Incident Severity vs. Investigation Status

A potentially critical or high-impact alert **must retain its preliminary severity** even when additional context is needed. Missing facts affect **Investigation Status**, never **Severity**.

- **Incident Severity:** `Critical`, `High`, `Medium`, `Low`, `Undetermined`
- **Investigation Status:** `Pending Review`, `Under Investigation`, `Needs Additional Context`, `Escalated`, `Resolved`, `False Positive`

### Playbook Rules & Guardrails
- **Rule 1 — Password Spray / Multi-User Credential Stuffing:** Two-axis aggregation across distinct users by `source_ip`, `/24` IPv4 (`/48` IPv6) subnet, and target `resource` (`>= 5` distinct users failing within 6 hours).
- **Rule 2 — MFA Fatigue / Cross-Midnight Brute Force & Takeover:** Per-user failure bursts (`>= 3` within 6 hours), new country/device, impossible travel (`> 900 km/h`), and overlapping context lookback (minimum trailing 6 hours) so attacks crossing UTC midnight remain unified.
- **Rule 3 — After-Hours Privileged / Admin Login:** Flags privileged actions (`admin_login`, `role_assumption`, `iam_change`) outside local business hours (`08:00–18:00 Mon–Fri` in the user's `home_timezone`). Missing on-call or ticket context sets `investigation_status = "Needs Additional Context"` without downgrading severity.
- **Rule 4 — Impossible Travel / New Country Sign-In:** Detects sign-ins faster than `900 km/h` or outside expected `home_country`. Unverified travel or VPN usage sets `investigation_status = "Needs Additional Context"` without downgrading severity.
- **Rule 5 — Sensitive Account Lifecycle Changes:** Flags `mfa_reset`, `password_change`, `recovery_email_change`, and `api_key_created`, especially near authentication failures or from unfamiliar IPs/devices.
- **No-Guessing Guardrail (Programmatic):** Whenever `missing_facts` is non-empty in Stage 2 output, both `analyze_logs.py` and `triagePipeline.ts` force `investigation_status = "Needs Additional Context"` while **preserving** the incident's `severity`.
- **Sanitization & Prompt-Injection Defense:** Drops credential/token/cookie keys, redacts secret value patterns, escapes XML delimiters, and wraps untrusted log data inside `<untrusted_log_data>` tags.

---

## Security & Rate Limiting

- **No Secrets in Code:** API keys are read strictly from server-side environment variables (`GEMINI_API_KEY` / `OPENAI_API_KEY`). `.env` files are excluded via `.gitignore` and `.dockerignore`. (The `sk-secret-token-should-be-stripped-9999` value in `sample_logs.json` and tests is an intentional **fake** string used to prove redaction works.)
- **Rate Limiting on Public AI Endpoint:** `POST /api/run-stage2` enforces a bounded in-memory sliding-window rate limiter per client IP (with `trust proxy` enabled for Cloud Run/Render):
  - Default limit: **10 requests per 15 minutes per IP** (configurable via `AI_RATE_LIMIT_MAX` and `AI_RATE_LIMIT_WINDOW_MS`).
  - Returns standard `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`, and `Retry-After` headers, plus a clear `429 Too Many Requests` JSON error pointing users to the unlimited deterministic `Check Logs` workflow.
  - Only active when `GEMINI_API_KEY` is configured; in no-key demo mode, requests receive a friendly `400` demo-info response.

---

## Installation & Usage

### Web Application (Node.js 22.18+)

```bash
npm install
npm run dev
```

Build and run in production mode:

```bash
npm run build
npm start
```

Optional environment variables (see `.env.example` — **never commit real keys**):

```bash
PORT=3000
GEMINI_API_KEY=""               # Optional: enables live Stage 2 AI review
AI_RATE_LIMIT_MAX=10            # Optional: max AI requests per IP per window
AI_RATE_LIMIT_WINDOW_MS=900000  # Optional: rate-limit window in ms (15 min)
```

### Standalone Docker Deployment

```bash
docker build -t sign-in-log-triage .
docker run -p 3000:3000 sign-in-log-triage
```

For public portfolio hosting (e.g., Render or Google Cloud Run with unauthenticated access enabled), set `PORT=3000` (injected automatically by most hosts) and optionally add `GEMINI_API_KEY` in the platform's secret/environment panel.

### Standalone Python CLI (Python 3.10+)

Run Stage 1 deterministic pre-filtering only (no API key needed):

```bash
python3 analyze_logs.py --stage1-only --output threat_brief.md
```

Run the full Stage 1 + Stage 2 advisory triage pipeline:

```bash
pip install -r requirements.txt
export GEMINI_API_KEY="your-key"   # or OPENAI_API_KEY="your-key"

python3 analyze_logs.py \
  --logs sample_logs.json \
  --playbook playbook.md \
  --context known_context.csv \
  --output threat_brief.md \
  --provider auto
```

---

## Testing & Verification

Run the Python `unittest` suite (9 tests covering Rules 1–3, severity preservation with missing context, secret stripping, prompt-injection delimiting, CSV ingestion, and Markdown report generation with analyst overrides):

```bash
python3 -m unittest test_pipeline.py -v
```

Run TypeScript type checks and production frontend build:

```bash
npm run lint
npm run build
```

You can also run the matching **9 built-in Node/TypeScript self-checks** directly inside the web app under **Report & Tests → Run Checks** (or via `POST /api/run-tests`).
