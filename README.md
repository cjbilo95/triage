# Sign-In & Access Log Triage CLI (Advisory MVP)

A lightweight Python CLI tool that helps security analysts triage sign-in and access logs against a Markdown escalation playbook.

> **Advisory Only:** This tool is strictly decision-support. It never triggers automated account locks, token revocations, or IAM changes.

## Project Structure

- `analyze_logs.py` — Main CLI pipeline (JSON/CSV normalization, secret stripping, prompt-injection delimiting, Stage 1 deterministic pre-filtering, Stage 2 structured AI assessment, Rule 3 guardrail validation, and `threat_brief.md` report generation).
- `playbook.md` — Escalation playbook with rules, exceptions, and mandatory context requirements (passed in full to Stage 2; no RAG or chunking).
- `known_context.csv` — Static lookup table for user roles, home timezones, home countries, known device IDs, and corporate VPN exit IPs.
- `sample_logs.json` — Synthetic 24-hour+ log export covering routine logins, a low-and-slow 6-user password spray, a cross-midnight MFA attack, an after-hours admin login, embedded secret fields, and a prompt-injection attempt.
- `test_pipeline.py` — Stdlib `unittest` suite proving Rules 1, 2, and 3 plus sanitization and report generation.
- `requirements.txt` — Optional LLM SDK dependencies (`openai` and/or `google-genai`).

## Setup

Core Stage 1 pre-filtering, guardrails, report generation, and unit tests require **Python 3.10+ stdlib only**.

To enable live Stage 2 AI assessments:

```bash
pip install -r requirements.txt
export OPENAI_API_KEY="your-key"   # default OpenAI model: gpt-4o-mini
# or
export GEMINI_API_KEY="your-key"   # default Gemini model: gemini-3.5-flash-lite
```

## Usage

Run Stage 1 deterministic pre-filtering only (no API key needed):

```bash
python3 analyze_logs.py --stage1-only
```

Run the full Stage 1 + Stage 2 advisory triage pipeline:

```bash
python3 analyze_logs.py \
  --logs sample_logs.json \
  --playbook playbook.md \
  --context known_context.csv \
  --output threat_brief.md \
  --provider auto
```

Run the unit test suite:

```bash
python3 -m unittest test_pipeline.py -v
```

## Key Safeguards

- **Rule 1 (Two-Axis Filtering):** Aggregates failures across users by `source_ip`, `/24` IPv4 (`/48` IPv6) subnet, and target `resource` (default: `>= 5` distinct users within 6 hours) in addition to per-user rules.
- **Rule 2 (Overlapping Context Lookback):** Attaches prior events from the loaded log window (minimum trailing 6 hours) for flagged users and non-corporate IPs so cross-midnight attacks remain unified.
- **Rule 3 (No-Guessing Guardrail):** If `missing_facts` is non-empty in the model's structured JSON output, Python programmatically forces `verdict = "Needs Context"` regardless of what the model proposed.
- **Sanitization & Prompt-Injection Defense:** Drops credential/token/cookie keys, redacts secret value patterns, escapes XML delimiters, and wraps untrusted telemetry inside `<untrusted_log_data>` tags.
