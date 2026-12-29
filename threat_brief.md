# Threat Triage Brief

> **Advisory Only:** This report supports human analyst review. No automated account locks, password resets, token revocations, or security policy changes were executed.

- **Generated (UTC):** 2026-12-29T01:47:19Z
- **Assessment Engine:** Stage 1 Only (No AI Call)
- **Total Events Ingested:** 25
- **Sensitive Fields / Values Redacted:** 3
- **Routine Noise Dropped:** 5
- **Incident Packets Escalated:** 3

## Stage 1 Incident Packets (Pre-AI Review)

### INC-MULTI-001 — Preliminary Severity: **High** | Status: **Pending Review** (`multi_user_incident`)
- **Window (UTC):** `2026-12-27T21:10:00Z` to `2026-12-27T22:58:19Z`
- **Users:** `alice.nguyen`, `bob.martinez`, `carol.smith`, `dave.kim`, `frank.lopez`, `grace.lee`
- **Source IPs:** `198.51.100.42`
- **Trigger Events:** 6 | **Trailing Context Events:** 6
- **Detection Rules Triggered:**
  - Rule 1 multi-user failure spike on source_ip='198.51.100.42' (6 distinct users within 6h)
  - Rule 1 multi-user failure spike on subnet='198.51.100.0/24' (6 distinct users within 6h)
  - Rule 1 multi-user failure spike on resource='vpn-portal' (6 distinct users within 6h)
- **Recommended Escalation Actions (Advisory Only):**
  - Alert the IT/network team with the source IP and subnet for manual review before blocking.
  - Escalate to the security lead if any targeted account shows a successful login from the flagged IP.

### INC-USER-002 — Preliminary Severity: **Critical** | Status: **Pending Review** (`user_incident`)
- **Window (UTC):** `2026-12-27T23:57:12Z` to `2026-12-28T00:05:40Z`
- **Users:** `elena.rostova`
- **Source IPs:** `185.220.101.88`
- **Trigger Events:** 6 | **Trailing Context Events:** 1
- **Detection Rules Triggered:**
  - Per-user failure burst: 3 failed auth/MFA attempts within 6h
  - New country sign-in: DE (expected ['US'])
  - New device detected: 'dev-win-unknown-99'
  - Impossible travel detected (>900 km/h between locations)
  - Sensitive action: 'device_change' on 'okta-mfa-enrollment'
  - Sensitive action: 'mfa_reset' on 'okta-mfa-enrollment'
- **Recommended Escalation Actions (Advisory Only):**
  - Notify the on-call security lead immediately with the packet ID and timeline.
  - Prepare manual session sign-out and credential recovery instructions for lead approval.

### INC-USER-003 — Preliminary Severity: **High** | Status: **Needs Additional Context** (`user_incident`)
- **Window (UTC):** `2026-12-28T10:14:00Z` to `2026-12-28T10:14:00Z`
- **Users:** `marcus.chen`
- **Source IPs:** `203.0.113.10`
- **Trigger Events:** 1 | **Trailing Context Events:** 0
- **Detection Rules Triggered:**
  - Sensitive action: 'admin_login' on 'aws-prod-console'
- **Recommended Escalation Actions (Advisory Only):**
  - Escalate to the security lead if after-hours admin access or travel cannot be verified by ticket/schedule.
  - Keep preliminary severity at High until the affected employee confirms the activity.
