# Security Escalation Playbook (Sign-In & Access Triage)

**Scope:** Advisory decision-support rules for identity, VPN, SSO, and privileged console sign-in logs.
**Policy:** This workflow is advisory only. Never automatically lock accounts, revoke tokens, or alter IAM policies without human analyst approval.

---

## Rule 1: Password Spray / Multi-User Credential Stuffing
- **Trigger:** `>= 5` distinct user accounts fail authentication from the same `source_ip`, `/24` subnet (IPv4) / `/48` prefix (IPv6), or against the same `resource` within a 6-hour window—even if each user fails only once.
- **Severity:** **High** if all attempts failed and `source_ip` is not a known corporate VPN exit IP; **Critical** if any targeted user subsequently succeeded authentication from the same IP or subnet.
- **Exceptions:**
  - Known corporate VPN exit IPs listed in `known_context.csv` during a documented SSO outage or scheduled certificate rotation may be downgraded to **Low** or **Medium** *only if* an approved maintenance ticket is confirmed.
- **Required Context to Check:**
  - Whether `source_ip` matches a known corporate VPN exit IP in `known_context.csv`.
  - Whether any scheduled SSO maintenance or IdP outage is active (if not stated in logs/context, do **not** guess—list as a missing fact only when `source_ip` is corporate VPN or an outage is suspected).
- **Recommended Analyst Steps:**
  - Check IdP logs for any successful logins from the same source IP or subnet across the trailing 24 hours.
  - Review whether any targeted accounts are privileged roles (`admin`, `cloud_admin`, `finance_admin`).
  - Confirm with network ops whether temporary rate-limiting or conditional access blocking is warranted.

## Rule 2: MFA Fatigue / Cross-Midnight Brute Force & Takeover
- **Trigger:** `>= 3` failed login or MFA attempts for a single user within 6 hours, especially when followed by an authentication success, MFA bypass/reset, new device enrollment, or password change (including sequences spanning UTC midnight).
- **Severity:**
  - **Critical** if repeated failures are followed by a successful login plus a device change, MFA reset, password change, or login from a new country/IP.
  - **High** if `>= 3` MFA failures occur from an unrecognized external IP without confirmed takeover.
  - **Medium** if failures occur solely from a known corporate VPN exit IP with no subsequent device/MFA change.
- **Exceptions:**
  - Authorized security testing or a user-initiated hardware token replacement ticket reduces severity to **Low**.
- **Required Context to Check:**
  - Whether the user recently enrolled a replacement device or reported travel/MFA issues.
  - Note: If the attack shows an unmistakable failure burst -> success -> device/MFA change from an unknown external IP and country, escalate immediately while verifying with the user out-of-band.
- **Recommended Analyst Steps:**
  - Contact the user via an out-of-band channel (phone/in-person) to confirm whether they initiated the login and device change.
  - Inspect post-login actions (session creation, inbox rules, OAuth consents, admin role elevation).
  - Prepare (do not auto-execute) a manual session revocation and password/MFA reset plan pending analyst confirmation.

## Rule 3: After-Hours Privileged / Admin Login
- **Trigger:** Any login or sensitive action (`admin_login`, `role_assumption`, `iam_change`) on a privileged account (`cloud_admin`, `it_admin`, `security_admin`, `db_admin`) or production console outside normal local business hours (**08:00–18:00 Monday–Friday** in the user's `home_timezone`).
- **Severity:**
  - **Critical** if combined with an unfamiliar country, impossible travel, or failed MFA burst.
  - **High** if from an unfamiliar IP/device or unverified after-hours privileged access without an obvious active takeover chain.
  - **Medium** if from a known corporate VPN exit IP and known device during an approved on-call shift or maintenance window.
- **Investigation Status:**
  - Set to **`Needs Additional Context`** if **any** required fact below cannot be verified from the logs or `known_context.csv` (**do not** downgrade preliminary severity).
- **Exceptions:**
  - Documented on-call engineer responding to an active incident ticket.
  - Approved off-hours maintenance window.
- **Required Context to Check (Mandatory — Do Not Guess):**
  - User's `home_timezone` (must be present in `known_context.csv` to determine local business hours; never assume UTC or US/Eastern).
  - **On-call rotation status** (is the user currently on call?).
  - **Active incident or approved maintenance ticket** justifying after-hours access.
- **Recommended Analyst Steps:**
  - Check the on-call schedule and change-management calendar for the timestamp in question.
  - Verify the login originated from a managed corporate device and known VPN exit IP.
  - If unverified, reach out to the user and their manager out-of-band before clearing the alert.

## Rule 4: Impossible Travel / New Country Sign-In
- **Trigger:** Successful sign-ins for the same user from two geographic locations requiring travel faster than **900 km/h**, or sign-in from a country not listed in the user's `home_country` / known travel context.
- **Severity:**
  - **High** if impossible travel occurs between two non-corporate external IPs.
- **Investigation Status:**
  - Set to **`Needs Additional Context`** if travel authorization or commercial VPN usage cannot be verified (**do not** downgrade preliminary severity).
- **Exceptions:**
  - One or both IPs belong to known corporate VPN exit nodes in `known_context.csv` (hairpin routing/split-tunneling).
  - Pre-approved international travel recorded in HR/travel system.
- **Required Context to Check (Mandatory — Do Not Guess):**
  - Whether the user has approved international travel.
  - Whether the user was connecting through an approved corporate VPN egress node.
- **Recommended Analyst Steps:**
  - Verify whether either source IP matches an approved corporate VPN or ZTNA egress range.
  - Confirm recent physical location/travel status with the user out-of-band.
  - Compare user-agent strings and device IDs between both sessions for fingerprint mismatch.

## Rule 5: Sensitive Account Lifecycle Changes
- **Trigger:** Any `mfa_reset`, `password_change`, `recovery_email_change`, or `api_key_created` event, especially following authentication failures or from a new IP/device.
- **Severity:**
  - **High** if performed from an unfamiliar IP, new device, or within 1 hour of failed sign-ins.
  - **Medium** if standalone on a known device and corporate IP without correlated ticket context.
- **Exceptions:**
  - Self-service password expiration rotation confirmed on a known corporate device and VPN IP.
- **Required Context to Check:**
  - Whether a helpdesk/IT ticket authorized the reset or recovery change.
- **Recommended Analyst Steps:**
  - Cross-check IT service desk logs for an approved reset ticket.
  - Confirm with the account owner out-of-band if no ticket exists.
  - Review whether privileged roles or downstream tokens were created after the change.

## General No-Guessing Policy
- Never infer or invent missing facts such as `home_timezone`, on-call schedule status, approved travel, active incident tickets, or maintenance windows.
- If a matched playbook rule lists a mandatory fact under "Required Context to Check" that cannot be verified strictly from the provided log packet or `known_context.csv`, you **must** include it in `missing_facts`.
- Any non-empty `missing_facts` list sets `investigation_status` to **`Needs Additional Context`** (enforced programmatically) **without** downgrading incident `severity`.
