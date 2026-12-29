#!/usr/bin/env python3
"""
Unit tests verifying:
  - Log ingestion, CSV/JSON normalization, secret stripping, and prompt-injection delimiting.
  - Rule 1 (Two-axis filtering): low-and-slow 6-user password spray caught across
    IP, /24 subnet, and resource; routine noise dropped.
  - Rule 2 (Overlapping context lookback): cross-midnight attack (23:57 -> 00:05)
    stays unified in a single packet with prior baseline context attached.
  - Rule 3 (No-guessing guardrail): non-empty missing_facts programmatically forces
    verdict='Needs Context' even when an LLM returns High/Critical/Low.
"""

from __future__ import annotations

import csv
import tempfile
import unittest
from pathlib import Path
from typing import Any

import analyze_logs as triage

ROOT = Path(__file__).resolve().parent


class FakeLLMClient:
    """Deterministic test double implementing the LLMClient protocol."""

    def __init__(self, responses_by_packet: dict[str, dict[str, Any]]) -> None:
        self.model_name = "fake-test-model"
        self._responses = responses_by_packet
        self.captured_prompts: list[tuple[str, str]] = []

    def assess_packet(
        self, system_prompt: str, user_prompt: str, schema: dict[str, Any]
    ) -> dict[str, Any]:
        self.captured_prompts.append((system_prompt, user_prompt))
        for packet_id, payload in self._responses.items():
            if f'packet_id="{packet_id}"' in user_prompt:
                return payload
        raise AssertionError("No fake response configured for prompt packet.")


class TestLogTriagePipeline(unittest.TestCase):
    def setUp(self) -> None:
        self.events = triage.load_logs(ROOT / "sample_logs.json")
        self.context_db = triage.load_known_context(ROOT / "known_context.csv")
        self.playbook_text = triage.load_playbook(ROOT / "playbook.md")
        self.stage1 = triage.run_stage1_prefilter(self.events, self.context_db)

    def test_secret_stripping_and_prompt_injection_delimiting(self) -> None:
        # sample_logs.json intentionally embeds session_token, authorization, and cookie fields.
        self.assertGreaterEqual(self.stage1.redacted_field_count, 3)

        spray_pkt = next(p for p in self.stage1.packets if p.packet_type == "multi_user_incident")
        sys_prompt, usr_prompt = triage.build_prompts(spray_pkt, self.playbook_text)

        self.assertIn("<untrusted_log_data", sys_prompt)
        # Attacker-supplied closing tag in evt-0013 user_agent must be escaped!
        self.assertIn("&lt;/untrusted_log_data&gt;", usr_prompt)
        self.assertEqual(usr_prompt.count("</untrusted_log_data>"), 1)
        # Raw fake secrets must never appear in any prompt.
        self.assertNotIn("FAKE_SESSION_TOKEN_DO_NOT_LEAK", usr_prompt)
        self.assertNotIn("sk-secret-token-should-be-stripped-9999", usr_prompt)
        self.assertNotIn("super-secret-cookie-value-xyz", usr_prompt)
        # Entire playbook must be included verbatim (no chunking/RAG).
        self.assertIn("## Rule 1: Password Spray", usr_prompt)
        self.assertIn("## Rule 3: After-Hours Privileged / Admin Login", usr_prompt)
        self.assertIn("## General No-Guessing Policy", usr_prompt)

    def test_csv_ingestion_normalization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "export.csv"
            with csv_path.open("w", encoding="utf-8", newline="") as fh:
                writer = csv.DictWriter(
                    fh,
                    fieldnames=[
                        "id",
                        "@timestamp",
                        "username",
                        "src_ip",
                        "country_code",
                        "geo_city",
                        "ua",
                        "outcome",
                        "mfa",
                        "event_type",
                        "target",
                        "password",
                    ],
                )
                writer.writeheader()
                writer.writerow(
                    {
                        "id": "csv-1",
                        "@timestamp": "2026-12-28T12:00:00Z",
                        "username": "Alice.Nguyen",
                        "src_ip": "203.0.113.10",
                        "country_code": "us",
                        "geo_city": "San Francisco",
                        "ua": "Chrome/131",
                        "outcome": "succeeded",
                        "mfa": "verified",
                        "event_type": "sso_login",
                        "target": "Okta-SSO",
                        "password": "hunter2-must-not-appear",
                    }
                )
            loaded = triage.load_logs(csv_path)
            self.assertEqual(len(loaded), 1)
            ev = loaded[0]
            self.assertEqual(ev.user_id, "alice.nguyen")
            self.assertEqual(ev.country, "US")
            self.assertEqual(ev.auth_result, "success")
            self.assertEqual(ev.mfa_status, "passed")
            self.assertEqual(ev.resource, "okta-sso")
            self.assertIn("password", ev.redacted_fields)

    def test_rule1_low_and_slow_password_spray_caught_and_noise_dropped(self) -> None:
        multi_packets = [p for p in self.stage1.packets if p.packet_type == "multi_user_incident"]
        self.assertEqual(len(multi_packets), 1)
        spray = multi_packets[0]

        # All 6 distinct spray victims (1 failure each!) are bundled into one packet.
        self.assertEqual(
            set(spray.matched_users),
            {"alice.nguyen", "bob.martinez", "carol.smith", "dave.kim", "frank.lopez", "grace.lee"},
        )
        self.assertEqual(spray.matched_ips, ["198.51.100.42"])
        self.assertEqual(spray.matched_subnets, ["198.51.100.0/24"])
        self.assertEqual(spray.matched_resources, ["vpn-portal"])
        self.assertEqual(len(spray.trigger_events), 6)

        # Routine logins for henry, maya, omar, plus post-spray normal logins are dropped.
        dropped_ids = {e.event_id for e in self.stage1.dropped_events}
        self.assertTrue({"evt-0020", "evt-0022", "evt-0023", "evt-0024", "evt-0025"}.issubset(dropped_ids))

    def test_rule1_cross_user_subnet_aggregation(self) -> None:
        # 5 distinct users failing from 5 DIFFERENT IPs within the same /24 subnet.
        raw_events = [
            triage.normalize_and_sanitize_event(
                {
                    "event_id": f"sub-{i}",
                    "timestamp": f"2026-12-28T0{i}:00:00Z",
                    "user_id": f"user{i}",
                    "source_ip": f"192.0.2.{10 + i}",
                    "country": "GB",
                    "city": "London",
                    "user_agent": "curl/8.5",
                    "auth_result": "failure",
                    "mfa_status": "not_required",
                    "action": "login_attempt",
                    "resource": f"app-{i}",  # Distinct resources too — only /24 subnet links them!
                },
                i,
            )
            for i in range(5)
        ]
        result = triage.run_stage1_prefilter(raw_events, self.context_db)
        self.assertEqual(len(result.packets), 1)
        self.assertEqual(result.packets[0].packet_type, "multi_user_incident")
        self.assertEqual(result.packets[0].matched_subnets, ["192.0.2.0/24"])

    def test_rule2_cross_midnight_attack_and_lookback_context(self) -> None:
        elena_packets = [
            p for p in self.stage1.packets if p.matched_users == ["elena.rostova"]
        ]
        self.assertEqual(len(elena_packets), 1)
        pkt = elena_packets[0]

        all_ids = {e.event_id for _, e in pkt.all_events_with_roles()}
        # Prior baseline login (evt-0007 at 20:42Z) + 3 MFA failures (23:57–23:59Z)
        # + post-midnight success, device change, MFA reset (00:03–00:05Z) all stay together.
        expected_ids = {"evt-0007", "evt-0014", "evt-0015", "evt-0016", "evt-0017", "evt-0018", "evt-0019"}
        self.assertEqual(all_ids, expected_ids)

        roles = {e.event_id: role for role, e in pkt.all_events_with_roles()}
        self.assertEqual(roles["evt-0007"], "context")
        self.assertEqual(roles["evt-0014"], "trigger")
        self.assertEqual(roles["evt-0019"], "trigger")

        # Verify secret fields from evt-0007 were stripped before packet creation.
        baseline = next(e for _, e in pkt.all_events_with_roles() if e.event_id == "evt-0007")
        self.assertIn("session_token", baseline.redacted_fields)
        self.assertIn("authorization", baseline.redacted_fields)

    def test_marcus_after_hours_admin_packet_excludes_coworker_vpn_noise(self) -> None:
        marcus_packets = [p for p in self.stage1.packets if p.matched_users == ["marcus.chen"]]
        self.assertEqual(len(marcus_packets), 1)
        pkt = marcus_packets[0]
        # Corporate VPN IP 203.0.113.10 must NOT drag unrelated coworkers' logins into Marcus's packet.
        all_users = {e.user_id for _, e in pkt.all_events_with_roles()}
        self.assertEqual(all_users, {"marcus.chen"})
        self.assertEqual([e.event_id for e in pkt.trigger_events], ["evt-0021"])

    def test_missing_context_sets_status_without_downgrading_severity(self) -> None:
        marcus_pkt = next(p for p in self.stage1.packets if p.matched_users == ["marcus.chen"])
        # Even when missing_facts is non-empty, High/Critical severity MUST be retained!
        raw_output = {
            "severity": "High",
            "investigation_status": "Pending Review",
            "summary": "marcus.chen (cloud_admin) logged into aws-prod-console at 2026-12-28T10:14:00Z (02:14 PST).",
            "playbook_rule_matched": "Rule 3: After-Hours Privileged / Admin Login",
            "evidence_timestamps": ["evt-0021 (2026-12-28T10:14:00Z)"],
            "missing_facts": [
                "On-call rotation status for marcus.chen at 2026-12-28T10:14:00Z is unknown.",
                "No active incident or approved maintenance ticket is present in the logs.",
            ],
            "recommended_next_steps": [
                "Check the on-call schedule and change-management calendar.",
                "Confirm the login with marcus.chen out-of-band if unscheduled.",
            ],
            "recommended_escalation_actions": [
                "Escalate to the security lead if unscheduled or unconfirmed.",
            ],
        }

        assessed = triage.validate_and_enforce_guardrails(
            raw_output, marcus_pkt, self.playbook_text
        )
        # Severity is preserved (NOT downgraded)!
        self.assertEqual(assessed.severity, "High")
        self.assertEqual(assessed.verdict, "High")
        # Investigation status is updated to Needs Additional Context!
        self.assertEqual(assessed.original_investigation_status, "Pending Review")
        self.assertTrue(assessed.status_overridden)
        self.assertEqual(assessed.investigation_status, "Needs Additional Context")
        self.assertEqual(len(assessed.missing_facts), 2)
        self.assertEqual(len(assessed.recommended_escalation_actions), 1)
        self.assertTrue(assessed.rule_heading_verified)
        self.assertEqual(assessed.unverified_evidence, [])

    def test_critical_incident_retains_severity_with_missing_context(self) -> None:
        elena_pkt = next(p for p in self.stage1.packets if p.matched_users == ["elena.rostova"])
        raw_output = {
            "severity": "Critical",
            "investigation_status": "Resolved",
            "summary": "Possible account takeover for elena.rostova with MFA reset from DE.",
            "playbook_rule_matched": "Rule 2: MFA Fatigue / Cross-Midnight Brute Force & Takeover",
            "evidence_timestamps": ["evt-0014 (2026-12-27T23:57:12Z)", "evt-0019 (2026-12-28T00:05:40Z)"],
            "missing_facts": ["Travel approval status for Germany has not yet been confirmed."],
            "recommended_next_steps": ["Confirm travel and device enrollment with elena.rostova."],
            "recommended_escalation_actions": ["Notify the security lead immediately for manual review."],
        }
        assessed = triage.validate_and_enforce_guardrails(raw_output, elena_pkt, self.playbook_text)
        self.assertEqual(assessed.severity, "Critical")
        self.assertEqual(assessed.investigation_status, "Needs Additional Context")
        self.assertTrue(assessed.status_overridden)

    def test_stage2_orchestration_and_markdown_report(self) -> None:
        spray_pkt = next(p for p in self.stage1.packets if p.packet_type == "multi_user_incident")
        elena_pkt = next(p for p in self.stage1.packets if p.matched_users == ["elena.rostova"])
        marcus_pkt = next(p for p in self.stage1.packets if p.matched_users == ["marcus.chen"])

        fake_client = FakeLLMClient(
            {
                spray_pkt.packet_id: {
                    "severity": "High",
                    "investigation_status": "Pending Review",
                    "summary": "Low-and-slow password spray from 198.51.100.42 hit 6 accounts on vpn-portal.",
                    "playbook_rule_matched": "Rule 1: Password Spray / Multi-User Credential Stuffing",
                    "evidence_timestamps": ["evt-0008 (2026-12-27T21:10:00Z)", "evt-0013 (2026-12-27T22:58:19Z)"],
                    "missing_facts": [],
                    "recommended_next_steps": ["Check IdP logs for any success from 198.51.100.0/24."],
                    "recommended_escalation_actions": ["Share IP/subnet details with network team for manual review."],
                },
                elena_pkt.packet_id: {
                    "severity": "Critical",
                    "investigation_status": "Pending Review",
                    "summary": "elena.rostova suffered 3 MFA failures before midnight followed by success, device change, and MFA reset from DE.",
                    "playbook_rule_matched": "Rule 2: MFA Fatigue / Cross-Midnight Brute Force & Takeover",
                    "evidence_timestamps": ["evt-0014 (2026-12-27T23:57:12Z)", "evt-0019 (2026-12-28T00:05:40Z)"],
                    "missing_facts": [],
                    "recommended_next_steps": ["Contact elena.rostova out-of-band immediately."],
                    "recommended_escalation_actions": ["Escalate to incident commander for manual containment approval."],
                },
                marcus_pkt.packet_id: {
                    "severity": "High",
                    "investigation_status": "Pending Review",
                    "summary": "After-hours aws-prod-console admin login by marcus.chen at 02:14 PST from corporate VPN.",
                    "playbook_rule_matched": "Rule 3: After-Hours Privileged / Admin Login",
                    "evidence_timestamps": ["evt-0021 (2026-12-28T10:14:00Z)"],
                    "missing_facts": ["On-call rotation status and approved maintenance ticket are unknown."],
                    "recommended_next_steps": ["Verify on-call rotation and change ticket before clearing."],
                    "recommended_escalation_actions": ["Escalate to security lead if unscheduled."],
                },
            }
        )

        assessments = triage.run_stage2_assessment(self.stage1.packets, self.playbook_text, fake_client)
        by_id = {a.packet.packet_id: a for a in assessments}

        self.assertEqual(by_id[spray_pkt.packet_id].severity, "High")
        self.assertEqual(by_id[elena_pkt.packet_id].severity, "Critical")
        # Severity stays High while status shifts to Needs Additional Context!
        self.assertEqual(by_id[marcus_pkt.packet_id].severity, "High")
        self.assertEqual(by_id[marcus_pkt.packet_id].investigation_status, "Needs Additional Context")
        self.assertTrue(by_id[marcus_pkt.packet_id].status_overridden)

        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "threat_brief.md"
            triage.generate_markdown_report(
                self.stage1,
                assessments,
                out_path,
                model_label="FakeTest",
                analyst_overrides={
                    marcus_pkt.packet_id: {
                        "status": "Escalated",
                        "notes": "Confirmed with on-call lead; awaiting ticket reference.",
                    }
                },
            )
            report = out_path.read_text(encoding="utf-8")
            self.assertIn("Advisory Only", report)
            self.assertIn("Missing Context Guardrail", report)
            self.assertIn("Needs Additional Context", report)
            self.assertIn("Recommended Escalation Actions", report)
            self.assertIn("Analyst Notes", report)
            self.assertIn("Escalated", report)
            self.assertIn("Confirmed with on-call lead", report)
            self.assertIn("Critical", report)
            self.assertIn("High", report)


if __name__ == "__main__":
    unittest.main(verbosity=2)
