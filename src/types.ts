export interface SanitizedEvent {
  event_id: string;
  role: string;
  timestamp: string;
  user_id: string;
  source_ip: string;
  subnet: string;
  country: string;
  city: string;
  user_agent: string;
  device_id: string;
  auth_result: string;
  mfa_status: string;
  action: string;
  resource: string;
  redacted_fields?: string[];
}

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Undetermined';

export const INVESTIGATION_STATUSES = [
  'Pending Review',
  'Under Investigation',
  'Needs Additional Context',
  'Escalated',
  'Resolved',
  'False Positive',
] as const;

export type InvestigationStatus = (typeof INVESTIGATION_STATUSES)[number];

export interface AnalystState {
  status?: InvestigationStatus;
  notes?: string;
  updatedAt?: string;
}

export interface IncidentPacket {
  packet_id: string;
  packet_type: 'multi_user_incident' | 'user_incident';
  reasons: string[];
  matched_users: string[];
  matched_ips: string[];
  matched_subnets: string[];
  matched_resources: string[];
  window_start: string;
  window_end: string;
  trigger_count: number;
  context_count: number;
  events: SanitizedEvent[];
  relevant_context: Array<Record<string, unknown>>;
  missing_context_users: string[];
  known_corporate_ips_involved: string[];
  preliminary_severity: Severity;
  initial_investigation_status: InvestigationStatus;
  default_escalation_actions: string[];
  system_prompt: string;
  user_prompt: string;
}

export interface Stage1Data {
  total_events: number;
  redacted_field_count: number;
  dropped_count: number;
  dropped_events: SanitizedEvent[];
  all_events: SanitizedEvent[];
  packets: IncidentPacket[];
  schema: Record<string, unknown>;
  markdown_report: string;
}

export interface PacketAssessment {
  packet_id: string;
  severity: Severity;
  investigation_status: InvestigationStatus;
  original_investigation_status: InvestigationStatus;
  status_overridden: boolean;
  summary: string;
  playbook_rule_matched: string;
  rule_heading_verified: boolean;
  evidence_timestamps: string[];
  unverified_evidence: string[];
  missing_facts: string[];
  recommended_next_steps: string[];
  recommended_escalation_actions: string[];
}

export interface TestRunResult {
  passed: boolean;
  exitCode: number;
  output: string;
}

export type NavTab = 'queue' | 'logs' | 'playbook' | 'context' | 'report';
