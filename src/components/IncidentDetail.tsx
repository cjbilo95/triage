import {
  AlertTriangle,
  ArrowRight,
  Check,
  CheckCircle2,
  CheckSquare,
  ChevronDown,
  ChevronRight,
  ClipboardEdit,
  Copy,
  HelpCircle,
  Info,
  ShieldAlert,
  Sparkles,
  Square,
} from 'lucide-react';
import { useState } from 'react';
import {
  INVESTIGATION_STATUSES,
  type AnalystState,
  type IncidentPacket,
  type InvestigationStatus,
  type PacketAssessment,
  type Severity,
} from '../types';
import { runAdvisoryTask, type AdvisoryTaskOutput } from '../utils/taskRunner';

interface IncidentDetailProps {
  packet: IncidentPacket;
  assessment?: PacketAssessment;
  analystState?: AnalystState;
  allEvents: IncidentPacket['events'];
  contextRows: Array<Record<string, string>>;
  checkedSteps: Record<string, boolean>;
  onToggleStep: (stepKey: string) => void;
  onUpdateAnalystState: (packetId: string, patch: Partial<AnalystState>) => void;
  onRunStage2: () => void;
  onViewLogs: (query: string) => void;
  onOpenPerson: (userId: string) => void;
  runningStage2: boolean;
}

export function friendlyAlertTitle(packet: IncidentPacket): string {
  if (packet.packet_type === 'multi_user_incident') {
    return `Failed sign-in sweep across ${packet.matched_users.length} accounts`;
  }
  const joined = packet.reasons.join(' ').toLowerCase();
  const user = packet.matched_users[0] ?? 'account';
  if (joined.includes('mfa_reset') || joined.includes('device_change')) {
    return `Possible account takeover for ${user}`;
  }
  if (joined.includes('admin_login')) {
    return `Admin console sign-in by ${user}`;
  }
  if (joined.includes('impossible travel')) {
    return `Unusual location jump for ${user}`;
  }
  if (joined.includes('failure burst')) {
    return `Repeated failed sign-ins for ${user}`;
  }
  return `Unusual sign-in activity for ${user}`;
}

export function humanizeReason(reason: string): string {
  if (reason.startsWith('Rule 1 multi-user failure spike on source_ip=')) {
    return reason.replace(
      'Rule 1 multi-user failure spike on source_ip=',
      'Many people failed to sign in from the same IP address: '
    );
  }
  if (reason.startsWith('Rule 1 multi-user failure spike on subnet=')) {
    return reason.replace(
      'Rule 1 multi-user failure spike on subnet=',
      'Many people failed to sign in from the same network range: '
    );
  }
  if (reason.startsWith('Rule 1 multi-user failure spike on resource=')) {
    return reason.replace(
      'Rule 1 multi-user failure spike on resource=',
      'Many people failed to sign in to the same app: '
    );
  }
  if (reason.startsWith('Per-user failure burst:')) {
    return reason.replace('Per-user failure burst:', 'Repeated failed attempts:');
  }
  if (reason.startsWith('New country sign-in:')) {
    return reason.replace('New country sign-in:', 'Signed in from a new country:');
  }
  if (reason.startsWith('New device detected:')) {
    return reason.replace('New device detected:', 'Used an unrecognized device:');
  }
  if (reason.startsWith('Impossible travel detected')) {
    return 'Signed in from two far-apart locations too quickly to travel between them';
  }
  if (reason.startsWith('Sensitive action:')) {
    return reason.replace('Sensitive action:', 'Important account action:');
  }
  return reason;
}

export function severityMeta(severity: Severity): {
  label: Severity;
  hint: string;
  textClass: string;
  surfaceClass: string;
  Icon: typeof ShieldAlert;
} {
  switch (severity) {
    case 'Critical':
      return {
        label: 'Critical',
        hint: 'High potential impact',
        textClass: 'text-rose-700',
        surfaceClass: 'bg-rose-50 border-rose-200',
        Icon: ShieldAlert,
      };
    case 'High':
      return {
        label: 'High',
        hint: 'Investigate soon',
        textClass: 'text-orange-700',
        surfaceClass: 'bg-orange-50 border-orange-200',
        Icon: AlertTriangle,
      };
    case 'Medium':
      return {
        label: 'Medium',
        hint: 'Worth verifying',
        textClass: 'text-amber-800',
        surfaceClass: 'bg-amber-50 border-amber-200',
        Icon: Info,
      };
    case 'Low':
      return {
        label: 'Low',
        hint: 'Lower potential impact',
        textClass: 'text-emerald-700',
        surfaceClass: 'bg-emerald-50 border-emerald-200',
        Icon: CheckCircle2,
      };
    default:
      return {
        label: 'Undetermined',
        hint: 'More evidence needed',
        textClass: 'text-stone-700',
        surfaceClass: 'bg-stone-100 border-stone-300',
        Icon: HelpCircle,
      };
  }
}

export function statusTextClass(status: InvestigationStatus): string {
  switch (status) {
    case 'Needs Additional Context':
      return 'text-amber-800 font-semibold';
    case 'Escalated':
      return 'text-rose-700 font-semibold';
    case 'Under Investigation':
      return 'text-orange-700 font-semibold';
    case 'Resolved':
      return 'text-emerald-700 font-semibold';
    case 'False Positive':
      return 'text-stone-600 font-medium';
    default:
      return 'text-stone-700 font-medium';
  }
}

export function severityTextClass(severity: Severity): string {
  return `${severityMeta(severity).textClass} font-semibold`;
}

export function IncidentDetail({
  packet,
  assessment,
  analystState,
  allEvents,
  contextRows,
  checkedSteps,
  onToggleStep,
  onUpdateAnalystState,
  onRunStage2,
  onViewLogs,
  onOpenPerson,
  runningStage2,
}: IncidentDetailProps) {
  const [showPrompt, setShowPrompt] = useState(false);
  const [timelineFilter, setTimelineFilter] = useState<'all' | 'trigger' | 'context'>('all');
  const [taskOutputs, setTaskOutputs] = useState<Record<string, AdvisoryTaskOutput>>({});
  const [selectedFixIds, setSelectedFixIds] = useState<Record<string, string>>({});
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const effectiveSeverity: Severity = assessment?.severity ?? packet.preliminary_severity;
  const recommendedStatus: InvestigationStatus =
    assessment?.investigation_status ?? packet.initial_investigation_status;
  const effectiveStatus: InvestigationStatus = analystState?.status ?? recommendedStatus;
  const isManualStatus = Boolean(analystState?.status && analystState.status !== recommendedStatus);

  const meta = severityMeta(effectiveSeverity);
  const SeverityIcon = meta.Icon;

  const missingInfoList =
    assessment?.missing_facts ??
    [
      ...packet.missing_context_users.map(
        (u) => `${u} is not listed in known_context.csv (role, home country, and time zone unknown).`
      ),
      ...packet.relevant_context
        .filter((c) => {
          const tz = String(c.home_timezone ?? '').trim().toUpperCase();
          return !tz || tz === 'UNKNOWN';
        })
        .map((c) => `Home time zone for ${String(c.user_id)} is missing from known_context.csv.`),
      ...(packet.events.some((e) => e.action === 'admin_login' && e.role === 'trigger')
        ? ['On-call rotation status and approved maintenance/incident ticket are not in the logs.']
        : []),
    ];

  const escalationActions =
    assessment && assessment.recommended_escalation_actions.length > 0
      ? assessment.recommended_escalation_actions
      : packet.default_escalation_actions;

  const supportingEvidence =
    assessment?.evidence_timestamps ??
    packet.events
      .filter((e) => e.role === 'trigger')
      .map((e) => `${e.event_id} (${e.timestamp})`);

  function handleRunChecklistTask(stepKey: string, stepText: string) {
    const isAlreadyDone = Boolean(checkedSteps[stepKey]);
    if (isAlreadyDone && taskOutputs[stepKey]) {
      onToggleStep(stepKey);
      setTaskOutputs((prev) => {
        const next = { ...prev };
        delete next[stepKey];
        return next;
      });
      setSelectedFixIds((prev) => {
        const next = { ...prev };
        delete next[stepKey];
        return next;
      });
      return;
    }
    const result = runAdvisoryTask(stepText, packet, allEvents, contextRows);
    setTaskOutputs((prev) => ({ ...prev, [stepKey]: result }));
    if (result.fixOptions[0]) {
      setSelectedFixIds((prev) => ({
        ...prev,
        [stepKey]: prev[stepKey] || result.fixOptions[0].id,
      }));
    }
    if (!isAlreadyDone) {
      onToggleStep(stepKey);
    }
  }

  async function handleCopy(stepKey: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(stepKey);
      setTimeout(() => setCopiedKey((prev) => (prev === stepKey ? null : prev)), 2000);
    } catch {
      // Ignore clipboard permission errors inside restricted iframes
    }
  }

  const filteredEvents = packet.events.filter((ev) =>
    timelineFilter === 'all' ? true : ev.role === timelineFilter
  );

  const completedCount = assessment
    ? assessment.recommended_next_steps.filter((_, idx) => checkedSteps[`${packet.packet_id}:${idx}`])
        .length
    : 0;

  return (
    <div className="space-y-6">
      {/* Header summary: Incident Severity & Investigation Status clearly separated */}
      <div className="pb-5 border-b border-orange-100 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1">
            <div className="text-xs text-stone-500 flex flex-wrap items-center gap-2">
              <span className="font-mono text-stone-600">{packet.packet_id}</span>
              <span aria-hidden="true">·</span>
              <span>
                {packet.packet_type === 'multi_user_incident'
                  ? 'Affects multiple accounts'
                  : 'Single account'}
              </span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">
                {packet.window_start} – {packet.window_end}
              </span>
            </div>
            <h2 className="text-xl font-semibold text-stone-900 font-display">
              {friendlyAlertTitle(packet)}
            </h2>
          </div>

          <button
            type="button"
            onClick={onRunStage2}
            disabled={runningStage2}
            title={
              assessment
                ? 'Click to re-run AI review'
                : 'Click to run AI review for this incident'
            }
            className={`px-3.5 py-2 rounded-lg border ${meta.surfaceClass} flex items-center gap-2.5 shrink-0 text-left transition-all duration-150 hover:-translate-y-0.5 hover:shadow-xs active:translate-y-0 active:scale-[0.98] disabled:opacity-60 disabled:cursor-wait focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-orange-400`}
          >
            <SeverityIcon
              className={`w-4 h-4 ${meta.textClass} shrink-0 ${
                runningStage2 ? 'animate-pulse' : ''
              }`}
            />
            <div>
              <div className="text-[10px] font-medium uppercase tracking-wide text-stone-500 leading-none">
                {assessment ? 'Preliminary severity' : 'Preliminary severity (Stage 1)'}
              </div>
              <div className={`text-sm font-semibold leading-tight mt-1 ${meta.textClass}`}>
                {runningStage2 ? 'Running review…' : meta.label}
              </div>
              <div className="text-[11px] text-stone-600 leading-tight mt-0.5">
                {runningStage2
                  ? 'Checking against playbook'
                  : assessment
                    ? `${meta.hint} · Click to re-run`
                    : 'Click to run AI review'}
              </div>
            </div>
          </button>
        </div>

        {/* Manual Investigation Status control (separate from Severity) */}
        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 rounded-lg bg-orange-50/70 border border-orange-200/80">
          <div className="space-y-0.5">
            <label
              htmlFor={`status-select-${packet.packet_id}`}
              className="block text-[11px] font-semibold uppercase tracking-wide text-orange-900"
            >
              Investigation status
            </label>
            <div className="text-xs text-stone-600">
              Current workflow state — changing this never lowers incident severity.
              {isManualStatus && (
                <button
                  type="button"
                  onClick={() => onUpdateAnalystState(packet.packet_id, { status: undefined })}
                  className="ml-2 text-orange-700 font-medium underline underline-offset-2 hover:text-orange-900"
                >
                  Reset to suggested ({recommendedStatus})
                </button>
              )}
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <select
              id={`status-select-${packet.packet_id}`}
              value={effectiveStatus}
              onChange={(e) =>
                onUpdateAnalystState(packet.packet_id, {
                  status: e.target.value as InvestigationStatus,
                })
              }
              className={`px-3 py-2 rounded-lg bg-white border border-orange-300 text-xs focus:outline-none focus:ring-2 focus:ring-orange-400 cursor-pointer ${statusTextClass(
                effectiveStatus
              )}`}
            >
              {INVESTIGATION_STATUSES.map((status) => (
                <option key={status} value={status} className="text-stone-900 font-normal">
                  {status}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="text-xs text-stone-600 flex flex-wrap items-center gap-x-4 gap-y-1.5">
          <span>
            People:{' '}
            <span className="font-medium text-stone-900">
              {packet.matched_users.join(', ')}
            </span>
          </span>
          <span aria-hidden="true">·</span>
          <span>
            IP address:{' '}
            <span className="font-mono text-stone-900">
              {packet.matched_ips.join(', ') || 'None'}
            </span>
          </span>
          <span aria-hidden="true">·</span>
          <span>
            App:{' '}
            <span className="font-mono text-stone-900">
              {packet.matched_resources.join(', ') || 'None'}
            </span>
          </span>
        </div>
      </div>

      {/* Missing context guardrail notice — explicitly notes severity is retained */}
      {assessment?.status_overridden && (
        <div className="px-4 py-3 bg-amber-50 border border-amber-200 rounded-lg text-sm text-amber-950 flex items-start gap-3">
          <HelpCircle className="w-4 h-4 mt-0.5 text-amber-700 shrink-0" />
          <div>
            <strong className="font-semibold">Missing context guardrail:</strong> Required facts are
            still unverified, so the investigation status was set from{' '}
            <span className="font-mono">{assessment.original_investigation_status}</span> to{' '}
            <strong className="font-semibold">Needs Additional Context</strong>. Preliminary
            severity (<strong className="font-semibold">{assessment.severity}</strong>) was{' '}
            <strong>not</strong> downgraded.
          </div>
        </div>
      )}

      {/* Main 2-column SOC breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-5">
          {assessment ? (
            <>
              <div>
                <h3 className="text-sm font-semibold text-stone-900">What happened</h3>
                <p className="mt-1.5 text-sm text-stone-700 leading-relaxed max-w-[70ch]">
                  {assessment.summary}
                </p>
              </div>

              <div>
                <h3 className="text-sm font-semibold text-stone-900">
                  Detection rules triggered
                </h3>
                <p className="mt-1 text-sm text-orange-700 font-medium">
                  {assessment.playbook_rule_matched}
                  {!assessment.rule_heading_verified && (
                    <span className="ml-2 text-xs font-normal text-amber-700">
                      (heading not matched verbatim)
                    </span>
                  )}
                </p>
                <ul className="mt-2 space-y-1 text-xs text-stone-700">
                  {packet.reasons.map((reason, idx) => (
                    <li key={idx} className="flex items-start gap-2">
                      <span className="mt-1.5 h-1.5 w-1.5 rounded-full bg-orange-500 shrink-0" />
                      <span>{humanizeReason(reason)}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div>
                <div className="flex items-baseline justify-between gap-2 mb-2.5">
                  <h3 className="text-sm font-semibold text-stone-900">
                    Recommended investigation steps (advisory checklist)
                  </h3>
                  <span className="text-xs text-stone-500 tabular-nums">
                    {completedCount} of {assessment.recommended_next_steps.length} done
                  </span>
                </div>
                <ul className="space-y-2.5">
                  {assessment.recommended_next_steps.map((step, idx) => {
                    const stepKey = `${packet.packet_id}:${idx}`;
                    const checked = Boolean(checkedSteps[stepKey]);
                    const output = taskOutputs[stepKey];
                    return (
                      <li key={stepKey} className="space-y-2">
                        <button
                          type="button"
                          onClick={() => handleRunChecklistTask(stepKey, step)}
                          className={`w-full text-left flex items-start justify-between gap-3 px-3.5 py-2.5 rounded-lg border text-sm transition-all duration-150 hover:-translate-y-0.5 active:translate-y-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-orange-400 ${
                            checked
                              ? 'bg-emerald-50/80 border-emerald-200 text-emerald-950'
                              : 'bg-orange-50/40 border-orange-200/70 text-stone-800 hover:bg-orange-50 hover:border-orange-300'
                          }`}
                        >
                          <span className="flex items-start gap-2.5 min-w-0">
                            {checked ? (
                              <CheckSquare className="w-4 h-4 mt-0.5 text-emerald-600 shrink-0" />
                            ) : (
                              <Square className="w-4 h-4 mt-0.5 text-orange-400 shrink-0" />
                            )}
                            <span className={checked ? 'font-medium' : ''}>{step}</span>
                          </span>
                          <span
                            className={`text-[11px] font-medium whitespace-nowrap shrink-0 mt-0.5 ${
                              checked ? 'text-emerald-700' : 'text-orange-700'
                            }`}
                          >
                            {checked ? 'Done' : 'Run step'}
                          </span>
                        </button>

                        {output && (() => {
                          const activeFix =
                            output.fixOptions.find((opt) => opt.id === selectedFixIds[stepKey]) ??
                            output.fixOptions[0];
                          const copyId = `${stepKey}:${activeFix?.id ?? 'main'}`;
                          return (
                            <div className="ml-2 px-4 py-3.5 rounded-lg bg-orange-50/70 border border-orange-200 text-xs text-stone-800 space-y-3">
                              <div className="space-y-1">
                                <div className="font-semibold text-stone-900">{output.title}</div>
                                <p className="text-stone-700 leading-relaxed">{output.summary}</p>
                                {output.details.length > 0 && (
                                  <ul className="space-y-0.5 text-stone-600 pt-0.5">
                                    {output.details.map((line, dIdx) => (
                                      <li key={dIdx} className="font-mono text-[11px] leading-relaxed">
                                        · {line}
                                      </li>
                                    ))}
                                  </ul>
                                )}
                              </div>

                              {output.fixOptions.length > 0 && (
                                <div className="pt-2.5 border-t border-orange-200/80 space-y-2.5">
                                  <div className="text-[11px] font-semibold text-orange-900">
                                    Pick how you want to handle this:
                                  </div>
                                  <div
                                    className="flex flex-wrap gap-1.5"
                                    role="tablist"
                                    aria-label="Fix options"
                                  >
                                    {output.fixOptions.map((opt) => {
                                      const selected = activeFix?.id === opt.id;
                                      return (
                                        <button
                                          key={opt.id}
                                          type="button"
                                          role="tab"
                                          aria-selected={selected}
                                          onClick={() =>
                                            setSelectedFixIds((prev) => ({
                                              ...prev,
                                              [stepKey]: opt.id,
                                            }))
                                          }
                                          className={`px-3 py-1.5 rounded-lg border text-xs font-medium transition-all duration-150 active:scale-[0.98] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-orange-400 ${
                                            selected
                                              ? 'bg-orange-600 border-orange-600 text-white shadow-xs'
                                              : 'bg-white border-orange-200 text-orange-950 hover:bg-orange-100/70 hover:border-orange-300'
                                          }`}
                                        >
                                          {opt.label}
                                        </button>
                                      );
                                    })}
                                  </div>

                                  {activeFix && (
                                    <div
                                      role="tabpanel"
                                      className="p-4 rounded-lg bg-white border border-orange-200/80 space-y-3"
                                    >
                                      <div className="text-xs text-stone-700 leading-relaxed">
                                        <strong className="font-semibold text-stone-900">
                                          When to pick this:
                                        </strong>{' '}
                                        {activeFix.bestWhen}
                                      </div>

                                      <div>
                                        <div className="text-xs font-semibold text-stone-900 mb-2">
                                          Follow these steps in order:
                                        </div>
                                        <ol className="space-y-2 text-xs text-stone-800 leading-relaxed">
                                          {activeFix.steps.map((howStep, hIdx) => (
                                            <li key={hIdx} className="flex items-start gap-2.5">
                                              <span className="mt-0.5 inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-orange-100 text-[11px] font-bold text-orange-800">
                                                {hIdx + 1}
                                              </span>
                                              <span>{howStep}</span>
                                            </li>
                                          ))}
                                        </ol>
                                      </div>

                                      <div className="flex items-start gap-2 px-3 py-2.5 rounded-md bg-amber-50 border border-amber-200 text-xs text-amber-950 leading-relaxed">
                                        <AlertTriangle className="w-4 h-4 mt-0.5 text-amber-600 shrink-0" />
                                        <div>
                                          <strong className="font-semibold">
                                            Avoid this mistake:
                                          </strong>{' '}
                                          {activeFix.avoidMistake}
                                        </div>
                                      </div>

                                      <div className="flex items-start gap-2 px-3 py-2 rounded-md bg-emerald-50/70 border border-emerald-200/80 text-xs text-emerald-950 leading-relaxed">
                                        <CheckCircle2 className="w-4 h-4 mt-0.5 text-emerald-600 shrink-0" />
                                        <div>
                                          <strong className="font-semibold">
                                            How to know you’re done:
                                          </strong>{' '}
                                          {activeFix.doneWhen}
                                        </div>
                                      </div>

                                      {activeFix.copyText && (
                                        <div className="space-y-1.5 pt-1">
                                          {activeFix.copyHint && (
                                            <div className="text-[11px] font-medium text-stone-600">
                                              {activeFix.copyHint}
                                            </div>
                                          )}
                                          <pre className="p-3 bg-[#1c1108] text-orange-50 rounded-md font-mono text-[11px] leading-relaxed overflow-x-auto whitespace-pre-wrap">
                                            {activeFix.copyText}
                                          </pre>
                                          <button
                                            type="button"
                                            onClick={() => handleCopy(copyId, activeFix.copyText!)}
                                            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-orange-600 hover:bg-orange-700 text-white text-[11px] font-semibold transition-colors"
                                          >
                                            {copiedKey === copyId ? (
                                              <>
                                                <Check className="w-3.5 h-3.5" />
                                                Copied!
                                              </>
                                            ) : (
                                              <>
                                                <Copy className="w-3.5 h-3.5" />
                                                {activeFix.copyLabel || 'Copy'}
                                              </>
                                            )}
                                          </button>
                                        </div>
                                      )}

                                      {activeFix.actionLabel && activeFix.actionType && (
                                        <button
                                          type="button"
                                          onClick={() => {
                                            if (activeFix.actionType === 'filter_logs') {
                                              onViewLogs(activeFix.actionValue ?? '');
                                            } else if (activeFix.actionType === 'open_context') {
                                              onOpenPerson(activeFix.actionValue ?? '');
                                            }
                                          }}
                                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-orange-50 hover:bg-orange-100 border border-orange-300 text-orange-900 text-[11px] font-semibold transition-colors"
                                        >
                                          <span>{activeFix.actionLabel}</span>
                                          <ArrowRight className="w-3.5 h-3.5" />
                                        </button>
                                      )}
                                    </div>
                                  )}
                                </div>
                              )}

                              {output.actionLabel &&
                                output.actionType &&
                                !(
                                  activeFix?.actionType === output.actionType &&
                                  (activeFix?.actionValue ?? '') === (output.actionValue ?? '')
                                ) && (
                                  <button
                                    type="button"
                                    onClick={() => {
                                      if (output.actionType === 'filter_logs') {
                                        onViewLogs(output.actionValue ?? '');
                                      } else if (output.actionType === 'open_context') {
                                        onOpenPerson(output.actionValue ?? '');
                                      }
                                    }}
                                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-white hover:bg-orange-50 border border-orange-300 text-orange-900 text-[11px] font-semibold transition-colors"
                                  >
                                    <span>{output.actionLabel}</span>
                                    <ArrowRight className="w-3.5 h-3.5" />
                                  </button>
                                )}

                              {output.advisoryNote && (
                                <div className="text-[11px] text-amber-800 pt-0.5">
                                  {output.advisoryNote}
                                </div>
                              )}
                            </div>
                          );
                        })()}
                      </li>
                    );
                  })}
                </ul>
              </div>
            </>
          ) : (
            <div className="space-y-4">
              <div className="px-5 py-4 bg-orange-50 border border-orange-200 rounded-xl flex flex-wrap items-center justify-between gap-4">
                <div className="space-y-0.5 max-w-xl">
                  <div className="text-sm font-semibold text-stone-900">
                    Want a full playbook review?
                  </div>
                  <p className="text-xs text-stone-700 leading-relaxed">
                    Preliminary severity is already assigned from the detection rules. Run AI Review
                    to cross-check the full playbook, surface missing context, and build your
                    step-by-step investigation checklist.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={onRunStage2}
                  disabled={runningStage2}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-orange-600 rounded-lg hover:bg-orange-700 active:scale-[0.98] disabled:opacity-50 whitespace-nowrap shrink-0 transition-all duration-150 shadow-xs"
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  {runningStage2 ? 'Reviewing…' : 'Get AI Review'}
                </button>
              </div>

              <div>
                <h3 className="text-sm font-semibold text-stone-900 mb-2">
                  Detection rules triggered
                </h3>
                <ul className="space-y-1.5 text-sm text-stone-700">
                  {packet.reasons.map((reason, idx) => (
                    <li key={idx} className="flex items-start gap-2.5">
                      <span className="mt-2 h-1.5 w-1.5 rounded-full bg-orange-500 shrink-0" />
                      <span>{humanizeReason(reason)}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          )}

          {/* Recommended escalation actions (advisory only) */}
          <div className="pt-4 border-t border-orange-100">
            <h3 className="text-sm font-semibold text-stone-900 mb-2">
              Recommended escalation actions (advisory only)
            </h3>
            <ul className="space-y-1.5 text-sm text-stone-700">
              {escalationActions.map((action, idx) => (
                <li key={idx} className="flex items-start gap-2.5">
                  <AlertTriangle className="w-3.5 h-3.5 mt-1 text-orange-600 shrink-0" />
                  <span>{action}</span>
                </li>
              ))}
            </ul>
            <p className="mt-2 text-[11px] text-stone-500">
              No automatic account lockouts, password resets, token revocations, or policy changes
              are executed by this application.
            </p>
          </div>
        </div>

        {/* Right rail: Missing information, Supporting evidence, Analyst notes */}
        <div className="space-y-5 lg:pl-6 lg:border-l lg:border-orange-100">
          <div>
            <h3 className="text-sm font-semibold text-stone-900">Missing information</h3>
            {missingInfoList.length > 0 ? (
              <>
                <ul className="mt-2 space-y-2 text-xs text-amber-900 leading-relaxed">
                  {missingInfoList.map((fact, idx) => (
                    <li key={idx} className="flex items-start gap-2">
                      <HelpCircle className="w-3.5 h-3.5 mt-0.5 text-amber-600 shrink-0" />
                      <span>{fact}</span>
                    </li>
                  ))}
                </ul>
                <p className="mt-2 text-[11px] text-stone-500">
                  Missing context does not downgrade preliminary severity.
                </p>
              </>
            ) : (
              <p className="mt-1.5 text-xs text-emerald-700">
                All required details were found in the logs or Known People table.
              </p>
            )}
          </div>

          <div>
            <h3 className="text-sm font-semibold text-stone-900">Supporting evidence</h3>
            <ul className="mt-1.5 space-y-1 font-mono text-xs text-stone-600 tabular-nums">
              {supportingEvidence.map((ref, idx) => (
                <li key={idx}>{ref}</li>
              ))}
            </ul>
            {assessment && assessment.unverified_evidence.length > 0 && (
              <p className="mt-2 text-xs text-amber-700">
                Unverified refs: {assessment.unverified_evidence.join(', ')}
              </p>
            )}
          </div>

          <div className="pt-4 border-t border-orange-100">
            <div className="flex items-center justify-between gap-2 mb-1.5">
              <label
                htmlFor={`analyst-notes-${packet.packet_id}`}
                className="flex items-center gap-1.5 text-sm font-semibold text-stone-900"
              >
                <ClipboardEdit className="w-3.5 h-3.5 text-orange-600" />
                Analyst notes
              </label>
              {analystState?.updatedAt && (
                <span className="text-[11px] text-stone-500 tabular-nums">Saved</span>
              )}
            </div>
            <textarea
              id={`analyst-notes-${packet.packet_id}`}
              value={analystState?.notes ?? ''}
              onChange={(e) =>
                onUpdateAnalystState(packet.packet_id, { notes: e.target.value })
              }
              rows={5}
              placeholder="Record verification calls, ticket numbers, on-call checks, or escalation decisions…"
              className="w-full px-3 py-2 text-xs leading-relaxed bg-orange-50/40 border border-orange-200 rounded-lg text-stone-800 placeholder:text-stone-400 focus:outline-none focus:ring-2 focus:ring-orange-400 focus:bg-white resize-y"
            />
            <p className="mt-1 text-[11px] text-stone-500">
              Saved locally in your browser and included in the downloadable Threat Triage Brief.
            </p>
          </div>
        </div>
      </div>

      {/* Activity timeline */}
      <div className="pt-5 border-t border-orange-100">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
          <div>
            <h3 className="text-sm font-semibold text-stone-900">
              Activity timeline ({packet.trigger_count} flagged · {packet.context_count} earlier
              context)
            </h3>
            <p className="text-xs text-stone-500 mt-0.5">
              Earlier logins are attached automatically so attacks spanning midnight stay together.
            </p>
          </div>

          <div
            className="flex items-center gap-1 p-1 bg-orange-100/70 rounded-lg"
            role="tablist"
            aria-label="Filter timeline events"
          >
            {(['all', 'trigger', 'context'] as const).map((mode) => (
              <button
                key={mode}
                type="button"
                onClick={() => setTimelineFilter(mode)}
                className={`px-3 py-1 text-xs font-medium rounded-md whitespace-nowrap shrink-0 transition-all duration-150 ${
                  timelineFilter === mode
                    ? 'bg-orange-600 text-white shadow-xs'
                    : 'text-orange-900 hover:bg-orange-200/70'
                }`}
              >
                {mode === 'all' ? 'All' : mode === 'trigger' ? 'Flagged' : 'Earlier context'}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto border border-orange-200/80 rounded-lg bg-white">
          <table className="w-full text-left text-xs border-collapse">
            <thead className="bg-orange-50 border-b border-orange-200/80">
              <tr>
                <th className="px-3 py-2.5 font-semibold text-stone-700 whitespace-nowrap">Type</th>
                <th className="px-3 py-2.5 font-semibold text-stone-700 whitespace-nowrap">Time (UTC)</th>
                <th className="px-3 py-2.5 font-semibold text-stone-700 whitespace-nowrap">Person</th>
                <th className="px-3 py-2.5 font-semibold text-stone-700 whitespace-nowrap">Location / IP</th>
                <th className="px-3 py-2.5 font-semibold text-stone-700 whitespace-nowrap">Device</th>
                <th className="px-3 py-2.5 font-semibold text-stone-700 whitespace-nowrap">Result / MFA</th>
                <th className="px-3 py-2.5 font-semibold text-stone-700 whitespace-nowrap">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-orange-100 tabular-nums">
              {filteredEvents.map((ev) => (
                <tr key={ev.event_id} className="hover:bg-orange-50/60 transition-colors">
                  <td
                    className={`px-3 py-2.5 whitespace-nowrap font-semibold ${
                      ev.role === 'trigger' ? 'text-orange-700' : 'text-stone-500'
                    }`}
                  >
                    {ev.role === 'trigger' ? 'Flagged' : 'Context'}
                  </td>
                  <td className="px-3 py-2.5 font-mono text-stone-700 whitespace-nowrap">
                    {ev.timestamp}
                  </td>
                  <td className="px-3 py-2.5 text-stone-900 font-medium whitespace-nowrap">
                    {ev.user_id}
                  </td>
                  <td className="px-3 py-2.5 whitespace-nowrap">
                    <span className="text-stone-800">
                      {ev.city ? `${ev.city}, ` : ''}
                      {ev.country}
                    </span>{' '}
                    <span className="font-mono text-stone-500">({ev.source_ip})</span>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-stone-600 whitespace-nowrap">
                    {ev.device_id}
                  </td>
                  <td className="px-3 py-2.5 whitespace-nowrap">
                    <span
                      className={
                        ev.auth_result === 'failure' || ev.mfa_status === 'failed'
                          ? 'text-rose-700 font-semibold'
                          : 'text-emerald-700 font-medium'
                      }
                    >
                      {ev.auth_result}
                    </span>
                    <span className="text-stone-400"> / </span>
                    <span className="text-stone-600">{ev.mfa_status}</span>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-stone-700 whitespace-nowrap">
                    {ev.action} → {ev.resource}
                    {ev.redacted_fields && ev.redacted_fields.length > 0 && (
                      <span className="ml-2 font-sans text-amber-800 font-medium">
                        (secret removed: {ev.redacted_fields.join(', ')})
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Expandable sanitized prompt preview */}
      <div className="pt-4 border-t border-orange-100">
        <button
          type="button"
          onClick={() => setShowPrompt((prev) => !prev)}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-stone-600 hover:text-orange-700 transition-colors"
        >
          {showPrompt ? (
            <ChevronDown className="w-3.5 h-3.5" />
          ) : (
            <ChevronRight className="w-3.5 h-3.5" />
          )}
          Advanced: inspect the exact sanitized text sent to the AI
        </button>

        {showPrompt && (
          <pre className="mt-3 p-4 bg-[#1c1108] text-orange-50 rounded-lg text-xs font-mono leading-relaxed overflow-x-auto max-h-96 overflow-y-auto whitespace-pre-wrap">
            {packet.user_prompt}
          </pre>
        )}
      </div>
    </div>
  );
}
