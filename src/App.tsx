import {
  Activity,
  BookOpen,
  Download,
  FileCode2,
  Filter,
  Play,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  Upload,
  Users,
  X,
} from 'lucide-react';
import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  IncidentDetail,
  friendlyAlertTitle,
  severityTextClass,
  statusTextClass,
} from './components/IncidentDetail';
import { MarkdownView } from './components/MarkdownView';
import { PersonProfileCard } from './components/PersonProfileCard';
import type {
  AnalystState,
  InvestigationStatus,
  NavTab,
  PacketAssessment,
  Stage1Data,
  TestRunResult,
} from './types';

const NAV_ITEMS: Array<{
  id: NavTab;
  label: string;
  helper: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'queue', label: 'Alerts to Review', helper: 'Start here', icon: ShieldAlert },
  { id: 'logs', label: 'Sign-In Logs', helper: 'Upload or edit', icon: FileCode2 },
  { id: 'playbook', label: 'Safety Playbook', helper: 'Rules & exceptions', icon: BookOpen },
  { id: 'context', label: 'Known People', helper: 'Roles & devices', icon: Users },
  { id: 'report', label: 'Report & Tests', helper: 'Export summary', icon: Terminal },
];

const SEVERITY_RANK: Record<string, number> = {
  Critical: 0,
  High: 1,
  Medium: 2,
  Low: 3,
  Undetermined: 4,
};

const ANALYST_STORAGE_KEY = 'triage_analyst_state_v1';

function loadAnalystStates(): Record<string, AnalystState> {
  try {
    const raw = window.localStorage.getItem(ANALYST_STORAGE_KEY);
    if (!raw) return {};
    const parsed: unknown = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, AnalystState>)
      : {};
  } catch {
    return {};
  }
}

async function parseApiJson<T = Record<string, unknown>>(
  res: Response,
  fallbackMessage: string
): Promise<T> {
  const contentType = res.headers.get('content-type') ?? '';
  const text = await res.text();
  if (!contentType.includes('application/json')) {
    if (res.redirected || res.status === 401 || res.status === 403) {
      throw new Error(
        'Access to the API was blocked or redirected to a sign-in page. Open this app on a public URL without authentication.'
      );
    }
    throw new Error(
      `${fallbackMessage} (server returned an unexpected response, HTTP ${res.status}).`
    );
  }
  let data: unknown;
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    throw new Error(`${fallbackMessage} (invalid JSON response, HTTP ${res.status}).`);
  }
  if (!res.ok) {
    const errMsg =
      data && typeof data === 'object' && 'error' in data && typeof (data as { error?: unknown }).error === 'string'
        ? (data as { error: string }).error
        : `${fallbackMessage} (HTTP ${res.status}).`;
    throw new Error(errMsg);
  }
  return data as T;
}

export default function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('queue');
  const [showGuide, setShowGuide] = useState(true);
  const [loading, setLoading] = useState(true);
  const [runningStage1, setRunningStage1] = useState(false);
  const [runningStage2, setRunningStage2] = useState(false);
  const [runningTests, setRunningTests] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [stage1, setStage1] = useState<Stage1Data | null>(null);
  const [assessments, setAssessments] = useState<Record<string, PacketAssessment>>({});
  const [markdownReport, setMarkdownReport] = useState('');
  const [aiConfigured, setAiConfigured] = useState(false);
  const [modelLabel, setModelLabel] = useState<string | null>(null);

  const [logsText, setLogsText] = useState('');
  const [logsFormat, setLogsFormat] = useState<'json' | 'csv'>('json');
  const [logsViewMode, setLogsViewMode] = useState<'table' | 'raw'>('table');
  const [logsSubsetFilter, setLogsSubsetFilter] = useState<'all' | 'redacted' | 'dropped'>('all');
  const [logSearch, setLogSearch] = useState('');

  const [playbookText, setPlaybookText] = useState('');
  const [playbookMode, setPlaybookMode] = useState<'preview' | 'edit'>('preview');

  const [contextCsv, setContextCsv] = useState('');
  const [contextRows, setContextRows] = useState<Array<Record<string, string>>>([]);
  const [contextMode, setContextMode] = useState<'table' | 'edit'>('table');
  const [selectedPersonId, setSelectedPersonId] = useState<string | null>(null);

  const [selectedPacketId, setSelectedPacketId] = useState<string | null>(null);
  const [checkedSteps, setCheckedSteps] = useState<Record<string, boolean>>({});
  const [analystStates, setAnalystStates] = useState<Record<string, AnalystState>>(() =>
    loadAnalystStates()
  );
  const [testResult, setTestResult] = useState<TestRunResult | null>(null);

  const fileInputRef = useRef<HTMLInputElement>(null);
  const alertsSectionRef = useRef<HTMLDivElement>(null);

  async function loadWorkspace(isCancelled?: () => boolean) {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/workspace');
      const data = await parseApiJson<{
        sampleLogs: string;
        playbook: string;
        contextCsv: string;
        contextRows: Array<Record<string, string>>;
        aiConfigured: boolean;
        stage1: Stage1Data;
      }>(res, 'Failed to load workspace');
      if (isCancelled?.()) return;

      setLogsText(data.sampleLogs);
      setPlaybookText(data.playbook);
      setContextCsv(data.contextCsv);
      setContextRows(data.contextRows);
      setAiConfigured(Boolean(data.aiConfigured));
      setStage1(data.stage1);
      setMarkdownReport(data.stage1.markdown_report);
      setSelectedPacketId(data.stage1.packets[0]?.packet_id ?? null);
    } catch (err) {
      if (!isCancelled?.()) {
        setError(err instanceof Error ? err.message : 'Unable to load workspace.');
      }
    } finally {
      if (!isCancelled?.()) setLoading(false);
    }
  }

  useEffect(() => {
    let active = true;
    loadWorkspace(() => !active);
    return () => {
      active = false;
    };
  }, []);

  const orderedPackets = useMemo(() => {
    const list = stage1?.packets ?? [];
    return [...list].sort((a, b) => {
      const aSev = assessments[a.packet_id]?.severity ?? a.preliminary_severity;
      const bSev = assessments[b.packet_id]?.severity ?? b.preliminary_severity;
      const diff = (SEVERITY_RANK[aSev] ?? 5) - (SEVERITY_RANK[bSev] ?? 5);
      if (diff !== 0) return diff;
      return a.packet_id.localeCompare(b.packet_id);
    });
  }, [stage1, assessments]);

  const selectedPacket =
    orderedPackets.find((p) => p.packet_id === selectedPacketId) ?? orderedPackets[0] ?? null;

  const redactedEvents = useMemo(
    () =>
      (stage1?.all_events ?? []).filter(
        (ev) => ev.redacted_fields && ev.redacted_fields.length > 0
      ),
    [stage1]
  );

  const droppedIdSet = useMemo(
    () => new Set((stage1?.dropped_events ?? []).map((ev) => ev.event_id)),
    [stage1]
  );

  const filteredLogs = useMemo(() => {
    const baseList =
      logsSubsetFilter === 'redacted'
        ? redactedEvents
        : logsSubsetFilter === 'dropped'
          ? (stage1?.all_events ?? []).filter((ev) => droppedIdSet.has(ev.event_id))
          : (stage1?.all_events ?? []);
    const q = logSearch.trim().toLowerCase();
    if (!q) return baseList;
    return baseList.filter((ev) =>
      [
        ev.event_id,
        ev.user_id,
        ev.source_ip,
        ev.country,
        ev.city,
        ev.action,
        ev.resource,
        ev.auth_result,
        ...(ev.redacted_fields ?? []),
      ]
        .join(' ')
        .toLowerCase()
        .includes(q)
    );
  }, [stage1, logsSubsetFilter, redactedEvents, droppedIdSet, logSearch]);

  async function handleRunStage1() {
    setError(null);
    setRunningStage1(true);
    try {
      const res = await fetch('/api/run-stage1', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ logsText, logsFormat, playbookText, contextCsv }),
      });
      const data = await parseApiJson<{
        stage1: Stage1Data;
        contextRows: Array<Record<string, string>>;
      }>(res, 'Could not filter logs');
      setStage1(data.stage1);
      setContextRows(data.contextRows);
      setAssessments({});
      setModelLabel(null);
      setMarkdownReport(data.stage1.markdown_report);
      setSelectedPacketId(data.stage1.packets[0]?.packet_id ?? null);
      setActiveTab('queue');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to check logs.');
    } finally {
      setRunningStage1(false);
    }
  }

  async function handleRunStage2() {
    if (!aiConfigured) {
      setError(
        'Live AI review is disabled in this demo because no server API key is configured. Deterministic rule filtering, analyst status/notes, report export, and all 9 automated checks are fully available.'
      );
      return;
    }
    setError(null);
    setRunningStage2(true);
    try {
      const res = await fetch('/api/run-stage2', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          logsText,
          logsFormat,
          playbookText,
          contextCsv,
          analystOverrides: analystStates,
        }),
      });
      const data = await parseApiJson<{
        stage1: Stage1Data;
        assessments: Record<string, PacketAssessment>;
        markdownReport: string;
        modelLabel?: string;
      }>(res, 'AI review failed');
      setStage1(data.stage1);
      setAssessments(data.assessments);
      setMarkdownReport(data.markdownReport);
      setModelLabel(data.modelLabel ?? 'AI Assessment');
      setSelectedPacketId(data.stage1.packets[0]?.packet_id ?? null);
      setActiveTab('queue');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to run AI review.');
    } finally {
      setRunningStage2(false);
    }
  }

  async function handleRunTests() {
    setError(null);
    setRunningTests(true);
    try {
      const res = await fetch('/api/run-tests', { method: 'POST' });
      const data = await parseApiJson<TestRunResult>(res, 'Failed to run checks');
      setTestResult(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Safety check run failed.');
    } finally {
      setRunningTests(false);
    }
  }

  function handleFileUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    const isCsv = file.name.toLowerCase().endsWith('.csv');
    setLogsFormat(isCsv ? 'csv' : 'json');
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setLogsText(reader.result);
        setLogsViewMode('raw');
      }
    };
    reader.readAsText(file);
    e.target.value = '';
  }

  async function fetchFreshReport(overrides: Record<string, AnalystState>): Promise<string> {
    const res = await fetch('/api/report', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        logsText,
        logsFormat,
        playbookText,
        contextCsv,
        modelLabel: modelLabel ?? 'Stage 1 Only (No AI Call)',
        assessments,
        analystOverrides: overrides,
      }),
    });
    const data = await parseApiJson<{ markdownReport: string }>(res, 'Failed to build report');
    return data.markdownReport;
  }

  useEffect(() => {
    if (activeTab !== 'report' || !stage1) return;
    let active = true;
    const timer = window.setTimeout(async () => {
      try {
        const fresh = await fetchFreshReport(analystStates);
        if (active) setMarkdownReport(fresh);
      } catch {
        // Keep last rendered report on transient error
      }
    }, 150);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [activeTab, analystStates, assessments, stage1]);

  function handleUpdateAnalystState(packetId: string, patch: Partial<AnalystState>) {
    setAnalystStates((prev) => {
      const existing = prev[packetId] ?? {};
      const nextEntry: AnalystState = {
        ...existing,
        ...patch,
        updatedAt: new Date().toISOString(),
      };
      if ('status' in patch && patch.status === undefined) {
        delete nextEntry.status;
      }
      const next = { ...prev, [packetId]: nextEntry };
      try {
        window.localStorage.setItem(ANALYST_STORAGE_KEY, JSON.stringify(next));
      } catch {
        // Ignore storage quota / iframe restrictions
      }
      return next;
    });
  }

  async function handleDownloadReport() {
    let reportText = markdownReport;
    try {
      reportText = await fetchFreshReport(analystStates);
      setMarkdownReport(reportText);
    } catch {
      // Fallback to last generated markdownReport
    }
    const blob = new Blob([reportText], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'threat_brief.md';
    a.click();
    URL.revokeObjectURL(url);
  }

  const toggleStep = (stepKey: string) =>
    setCheckedSteps((prev) => ({ ...prev, [stepKey]: !prev[stepKey] }));

  const currentTab = NAV_ITEMS.find((item) => item.id === activeTab) ?? NAV_ITEMS[0];

  return (
    <div className="min-h-screen flex bg-[#fffaf5] text-stone-900">
      {/* Warm burnt-orange espresso sidebar */}
      <aside className="hidden md:flex w-64 shrink-0 flex-col bg-gradient-to-b from-[#2b1407] via-[#3a1a08] to-[#231005] text-orange-50 shadow-sm">
        {/* Selected Element 1: Interactive sidebar brand header */}
        <div className="h-16 px-4 flex items-center border-b border-orange-300/15">
          <button
            type="button"
            onClick={() => {
              setActiveTab('queue');
              setShowGuide(true);
            }}
            title="Return to Alerts & show quick guide"
            className="group w-full flex items-center gap-3 px-2 py-1.5 rounded-lg hover:bg-orange-500/15 active:scale-[0.98] transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-orange-400"
          >
            <div className="w-9 h-9 rounded-lg bg-gradient-to-br from-orange-400 to-amber-500 text-[#2b1407] flex items-center justify-center shrink-0 shadow-xs transition-transform duration-150 group-hover:scale-105">
              <Shield className="w-4.5 h-4.5" />
            </div>
            <div className="text-left min-w-0">
              <span className="block font-display font-semibold text-base tracking-tight text-white whitespace-nowrap leading-tight">
                Sign-In Triage
              </span>
              <span className="block text-[11px] text-orange-200/80 whitespace-nowrap leading-tight">
                Click for home guide
              </span>
            </div>
          </button>
        </div>

        {/* Selected Element 2: Interactive sidebar navigation with live counts */}
        <nav className="flex-1 p-3 space-y-1.5" aria-label="Primary navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            const count =
              item.id === 'queue'
                ? stage1?.packets.length
                : item.id === 'logs'
                  ? stage1?.total_events
                  : item.id === 'context'
                    ? contextRows.length
                    : undefined;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`group w-full flex items-center justify-between gap-2 px-3 py-2.5 rounded-xl text-left transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-orange-400 active:scale-[0.98] ${
                  active
                    ? 'bg-gradient-to-r from-orange-500 to-amber-500 text-white shadow-sm'
                    : 'text-orange-100/85 hover:bg-orange-500/15 hover:text-white hover:translate-x-0.5'
                }`}
              >
                <span className="flex items-center gap-3 min-w-0">
                  <Icon
                    className={`w-4 h-4 shrink-0 transition-transform duration-150 group-hover:scale-110 ${
                      active ? 'text-white' : 'text-orange-300 group-hover:text-orange-200'
                    }`}
                  />
                  <span className="min-w-0">
                    <span className="block text-sm font-medium leading-tight whitespace-nowrap">
                      {item.label}
                    </span>
                    <span
                      className={`block text-[11px] leading-tight mt-0.5 whitespace-nowrap ${
                        active ? 'text-orange-50/90' : 'text-orange-200/60 group-hover:text-orange-100/80'
                      }`}
                    >
                      {item.helper}
                    </span>
                  </span>
                </span>
                {typeof count === 'number' && (
                  <span
                    className={`text-xs font-mono tabular-nums shrink-0 ${
                      active ? 'text-white font-semibold' : 'text-orange-300/80 group-hover:text-white'
                    }`}
                  >
                    {count}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="p-4 m-3 rounded-xl bg-orange-500/10 border border-orange-300/20 text-xs text-orange-100/85 leading-relaxed">
          <div className="font-semibold text-orange-300 mb-1">Advice only — safe to explore</div>
          This tool never locks anyone out or changes settings. You stay in control of every decision.
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top bar */}
        <header className="h-16 px-6 bg-white border-b border-orange-200/80 flex items-center justify-between gap-6 shrink-0">
          <div className="flex items-center gap-2.5 text-sm min-w-0">
            <span className="md:hidden font-display font-semibold text-orange-700 whitespace-nowrap shrink-0">
              Sign-In Triage
            </span>
            <span className="hidden md:inline text-stone-400">Workspace</span>
            <span className="hidden md:inline text-stone-300">/</span>
            <span className="font-semibold text-stone-900 truncate">{currentTab.label}</span>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={handleRunStage1}
              disabled={loading || runningStage1 || runningStage2}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-orange-900 bg-orange-50 border border-orange-200 rounded-lg hover:bg-orange-100 active:scale-[0.98] disabled:opacity-50 whitespace-nowrap shrink-0 transition-all duration-150"
            >
              <Filter className="w-3.5 h-3.5" />
              {runningStage1 ? 'Checking…' : 'Check Logs'}
            </button>
            <button
              type="button"
              onClick={handleRunStage2}
              disabled={loading || runningStage1 || runningStage2}
              title={
                aiConfigured
                  ? 'Run AI-assisted triage review'
                  : 'Live AI review is disabled in this demo; click for details'
              }
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-orange-600 rounded-lg hover:bg-orange-700 active:scale-[0.98] disabled:opacity-50 whitespace-nowrap shrink-0 transition-all duration-150 shadow-xs"
            >
              <Sparkles className="w-3.5 h-3.5" />
              {runningStage2 ? 'Reviewing…' : aiConfigured ? 'Get AI Review' : 'AI Review (Demo Info)'}
            </button>
          </div>
        </header>

        {/* Mobile navigation strip */}
        <div className="md:hidden flex overflow-x-auto border-b border-orange-200 bg-white px-3 py-2 gap-1.5">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setActiveTab(item.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded-lg whitespace-nowrap shrink-0 transition-colors ${
                activeTab === item.id
                  ? 'bg-orange-600 text-white'
                  : 'text-orange-900 bg-orange-50 hover:bg-orange-100'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>

        {/* Viewport Content */}
        <main className="flex-1 p-6 max-w-[1280px] w-full mx-auto space-y-6">
          {error && (
            <div
              role="alert"
              className="px-4 py-3 bg-rose-50 border border-rose-200 rounded-lg text-sm text-rose-900 flex items-center justify-between gap-4"
            >
              <span>{error}</span>
              <button
                type="button"
                onClick={() => setError(null)}
                className="text-xs font-semibold text-rose-700 hover:underline whitespace-nowrap shrink-0"
              >
                Dismiss
              </button>
            </div>
          )}

          {loading ? (
            <div className="space-y-4">
              <div className="h-24 bg-white border border-orange-200/70 rounded-xl animate-pulse" />
              <div className="h-96 bg-white border border-orange-200/70 rounded-xl animate-pulse" />
            </div>
          ) : !stage1 ? (
            <div className="max-w-lg mx-auto mt-8 bg-white border border-orange-200 rounded-2xl p-6 shadow-xs text-center space-y-4">
              <div className="w-12 h-12 rounded-xl bg-orange-50 border border-orange-200 text-orange-600 flex items-center justify-center mx-auto">
                <ShieldAlert className="w-6 h-6" />
              </div>
              <div className="space-y-1.5">
                <h2 className="text-lg font-semibold text-stone-900 font-display">
                  Could not load the triage workspace
                </h2>
                <p className="text-sm text-stone-600 leading-relaxed">
                  {error ||
                    'The sample sign-in logs could not be retrieved from the server. Please try again.'}
                </p>
              </div>
              <button
                type="button"
                onClick={() => loadWorkspace()}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-orange-600 rounded-lg hover:bg-orange-700 transition-colors"
              >
                <Play className="w-3.5 h-3.5" />
                Retry loading workspace
              </button>
            </div>
          ) : activeTab === 'queue' && stage1 ? (
            <>
              {/* Selected Element 3: Interactive sunset-orange welcome banner */}
              {showGuide && (
                <div className="rounded-2xl bg-gradient-to-r from-[#c2410c] via-[#ea580c] to-[#f59e0b] text-white p-6 shadow-sm transition-all duration-150">
                  <div className="flex items-start justify-between gap-4">
                    <div className="space-y-1.5 max-w-2xl">
                      <h1 className="text-xl font-semibold font-display text-white">
                        Welcome to Sign-In Triage
                      </h1>
                      <p className="text-sm text-orange-50 leading-relaxed">
                        We scanned your sample sign-in logs, hid private tokens, and skipped routine
                        logins. Follow these three quick steps to review what needs attention:
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => setShowGuide(false)}
                      aria-label="Hide welcome tip"
                      className="p-2 rounded-lg text-orange-100 hover:text-white hover:bg-white/15 active:scale-95 transition-all duration-150 shrink-0"
                    >
                      <X className="w-4 h-4" />
                    </button>
                  </div>

                  <div className="mt-4 flex flex-wrap items-center gap-2.5">
                    <button
                      type="button"
                      onClick={() => setActiveTab('logs')}
                      className="px-3.5 py-2 rounded-lg bg-white/15 hover:bg-white/25 border border-white/25 text-xs font-semibold text-white transition-all duration-150 hover:-translate-y-0.5 active:translate-y-0 whitespace-nowrap"
                    >
                      1. Inspect Sign-In Logs
                    </button>
                    <button
                      type="button"
                      onClick={handleRunStage2}
                      disabled={runningStage2}
                      className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-white text-orange-700 hover:bg-orange-50 text-xs font-semibold shadow-xs transition-all duration-150 hover:-translate-y-0.5 active:translate-y-0 disabled:opacity-60 whitespace-nowrap"
                    >
                      <Sparkles className="w-3.5 h-3.5" />
                      {runningStage2 ? 'Running AI Review…' : '2. Get AI Review'}
                    </button>
                    <button
                      type="button"
                      onClick={() => setActiveTab('playbook')}
                      className="px-3.5 py-2 rounded-lg bg-white/15 hover:bg-white/25 border border-white/25 text-xs font-semibold text-white transition-all duration-150 hover:-translate-y-0.5 active:translate-y-0 whitespace-nowrap"
                    >
                      3. Read Safety Playbook
                    </button>
                  </div>
                </div>
              )}

              {/* Interactive warm orange-accented 4-column summary */}
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                <button
                  type="button"
                  onClick={() => {
                    setLogsSubsetFilter('all');
                    setLogSearch('');
                    setLogsViewMode('table');
                    setActiveTab('logs');
                  }}
                  className="text-left bg-orange-50 border border-orange-200 rounded-xl px-5 py-4 hover:bg-orange-100/80 hover:border-orange-300 hover:-translate-y-0.5 active:translate-y-0 transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-orange-400"
                >
                  <div className="flex items-center justify-between text-xs font-medium text-orange-900">
                    <span>Total logins scanned</span>
                    <Activity className="w-4 h-4 text-orange-600" />
                  </div>
                  <div className="mt-1.5 text-2xl font-bold text-stone-900 tabular-nums font-display">
                    {stage1.total_events}
                  </div>
                  <div className="mt-0.5 text-[11px] text-orange-800/80">
                    View all {stage1.total_events} logs →
                  </div>
                </button>

                <button
                  type="button"
                  onClick={() => {
                    setLogsSubsetFilter('redacted');
                    setLogSearch('');
                    setLogsViewMode('table');
                    setActiveTab('logs');
                  }}
                  className="text-left bg-amber-50 border border-amber-200 rounded-xl px-5 py-4 hover:bg-amber-100/80 hover:border-amber-300 hover:-translate-y-0.5 active:translate-y-0 transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-400"
                >
                  <div className="flex items-center justify-between text-xs font-medium text-amber-900">
                    <span>Private secrets removed</span>
                    <ShieldCheck className="w-4 h-4 text-amber-600" />
                  </div>
                  <div className="mt-1.5 text-2xl font-bold text-stone-900 tabular-nums font-display">
                    {stage1.redacted_field_count}
                  </div>
                  <div className="mt-0.5 text-[11px] text-amber-800/80">
                    View {redactedEvents.length} redacted{' '}
                    {redactedEvents.length === 1 ? 'log' : 'logs'} →
                  </div>
                </button>

                <button
                  type="button"
                  onClick={() => {
                    setLogsSubsetFilter('dropped');
                    setLogSearch('');
                    setLogsViewMode('table');
                    setActiveTab('logs');
                  }}
                  className="text-left bg-emerald-50 border border-emerald-200 rounded-xl px-5 py-4 hover:bg-emerald-100/80 hover:border-emerald-300 hover:-translate-y-0.5 active:translate-y-0 transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
                >
                  <div className="flex items-center justify-between text-xs font-medium text-emerald-900">
                    <span>Normal logins skipped</span>
                    <Filter className="w-4 h-4 text-emerald-600" />
                  </div>
                  <div className="mt-1.5 text-2xl font-bold text-stone-900 tabular-nums font-display">
                    {stage1.dropped_count}
                  </div>
                  <div className="mt-0.5 text-[11px] text-emerald-800/80">
                    View {stage1.dropped_count} skipped logs →
                  </div>
                </button>

                <button
                  type="button"
                  onClick={() => {
                    if (orderedPackets[0]) setSelectedPacketId(orderedPackets[0].packet_id);
                    alertsSectionRef.current?.scrollIntoView({
                      behavior: 'smooth',
                      block: 'start',
                    });
                  }}
                  className="text-left bg-rose-50 border border-rose-200 rounded-xl px-5 py-4 hover:bg-rose-100/80 hover:border-rose-300 hover:-translate-y-0.5 active:translate-y-0 transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-rose-400"
                >
                  <div className="flex items-center justify-between text-xs font-medium text-rose-900">
                    <span>Alerts to review</span>
                    <ShieldAlert className="w-4 h-4 text-rose-600" />
                  </div>
                  <div className="mt-1.5 text-2xl font-bold text-stone-900 tabular-nums font-display">
                    {stage1.packets.length}
                  </div>
                  <div className="mt-0.5 text-[11px] text-rose-800/80">
                    Scroll to alerts ↓
                  </div>
                </button>
              </div>

              {orderedPackets.length === 0 ? (
                <div className="bg-white border border-orange-200 rounded-xl p-10 text-center">
                  <h2 className="text-base font-semibold text-stone-900 font-display">
                    Everything looks calm
                  </h2>
                  <p className="mt-1.5 text-sm text-stone-600">
                    No unusual sign-in activity was found in these logs. Upload another file or edit
                    your logs to try again.
                  </p>
                  <button
                    type="button"
                    onClick={() => {
                      setLogsSubsetFilter('all');
                      setActiveTab('logs');
                    }}
                    className="mt-4 px-4 py-2 text-xs font-semibold text-white bg-orange-600 rounded-lg hover:bg-orange-700"
                  >
                    View Sign-In Logs
                  </button>
                </div>
              ) : (
                <div
                  ref={alertsSectionRef}
                  className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start scroll-mt-6"
                >
                  {/* Alert queue list */}
                  <div className="xl:col-span-4 bg-white border border-orange-200/80 rounded-xl overflow-hidden shadow-xs">
                    <div className="px-4 py-3.5 bg-orange-50/70 border-b border-orange-200/80 flex items-center justify-between gap-2">
                      <h2 className="text-sm font-semibold text-stone-900">Alerts to review</h2>
                      <span className="text-xs text-orange-800">
                        {modelLabel ? modelLabel : aiConfigured ? 'AI ready' : 'Rule check only'}
                      </span>
                    </div>
                    <div className="divide-y divide-orange-100">
                      {orderedPackets.map((pkt) => {
                        const assessment = assessments[pkt.packet_id];
                        const analyst = analystStates[pkt.packet_id];
                        const severity = assessment?.severity ?? pkt.preliminary_severity;
                        const status: InvestigationStatus =
                          analyst?.status ??
                          assessment?.investigation_status ??
                          pkt.initial_investigation_status;
                        const hasNotes = Boolean(analyst?.notes?.trim());
                        const isSelected = selectedPacket?.packet_id === pkt.packet_id;
                        return (
                          <button
                            key={pkt.packet_id}
                            type="button"
                            onClick={() => setSelectedPacketId(pkt.packet_id)}
                            className={`w-full text-left px-4 py-4 transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-orange-400 ${
                              isSelected
                                ? 'bg-orange-100/75'
                                : 'bg-white hover:bg-orange-50/60 hover:translate-x-0.5'
                            }`}
                          >
                            <div className="flex items-baseline justify-between gap-3">
                              <span className="font-mono text-[11px] font-medium text-stone-500">
                                {pkt.packet_id}
                              </span>
                              <span className={`text-xs ${severityTextClass(severity)}`}>
                                {severity}
                              </span>
                            </div>
                            <div className="mt-1 text-sm font-semibold text-stone-900 leading-snug">
                              {friendlyAlertTitle(pkt)}
                            </div>
                            <div className="mt-1.5 text-xs text-stone-600 line-clamp-2">
                              {assessment
                                ? assessment.playbook_rule_matched
                                : `${pkt.matched_ips.join(', ')} · ${pkt.matched_resources.join(', ')}`}
                            </div>
                            <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                              <span className={statusTextClass(status)}>{status}</span>
                              <span className="text-stone-500 tabular-nums">
                                {pkt.trigger_count} flagged · {pkt.context_count} context
                                {hasNotes ? ' · Notes' : ''}
                              </span>
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  </div>

                  {/* Selected alert detail panel */}
                  <div className="xl:col-span-8 bg-white border border-orange-200/80 rounded-xl p-6 min-w-0 shadow-xs">
                    {selectedPacket && (
                      <IncidentDetail
                        packet={selectedPacket}
                        assessment={assessments[selectedPacket.packet_id]}
                        analystState={analystStates[selectedPacket.packet_id]}
                        allEvents={stage1.all_events}
                        contextRows={contextRows}
                        checkedSteps={checkedSteps}
                        onToggleStep={toggleStep}
                        onUpdateAnalystState={handleUpdateAnalystState}
                        onRunStage2={handleRunStage2}
                        onViewLogs={(query) => {
                          setLogsSubsetFilter('all');
                          setLogSearch(query);
                          setLogsViewMode('table');
                          setActiveTab('logs');
                        }}
                        onOpenPerson={(uid) => {
                          setSelectedPersonId(uid || null);
                          setContextMode('table');
                          setActiveTab('context');
                        }}
                        runningStage2={runningStage2}
                      />
                    )}
                  </div>
                </div>
              )}
            </>
          ) : activeTab === 'logs' && stage1 ? (
            <div className="bg-white border border-orange-200/80 rounded-xl overflow-hidden shadow-xs">
              <div className="px-5 py-4 bg-orange-50/60 border-b border-orange-200/80 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-base font-semibold text-stone-900 font-display">
                    Sign-In Logs (sample_logs.json)
                  </h2>
                  <p className="text-xs text-stone-600 mt-0.5">
                    Upload your own JSON or CSV log export, or search the sample data below.
                    Passwords and tokens are stripped automatically.
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    ref={fileInputRef}
                    type="file"
                    accept=".json,.csv"
                    onChange={handleFileUpload}
                    className="hidden"
                  />
                  <button
                    type="button"
                    onClick={() => fileInputRef.current?.click()}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-orange-900 bg-white border border-orange-200 rounded-lg hover:bg-orange-50 active:scale-[0.98] transition-all duration-150 whitespace-nowrap"
                  >
                    <Upload className="w-3.5 h-3.5" />
                    Upload file
                  </button>
                  <div className="flex items-center gap-1 p-1 bg-orange-100/70 rounded-lg">
                    <button
                      type="button"
                      onClick={() => setLogsViewMode('table')}
                      className={`px-2.5 py-1 text-xs font-medium rounded-md whitespace-nowrap transition-colors ${
                        logsViewMode === 'table'
                          ? 'bg-orange-600 text-white shadow-xs'
                          : 'text-orange-900 hover:bg-orange-200/70'
                      }`}
                    >
                      Table
                    </button>
                    <button
                      type="button"
                      onClick={() => setLogsViewMode('raw')}
                      className={`px-2.5 py-1 text-xs font-medium rounded-md whitespace-nowrap transition-colors ${
                        logsViewMode === 'raw'
                          ? 'bg-orange-600 text-white shadow-xs'
                          : 'text-orange-900 hover:bg-orange-200/70'
                      }`}
                    >
                      Edit raw ({logsFormat.toUpperCase()})
                    </button>
                  </div>
                </div>
              </div>

              {logsViewMode === 'table' ? (
                <div>
                  <div className="px-5 py-3 border-b border-orange-100 bg-white flex flex-wrap items-center justify-between gap-3">
                    <div
                      className="flex items-center gap-1 p-1 bg-orange-100/70 rounded-lg"
                      role="tablist"
                      aria-label="Filter log subset"
                    >
                      {(
                        [
                          { id: 'all', label: `All (${stage1.total_events})` },
                          { id: 'redacted', label: `Secrets removed (${redactedEvents.length})` },
                          { id: 'dropped', label: `Normal skipped (${stage1.dropped_count})` },
                        ] as const
                      ).map((tab) => (
                        <button
                          key={tab.id}
                          type="button"
                          onClick={() => setLogsSubsetFilter(tab.id)}
                          className={`px-2.5 py-1 text-xs font-medium rounded-md whitespace-nowrap transition-colors ${
                            logsSubsetFilter === tab.id
                              ? 'bg-orange-600 text-white shadow-xs'
                              : 'text-orange-900 hover:bg-orange-200/70'
                          }`}
                        >
                          {tab.label}
                        </button>
                      ))}
                    </div>

                    <input
                      type="search"
                      value={logSearch}
                      onChange={(e) => setLogSearch(e.target.value)}
                      placeholder="Search by person, IP address, city, app, or result…"
                      className="w-full max-w-sm px-3.5 py-1.5 text-xs bg-orange-50/40 border border-orange-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-orange-400 focus:bg-white"
                    />
                  </div>
                  {logsSubsetFilter === 'redacted' && (
                    <div className="px-5 py-2.5 bg-amber-50 border-b border-amber-200 text-xs text-amber-950">
                      Showing the <strong>{redactedEvents.length}</strong> log events where{' '}
                      <strong>{stage1.redacted_field_count}</strong> private secret fields were
                      stripped before AI review.
                    </div>
                  )}
                  {logsSubsetFilter === 'dropped' && (
                    <div className="px-5 py-2.5 bg-emerald-50 border-b border-emerald-200 text-xs text-emerald-950">
                      Showing the exact <strong>{stage1.dropped_count}</strong> routine logins that
                      matched no suspicious rules and were skipped.
                    </div>
                  )}
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs border-collapse">
                      <thead className="bg-orange-50 border-b border-orange-200/80">
                        <tr>
                          <th className="px-4 py-2.5 font-semibold text-stone-700 whitespace-nowrap">ID</th>
                          <th className="px-4 py-2.5 font-semibold text-stone-700 whitespace-nowrap">Time (UTC)</th>
                          <th className="px-4 py-2.5 font-semibold text-stone-700 whitespace-nowrap">Person</th>
                          <th className="px-4 py-2.5 font-semibold text-stone-700 whitespace-nowrap">Location / IP</th>
                          <th className="px-4 py-2.5 font-semibold text-stone-700 whitespace-nowrap">Device</th>
                          <th className="px-4 py-2.5 font-semibold text-stone-700 whitespace-nowrap">Result / MFA</th>
                          <th className="px-4 py-2.5 font-semibold text-stone-700 whitespace-nowrap">Action</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-orange-100 tabular-nums">
                        {filteredLogs.map((ev) => (
                          <tr key={ev.event_id} className="hover:bg-orange-50/60 transition-colors">
                            <td className="px-4 py-2.5 font-mono text-slate-600 whitespace-nowrap">{ev.event_id}</td>
                            <td className="px-4 py-2.5 font-mono text-slate-700 whitespace-nowrap">{ev.timestamp}</td>
                            <td className="px-4 py-2.5 text-slate-900 font-medium whitespace-nowrap">{ev.user_id}</td>
                            <td className="px-4 py-2.5 whitespace-nowrap">
                              <span className="text-slate-800">{ev.city}, {ev.country}</span>{' '}
                              <span className="font-mono text-slate-500">({ev.source_ip})</span>
                            </td>
                            <td className="px-4 py-2.5 font-mono text-slate-600 whitespace-nowrap">{ev.device_id}</td>
                            <td className="px-4 py-2.5 whitespace-nowrap">
                              <span
                                className={
                                  ev.auth_result === 'failure' || ev.mfa_status === 'failed'
                                    ? 'text-rose-700 font-semibold'
                                    : 'text-emerald-700 font-medium'
                                }
                              >
                                {ev.auth_result}
                              </span>{' '}
                              / <span className="text-slate-500">{ev.mfa_status}</span>
                            </td>
                            <td className="px-4 py-2.5 font-mono text-slate-700 whitespace-nowrap">
                              {ev.action} → {ev.resource}
                              {ev.redacted_fields && ev.redacted_fields.length > 0 && (
                                <span className="ml-2 font-sans text-violet-700 font-medium">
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
              ) : (
                <div className="p-5 space-y-3">
                  <div className="flex items-center justify-between gap-3">
                    <div className="flex items-center gap-2 text-xs text-slate-600">
                      <span>File format:</span>
                      <button
                        type="button"
                        onClick={() => setLogsFormat('json')}
                        className={logsFormat === 'json' ? 'font-semibold text-indigo-700 underline' : ''}
                      >
                        JSON
                      </button>
                      <span>·</span>
                      <button
                        type="button"
                        onClick={() => setLogsFormat('csv')}
                        className={logsFormat === 'csv' ? 'font-semibold text-indigo-700 underline' : ''}
                      >
                        CSV
                      </button>
                    </div>
                    <button
                      type="button"
                      onClick={handleRunStage1}
                      disabled={runningStage1}
                      className="px-4 py-2 text-xs font-semibold text-white bg-orange-600 rounded-lg hover:bg-orange-700 active:scale-[0.98] transition-all duration-150 whitespace-nowrap"
                    >
                      {runningStage1 ? 'Checking…' : 'Check These Logs'}
                    </button>
                  </div>
                  <textarea
                    value={logsText}
                    onChange={(e) => setLogsText(e.target.value)}
                    spellCheck={false}
                    className="w-full h-[520px] p-4 font-mono text-xs leading-relaxed bg-[#1c1108] text-orange-50 rounded-lg focus:outline-none focus:ring-2 focus:ring-orange-400"
                  />
                </div>
              )}
            </div>
          ) : activeTab === 'playbook' ? (
            <div className="bg-white border border-orange-200/80 rounded-xl overflow-hidden shadow-xs">
              <div className="px-5 py-4 bg-orange-50/60 border-b border-orange-200/80 flex items-center justify-between gap-3">
                <div>
                  <h2 className="text-base font-semibold text-stone-900 font-display">
                    Safety Playbook (playbook.md)
                  </h2>
                  <p className="text-xs text-stone-600 mt-0.5">
                    Plain-English rules explaining how seriously to treat each alert. The AI reads
                    this whole document before giving a verdict.
                  </p>
                </div>
                <div className="flex items-center gap-1 p-1 bg-orange-100/70 rounded-lg">
                  <button
                    type="button"
                    onClick={() => setPlaybookMode('preview')}
                    className={`px-2.5 py-1 text-xs font-medium rounded-md whitespace-nowrap transition-colors ${
                      playbookMode === 'preview'
                        ? 'bg-orange-600 text-white shadow-xs'
                        : 'text-orange-900 hover:bg-orange-200/70'
                    }`}
                  >
                    Readable view
                  </button>
                  <button
                    type="button"
                    onClick={() => setPlaybookMode('edit')}
                    className={`px-2.5 py-1 text-xs font-medium rounded-md whitespace-nowrap transition-colors ${
                      playbookMode === 'edit'
                        ? 'bg-orange-600 text-white shadow-xs'
                        : 'text-orange-900 hover:bg-orange-200/70'
                    }`}
                  >
                    Edit text
                  </button>
                </div>
              </div>
              <div className="p-6">
                {playbookMode === 'preview' ? (
                  <MarkdownView content={playbookText} />
                ) : (
                  <textarea
                    value={playbookText}
                    onChange={(e) => setPlaybookText(e.target.value)}
                    spellCheck={false}
                    className="w-full h-[580px] p-4 font-mono text-xs leading-relaxed bg-[#1c1108] text-orange-50 rounded-lg focus:outline-none focus:ring-2 focus:ring-orange-400"
                  />
                )}
              </div>
            </div>
          ) : activeTab === 'context' ? (
            <div className="space-y-5">
              {selectedPersonId &&
                (() => {
                  const selectedPerson = contextRows.find(
                    (row) => row.user_id === selectedPersonId
                  );
                  if (!selectedPerson) return null;
                  return (
                    <PersonProfileCard
                      person={selectedPerson}
                      events={stage1?.all_events ?? []}
                      packets={stage1?.packets ?? []}
                      onClose={() => setSelectedPersonId(null)}
                      onViewLogs={(uid) => {
                        setLogSearch(uid);
                        setLogsViewMode('table');
                        setActiveTab('logs');
                      }}
                      onOpenPacket={(packetId) => {
                        setSelectedPacketId(packetId);
                        setActiveTab('queue');
                      }}
                    />
                  );
                })()}

              <div className="bg-white border border-orange-200/80 rounded-xl overflow-hidden shadow-xs">
                <div className="px-5 py-4 bg-orange-50/60 border-b border-orange-200/80 flex items-center justify-between gap-3">
                  <div>
                    <h2 className="text-base font-semibold text-stone-900 font-display">
                      Known People &amp; Devices (known_context.csv)
                    </h2>
                    <p className="text-xs text-stone-600 mt-0.5">
                      Click any person&apos;s ID to view their brief work profile and recent log
                      activity.
                    </p>
                  </div>
                  <div className="flex items-center gap-1 p-1 bg-orange-100/70 rounded-lg">
                    <button
                      type="button"
                      onClick={() => setContextMode('table')}
                      className={`px-2.5 py-1 text-xs font-medium rounded-md whitespace-nowrap transition-colors ${
                        contextMode === 'table'
                          ? 'bg-orange-600 text-white shadow-xs'
                          : 'text-orange-900 hover:bg-orange-200/70'
                      }`}
                    >
                      Table
                    </button>
                    <button
                      type="button"
                      onClick={() => setContextMode('edit')}
                      className={`px-2.5 py-1 text-xs font-medium rounded-md whitespace-nowrap transition-colors ${
                        contextMode === 'edit'
                          ? 'bg-orange-600 text-white shadow-xs'
                          : 'text-orange-900 hover:bg-orange-200/70'
                      }`}
                    >
                      Edit CSV
                    </button>
                  </div>
                </div>
                {contextMode === 'table' ? (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs border-collapse">
                      <thead className="bg-orange-50 border-b border-orange-200/80">
                        <tr>
                          <th className="px-4 py-2.5 font-semibold text-stone-700 whitespace-nowrap">Person</th>
                          <th className="px-4 py-2.5 font-semibold text-stone-700 whitespace-nowrap">Job role</th>
                          <th className="px-4 py-2.5 font-semibold text-stone-700 whitespace-nowrap">Time zone</th>
                          <th className="px-4 py-2.5 font-semibold text-stone-700 whitespace-nowrap">Country</th>
                          <th className="px-4 py-2.5 font-semibold text-stone-700 whitespace-nowrap">Trusted devices</th>
                          <th className="px-4 py-2.5 font-semibold text-stone-700 whitespace-nowrap">Office VPN IPs</th>
                          <th className="px-4 py-2.5 font-semibold text-stone-700">Notes</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-orange-100">
                        {contextRows.map((row, idx) => {
                          const isSelected = selectedPersonId === row.user_id;
                          return (
                            <tr
                              key={row.user_id || idx}
                              className={`transition-colors ${
                                isSelected ? 'bg-orange-100/75' : 'hover:bg-orange-50/60'
                              }`}
                            >
                              <td className="px-4 py-2.5 font-mono whitespace-nowrap">
                                <button
                                  type="button"
                                  onClick={() =>
                                    setSelectedPersonId(isSelected ? null : row.user_id)
                                  }
                                  className={`text-left font-medium underline-offset-2 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-orange-400 rounded ${
                                    isSelected
                                      ? 'text-orange-700 underline'
                                      : 'text-stone-900 hover:text-orange-700 hover:underline'
                                  }`}
                                >
                                  {row.user_id}
                                </button>
                              </td>
                              <td className="px-4 py-2.5 text-stone-700 whitespace-nowrap">{row.role}</td>
                              <td
                                className={`px-4 py-2.5 font-mono whitespace-nowrap ${
                                  row.home_timezone ? 'text-stone-700' : 'text-amber-700 font-semibold'
                                }`}
                              >
                                {row.home_timezone || 'Missing'}
                              </td>
                              <td className="px-4 py-2.5 text-stone-700 whitespace-nowrap">{row.home_country}</td>
                              <td className="px-4 py-2.5 font-mono text-stone-600 whitespace-nowrap">{row.known_device_ids}</td>
                              <td className="px-4 py-2.5 font-mono text-stone-600 whitespace-nowrap">{row.known_vpn_exit_ips}</td>
                              <td className="px-4 py-2.5 text-stone-600">{row.notes}</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className="p-5">
                    <textarea
                      value={contextCsv}
                      onChange={(e) => setContextCsv(e.target.value)}
                      spellCheck={false}
                      className="w-full h-[360px] p-4 font-mono text-xs leading-relaxed bg-[#1c1108] text-orange-50 rounded-lg focus:outline-none focus:ring-2 focus:ring-orange-400"
                    />
                  </div>
                )}
              </div>
            </div>
          ) : activeTab === 'report' ? (
            <div className="space-y-6">
              <div className="bg-white border border-slate-200 rounded-xl overflow-hidden shadow-xs">
                <div className="px-5 py-4 bg-emerald-50/50 border-b border-slate-200 flex items-center justify-between gap-3">
                  <div>
                    <h2 className="text-base font-semibold text-[#132B45] font-display">
                      Automated Safety Checks (9 Checks)
                    </h2>
                    <p className="text-xs text-slate-600 mt-0.5">
                      Run 9 built-in checks (matching test_pipeline.py) to verify password sweeps,
                      midnight attacks, severity preservation when context is missing, escalation
                      actions, analyst notes, and secret stripping.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={handleRunTests}
                    disabled={runningTests}
                    className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-emerald-600 rounded-lg hover:bg-emerald-700 disabled:opacity-50 whitespace-nowrap"
                  >
                    <Play className="w-3.5 h-3.5" />
                    {runningTests ? 'Running…' : 'Run Checks'}
                  </button>
                </div>
                {testResult && (
                  <div className="p-5 space-y-2.5">
                    <div
                      className={`text-xs font-semibold ${
                        testResult.passed ? 'text-emerald-700' : 'text-rose-700'
                      }`}
                    >
                      {testResult.passed
                        ? 'All 9 safety checks passed!'
                        : `Some checks failed (exit code ${testResult.exitCode})`}
                    </div>
                    <pre className="p-4 bg-[#0f1f33] text-slate-100 rounded-lg text-xs font-mono leading-relaxed overflow-x-auto whitespace-pre-wrap">
                      {testResult.output}
                    </pre>
                  </div>
                )}
              </div>

              <div className="bg-white border border-orange-200/80 rounded-xl overflow-hidden shadow-xs">
                <div className="px-5 py-4 bg-orange-50/60 border-b border-orange-200/80 flex items-center justify-between gap-3">
                  <div>
                    <h2 className="text-base font-semibold text-stone-900 font-display">
                      Summary Report (threat_brief.md)
                    </h2>
                    <p className="text-xs text-stone-600 mt-0.5">
                      A clean Markdown summary you can download and share with your team.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={handleDownloadReport}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-orange-900 bg-white border border-orange-200 rounded-lg hover:bg-orange-50 active:scale-[0.98] transition-all duration-150 whitespace-nowrap"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Download report
                  </button>
                </div>
                <div className="p-6">
                  <MarkdownView content={markdownReport} />
                </div>
              </div>
            </div>
          ) : null}
        </main>
      </div>
    </div>
  );
}
