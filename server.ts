import { GoogleGenAI } from '@google/genai';
import dotenv from 'dotenv';
import express, { type Request, type Response } from 'express';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import {
  ALLOWED_INVESTIGATION_STATUSES,
  generateMarkdownReport,
  parseKnownContextCsv,
  parseLogsText,
  runPipelineSelfTests,
  runStage1Prefilter,
  serializeStage1ForApi,
  validateAndEnforceGuardrails,
  type AnalystOverride,
  type InvestigationStatus,
} from './triagePipeline.ts';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = __dirname;
const PORT = Number(process.env.PORT) || 3000;
const AI_RATE_LIMIT_WINDOW_MS = Math.max(
  1000,
  Number(process.env.AI_RATE_LIMIT_WINDOW_MS) || 15 * 60 * 1000
);
const AI_RATE_LIMIT_MAX = Math.max(1, Number(process.env.AI_RATE_LIMIT_MAX) || 10);

interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  resetUnixSec: number;
  retryAfterSec: number;
}

function createSlidingWindowRateLimiter(options: {
  windowMs: number;
  maxRequests: number;
  maxTrackedKeys?: number;
}) {
  const maxTrackedKeys = options.maxTrackedKeys ?? 5000;
  const buckets = new Map<string, number[]>();

  return {
    check(rawKey: string, now = Date.now()): RateLimitResult {
      const key = rawKey || 'unknown';
      const cutoff = now - options.windowMs;
      const existing = buckets.get(key) ?? [];
      const active = existing.filter((ts) => ts > cutoff);

      if (active.length === 0) {
        buckets.delete(key);
      }

      if (active.length >= options.maxRequests) {
        buckets.set(key, active);
        const oldest = active[0];
        const retryAfterMs = Math.max(1000, oldest + options.windowMs - now);
        return {
          allowed: false,
          limit: options.maxRequests,
          remaining: 0,
          resetUnixSec: Math.ceil((oldest + options.windowMs) / 1000),
          retryAfterSec: Math.ceil(retryAfterMs / 1000),
        };
      }

      active.push(now);
      // Bounded memory eviction if too many distinct client IPs are tracked
      if (!buckets.has(key) && buckets.size >= maxTrackedKeys) {
        const oldestKey = buckets.keys().next().value;
        if (oldestKey !== undefined) {
          buckets.delete(oldestKey);
        }
      }
      buckets.set(key, active);

      const oldest = active[0];
      return {
        allowed: true,
        limit: options.maxRequests,
        remaining: Math.max(0, options.maxRequests - active.length),
        resetUnixSec: Math.ceil((oldest + options.windowMs) / 1000),
        retryAfterSec: 0,
      };
    },
  };
}

interface LoadedInputs {
  logsText: string;
  logsFormat: 'json' | 'csv';
  playbookText: string;
  contextCsv: string;
}

function parseAnalystOverrides(raw: unknown): Record<string, AnalystOverride> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const result: Record<string, AnalystOverride> = {};
  const allowed = ALLOWED_INVESTIGATION_STATUSES as readonly string[];
  for (const [pktId, value] of Object.entries(raw as Record<string, unknown>)) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) continue;
    const entry = value as Record<string, unknown>;
    const clean: AnalystOverride = {};
    if (typeof entry.status === 'string' && allowed.includes(entry.status)) {
      clean.status = entry.status as InvestigationStatus;
    }
    if (typeof entry.notes === 'string') {
      clean.notes = entry.notes.slice(0, 5000);
    }
    result[pktId] = clean;
  }
  return result;
}

function loadInputs(body: Record<string, unknown>): LoadedInputs {
  const logsText =
    typeof body.logsText === 'string' && body.logsText.trim()
      ? body.logsText
      : fs.readFileSync(path.join(ROOT, 'sample_logs.json'), 'utf-8');
  const playbookText =
    typeof body.playbookText === 'string' && body.playbookText.trim()
      ? body.playbookText
      : fs.readFileSync(path.join(ROOT, 'playbook.md'), 'utf-8');
  const contextCsv =
    typeof body.contextCsv === 'string' && body.contextCsv.trim()
      ? body.contextCsv
      : fs.readFileSync(path.join(ROOT, 'known_context.csv'), 'utf-8');
  const logsFormat = body.logsFormat === 'csv' ? 'csv' : 'json';

  return { logsText, logsFormat, playbookText, contextCsv };
}

async function startServer() {
  const app = express();
  // Trust the first reverse proxy (Cloud Run, Render, etc.) so req.ip reflects the real client IP
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '5mb' }));

  const aiRateLimiter = createSlidingWindowRateLimiter({
    windowMs: AI_RATE_LIMIT_WINDOW_MS,
    maxRequests: AI_RATE_LIMIT_MAX,
  });

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({ status: 'ok', aiConfigured: Boolean(process.env.GEMINI_API_KEY) });
  });

  app.get('/api/workspace', (_req: Request, res: Response) => {
    try {
      const sampleLogs = fs.readFileSync(path.join(ROOT, 'sample_logs.json'), 'utf-8');
      const playbook = fs.readFileSync(path.join(ROOT, 'playbook.md'), 'utf-8');
      const contextCsv = fs.readFileSync(path.join(ROOT, 'known_context.csv'), 'utf-8');

      const events = parseLogsText(sampleLogs, 'json');
      const { db: contextDb, rows: contextRows } = parseKnownContextCsv(contextCsv);
      const stage1Result = runStage1Prefilter(events, contextDb);
      const stage1 = serializeStage1ForApi(events, stage1Result, playbook);

      res.json({
        sampleLogs,
        playbook,
        contextCsv,
        contextRows,
        aiConfigured: Boolean(process.env.GEMINI_API_KEY),
        stage1,
      });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to load workspace.' });
    }
  });

  app.post('/api/run-stage1', (req: Request, res: Response) => {
    try {
      const inputs = loadInputs((req.body ?? {}) as Record<string, unknown>);
      const events = parseLogsText(inputs.logsText, inputs.logsFormat);
      const { db: contextDb, rows: contextRows } = parseKnownContextCsv(inputs.contextCsv);
      const stage1Result = runStage1Prefilter(events, contextDb);
      const stage1 = serializeStage1ForApi(events, stage1Result, inputs.playbookText);

      res.json({ stage1, contextRows });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to parse or analyze logs.' });
    }
  });

  app.post('/api/run-stage2', async (req: Request, res: Response) => {
    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey) {
      res.status(400).json({
        error:
          'Live AI review is disabled in this environment because no server API key is configured. Deterministic rule filtering, analyst notes/status, report export, and all 9 checks work without an API key.',
      });
      return;
    }

    const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
    const rate = aiRateLimiter.check(clientIp);
    res.setHeader('X-RateLimit-Limit', String(rate.limit));
    res.setHeader('X-RateLimit-Remaining', String(rate.remaining));
    res.setHeader('X-RateLimit-Reset', String(rate.resetUnixSec));
    if (!rate.allowed) {
      res.setHeader('Retry-After', String(rate.retryAfterSec));
      res.status(429).json({
        error: `Rate limit reached for live AI review (${rate.limit} requests per ${Math.round(AI_RATE_LIMIT_WINDOW_MS / 60000)} minutes). Please retry in ${rate.retryAfterSec}s, or use deterministic Check Logs without limits.`,
        retryAfterSeconds: rate.retryAfterSec,
      });
      return;
    }

    try {
      const inputs = loadInputs((req.body ?? {}) as Record<string, unknown>);

      // 1. Run deterministic Stage 1 pre-filtering + prompt builder
      let events;
      let contextDb;
      try {
        events = parseLogsText(inputs.logsText, inputs.logsFormat);
        contextDb = parseKnownContextCsv(inputs.contextCsv).db;
      } catch (parseErr) {
        res.status(400).json({
          error: parseErr instanceof Error ? parseErr.message : 'Stage 1 pre-filtering failed.',
        });
        return;
      }

      const stage1Result = runStage1Prefilter(events, contextDb);
      const stage1 = serializeStage1ForApi(events, stage1Result, inputs.playbookText);

      if (stage1.packets.length === 0) {
        res.json({ stage1, assessments: {}, markdownReport: stage1.markdown_report });
        return;
      }

      // 2. Call Gemini server-side using @google/genai Interactions API
      const ai = new GoogleGenAI({
        apiKey,
        httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
      });
      const modelName = 'gemini-3.5-flash-lite';
      const rawAssessments: Record<string, unknown> = {};

      await Promise.all(
        stage1.packets.map(async (pkt) => {
          const callPromise = ai.interactions.create({
            model: modelName,
            input: pkt.user_prompt,
            system_instruction: pkt.system_prompt,
            generation_config: { thinking_level: 'minimal' },
            store: false,
            response_format: {
              type: 'text',
              mime_type: 'application/json',
              schema: stage1.schema,
            },
          });
          const timeoutPromise = new Promise<never>((_, reject) =>
            setTimeout(
              () => reject(new Error(`AI review timed out after 25s for ${pkt.packet_id}`)),
              25000
            )
          );
          const interaction = await Promise.race([callPromise, timeoutPromise]);
          const text = interaction.output_text?.trim();
          if (!text) {
            throw new Error(`Empty model response for ${pkt.packet_id}`);
          }
          rawAssessments[pkt.packet_id] = JSON.parse(text);
        })
      );

      // 3. Validate JSON & enforce Rule 3 guardrail programmatically
      const assessed = stage1Result.packets.map((pkt) => {
        const raw = rawAssessments[pkt.packet_id];
        if (raw === undefined) {
          throw new Error(`Missing model assessment for ${pkt.packet_id}`);
        }
        return validateAndEnforceGuardrails(raw, pkt, inputs.playbookText);
      });

      const analystOverrides = parseAnalystOverrides(
        req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>).analystOverrides : undefined
      );

      const outAssessments: Record<string, unknown> = {};
      for (const item of assessed) {
        outAssessments[item.packet.packet_id] = {
          packet_id: item.packet.packet_id,
          severity: item.severity,
          investigation_status: item.investigation_status,
          original_investigation_status: item.original_investigation_status,
          status_overridden: item.status_overridden,
          summary: item.summary,
          playbook_rule_matched: item.playbook_rule_matched,
          rule_heading_verified: item.rule_heading_verified,
          evidence_timestamps: item.evidence_timestamps,
          unverified_evidence: item.unverified_evidence,
          missing_facts: item.missing_facts,
          recommended_next_steps: item.recommended_next_steps,
          recommended_escalation_actions: item.recommended_escalation_actions,
        };
      }

      const markdownReport = generateMarkdownReport(
        stage1Result,
        assessed,
        `Gemini (${modelName}) + Missing Context Guardrail`,
        analystOverrides
      );

      res.json({
        stage1,
        assessments: outAssessments,
        markdownReport,
        modelLabel: `Gemini (${modelName})`,
      });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Stage 2 AI assessment failed.',
      });
    }
  });

  app.post('/api/report', (req: Request, res: Response) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const inputs = loadInputs(body);
      const events = parseLogsText(inputs.logsText, inputs.logsFormat);
      const { db: contextDb } = parseKnownContextCsv(inputs.contextCsv);
      const stage1Result = runStage1Prefilter(events, contextDb);

      const analystOverrides = parseAnalystOverrides(body.analystOverrides);
      const modelLabel =
        typeof body.modelLabel === 'string' && body.modelLabel.trim()
          ? body.modelLabel
          : 'Stage 1 Only (No AI Call)';

      const rawAssessmentsMap =
        body.assessments && typeof body.assessments === 'object'
          ? (body.assessments as Record<string, unknown>)
          : null;

      let assessedList = null;
      if (rawAssessmentsMap && Object.keys(rawAssessmentsMap).length > 0) {
        assessedList = stage1Result.packets
          .map((pkt) => {
            const raw = rawAssessmentsMap[pkt.packet_id];
            if (!raw || typeof raw !== 'object') return null;
            const r = raw as Record<string, unknown>;
            return validateAndEnforceGuardrails(
              {
                severity: r.severity,
                investigation_status: r.original_investigation_status ?? r.investigation_status,
                summary: r.summary,
                playbook_rule_matched: r.playbook_rule_matched,
                evidence_timestamps: r.evidence_timestamps,
                missing_facts: r.missing_facts,
                recommended_next_steps: r.recommended_next_steps,
                recommended_escalation_actions: r.recommended_escalation_actions ?? [],
              },
              pkt,
              inputs.playbookText
            );
          })
          .filter((item): item is NonNullable<typeof item> => item !== null);
      }

      const markdownReport = generateMarkdownReport(
        stage1Result,
        assessedList && assessedList.length > 0 ? assessedList : null,
        modelLabel,
        analystOverrides
      );
      res.json({ markdownReport });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to generate report.',
      });
    }
  });

  app.post('/api/run-tests', (_req: Request, res: Response) => {
    try {
      const result = runPipelineSelfTests(ROOT);
      res.json(result);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to run unit tests.' });
    }
  });

  app.all('/api/*', (req: Request, res: Response) => {
    res.status(404).json({ error: `API endpoint not found: ${req.method} ${req.path}` });
  });

  if (process.env.NODE_ENV === 'production') {
    const distPath = path.resolve(ROOT, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Triage workbench listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
