import crypto from 'node:crypto';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import type { PGlite } from '@electric-sql/pglite';
import express, { type Express, type NextFunction, type Request, type Response } from 'express';
import { mintSignedEventPassToken, sha256ShortHex } from '../engine/webCryptoPass.js';
import { GateScanSchema, RegisterAttendeeSchema } from '../shared/contracts.js';
import { ensureCpp20VerifierCompiled, verifyTokenViaCpp20 } from './cppVerifierBridge.js';
import { ACTIVE_KEY_ID, createEventPassDb, DEFAULT_SIGNING_SECRET } from './db.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function hashPayload(val: unknown): string {
  return crypto.createHash('sha256').update(JSON.stringify(val)).digest('hex');
}

export async function createApp(options: {
  seed?: boolean;
  signingSecret?: string;
  rateLimitMax?: number;
} = {}): Promise<{ app: Express; db: PGlite }> {
  ensureCpp20VerifierCompiled();
  const signingSecret = options.signingSecret ?? DEFAULT_SIGNING_SECRET;
  const db = await createEventPassDb(signingSecret, options.seed ?? true);
  const app = express();

  // Serializes gate check-in transactions so concurrent Promise.all requests execute strictly atomically
  let gateMutex: Promise<void> = Promise.resolve();
  function withGateLock<T>(fn: () => Promise<T>): Promise<T> {
    const next = gateMutex.then(fn, fn);
    gateMutex = next.then(
      () => undefined,
      () => undefined
    );
    return next;
  }

  const rateLimitMax = options.rateLimitMax ?? 150;
  const ipBuckets = new Map<string, { count: number; resetAt: number }>();

  app.disable('x-powered-by');

  app.use((req: Request, res: Response, next: NextFunction) => {
    const correlationId = `corr_${crypto.randomBytes(6).toString('hex')}`;
    (req as Request & { correlationId: string }).correlationId = correlationId;
    res.setHeader('X-Correlation-Id', correlationId);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; style-src 'self' 'unsafe-inline'; media-src 'self' blob:;"
    );
    next();
  });

  app.use('/api', (req: Request, res: Response, next: NextFunction) => {
    const correlationId = (req as Request & { correlationId: string }).correlationId;
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    const bucket = ipBuckets.get(ip);
    if (!bucket || now >= bucket.resetAt) {
      ipBuckets.set(ip, { count: 1, resetAt: now + 60_000 });
      next();
      return;
    }
    bucket.count += 1;
    if (bucket.count > rateLimitMax) {
      res.setHeader('Retry-After', '60');
      res.status(429).json({ error: 'RATE_LIMITED', correlationId });
      return;
    }
    next();
  });

  app.use(
    express.json({
      limit: '24kb',
      verify: (_req, _res, buf) => {
        const raw = buf.toString('utf8');
        if (
          raw.includes('"__proto__"') ||
          raw.includes('"constructor"') ||
          raw.includes('"prototype"')
        ) {
          const err = new Error('DANGEROUS_JSON_KEY') as Error & { status?: number };
          err.status = 400;
          throw err;
        }
      },
    })
  );

  async function recordAudit(
    passId: string | null,
    gateId: string,
    verdict: string,
    latencyMs: number
  ): Promise<void> {
    const id = `scn_${crypto.randomBytes(6).toString('hex')}`;
    await db.query(
      `INSERT INTO gate_scan_audit_log (id, pass_id, gate_id, verdict, latency_ms)
       VALUES ($1, $2, $3, $4, $5)`,
      [id, passId, gateId, verdict, Math.max(0, Math.round(latencyMs))]
    );
  }

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({
      status: 'ok',
      service: 'eventpass',
      polyglotRuntime: 'typescript+webcrypto+postgresql+iso-cpp20',
    });
  });

  app.get('/api/state', async (_req: Request, res: Response) => {
    const passesRes = await db.query<{
      id: string;
      attendee_name: string;
      attendee_email: string;
      tier: string;
      status: string;
      signed_token: string;
      issued_at: string;
      checked_in_at: string | null;
      checked_in_gate: string | null;
    }>(`
      SELECT id, attendee_name, attendee_email, tier, status, signed_token,
             issued_at::text,
             CASE WHEN checked_in_at IS NOT NULL THEN to_char(checked_in_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') ELSE NULL END AS checked_in_at,
             checked_in_gate
      FROM passes
      ORDER BY issued_at DESC, id ASC
    `);

    const auditRes = await db.query<{
      id: string;
      pass_id: string | null;
      gate_id: string;
      verdict: string;
      latency_ms: number;
      scanned_at: string;
    }>(`
      SELECT id, pass_id, gate_id, verdict, latency_ms,
             to_char(scanned_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS scanned_at
      FROM gate_scan_audit_log
      ORDER BY scanned_at DESC, id DESC
      LIMIT 30
    `);

    const rejectedRes = await db.query<{ cnt: string }>(
      `SELECT COUNT(*)::text AS cnt FROM gate_scan_audit_log WHERE verdict <> 'ACCEPTED_FIRST_SCAN'`
    );

    const passes = passesRes.rows.map((p) => ({
      passId: p.id,
      attendeeName: p.attendee_name,
      attendeeEmail: p.attendee_email,
      tier: p.tier,
      status: p.status,
      signedToken: p.signed_token,
      checkedInAt: p.checked_in_at,
      checkedInGate: p.checked_in_gate,
    }));

    res.json({
      summary: {
        issuedCount: passes.length,
        checkedInCount: passes.filter((p) => p.status === 'CHECKED_IN').length,
        rejectedScansCount: Number(rejectedRes.rows[0]?.cnt ?? 0),
      },
      passes,
      auditLog: auditRes.rows.map((a) => ({
        id: a.id,
        passId: a.pass_id,
        gateId: a.gate_id,
        verdict: a.verdict,
        latencyMs: a.latency_ms,
        scannedAt: a.scanned_at,
      })),
    });
  });

  app.post('/api/passes', async (req: Request, res: Response) => {
    const correlationId = (req as Request & { correlationId: string }).correlationId;
    const idemKey = req.header('Idempotency-Key')?.trim() ?? '';
    if (!/^[a-zA-Z0-9_-]{16,128}$/.test(idemKey)) {
      res.status(400).json({ error: 'MISSING_IDEMPOTENCY_KEY', correlationId });
      return;
    }

    const parsed = RegisterAttendeeSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: 'VALIDATION_FAILED',
        issues: parsed.error.issues.map((i) => i.message),
        correlationId,
      });
      return;
    }

    const reqHash = hashPayload(parsed.data);
    const existing = await db.query<{ request_hash: string; response_json: string }>(
