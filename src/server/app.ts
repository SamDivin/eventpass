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
      `SELECT request_hash, response_json FROM idempotency_ledger WHERE idempotency_key = $1`,
      [idemKey]
    );
    if (existing.rows[0]) {
      if (existing.rows[0].request_hash !== reqHash) {
        res.status(422).json({ error: 'IDEMPOTENCY_KEY_PAYLOAD_MISMATCH', correlationId });
        return;
      }
      const cached = JSON.parse(existing.rows[0].response_json) as Record<string, unknown>;
      res.status(200).json({ ...cached, replayed: true });
      return;
    }

    const passId = `pas_${crypto.randomBytes(6).toString('hex')}`;
    const nowSec = Math.floor(Date.now() / 1000);
    const holderHash = await sha256ShortHex(parsed.data.attendeeEmail);
    const signedToken = await mintSignedEventPassToken(
      {
        passId,
        eventId: parsed.data.eventId,
        tier: parsed.data.tier,
        holderHash,
        keyId: ACTIVE_KEY_ID,
        iat: nowSec,
        exp: nowSec + 365 * 86_400,
      },
      signingSecret
    );

    await db.query(
      `INSERT INTO passes (id, event_id, attendee_name, attendee_email, tier, key_id, signed_token)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [
        passId,
        parsed.data.eventId,
        parsed.data.attendeeName,
        parsed.data.attendeeEmail,
        parsed.data.tier,
        ACTIVE_KEY_ID,
        signedToken,
      ]
    );

    const body = {
      passId,
      attendeeName: parsed.data.attendeeName,
      tier: parsed.data.tier,
      signedToken,
      correlationId,
    };

    await db.query(
      `INSERT INTO idempotency_ledger (idempotency_key, request_hash, status_code, response_json)
       VALUES ($1, $2, 201, $3)`,
      [idemKey, reqHash, JSON.stringify(body)]
    );

    res.status(201).json(body);
  });

  app.post('/api/gates/scan', async (req: Request, res: Response) => {
    const t0 = performance.now();
    const correlationId = (req as Request & { correlationId: string }).correlationId;
    const parsed = GateScanSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'VALIDATION_FAILED', correlationId });
      return;
    }

    const { signedToken, gateId } = parsed.data;

    // 1. Cryptographic constant-time verification in compiled ISO C++20 binary
    const verifyOut = await verifyTokenViaCpp20(signedToken, signingSecret);
    if (!verifyOut.valid || !verifyOut.claims) {
      const latencyMs = Math.round(performance.now() - t0);
      await recordAudit(null, gateId, 'REJECTED_FORGED_SIGNATURE', latencyMs);
      res.status(401).json({
        verdict: 'REJECTED_FORGED_SIGNATURE',
        reason: verifyOut.reason,
        verifierEngine: 'iso-cpp20-hmac-sha256',
        latencyMs,
        correlationId,
      });
      return;
    }

    const claims = verifyOut.claims;
    const nowSec = Math.floor(Date.now() / 1000);
    if (claims.exp < nowSec) {
      const latencyMs = Math.round(performance.now() - t0);
      await recordAudit(claims.passId, gateId, 'REJECTED_EXPIRED_TOKEN', latencyMs);
      res.status(401).json({
        verdict: 'REJECTED_EXPIRED_TOKEN',
        passId: claims.passId,
        latencyMs,
        correlationId,
      });
      return;
    }

    // 2. Atomic single-use check-in serialized through gate lock + PostgreSQL conditional UPDATE
    await withGateLock(async () => {
      const checkInIso = new Date().toISOString();
      const upd = await db.query<{
        id: string;
        attendee_name: string;
        tier: string;
      }>(
        `UPDATE passes
           SET status = 'CHECKED_IN',
               checked_in_at = $2,
               checked_in_gate = $3
         WHERE id = $1 AND status = 'ISSUED'
         RETURNING id, attendee_name, tier`,
        [claims.passId, checkInIso, gateId]
      );

      if (upd.rows[0]) {
        const latencyMs = Math.round(performance.now() - t0);
        await recordAudit(claims.passId, gateId, 'ACCEPTED_FIRST_SCAN', latencyMs);
        res.status(200).json({
          verdict: 'ACCEPTED_FIRST_SCAN',
          passId: upd.rows[0].id,
          attendeeName: upd.rows[0].attendee_name,
          tier: upd.rows[0].tier,
          checkedInAt: checkInIso,
          gateId,
          verifierEngine: 'iso-cpp20-hmac-sha256',
          latencyMs,
          correlationId,
        });
        return;
      }

      // Pass was not in ISSUED state — inspect exact current state
      const cur = await db.query<{
        status: string;
        attendee_name: string;
        checked_in_at: string | null;
        checked_in_gate: string | null;
      }>(
        `SELECT status, attendee_name,
                CASE WHEN checked_in_at IS NOT NULL
                  THEN to_char(checked_in_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
                  ELSE NULL END AS checked_in_at,
                checked_in_gate
         FROM passes WHERE id = $1`,
        [claims.passId]
      );

      const latencyMs = Math.round(performance.now() - t0);
      const row = cur.rows[0];
      if (!row) {
        await recordAudit(null, gateId, 'REJECTED_UNKNOWN_PASS', latencyMs);
        res.status(404).json({
          verdict: 'REJECTED_UNKNOWN_PASS',
          latencyMs,
          correlationId,
        });
        return;
      }

      if (row.status === 'REVOKED') {
        await recordAudit(claims.passId, gateId, 'REJECTED_REVOKED_PASS', latencyMs);
        res.status(403).json({
          verdict: 'REJECTED_REVOKED_PASS',
          passId: claims.passId,
          latencyMs,
          correlationId,
        });
        return;
      }

      await recordAudit(claims.passId, gateId, 'REJECTED_DUPLICATE_SCAN', latencyMs);
      res.status(409).json({
        verdict: 'REJECTED_DUPLICATE_SCAN',
        passId: claims.passId,
        attendeeName: row.attendee_name,
        firstCheckedInAt: row.checked_in_at,
        firstCheckedInGate: row.checked_in_gate,
        latencyMs,
        correlationId,
      });
    });
  });

  const publicDir = path.resolve(__dirname, '../../public');
  app.use(express.static(publicDir));

  app.use(
    (err: Error & { status?: number; type?: string }, req: Request, res: Response, _next: NextFunction) => {
      const correlationId =
        (req as Request & { correlationId?: string }).correlationId ?? 'corr_unknown';
      if (err.type === 'entity.too.large' || err.status === 413) {
        res.status(413).json({ error: 'PAYLOAD_TOO_LARGE', correlationId });
        return;
      }
      res.status(400).json({ error: 'MALFORMED_REQUEST', correlationId });
    }
  );

  return { app, db };
}
