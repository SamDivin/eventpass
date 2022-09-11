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
