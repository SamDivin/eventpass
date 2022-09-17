import { performance } from 'node:perf_hooks';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { createApp } from '../src/server/app.js';

describe('EventPass Atomic Single-Use Check-In, <200ms SLA & Audit Immutability', () => {
  it('allows exactly ONE check-in under a 10-way concurrent multi-gate scan race and returns exact first check-in timestamp on all 9 duplicates within 200ms', async () => {
    const { app } = await createApp({ seed: true });

    // Mint a fresh pass via W3C Web Crypto API
    const mintRes = await request(app)
      .post('/api/passes')
      .set('Idempotency-Key', 'ep-race-test-mint-0001')
      .send({
        attendeeName: 'Eric Ndayisaba',
        attendeeEmail: 'eric.n@kigali.rw',
        tier: 'VIP',
      });
    expect(mintRes.status).toBe(201);
    const signedToken = mintRes.body.signedToken as string;

    // Fire 10 simultaneous gate scans across Gates A..J
    const raceResults = await Promise.all(
      Array.from({ length: 10 }, (_, idx) =>
        request(app)
          .post('/api/gates/scan')
          .send({
            signedToken,
            gateId: `GATE-LANE-${idx + 1}`,
          })
      )
    );

    const accepted = raceResults.filter((r) => r.status === 200);
    const duplicates = raceResults.filter((r) => r.status === 409);

    expect(accepted).toHaveLength(1);
    expect(duplicates).toHaveLength(9);
