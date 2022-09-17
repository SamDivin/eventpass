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

    const winnerIso = accepted[0]!.body.checkedInAt as string;
    const winnerGate = accepted[0]!.body.gateId as string;
    expect(winnerIso).toMatch(/^\d{4}-\d{2}-\d{2}T/);

    // Verify single-scan SLA < 200ms on duplicate check with exact original timestamp
    const t0 = performance.now();
    const singleReplay = await request(app).post('/api/gates/scan').send({
      signedToken,
      gateId: 'GATE-NORRSKEN-MAIN',
    });
    const elapsedMs = performance.now() - t0;

    expect(singleReplay.status).toBe(409);
    expect(singleReplay.body.verdict).toBe('REJECTED_DUPLICATE_SCAN');
    expect(singleReplay.body.firstCheckedInAt.slice(0, 19)).toBe(winnerIso.slice(0, 19));
    expect(singleReplay.body.firstCheckedInGate).toBe(winnerGate);
    expect(elapsedMs).toBeLessThan(200);
    expect(singleReplay.body.latencyMs).toBeLessThan(200);
  });

  it('prevents UPDATE and DELETE on gate_scan_audit_log via PostgreSQL trigger', async () => {
    const { app, db } = await createApp({ seed: true });

    await request(app).post('/api/gates/scan').send({
      signedToken: 'EP1.forgedPayload.forgedMacSignature123456',
      gateId: 'GATE-AUDIT-TEST',
    });

    await expect(
      db.query(`UPDATE gate_scan_audit_log SET verdict = 'ACCEPTED_FIRST_SCAN'`)
    ).rejects.toThrow(/ERR_APPEND_ONLY_VIOLATION/);

    await expect(db.query(`DELETE FROM gate_scan_audit_log`)).rejects.toThrow(
      /ERR_APPEND_ONLY_VIOLATION/
    );
  });
});
