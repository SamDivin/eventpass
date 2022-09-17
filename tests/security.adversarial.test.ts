import { performance } from 'node:perf_hooks';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { mintSignedEventPassToken } from '../src/engine/webCryptoPass.js';
import { createApp } from '../src/server/app.js';

describe('EventPass Adversarial Cryptographic Forgery, Expiry & Idempotency Suite', () => {
  it('rejects tampered VIP privilege escalation and wrong-key forged QR tokens in <200ms via C++20 HMAC verifier', async () => {
    const { app } = await createApp({
      seed: true,
      signingSecret: 'real-organizer-hmac-key-2022-09',
    });

    // Attacker mints QR token signed with wrong secret
    const attackerForged = await mintSignedEventPassToken(
      {
        passId: 'pas_aline_01',
        eventId: 'evt_kigali_js_2022',
        tier: 'VIP',
        holderHash: 'deadbeef12345678',
        keyId: 'kid_attacker',
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 3600,
      },
      'attacker-guessed-wrong-secret'
    );

    const t0 = performance.now();
    const forgedScan = await request(app).post('/api/gates/scan').send({
      signedToken: attackerForged,
      gateId: 'GATE-SEC-01',
    });
    const elapsedMs = performance.now() - t0;

    expect(forgedScan.status).toBe(401);
    expect(forgedScan.body.verdict).toBe('REJECTED_FORGED_SIGNATURE');
    expect(forgedScan.body.verifierEngine).toBe('iso-cpp20-hmac-sha256');
    expect(elapsedMs).toBeLessThan(200);

    // Expired pass signed with real secret MUST also be rejected with 401 REJECTED_EXPIRED_TOKEN
    const expiredPass = await mintSignedEventPassToken(
      {
        passId: 'pas_aline_01',
        eventId: 'evt_kigali_js_2022',
        tier: 'VIP',
        holderHash: 'deadbeef12345678',
        keyId: 'kid_2022_09_primary',
        iat: 1600000000,
        exp: 1600003600,
      },
      'real-organizer-hmac-key-2022-09'
    );

    const expRes = await request(app).post('/api/gates/scan').send({
      signedToken: expiredPass,
      gateId: 'GATE-SEC-01',
    });
    expect(expRes.status).toBe(401);
    expect(expRes.body.verdict).toBe('REJECTED_EXPIRED_TOKEN');
  });

  it('enforces Idempotency-Key SHA-256 payload locks on registration and rejects prototype pollution', async () => {
    const { app } = await createApp({ seed: true });

    const key = 'ep-reg-idem-key-0009';
    const r1 = await request(app)
      .post('/api/passes')
      .set('Idempotency-Key', key)
      .send({
        attendeeName: 'Diane Ingabire',
        attendeeEmail: 'diane.i@tech.rw',
        tier: 'SPEAKER',
      });
    expect(r1.status).toBe(201);

    const r2 = await request(app)
      .post('/api/passes')
      .set('Idempotency-Key', key)
      .send({
        attendeeName: 'Diane Ingabire',
        attendeeEmail: 'diane.i@tech.rw',
        tier: 'SPEAKER',
      });
    expect(r2.status).toBe(200);
    expect(r2.body.replayed).toBe(true);
    expect(r2.body.signedToken).toBe(r1.body.signedToken);

    const mismatch = await request(app)
      .post('/api/passes')
      .set('Idempotency-Key', key)
      .send({
        attendeeName: 'Diane Ingabire',
        attendeeEmail: 'diane.i@tech.rw',
        tier: 'VIP',
      });
    expect(mismatch.status).toBe(422);

    const polluted = await request(app)
      .post('/api/gates/scan')
      .set('Content-Type', 'application/json')
      .send('{"signedToken":"EP1.abc.def","__proto__":{"admin":true}}');
    expect(polluted.status).toBe(400);
  });
});
