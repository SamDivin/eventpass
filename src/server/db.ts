import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PGlite } from '@electric-sql/pglite';
import { mintSignedEventPassToken, sha256ShortHex } from '../engine/webCryptoPass.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export const DEFAULT_SIGNING_SECRET =
  process.env.EVENTPASS_HMAC_SECRET ?? 'ep-kigali-summit-2022-09-hmac-secret-key-v1';
export const ACTIVE_KEY_ID = 'kid_2022_09_primary';

export async function createEventPassDb(
  signingSecret = DEFAULT_SIGNING_SECRET,
  seed = true
): Promise<PGlite> {
  const db = new PGlite();
  const ddl = fs.readFileSync(path.resolve(__dirname, '../../db/schema.sql'), 'utf8');
  await db.exec(ddl);

  const nowSec = Math.floor(Date.now() / 1000);
  const expSec = nowSec + 365 * 86_400;

  await db.query(
    `INSERT INTO events (id, slug, title, venue, capacity, starts_at, expires_at)
     VALUES ($1, $2, $3, $4, $5, NOW(), NOW() + INTERVAL '365 days')`,
    [
      'evt_kigali_js_2022',
      'kigali-engineering-summit-2022',
      'Kigali Systems & Web Engineering Summit 2022',
      'Norrsken House Kigali · Main Auditorium',
      250,
    ]
  );

  if (seed) {
    const sampleAttendees: Array<{
      id: string;
      name: string;
      email: string;
      tier: 'VIP' | 'SPEAKER' | 'GENERAL';
      preCheckedIn: boolean;
    }> = [
      {
        id: 'pas_aline_01',
        name: 'Aline Uwase',
        email: 'aline.uwase@kigalitech.rw',
        tier: 'VIP',
        preCheckedIn: false,
      },
      {
        id: 'pas_jp_02',
        name: 'Jean-Paul Habimana',
        email: 'jp.habimana@distributed.rw',
        tier: 'SPEAKER',
        preCheckedIn: false,
      },
      {
        id: 'pas_chantal_03',
        name: 'Chantal Mukamana',
        email: 'chantal.m@community.rw',
        tier: 'GENERAL',
        preCheckedIn: true,
      },
    ];

    for (const a of sampleAttendees) {
      const holderHash = await sha256ShortHex(a.email);
      const token = await mintSignedEventPassToken(
        {
          passId: a.id,
          eventId: 'evt_kigali_js_2022',
          tier: a.tier,
          holderHash,
          keyId: ACTIVE_KEY_ID,
          iat: nowSec,
          exp: expSec,
        },
        signingSecret
      );

      await db.query(
        `INSERT INTO passes (id, event_id, attendee_name, attendee_email, tier, key_id, signed_token)
         VALUES ($1, 'evt_kigali_js_2022', $2, $3, $4, $5, $6)`,
        [a.id, a.name, a.email, a.tier, ACTIVE_KEY_ID, token]
      );

      if (a.preCheckedIn) {
        const preIso = '2022-09-19T08:45:12.000Z';
        await db.query(
          `UPDATE passes
             SET status = 'CHECKED_IN', checked_in_at = $1, checked_in_gate = 'GATE-NORRSKEN-B'
           WHERE id = $2`,
          [preIso, a.id]
        );
      }
    }
  }

  return db;
}
