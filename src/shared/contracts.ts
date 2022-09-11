import { z } from 'zod';

export const LOCALES = ['en', 'rw', 'fr'] as const;
export type Locale = (typeof LOCALES)[number];

export const PASS_TIERS = ['GENERAL', 'SPEAKER', 'ORGANIZER', 'VIP'] as const;

export const RegisterAttendeeSchema = z
  .object({
    eventId: z.string().trim().min(3).max(64).default('evt_kigali_js_2022'),
    attendeeName: z.string().trim().min(2).max(100),
    attendeeEmail: z.string().trim().email().max(120),
    tier: z.enum(PASS_TIERS).default('GENERAL'),
  })
  .strict();

export const GateScanSchema = z
  .object({
    signedToken: z.string().trim().min(20).max(4096),
    gateId: z.string().trim().min(2).max(40).regex(/^[A-Za-z0-9_-]+$/).default('GATE-NORRSKEN-A'),
  })
  .strict();

