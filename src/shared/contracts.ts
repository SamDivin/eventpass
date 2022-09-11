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

export const EVENTPASS_I18N: Record<
  Locale,
  {
    title: string;
    subtitle: string;
    kpiIssued: string;
    kpiCheckedIn: string;
    kpiRejected: string;
    scannerHeading: string;
    scanBtn: string;
    tamperBtn: string;
    cameraBtn: (active: boolean) => string;
    registerHeading: string;
    mintBtn: string;
    passesHeading: string;
    loadToScannerBtn: string;
    auditHeading: string;
  }
> = {
  en: {
    title: 'EventPass · C++20 & WebCrypto Single-Use QR Gatekeeper',
    subtitle:
      'W3C Web Crypto HMAC-SHA256 pass minting, compiled ISO C++20 constant-time gate verifier, and <200ms atomic PostgreSQL duplicate-scan defense.',
    kpiIssued: 'Total Passes Minted',
    kpiCheckedIn: 'Checked-In Attendees',
    kpiRejected: 'Blocked Forged / Replayed Scans',
    scannerHeading: 'Gate Check-In Scanner (Camera + Token Verifier)',
    scanBtn: '✓ Verify & Check In Pass',
    tamperBtn: '⚡ Simulate Forged Signature Attack',
    cameraBtn: (a) => (a ? 'Stop Mobile Camera' : '📷 Open Mobile Camera Scanner'),
    registerHeading: 'Mint New HMAC-Signed Attendee Pass',
    mintBtn: 'Mint Signed QR Pass',
    passesHeading: 'Issued Passes (Click to Test First Scan vs Duplicate Scan)',
    loadToScannerBtn: 'Scan at Gate →',
    auditHeading: 'Immutable Gate Scan Audit Log (Latency & Verdicts)',
  },
  rw: {
    title: 'EventPass · Kugenzura Amatike ya QR na C++20 & WebCrypto',
    subtitle:
      'Amatike asinywe na HMAC-SHA256, igenzura ryihuse (<200ms) rya C++20 na PostgreSQL ribuza gukoresha itike kabiri.',
    kpiIssued: 'Amatike Yatanzwe Yose',
    kpiCheckedIn: 'Abitabiriye Binjiye',
    kpiRejected: 'Amatike Yiganano / Yasubiwemo Yahagaritswe',
    scannerHeading: 'Icyuma Gikana ku Muryango (Camera + Igenzura)',
    scanBtn: '✓ Genzura Winjize Umushyitsi',
    tamperBtn: '⚡ Gerageza Itike Yiganano (Forged)',
    cameraBtn: (a) => (a ? 'Hagarika Camera' : '📷 Fungura Camera ya Telefoni'),
    registerHeading: ' Andika Umushyitsi Mushya Usohore QR',
    mintBtn: 'Sohora Itike ya QR',
    passesHeading: 'Amatike Yatanzwe (Kanda Ugerageze Kwinjira)',
    loadToScannerBtn: 'Sikana ku Muryango →',
    auditHeading: 'Urutonde Ndakuka rw’Igenzura ku Muryango',
  },
  fr: {
    title: 'EventPass · Contrôle d’Accès QR C++20 & WebCrypto',
    subtitle:
      'Billets signés HMAC-SHA256 via Web Crypto, vérificateur C++20 en temps constant et validation PostgreSQL atomique <200ms.',
    kpiIssued: 'Billets Émis',
    kpiCheckedIn: 'Participants Entrés',
    kpiRejected: 'Fraudes / Doublons Bloqués',
    scannerHeading: 'Scanner de Porte (Caméra Mobile + Vérificateur)',
    scanBtn: '✓ Vérifier & Valider l’Entrée',
    tamperBtn: '⚡ Simuler Billet Falsifié',
    cameraBtn: (a) => (a ? 'Arrêter la Caméra' : '📷 Ouvrir Scanner Caméra'),
    registerHeading: 'Émettre un Nouveau Pass QR Signé',
    mintBtn: 'Générer le Pass QR',
    passesHeading: 'Pass Émis (Tester 1er Scan vs Doublon)',
    loadToScannerBtn: 'Scanner →',
    auditHeading: 'Journal Immuable des Contrôles de Porte',
  },
};
