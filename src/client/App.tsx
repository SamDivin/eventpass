import React, { useEffect, useRef, useState } from 'react';
import { generateQrMatrixCells } from '../engine/qrSvgMatrix.js';
import {
  EVENTPASS_I18N,
  LOCALES,
  PASS_TIERS,
  type Locale,
} from '../shared/contracts.js';

interface PassItem {
  passId: string;
  attendeeName: string;
  attendeeEmail: string;
  tier: string;
  status: 'ISSUED' | 'CHECKED_IN' | 'REVOKED';
  signedToken: string;
  checkedInAt: string | null;
  checkedInGate: string | null;
}

interface AuditEntry {
  id: string;
  passId: string | null;
  gateId: string;
  verdict: string;
  latencyMs: number;
  scannedAt: string;
}

interface ScanFeedback {
  httpStatus: number;
  verdict: string;
  attendeeName?: string;
  checkedInAt?: string;
  firstCheckedInAt?: string;
  firstCheckedInGate?: string;
  latencyMs: number;
  reason?: string;
}

function makeIdemKey(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return `ep-idem-${crypto.randomUUID()}`;
  }
  return `ep-idem-${Date.now()}-${Math.random().toString(36).slice(2, 12)}`;
}

function QrSvg({ token }: { token: string }): React.ReactElement {
  const cells = generateQrMatrixCells(token, 25);
  return (
    <svg
      viewBox="0 0 27 27"
      width="92"
      height="92"
      role="img"
      aria-label="Signed EventPass QR Code"
      className="ep-qr-svg"
    >
      <rect width="27" height="27" fill="#ffffff" rx="1.5" />
      {cells.map((row, r) =>
        row.map((dark, c) =>
          dark ? (
            <rect key={`${r}-${c}`} x={c + 1} y={r + 1} width="1" height="1" fill="#0f172a" />
          ) : null
        )
      )}
    </svg>
  );
}

export function App(): React.ReactElement {
  const [locale, setLocale] = useState<Locale>('en');
  const [passes, setPasses] = useState<PassItem[]>([]);
  const [auditLog, setAuditLog] = useState<AuditEntry[]>([]);
  const [summary, setSummary] = useState({
    issuedCount: 0,
    checkedInCount: 0,
    rejectedScansCount: 0,
  });

  // Gate scanner state
  const [scannerToken, setScannerToken] = useState<string>('');
  const [gateId, setGateId] = useState<string>('GATE-NORRSKEN-A');
  const [scanResult, setScanResult] = useState<ScanFeedback | null>(null);
  const [cameraActive, setCameraActive] = useState<boolean>(false);
  const [cameraNote, setCameraNote] = useState<string>('');
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);

  // Registration form
  const [regName, setRegName] = useState('Patrick Mugisha');
  const [regEmail, setRegEmail] = useState('patrick.mugisha@kigalidev.rw');
  const [regTier, setRegTier] = useState<(typeof PASS_TIERS)[number]>('GENERAL');

  const t = EVENTPASS_I18N[locale];

  useEffect(() => {
    void loadState(true);
    return () => stopCamera();
  }, []);

  async function loadState(prefillToken = false): Promise<void> {
    const res = await fetch('./api/state');
