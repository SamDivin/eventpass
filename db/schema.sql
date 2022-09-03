-- EventPass PostgreSQL 16 Schema (Atomic Compare-And-Swap Single-Use Passes + Append-Only Gate Audit)

CREATE TABLE IF NOT EXISTS events (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  venue TEXT NOT NULL,
  capacity INTEGER NOT NULL CHECK (capacity BETWEEN 1 AND 100000),
  starts_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS passes (
  id TEXT PRIMARY KEY,
  event_id TEXT NOT NULL REFERENCES events(id),
  attendee_name TEXT NOT NULL CHECK (char_length(attendee_name) BETWEEN 2 AND 100),
  attendee_email TEXT NOT NULL CHECK (char_length(attendee_email) BETWEEN 5 AND 120),
  tier TEXT NOT NULL CHECK (tier IN ('GENERAL', 'SPEAKER', 'ORGANIZER', 'VIP')),
  key_id TEXT NOT NULL,
  signed_token TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'ISSUED' CHECK (status IN ('ISSUED', 'CHECKED_IN', 'REVOKED')),
  issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  checked_in_at TIMESTAMPTZ,
  checked_in_gate TEXT,
  CHECK (
    (status = 'CHECKED_IN' AND checked_in_at IS NOT NULL AND checked_in_gate IS NOT NULL) OR
    (status IN ('ISSUED', 'REVOKED'))
  )
);

CREATE TABLE IF NOT EXISTS gate_scan_audit_log (
  id TEXT PRIMARY KEY,
  pass_id TEXT,
  gate_id TEXT NOT NULL CHECK (char_length(gate_id) BETWEEN 2 AND 40),
  verdict TEXT NOT NULL CHECK (verdict IN (
    'ACCEPTED_FIRST_SCAN',
    'REJECTED_DUPLICATE_SCAN',
    'REJECTED_FORGED_SIGNATURE',
    'REJECTED_EXPIRED_TOKEN',
    'REJECTED_REVOKED_PASS',
    'REJECTED_UNKNOWN_PASS'
  )),
  latency_ms INTEGER NOT NULL CHECK (latency_ms >= 0),
  scanned_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS idempotency_ledger (
  idempotency_key TEXT PRIMARY KEY,
  request_hash TEXT NOT NULL,
  status_code INTEGER NOT NULL,
  response_json TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE OR REPLACE FUNCTION forbid_scan_audit_mutation()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'ERR_APPEND_ONLY_VIOLATION: gate_scan_audit_log rows are immutable.'
    USING ERRCODE = 'P0001';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_immutable_gate_scan_audit ON gate_scan_audit_log;
CREATE TRIGGER trg_immutable_gate_scan_audit
  BEFORE UPDATE OR DELETE ON gate_scan_audit_log
  FOR EACH ROW EXECUTE FUNCTION forbid_scan_audit_mutation();
