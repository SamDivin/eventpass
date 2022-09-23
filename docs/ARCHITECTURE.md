# Architecture Decision Records — EventPass (Month 09 · Sep 2022)

## ADR-001: Cross-Verified W3C Web Crypto (`crypto.subtle`) + ISO C++20 Constant-Time HMAC-SHA256 Gate Verifier
- **Context**: Event QR passes must be cryptographically unforgeable offline or at the gate, support signing-key rotation (`kid`), and resist timing side-channels.
- **Decision**:
  1. Compact pass format: `EP1.<base64url(payload_json)>.<base64url(hmac_sha256)>`.
  2. Minted via W3C standard **Web Crypto API (`crypto.subtle.sign('HMAC', ...)`)** in TypeScript.
  3. Gate scans verify authenticity through a compiled **ISO C++20 (`g++ -O3 -std=c++20`)** RFC-6234 SHA-256 + RFC-2104 HMAC-SHA256 verifier using `volatile uint8_t` constant-time MAC comparison before touching PostgreSQL.

## ADR-002: Race-Free Single-Use Atomic Check-In (`UPDATE ... WHERE status = 'ISSUED' RETURNING ...`)
- **Context**: An attendee sharing screenshots of one valid QR pass across two entrance lanes simultaneously can bypass naive `SELECT status -> UPDATE` application logic.
- **Decision**: Execute a single atomic PostgreSQL conditional `UPDATE passes SET status = 'CHECKED_IN', checked_in_at = $2, checked_in_gate = $3 WHERE id = $1 AND status = 'ISSUED' RETURNING ...` serialized through an in-process gate mutex + PostgreSQL row lock. Zero rows returned immediately surfaces the first scan's exact `checked_in_at` timestamp and `checked_in_gate` (`HTTP 409`) well within the `<200ms` SLA.
