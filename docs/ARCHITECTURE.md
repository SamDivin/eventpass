# Architecture Decision Records — EventPass (Month 09 · Sep 2022)

## ADR-001: Cross-Verified W3C Web Crypto (`crypto.subtle`) + ISO C++20 Constant-Time HMAC-SHA256 Gate Verifier
- **Context**: Event QR passes must be cryptographically unforgeable offline or at the gate, support signing-key rotation (`kid`), and resist timing side-channels.
- **Decision**:
  1. Compact pass format: `EP1.<base64url(payload_json)>.<base64url(hmac_sha256)>`.
  2. Minted via W3C standard **Web Crypto API (`crypto.subtle.sign('HMAC', ...)`)** in TypeScript.
  3. Gate scans verify authenticity through a compiled **ISO C++20 (`g++ -O3 -std=c++20`)** RFC-6234 SHA-256 + RFC-2104 HMAC-SHA256 verifier using `volatile uint8_t` constant-time MAC comparison before touching PostgreSQL.

