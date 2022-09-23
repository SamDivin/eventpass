# Architecture Decision Records — EventPass (Month 09 · Sep 2022)

## ADR-001: Cross-Verified W3C Web Crypto (`crypto.subtle`) + ISO C++20 Constant-Time HMAC-SHA256 Gate Verifier
- **Context**: Event QR passes must be cryptographically unforgeable offline or at the gate, support signing-key rotation (`kid`), and resist timing side-channels.
- **Decision**:
  1. Compact pass format: `EP1.<base64url(payload_json)>.<base64url(hmac_sha256)>`.
