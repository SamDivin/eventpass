# EventPass — ISO C++20 & WebCrypto Single-Use QR Event Gatekeeper

> **Engineering Progression Manual (2022–2025)** · Month 09 (September 2022)  
> **Languages & Runtimes**: ISO C++20 (`g++ -O3 -std=c++20 -Wall -Wextra -Werror`) · W3C Web Crypto API (`crypto.subtle`) · PostgreSQL 16 (`PGlite` + `schema.sql`) · TypeScript / React 18  
> **Core Invariants**: `<200ms` Forgery & Replay Rejection SLA · RFC-4231 HMAC-SHA256 Constant-Time C++20 Gate Verifier · Race-Free Atomic `UPDATE ... WHERE status = 'ISSUED' RETURNING ...` · Exact Original Check-In Timestamp on Duplicate Scans

## 1. Societal Problem Solved
Paper check-in lists and unverified PDF tickets create long entrance bottlenecks and allow screenshot-sharing duplicate entries at community workshops and tech summits.

**EventPass** mints compact `EP1` HMAC-SHA256 QR passes via the W3C Web Crypto API, validates every scan in constant time inside a compiled **ISO C++20 cryptographic binary**, and marks single-use check-ins atomically in PostgreSQL.

## 2. Quick Start & Polyglot Verification

```bash
npm install
npm run build     # Compiles ISO C++20 HMAC-SHA256 verifier + bundles React UI
npm run typecheck
npm test          # Runs NIST/RFC-4231 C++20 test vectors + 10-way concurrent race & <200ms SLA tests
npm start         # Listens on http://0.0.0.0:4009
```

