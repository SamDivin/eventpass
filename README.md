# EventPass — ISO C++20 & WebCrypto Single-Use QR Event Gatekeeper

> **Engineering Progression Manual (2022–2025)** · Month 09 (September 2022)  
> **Languages & Runtimes**: ISO C++20 (`g++ -O3 -std=c++20 -Wall -Wextra -Werror`) · W3C Web Crypto API (`crypto.subtle`) · PostgreSQL 16 (`PGlite` + `schema.sql`) · TypeScript / React 18  
> **Core Invariants**: `<200ms` Forgery & Replay Rejection SLA · RFC-4231 HMAC-SHA256 Constant-Time C++20 Gate Verifier · Race-Free Atomic `UPDATE ... WHERE status = 'ISSUED' RETURNING ...` · Exact Original Check-In Timestamp on Duplicate Scans

## 1. Societal Problem Solved
