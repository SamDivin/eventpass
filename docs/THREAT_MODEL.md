# Threat Model — EventPass (Month 09 · Sep 2022)

| Threat ID | Attack Vector | Mitigation Enforced | Automated Proof |
|---|---|---|---|
| **TM-01** | Forged QR pass or altered `tier: "VIP"` payload without signing key | W3C Web Crypto HMAC-SHA256 + ISO C++20 constant-time MAC verifier (`401 REJECTED_FORGED_SIGNATURE` in `<30ms`) | `native/test_hmac_cpp20.cpp` & `tests/security.adversarial.test.ts` |
| **TM-02** | Simultaneous multi-gate screenshot replay of a valid QR pass | Atomic `UPDATE ... WHERE status = 'ISSUED' RETURNING ...` (`409 REJECTED_DUPLICATE_SCAN` returning exact first `checkedInAt` timestamp) | `tests/atomic.checkin.sla.test.ts` (10-way `Promise.all` race) |
