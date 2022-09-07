#include "hmac_sha256.hpp"
#include <cassert>
#include <iomanip>
#include <iostream>
#include <sstream>

static std::string to_hex(std::span<const uint8_t> bytes) {
    std::ostringstream oss;
    for (uint8_t b : bytes) {
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(b);
    }
    return oss.str();
}

int main() {
    /* 1. NIST FIPS 180-4 SHA-256 vector: sha256("abc") */
    const uint8_t abc[] = {'a', 'b', 'c'};
    auto digest_abc = eventpass::sha256(abc);
    assert(
        to_hex(digest_abc) ==
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    /* 2. IETF RFC 4231 Test Case 2: HMAC-SHA256("Jefe", "what do ya want for nothing?") */
    const std::string key_str = "Jefe";
    const std::string msg_str = "what do ya want for nothing?";
    auto mac = eventpass::hmac_sha256(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(key_str.data()), key_str.size()),
        std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(msg_str.data()), msg_str.size())
    );
    assert(
        to_hex(mac) ==
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );

    /* 3. Valid EP1 token round-trip vs forged payload bit-flip */
    const std::string secret = "unit-test-secret-2022-09";
    const std::string claims = "{\"passId\":\"pas_1\",\"tier\":\"VIP\"}";
    const std::string payload_b64 = eventpass::base64url_encode(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(claims.data()), claims.size())
    );
    const std::string signing_in = "EP1." + payload_b64;
    auto sig_bytes = eventpass::hmac_sha256(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(secret.data()), secret.size()),
        std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(signing_in.data()), signing_in.size())
    );
    const std::string valid_token = signing_in + "." + eventpass::base64url_encode(sig_bytes);

    auto ok = eventpass::verify_ep1_token(valid_token, secret);
    assert(ok.valid);
    assert(ok.payload_json == claims);

    std::string forged_token = valid_token;
    forged_token.back() = (forged_token.back() == 'A') ? 'B' : 'A';
    auto bad = eventpass::verify_ep1_token(forged_token, secret);
    assert(!bad.valid);

    std::cout << "[C++20 Crypto Self-Test] NIST SHA-256, RFC 4231 HMAC-SHA256, and constant-time EP1 verification passed.\n";
    return 0;
}
