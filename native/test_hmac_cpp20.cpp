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
