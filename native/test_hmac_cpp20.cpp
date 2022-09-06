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
