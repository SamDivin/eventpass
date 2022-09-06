#ifndef EVENTPASS_HMAC_SHA256_HPP
#define EVENTPASS_HMAC_SHA256_HPP

#include <array>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace eventpass {

inline constexpr std::array<uint32_t, 64> SHA256_K = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

constexpr uint32_t rotr32(uint32_t x, unsigned int n) noexcept {
    return (x >> n) | (x << (32u - n));
}

inline std::array<uint8_t, 32> sha256(std::span<const uint8_t> data) {
    std::array<uint32_t, 8> h = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };

    const uint64_t bit_len = static_cast<uint64_t>(data.size()) * 8ULL;
    std::vector<uint8_t> msg(data.begin(), data.end());
    msg.push_back(0x80u);
    while ((msg.size() % 64u) != 56u) {
        msg.push_back(0x00u);
    }
    for (int i = 7; i >= 0; --i) {
        msg.push_back(static_cast<uint8_t>((bit_len >> (i * 8)) & 0xffu));
    }

    std::array<uint32_t, 64> w{};
    for (size_t offset = 0; offset < msg.size(); offset += 64u) {
        for (size_t i = 0; i < 16u; ++i) {
            size_t j = offset + i * 4u;
            w[i] = (static_cast<uint32_t>(msg[j]) << 24u) |
                   (static_cast<uint32_t>(msg[j + 1u]) << 16u) |
                   (static_cast<uint32_t>(msg[j + 2u]) << 8u) |
                   (static_cast<uint32_t>(msg[j + 3u]));
        }
        for (size_t i = 16u; i < 64u; ++i) {
            uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
            uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10u);
            w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
        }

        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];

        for (size_t i = 0; i < 64u; ++i) {
            uint32_t S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = hh + S1 + ch + SHA256_K[i] + w[i];
            uint32_t S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;

            hh = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    std::array<uint8_t, 32> digest{};
    for (size_t i = 0; i < 8u; ++i) {
        digest[i * 4u]      = static_cast<uint8_t>((h[i] >> 24u) & 0xffu);
        digest[i * 4u + 1u] = static_cast<uint8_t>((h[i] >> 16u) & 0xffu);
        digest[i * 4u + 2u] = static_cast<uint8_t>((h[i] >> 8u) & 0xffu);
        digest[i * 4u + 3u] = static_cast<uint8_t>(h[i] & 0xffu);
    }
    return digest;
}

inline std::array<uint8_t, 32> hmac_sha256(
    std::span<const uint8_t> key,
    std::span<const uint8_t> message
) {
    std::array<uint8_t, 64> key_block{};
    if (key.size() > 64u) {
        auto kh = sha256(key);
        std::copy(kh.begin(), kh.end(), key_block.begin());
    } else {
        std::copy(key.begin(), key.end(), key_block.begin());
    }

    std::vector<uint8_t> inner;
    inner.reserve(64u + message.size());
    for (size_t i = 0; i < 64u; ++i) {
        inner.push_back(static_cast<uint8_t>(key_block[i] ^ 0x36u));
    }
    inner.insert(inner.end(), message.begin(), message.end());
    auto inner_hash = sha256(inner);

    std::array<uint8_t, 96> outer{};
    for (size_t i = 0; i < 64u; ++i) {
        outer[i] = static_cast<uint8_t>(key_block[i] ^ 0x5cu);
    }
    std::copy(inner_hash.begin(), inner_hash.end(), outer.begin() + 64u);
    return sha256(outer);
}

inline std::string base64url_encode(std::span<const uint8_t> bytes) {
    static constexpr char ALPHABET[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve(((bytes.size() + 2u) / 3u) * 4u);

    size_t i = 0;
    while (i + 3u <= bytes.size()) {
        uint32_t triple = (static_cast<uint32_t>(bytes[i]) << 16u) |
                          (static_cast<uint32_t>(bytes[i + 1u]) << 8u) |
                          static_cast<uint32_t>(bytes[i + 2u]);
        out.push_back(ALPHABET[(triple >> 18u) & 0x3fu]);
        out.push_back(ALPHABET[(triple >> 12u) & 0x3fu]);
        out.push_back(ALPHABET[(triple >> 6u) & 0x3fu]);
        out.push_back(ALPHABET[triple & 0x3fu]);
        i += 3u;
    }

    size_t rem = bytes.size() - i;
    if (rem == 1u) {
        uint32_t v = static_cast<uint32_t>(bytes[i]) << 16u;
        out.push_back(ALPHABET[(v >> 18u) & 0x3fu]);
        out.push_back(ALPHABET[(v >> 12u) & 0x3fu]);
    } else if (rem == 2u) {
        uint32_t v = (static_cast<uint32_t>(bytes[i]) << 16u) |
                     (static_cast<uint32_t>(bytes[i + 1u]) << 8u);
        out.push_back(ALPHABET[(v >> 18u) & 0x3fu]);
        out.push_back(ALPHABET[(v >> 12u) & 0x3fu]);
        out.push_back(ALPHABET[(v >> 6u) & 0x3fu]);
    }
    return out;
}

inline bool base64url_decode(std::string_view input, std::string &decoded_out) {
    auto val_of = [](unsigned char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '-') return 62;
        if (c == '_') return 63;
        return -1;
    };

    if (input.empty() || (input.size() % 4u) == 1u) {
        return false;
    }

    decoded_out.clear();
    decoded_out.reserve((input.size() * 3u) / 4u);

    uint32_t buf = 0;
    int bits = 0;
    for (char ch : input) {
        int v = val_of(static_cast<unsigned char>(ch));
        if (v < 0) {
            return false;
        }
        buf = (buf << 6u) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            decoded_out.push_back(static_cast<char>((buf >> bits) & 0xffu));
        }
    }
    return true;
}

inline bool constant_time_equals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff = static_cast<uint8_t>(
            diff | (static_cast<uint8_t>(a[i]) ^ static_cast<uint8_t>(b[i]))
        );
    }
    return diff == 0;
}

struct TokenVerifyResult {
    bool valid;
    std::string payload_json;
    const char *reason;
};

inline TokenVerifyResult verify_ep1_token(std::string_view token, std::string_view secret) {
    if (token.size() < 20u || token.size() > 4096u || !token.starts_with("EP1.")) {
        return {false, "", "MALFORMED_TOKEN_PREFIX"};
    }

    size_t second_dot = token.find('.', 4u);
    if (second_dot == std::string_view::npos || second_dot <= 4u || second_dot + 1u >= token.size()) {
        return {false, "", "MALFORMED_TOKEN_SEGMENTS"};
    }
    if (token.find('.', second_dot + 1u) != std::string_view::npos) {
        return {false, "", "EXTRA_TOKEN_SEGMENTS"};
    }

    std::string_view signing_input = token.substr(0u, second_dot); // "EP1.<payload_b64url>"
    std::string_view payload_b64 = token.substr(4u, second_dot - 4u);
    std::string_view provided_sig_b64 = token.substr(second_dot + 1u);

    std::span<const uint8_t> key_bytes(
        reinterpret_cast<const uint8_t *>(secret.data()),
        secret.size()
    );
    std::span<const uint8_t> msg_bytes(
        reinterpret_cast<const uint8_t *>(signing_input.data()),
        signing_input.size()
    );

    auto mac = hmac_sha256(key_bytes, msg_bytes);
    std::string expected_sig_b64 = base64url_encode(mac);

    if (!constant_time_equals(provided_sig_b64, expected_sig_b64)) {
        return {false, "", "FORGED_OR_MISMATCHED_HMAC"};
    }

    std::string decoded_json;
    if (!base64url_decode(payload_b64, decoded_json)) {
        return {false, "", "INVALID_BASE64URL_PAYLOAD"};
    }

    return {true, decoded_json, "OK"};
}

} // namespace eventpass

#endif
