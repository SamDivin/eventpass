#include "hmac_sha256.hpp"
#include <iostream>
#include <string>

static void write_escaped_json_string(const std::string &s) {
    std::cout << '"';
    for (unsigned char c : s) {
        if (c == '"') std::cout << "\\\"";
        else if (c == '\\') std::cout << "\\\\";
        else if (c == '\n') std::cout << "\\n";
        else if (c == '\r') std::cout << "\\r";
        else if (c == '\t') std::cout << "\\t";
        else if (c >= 0x20u) std::cout << static_cast<char>(c);
    }
    std::cout << '"';
}

int main() {
    std::ios::sync_with_stdio(false);
    std::cin.tie(nullptr);

    std::string line;
    if (!std::getline(std::cin, line)) {
        std::cout << "{\"valid\":false,\"reason\":\"EMPTY_INPUT\"}\n";
        return 0;
    }
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
        line.pop_back();
    }

    size_t tab = line.find('\t');
    if (tab == std::string::npos || tab == 0u || tab + 1u >= line.size()) {
        std::cout << "{\"valid\":false,\"reason\":\"INVALID_IPC_FRAME\"}\n";
        return 0;
    }

    std::string_view secret(line.data(), tab);
    std::string_view token(line.data() + tab + 1u, line.size() - tab - 1u);

    auto res = eventpass::verify_ep1_token(token, secret);
    if (!res.valid) {
        std::cout << "{\"valid\":false,\"engine\":\"iso-cpp20-hmac-sha256\",\"reason\":\""
                  << res.reason << "\"}\n";
        return 0;
    }

    std::cout << "{\"valid\":true,\"engine\":\"iso-cpp20-hmac-sha256\",\"payloadJson\":";
    write_escaped_json_string(res.payload_json);
    std::cout << "}\n";
    return 0;
}
