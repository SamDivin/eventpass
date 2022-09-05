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
