CXX := g++
CXXFLAGS := -O3 -std=c++20 -Wall -Wextra -Werror -pedantic

BIN_DIR := ../native_bin
VERIFIER_BIN := $(BIN_DIR)/gate_hmac_verifier
TEST_BIN := $(BIN_DIR)/test_hmac_cpp20

.PHONY: all test clean

all: $(VERIFIER_BIN)

$(BIN_DIR):
	mkdir -p $(BIN_DIR)

$(VERIFIER_BIN): hmac_sha256.hpp gate_verifier_main.cpp | $(BIN_DIR)
	$(CXX) $(CXXFLAGS) gate_verifier_main.cpp -o $(VERIFIER_BIN)

$(TEST_BIN): hmac_sha256.hpp test_hmac_cpp20.cpp | $(BIN_DIR)
	$(CXX) $(CXXFLAGS) test_hmac_cpp20.cpp -o $(TEST_BIN)

test: $(VERIFIER_BIN) $(TEST_BIN)
	$(TEST_BIN)

clean:
	rm -rf $(BIN_DIR)
