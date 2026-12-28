// Offload Capability Registry - test runner entry point.
// Copyright 2026 Summon Software Labs.
#include "test_support.hpp"

int main(int argc, char** argv) {
  if (argc > 2 && std::string_view(argv[1]) == "--case") {
    return ocreg::test::run_all("ocreg-tests", argv[2]);
  }
  const char* suite = (argc > 1) ? argv[1] : "ocreg-tests";
  return ocreg::test::run_all(suite);
}
