// Offload Capability Registry - contract of the codec and the text layer.
// Copyright 2026 Summon Software Labs.
#include "contract.hpp"
#include "ocreg/json.hpp"
#include "ocreg/protocol.hpp"

using namespace ocreg;
using namespace ocreg::test;

OCREG_TEST(a_version_is_read_as_it_was_written_or_not_at_all) {
  Writer writer;
  writer.u32(1);
  writer.u32(2);
  writer.u32(3);
  writer.str("rc.1+build");
  writer.str("");
  Reader reader(writer.span());
  SemVer version;
  CHECK(!decode(reader, version));
  CHECK(reader.failure() == ReasonCode::RejectedMalformedVersion);
}

OCREG_TEST(every_string_is_bounded) {
  JsonLimits limits;
  limits.max_string_bytes = 16;
  CHECK(JsonValue::parse("\"0123456789abcdef\"", limits).ok());
  const auto refused = JsonValue::parse("\"0123456789abcdefg\"", limits);
  CHECK(!refused.ok());
  CHECK(refused.reason() == ReasonCode::RejectedOversizedInput);
}

OCREG_TEST(a_failed_status_does_not_become_a_success) {
  Writer writer;
  encode(writer, Status::failure(ReasonCode::RejectedSourceRevoked, "source is revoked"));
  Reader reader(writer.span());
  Status status;
  REQUIRE(decode(reader, status));
  CHECK(!status.ok());
}
