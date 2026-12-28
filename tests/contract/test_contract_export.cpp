// Offload Capability Registry - contract of the exchange documents.
// Copyright 2026 Summon Software Labs.
#include "contract.hpp"

using namespace ocreg;
using namespace ocreg::test;

namespace {

/// Two generations, one late delivery and one eviction of one device.
void fill(Registry& registry) {
  const auto device = reference("sim-export", 0, 1);
  for (const std::uint64_t generation : {2u, 3u, 4u, 1u}) {
    REQUIRE(deliver(registry, device, "fixture-sim", generation, kSecond).ok());
  }
}

RegistryPolicy three_per_stream() {
  RegistryPolicy policy = make_lab_policy();
  policy.limits.max_records_per_stream = 3;
  return policy;
}

std::string replaced(std::string text, std::string_view from, std::string_view to) {
  const std::size_t at = text.find(from);
  return at == std::string::npos ? text : text.replace(at, from.size(), to);
}

}  // namespace

OCREG_TEST(a_partial_document_says_so) {
  RegistryPolicy policy = three_per_stream();
  Registry registry(policy);
  fill(registry);
  REQUIRE(!export_registry(registry, ExportOptions{}, kSecond).value().truncated);
  Registry evicting(three_per_stream());
  fill(evicting);
  REQUIRE(deliver(evicting, reference("sim-export", 0, 1), "fixture-sim", 5, kSecond).ok());
  ExportOptions no_history;
  no_history.include_history = false;
  ExportOptions no_policy;
  no_policy.include_policy = false;
  ExportOptions no_evictions;
  no_evictions.include_evictions = false;
  for (const ExportOptions& options : {no_history, no_policy, no_evictions}) {
    const auto exported = export_registry(evicting, options, kSecond);
    REQUIRE(exported.ok());
    CHECK(exported.value().truncated);
    CHECK(names(exported.value().notes, ReasonCode::ExportTruncated));
    CHECK(import_document(exported.value().document).reason() == ReasonCode::ExportTruncated);
  }
}

OCREG_TEST(the_current_view_holds_no_history) {
  Registry registry(make_lab_policy());
  fill(registry);
  ExportOptions options;
  options.include_history = false;
  options.include_rejected = false;
  const auto exported = export_registry(registry, options, kSecond);
  REQUIRE(exported.ok());
  CHECK_EQ(exported.value().records_written, std::uint64_t{1});
}

OCREG_TEST(a_value_the_document_cannot_hold_is_refused) {
  Registry registry(make_lab_policy());
  AdmissionRequest request =
      make_request(reference("sim-forever", 0, 1), "fixture-sim", "1.4.0", 1, kSecond);
  request.valid_until = Tick{kLast};
  REQUIRE(registry.admit(request, kSecond).ok());
  const auto exported = export_registry(registry, ExportOptions{}, kSecond);
  CHECK(!exported.ok());
  CHECK(exported.reason() == ReasonCode::RejectedOversizedInput);
}

OCREG_TEST(a_large_export_can_be_imported) {
  Registry registry(make_lab_policy());
  for (std::uint32_t unit = 0; unit < 130; ++unit) {
    for (std::uint64_t generation = 1; generation <= 60; ++generation) {
      REQUIRE(deliver(registry, reference("sim-large", unit, 1), "fixture-sim", generation, kSecond)
                  .ok());
    }
  }
  const auto exported = export_registry(registry, ExportOptions{}, kSecond);
  REQUIRE(exported.ok());
  const auto imported = import_document(exported.value().document);
  REQUIRE_MSG(imported.ok(), std::string(to_string(imported.reason())));
  CHECK_EQ(imported.value().records_read, std::uint64_t{7800});
}

OCREG_TEST(a_misspelled_requirement_is_not_ignored) {
  CapabilityRequirement requirement = make_requirement(reference("sim-typo", 0, 1), "1.2.0");
  requirement.minimum_runtime_generation = RuntimeGeneration(4);
  const std::string document = render_requirement_document(requirement, false);
  REQUIRE(parse_requirement_document(document).ok());
  const auto limits = parse_requirement_document(replaced(document, "required_limits", "required_limit"));
  CHECK(!limits.ok());
  CHECK(limits.reason() == ReasonCode::RejectedUnexpectedField);
  CHECK(!parse_requirement_document(
             replaced(document, "minimum_runtime_generation", "min_runtime_generation"))
             .ok());
  const std::string policy = render_policy_document(make_lab_policy(), false);
  REQUIRE(parse_policy_document(policy).ok());
  CHECK(!parse_policy_document(replaced(policy, "\"max_records\"", "\"max_record\"")).ok());
  CHECK(!parse_policy_document(replaced(policy, "\"trust\"", "\"note\":1,\"trust\"")).ok());
}

OCREG_TEST(a_document_is_what_it_says_it_is) {
  const std::string document =
      render_requirement_document(make_requirement(reference("sim-kind", 0, 1), "1.2.0"), false);
  CHECK(parse_requirement_document(replaced(document, "ocreg.requirement", "ocreg.other")).reason() ==
        ReasonCode::StoreSemanticMismatch);
  CHECK(parse_requirement_document(
            replaced(document, "\"format_version\":1", "\"format_version\":2"))
            .reason() == ReasonCode::StoreVersionIncompatible);
}
