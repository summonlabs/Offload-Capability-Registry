// Offload Capability Registry - what the contract cases share.
// Copyright 2026 Summon Software Labs.
//
// Every device and source is a synthetic fixture.
#ifndef OCREG_TESTS_CONTRACT_HPP
#define OCREG_TESTS_CONTRACT_HPP

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

#include "ocreg/codec.hpp"
#include "ocreg/export.hpp"
#include "ocreg/persist.hpp"
#include "ocreg/registry.hpp"
#include "registry_harness.hpp"
#include "test_support.hpp"

namespace ocreg::test {

inline constexpr std::uint64_t kLast = std::numeric_limits<std::uint64_t>::max();

[[nodiscard]] inline Tick seconds(std::uint64_t count) { return Tick{count * kSecond.value()}; }

[[nodiscard]] inline bool names(const std::vector<ReasonCode>& reasons, ReasonCode reason) {
  return std::find(reasons.begin(), reasons.end(), reason) != reasons.end();
}

/// Delivers one record; its limit tells records of the same version apart.
inline Outcome<AdmissionOutcome> deliver(Registry& registry, const DeviceIncarnationRef& device,
                                         std::string_view source, std::uint64_t generation,
                                         Tick now, std::int64_t mtu = 9000) {
  AdmissionRequest request = make_request(device, source, "1.4.0", generation, now);
  request.limits = LimitSet::from_validated(
      {LimitValue{LimitCode::MaximumTransmissionUnit, unity(UnitCode::Byte), mtu}});
  return registry.admit(request, now);
}

/// The lab policy with a second source of the rank of "fixture-sim".
[[nodiscard]] inline RegistryPolicy two_fixtures() {
  RegistryPolicy policy = make_lab_policy();
  SourcePolicy extra;
  extra.id = source_id("fixture-sim-b");
  extra.max_age = kSecond;
  policy.sources.push_back(extra);
  std::sort(policy.sources.begin(), policy.sources.end());
  return policy;
}

[[nodiscard]] inline Outcome<QueryResult> ask(const Registry& registry,
                                              const DeviceIncarnationRef& device, Tick now) {
  return registry.query(CapabilityQuery{device, CapabilityKind::ChecksumOffload, Tick{}, true}, now);
}

[[nodiscard]] inline RetirementRequest retirement(const DeviceIncarnationRef& device,
                                                  std::string_view source,
                                                  std::uint64_t generation, Tick now) {
  RetirementRequest request;
  request.device = device;
  request.kind = CapabilityKind::ChecksumOffload;
  request.source = source_id(source);
  request.generation = RecordGeneration(generation);
  request.retired_at = now;
  return request;
}

/// True when a store could read this state back.
[[nodiscard]] inline bool readable(const RegistryState& state) {
  Writer writer;
  encode(writer, state);
  Reader reader(writer.span());
  RegistryState decoded;
  return decode(reader, decoded) && reader.at_end();
}

[[nodiscard]] inline StoreOptions store_at(const std::filesystem::path& base) {
  StoreOptions options;
  options.base_path = base.string();
  return options;
}

[[nodiscard]] inline std::filesystem::path journal_of(const std::filesystem::path& base) {
  return base.string() + ".ocregjournal";
}

/// A state with \p records records of one device, of generation \p generation.
[[nodiscard]] inline RegistryState state_of(std::uint64_t generation, std::uint64_t records = 1) {
  Registry registry(make_lab_policy());
  for (std::uint64_t index = 1; index <= records; ++index) {
    (void)deliver(registry, reference("sim-nic-store", 0, 1), "fixture-sim", index, kSecond);
  }
  RegistryState state = registry.snapshot_state().value();
  state.store_generation = StoreGeneration(generation);
  return state;
}

/// Commits \p state through a store object of its own, as a process would.
inline Outcome<CommitToken> commit_once(const StoreOptions& options, const RegistryState& state) {
  auto store = Store::bind(options);
  std::vector<ReasonCode> notes;
  return store.value()->commit(state, kSecond, notes);
}

/// The generation a fresh process finds, or zero when the store is refused.
[[nodiscard]] inline std::uint64_t opened_generation(const StoreOptions& options) {
  const auto report = Store::open(options);
  return report.ok() ? report.value().state.store_generation.value() : 0;
}

}  // namespace ocreg::test

#endif  // OCREG_TESTS_CONTRACT_HPP
