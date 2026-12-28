// Offload Capability Registry - contract of admission, ranking and history.
// Copyright 2026 Summon Software Labs.
#include "contract.hpp"

using namespace ocreg;
using namespace ocreg::test;

OCREG_TEST(a_changed_authority_ranks_every_group_again) {
  Registry registry(make_lab_policy());
  const auto device = reference("sim-rank", 0, 1);
  const auto fixture = deliver(registry, device, "fixture-sim", 1, kSecond, 1500);
  const auto relay = deliver(registry, device, "topology-relay", 1, kSecond, 9000);
  REQUIRE(fixture.ok() && relay.ok());
  REQUIRE(registry.set_source_authority(source_id("topology-relay"), AuthorityRank::None, kSecond).ok());
  const auto decision = registry.evaluate(make_requirement(device, "1.0.0"), kSecond);
  REQUIRE(decision.selected.has_value());
  CHECK(*decision.selected == fixture.value().id);
  CHECK(decision.selected_authority == AuthorityRank::Synthetic);
}

OCREG_TEST(a_duplicate_stays_one_after_a_policy_change) {
  Registry registry(make_lab_policy());
  const auto device = reference("sim-duplicate", 0, 1);
  const auto first = deliver(registry, device, "fixture-sim", 1, kSecond);
  REQUIRE(first.ok());
  REQUIRE(registry.revoke_source(source_id("bundle-import"), kSecond).ok());
  const auto again = deliver(registry, device, "fixture-sim", 1, kSecond);
  REQUIRE(again.ok());
  CHECK(again.value().idempotent);
  CHECK(again.value().id == first.value().id);
  CHECK_EQ(registry.records().size(), std::size_t{1});
}

namespace {

/// Holds two records. Generation 5 of the first device went stale and was
/// evicted for the third one.
void evict_the_newest(Registry& registry) {
  REQUIRE(deliver(registry, reference("sim-evicted", 0, 1), "fixture-sim", 5, kSecond).ok());
  REQUIRE(deliver(registry, reference("sim-other", 0, 1), "fixture-sim", 1, seconds(3)).ok());
  REQUIRE(deliver(registry, reference("sim-other", 1, 1), "fixture-sim", 1, seconds(3)).ok());
  REQUIRE(registry.eviction_ledger().size() == 1);
}

RegistryPolicy room_for_two() {
  RegistryPolicy policy = make_lab_policy();
  policy.limits.max_records = 2;
  return policy;
}

}  // namespace

OCREG_TEST(an_eviction_makes_no_older_generation_new) {
  Registry registry(room_for_two());
  evict_the_newest(registry);
  const auto device = reference("sim-evicted", 0, 1);
  const auto older = deliver(registry, device, "fixture-sim", 3, seconds(6));
  REQUIRE(older.ok());
  CHECK(older.value().state == EvidenceState::Rejected);
  CHECK(older.value().reason == ReasonCode::RejectedSupersededGeneration);
  // The evicted observation itself may come again.
  const auto same = deliver(registry, device, "fixture-sim", 5, seconds(6));
  REQUIRE(same.ok());
  CHECK(same.value().state == EvidenceState::Active);
}

OCREG_TEST(a_restart_remembers_what_was_evicted) {
  Registry registry(room_for_two());
  evict_the_newest(registry);
  Registry restarted(room_for_two());
  REQUIRE(restarted.adopt_state(registry.snapshot_state().value(), seconds(6)).ok());
  const auto older =
      deliver(restarted, reference("sim-evicted", 0, 1), "fixture-sim", 3, seconds(6));
  REQUIRE(older.ok());
  CHECK(older.value().reason == ReasonCode::RejectedSupersededGeneration);
}

OCREG_TEST(the_ledger_says_what_became_of_a_record) {
  Registry registry(room_for_two());
  evict_the_newest(registry);
  CHECK(registry.eviction_ledger().front().state_at_eviction == EvidenceState::Stale);
}

OCREG_TEST(a_revoked_source_retires_nothing) {
  Registry registry(make_lab_policy());
  const auto device = reference("sim-retire", 0, 1);
  REQUIRE(deliver(registry, device, "fixture-sim", 1, kSecond).ok());
  REQUIRE(registry.revoke_source(source_id("fixture-sim"), kSecond).ok());
  const auto refused = registry.retire(retirement(device, "fixture-sim", 9, kSecond), kSecond);
  CHECK(!refused.ok());
  CHECK(refused.reason() == ReasonCode::RejectedSourceRevoked);
  CHECK(registry.tombstones().empty());
}

OCREG_TEST(a_refused_admission_registers_nothing) {
  RegistryPolicy streams = make_lab_policy();
  streams.limits.max_streams = 1;
  RegistryPolicy records = make_lab_policy();
  records.limits.max_records = 1;
  for (const RegistryPolicy& policy : {streams, records}) {
    Registry registry(policy);
    REQUIRE(deliver(registry, reference("sim-first", 0, 1), "fixture-sim", 1, kSecond).ok());
    CHECK(!deliver(registry, reference("sim-second", 0, 7), "fixture-sim", 1, kSecond).ok());
    CHECK(!deliver(registry, reference("sim-first", 0, 9), "fixture-sim", 1, kSecond).ok());
    REQUIRE(registry.incarnations().size() == 1);
    CHECK_EQ(registry.incarnations().front().history.size(), std::size_t{1});
    CHECK_EQ(registry.snapshot_state().value().next_incarnation, std::uint64_t{2});
  }
}

OCREG_TEST(an_identity_is_checked_where_it_enters) {
  Registry registry(make_lab_policy());
  DeviceIncarnationRef nameless = reference("sim-nameless", 0, 1);
  nameless.device.provider = ProviderId{};
  CHECK(deliver(registry, nameless, "fixture-sim", 1, kSecond).reason() ==
        ReasonCode::RejectedMalformedName);
  CHECK(!registry.begin_device_incarnation(nameless.device, kSecond).ok());
  CHECK(!registry.set_device_incarnation(nameless.device, IncarnationId(1), kSecond).ok());
  CHECK(!deliver(registry, reference("sim-unit", kMaxDeviceUnitIndex + 1, 1), "fixture-sim", 1,
                 kSecond)
             .ok());
  CHECK(deliver(registry, reference("sim-zero", 0, 0), "fixture-sim", 1, kSecond).reason() ==
        ReasonCode::RejectedZeroIncarnation);
  CHECK(registry.incarnations().empty());
}

OCREG_TEST(an_incarnation_is_never_given_out_twice) {
  Registry registry(make_lab_policy());
  const auto device = reference("sim-incarnation", 0, 1);
  REQUIRE(deliver(registry, device, "fixture-sim", 1, kSecond).ok());
  REQUIRE(registry.set_device_incarnation(device.device, IncarnationId(kLast), kSecond).ok());
  CHECK(!registry.begin_device_incarnation(device.device, kSecond).ok());
  CHECK(readable(registry.snapshot_state().value()));
}

OCREG_TEST(the_latest_resolution_decides) {
  Registry registry(two_fixtures());
  const auto device = reference("sim-resolve", 0, 1);
  const auto left = deliver(registry, device, "fixture-sim", 1, kSecond, 1500);
  const auto right = deliver(registry, device, "fixture-sim-b", 1, kSecond, 9000);
  REQUIRE(left.ok() && right.ok());
  REQUIRE(right.value().conflict.has_value());
  for (std::uint64_t round = 1; round <= 6; ++round) {
    const EvidenceId chosen = round % 2 == 0 ? left.value().id : right.value().id;
    const Tick now{kSecond.value() + round};
    REQUIRE(registry.resolve_conflict(*right.value().conflict, chosen,
                                      source_id("operator-declared"), now)
                .ok());
    const auto decision = registry.evaluate(make_requirement(device, "1.0.0"), now);
    REQUIRE(decision.selected.has_value());
    CHECK(*decision.selected == chosen);
  }
  CHECK_EQ(registry.resolutions().size(), std::size_t{1});
}

OCREG_TEST(a_repeated_resolution_is_the_same_one) {
  Registry registry(two_fixtures());
  const auto device = reference("sim-repeat", 0, 1);
  REQUIRE(deliver(registry, device, "fixture-sim", 1, kSecond, 1500).ok());
  const auto right = deliver(registry, device, "fixture-sim-b", 1, kSecond, 9000);
  REQUIRE(right.ok() && right.value().conflict.has_value());
  const auto resolver = source_id("operator-declared");
  const auto first =
      registry.resolve_conflict(*right.value().conflict, right.value().id, resolver, kSecond);
  const auto second = registry.resolve_conflict(*right.value().conflict, right.value().id, resolver,
                                                Tick{kSecond.value() + 5});
  REQUIRE(first.ok() && second.ok());
  CHECK(first.value().id == second.value().id);
  CHECK_EQ(registry.resolutions().size(), std::size_t{1});
  CHECK_EQ(registry.stats(kSecond).conflicts_resolved, std::uint64_t{1});
}

OCREG_TEST(a_resolved_conflict_is_no_open_question) {
  Registry registry(two_fixtures());
  const auto device = reference("sim-query", 0, 1);
  REQUIRE(deliver(registry, device, "fixture-sim", 1, kSecond, 1500).ok());
  const auto right = deliver(registry, device, "fixture-sim-b", 1, kSecond, 9000);
  REQUIRE(right.ok() && right.value().conflict.has_value());
  CHECK(ask(registry, device, kSecond).value().kind == DecisionKind::Conflicted);
  REQUIRE(registry.resolve_conflict(*right.value().conflict, right.value().id,
                                    source_id("operator-declared"), kSecond)
              .ok());
  const auto answer = ask(registry, device, kSecond);
  CHECK(answer.value().kind == DecisionKind::Compatible);
  REQUIRE(answer.value().selected.has_value());
  CHECK(*answer.value().selected == right.value().id);
  CHECK(names(answer.value().reasons, ReasonCode::ConflictResolvedByResolution));
}

OCREG_TEST(the_oldest_resolution_goes_first) {
  RegistryPolicy policy = two_fixtures();
  policy.limits.max_resolutions = 4;
  Registry registry(policy);
  for (std::uint32_t unit = 0; unit < 12; ++unit) {
    const auto device = reference("sim-many", unit, 1);
    REQUIRE(deliver(registry, device, "fixture-sim", 1, kSecond, 1500).ok());
    const auto right = deliver(registry, device, "fixture-sim-b", 1, kSecond, 9000);
    REQUIRE(right.ok() && right.value().conflict.has_value());
    REQUIRE(registry.resolve_conflict(*right.value().conflict, right.value().id,
                                      source_id("operator-declared"), Tick{kSecond.value() + unit})
                .ok());
  }
  for (const auto& resolution : registry.resolutions()) {
    CHECK(resolution.resolved_at.value() >= kSecond.value() + 8);
  }
}

OCREG_TEST(an_opened_conflict_is_counted_once) {
  Registry registry(two_fixtures());
  const auto device = reference("sim-opened", 0, 1);
  REQUIRE(deliver(registry, device, "fixture-sim", 1, kSecond, 1500).ok());
  const auto opens = deliver(registry, device, "fixture-sim-b", 1, kSecond, 9000);
  const auto stays = deliver(registry, device, "fixture-sim-b", 2, kSecond, 8000);
  REQUIRE(opens.ok() && stays.ok());
  CHECK_EQ(opens.value().conflicts_opened, std::uint64_t{1});
  CHECK_EQ(stays.value().conflicts_opened, std::uint64_t{0});
}

OCREG_TEST(the_bound_on_tombstones_holds) {
  RegistryPolicy policy = make_lab_policy();
  policy.limits.max_tombstones = 1;
  Registry registry(policy);
  // The second one comes first in the order of the registry.
  for (const char* model : {"sim-b", "sim-a"}) {
    const auto device = reference(model, 0, 1);
    REQUIRE(deliver(registry, device, "fixture-sim", 1, kSecond).ok());
    REQUIRE(registry.retire(retirement(device, "fixture-sim", 2, kSecond), kSecond).ok());
  }
  REQUIRE(registry.tombstones().size() == 1);
  CHECK(registry.tombstones().front().key.device == reference("sim-a", 0, 1));
  CHECK(readable(registry.snapshot_state().value()));
}

OCREG_TEST(a_bound_of_zero_is_a_bound) {
  RegistryPolicy policy = make_lab_policy();
  policy.limits.max_records_per_stream = 1;
  policy.limits.max_eviction_ledger = 0;
  Registry registry(policy);
  for (std::uint64_t generation = 1; generation <= 3; ++generation) {
    REQUIRE(deliver(registry, reference("sim-zero-ledger", 0, 1), "fixture-sim", generation, kSecond)
                .ok());
  }
  CHECK(registry.eviction_ledger().empty());
  CHECK_EQ(registry.stats(kSecond).eviction_ledger_dropped, std::uint64_t{2});
}

OCREG_TEST(smaller_bounds_hold_for_what_is_there) {
  Registry registry(make_lab_policy());
  const auto device = reference("sim-shrink", 0, 1);
  for (std::uint64_t generation = 1; generation <= 3; ++generation) {
    REQUIRE(deliver(registry, device, "fixture-sim", generation, kSecond).ok());
  }
  RegistryLimits limits;
  limits.max_records = 1;
  registry.set_limits(limits);
  CHECK_EQ(registry.records().size(), std::size_t{1});
  CHECK(ask(registry, device, kSecond).value().kind == DecisionKind::Compatible);
  // Current evidence stays, whatever the bound says.
  limits.max_records = 0;
  registry.set_limits(limits);
  CHECK(ask(registry, device, kSecond).value().kind == DecisionKind::Compatible);
  CHECK(readable(registry.snapshot_state().value()));
}

OCREG_TEST(a_refusal_names_the_bound_that_was_reached) {
  RegistryPolicy policy = make_lab_policy();
  policy.limits.max_limits_per_record = 0;
  Registry registry(policy);
  CHECK(deliver(registry, reference("sim-width", 0, 1), "fixture-sim", 1, kSecond).reason() ==
        ReasonCode::RejectedLimitBudgetExceeded);
}

OCREG_TEST(a_requirement_has_bounds_of_its_own) {
  RegistryPolicy policy = make_lab_policy();
  policy.limits.max_limits_per_requirement = 0;
  Registry registry(policy);
  const auto device = reference("sim-requirement", 0, 1);
  REQUIRE(deliver(registry, device, "fixture-sim", 1, kSecond).ok());
  const auto decision = registry.evaluate(make_requirement(device, "1.0.0"), kSecond);
  CHECK(decision.kind == DecisionKind::Unknown);
  CHECK(names(decision.reasons, ReasonCode::RejectedLimitBudgetExceeded));
}

OCREG_TEST(a_boot_that_did_not_happen_attests_nothing) {
  Registry registry(make_lab_policy());
  const auto device = reference("sim-boot", 0, 1);
  REQUIRE(deliver(registry, device, "fixture-sim", 1, kSecond).ok());
  RegistryState state = registry.snapshot_state().value();
  CapabilityEvidence& evidence = state.records.front().evidence;
  evidence.boot_at_ingest = BootEpoch(state.boot_epoch.value() + 1);
  detail::refresh_evidence_id(evidence);
  Registry restarted(make_lab_policy());
  REQUIRE(restarted.adopt_state(state, kSecond).ok());
  CHECK(ask(restarted, device, kSecond).value().kind == DecisionKind::Unknown);
}

OCREG_TEST(an_earlier_tick_makes_nothing_fresh_again) {
  RegistryPolicy policy = make_lab_policy();
  policy.boot_policy = BootPolicy::CarryForwardWithinFreshness;
  Registry registry(policy);
  const auto device = reference("sim-clock", 0, 1);
  REQUIRE(deliver(registry, device, "fixture-sim", 1, kSecond).ok());
  Registry restarted(policy);
  REQUIRE(restarted.adopt_state(registry.snapshot_state().value(), seconds(10)).ok());
  CHECK(ask(restarted, device, Tick{}).value().kind == DecisionKind::Unknown);
  const auto decision = restarted.evaluate(make_requirement(device, "1.0.0"), kSecond);
  CHECK(decision.kind == DecisionKind::Unknown);
  CHECK(decision.evaluated_at == seconds(10));
}
