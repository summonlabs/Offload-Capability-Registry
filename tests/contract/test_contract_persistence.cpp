// Offload Capability Registry - contract of the durable store.
// Copyright 2026 Summon Software Labs.
#include "contract.hpp"
#include "ocreg/hash.hpp"

using namespace ocreg;
using namespace ocreg::test;

namespace {

/// Commits generations one to \p count, each by a process of its own.
void commit_generations(const StoreOptions& options, std::uint64_t count) {
  for (std::uint64_t generation = 1; generation <= count; ++generation) {
    CHECK(commit_once(options, state_of(generation, generation)).ok());
  }
}

std::uint32_t payload_length(const std::vector<std::uint8_t>& journal, std::size_t entry) {
  std::uint32_t value = 0;
  for (std::size_t index = 0; index < 4; ++index) value = (value << 8) | journal[entry + 32 + index];
  return value;
}

std::size_t next_entry(const std::vector<std::uint8_t>& journal, std::size_t entry) {
  return entry + kJournalHeaderSize + payload_length(journal, entry) + kJournalTrailerSize;
}

/// The store is refused with \p reason and the journal stays as it is.
void check_refused(const StoreOptions& options, const std::vector<std::uint8_t>& journal,
                   ReasonCode reason) {
  const auto path = journal_of(options.base_path);
  REQUIRE(write_bytes(path, journal));
  const auto report = Store::open(options);
  CHECK(!report.ok());
  CHECK_MSG(report.reason() == reason, std::string(to_string(report.reason())));
  CHECK(read_bytes(path) == journal);
}

}  // namespace

OCREG_TEST(the_commit_of_the_next_process_is_kept) {
  const StoreOptions options = store_at(fresh_dir("contract_next") / "state");
  commit_generations(options, 3);
  const auto report = Store::open(options);
  REQUIRE(report.ok());
  CHECK_EQ(report.value().state.store_generation.value(), std::uint64_t{3});
  CHECK_EQ(report.value().journal_entries_dropped, std::uint64_t{0});
}

OCREG_TEST(two_writers_do_not_hide_each_other) {
  const StoreOptions options = store_at(fresh_dir("contract_writers") / "state");
  auto left = Store::bind(options);
  auto right = Store::bind(options);
  REQUIRE(left.ok() && right.ok());
  std::vector<ReasonCode> notes;
  REQUIRE(left.value()->commit(state_of(1), kSecond, notes).ok());
  REQUIRE(right.value()->commit(state_of(2), kSecond, notes).ok());
  CHECK_EQ(opened_generation(options), std::uint64_t{2});
  REQUIRE(left.value()->commit(state_of(3), kSecond, notes).ok());
  CHECK_EQ(opened_generation(options), std::uint64_t{3});
}

OCREG_TEST(what_the_next_open_ignores_is_not_acknowledged) {
  const StoreOptions options = store_at(fresh_dir("contract_older") / "state");
  REQUIRE(commit_once(options, state_of(5)).ok());
  CHECK(commit_once(options, state_of(4)).reason() == ReasonCode::StoreGenerationReplay);
  auto store = Store::bind(options);
  REQUIRE(store.ok() && store.value()->compact(state_of(6), kSecond).ok());
  CHECK(commit_once(options, state_of(5)).reason() == ReasonCode::StoreGenerationReplay);
  CHECK_EQ(opened_generation(options), std::uint64_t{6});
}

OCREG_TEST(damage_in_the_middle_hides_no_later_commit) {
  const StoreOptions options = store_at(fresh_dir("contract_middle") / "state");
  auto store = Store::bind(options);
  std::vector<ReasonCode> notes;
  for (std::uint64_t generation = 1; generation <= 3; ++generation) {
    REQUIRE(store.value()->commit(state_of(generation), kSecond, notes).ok());
  }
  auto journal = read_bytes(journal_of(options.base_path));
  journal[next_entry(journal, 0) + kJournalHeaderSize + 9] ^= 0x5Au;
  check_refused(options, journal, ReasonCode::StoreJournalCorrupt);
}

OCREG_TEST(a_journal_of_another_version_is_left_alone) {
  const StoreOptions options = store_at(fresh_dir("contract_version") / "state");
  auto store = Store::bind(options);
  REQUIRE(store.value()->write_snapshot(state_of(1), kSecond).ok());
  REQUIRE(commit_once(options, state_of(2)).ok());
  auto journal = read_bytes(journal_of(options.base_path));
  journal[5] = 9;
  const std::uint32_t crc =
      crc32c(std::span<const std::uint8_t>(journal.data(), kJournalHeaderSize - 4));
  for (std::size_t index = 0; index < 4; ++index) {
    journal[kJournalHeaderSize - 4 + index] = static_cast<std::uint8_t>(crc >> (24 - 8 * index));
  }
  check_refused(options, journal, ReasonCode::StoreVersionIncompatible);
}

OCREG_TEST(an_entry_above_the_bound_is_not_cut_away) {
  StoreOptions options = store_at(fresh_dir("contract_entry") / "state");
  auto store = Store::bind(options);
  REQUIRE(store.value()->write_snapshot(state_of(1), kSecond).ok());
  REQUIRE(commit_once(options, state_of(2)).ok());
  const auto journal = read_bytes(journal_of(options.base_path));
  options.limits.max_journal_entry_bytes = 64;
  check_refused(options, journal, ReasonCode::StoreOversized);
}

OCREG_TEST(the_replay_is_bounded) {
  StoreOptions options = store_at(fresh_dir("contract_replay") / "state");
  auto store = Store::bind(options);
  std::vector<ReasonCode> notes;
  for (std::uint64_t generation = 1; generation <= 3; ++generation) {
    REQUIRE(store.value()->commit(state_of(generation), kSecond, notes).ok());
  }
  const auto journal = read_bytes(journal_of(options.base_path));
  options.limits.max_replay_entries = 2;
  check_refused(options, journal, ReasonCode::StoreOversized);
}

OCREG_TEST(a_journal_of_another_catalog_is_refused) {
  const StoreOptions options = store_at(fresh_dir("contract_catalog") / "state");
  REQUIRE(commit_once(options, state_of(1)).ok());
  auto journal = read_bytes(journal_of(options.base_path));
  // A frame that does not name a catalog is one of the first release.
  std::fill(journal.end() - 4, journal.end(), std::uint8_t{0});
  REQUIRE(write_bytes(journal_of(options.base_path), journal));
  CHECK_EQ(opened_generation(options), std::uint64_t{1});
  std::fill(journal.end() - 4, journal.end(), std::uint8_t{0x77});
  check_refused(options, journal, ReasonCode::StoreSemanticMismatch);
}

OCREG_TEST(a_refused_store_keeps_its_bytes) {
  const StoreOptions options = store_at(fresh_dir("contract_refused") / "state");
  REQUIRE(commit_once(options, state_of(1)).ok());
  auto journal = read_bytes(journal_of(options.base_path));
  journal[kJournalHeaderSize + 9] ^= 0x5Au;
  check_refused(options, journal, ReasonCode::StorePayloadCorrupt);
}

OCREG_TEST(a_refusal_is_named_by_a_failure) {
  const StoreOptions options = store_at(fresh_dir("contract_empty") / "state");
  REQUIRE(write_file(journal_of(options.base_path), ""));
  const auto report = Store::open(options);
  CHECK(!report.ok());
  CHECK(is_failure(report.reason()));
}

OCREG_TEST(an_entry_never_follows_a_torn_one) {
  const StoreOptions options = store_at(fresh_dir("contract_torn") / "state");
  REQUIRE(commit_once(options, state_of(1)).ok());
  append_bytes(journal_of(options.base_path), {0x4F, 0x43, 0x4A, 0x52, 0, 1, 0, 1, 0, 0});
  REQUIRE(commit_once(options, state_of(2)).ok());
  CHECK_EQ(opened_generation(options), std::uint64_t{2});
}

OCREG_TEST(a_full_journal_goes_on_in_the_snapshot) {
  StoreOptions bytes = store_at(fresh_dir("contract_full_bytes") / "state");
  bytes.limits.max_journal_bytes = 4000;
  StoreOptions entries = store_at(fresh_dir("contract_full_entries") / "state");
  entries.limits.max_journal_entries = 2;
  for (StoreOptions options : {bytes, entries}) {
    options.compact_after_entries = 0;
    auto store = Store::bind(options);
    std::vector<ReasonCode> notes;
    for (std::uint64_t generation = 1; generation <= 8; ++generation) {
      const auto committed = store.value()->commit(state_of(generation), kSecond, notes);
      CHECK_MSG(committed.ok(), std::string(to_string(committed.reason())));
    }
    CHECK_EQ(opened_generation(options), std::uint64_t{8});
  }
}

OCREG_TEST(a_durable_commit_is_acknowledged_though_the_rotation_fails) {
  StoreOptions options = store_at(fresh_dir("contract_rotation") / "state");
  options.compact_after_entries = 1;
  auto store = Store::bind(options);
  std::filesystem::create_directories(std::filesystem::path(options.base_path) / "in-the-way");
  std::vector<ReasonCode> notes;
  CHECK(store.value()->commit(state_of(1), kSecond, notes).ok());
  CHECK(!names(notes, ReasonCode::StoreRotationPerformed));
  std::filesystem::remove_all(options.base_path);
  CHECK_EQ(opened_generation(options), std::uint64_t{1});
}

OCREG_TEST(only_what_can_be_read_back_is_committed) {
  const StoreOptions options = store_at(fresh_dir("contract_readable") / "state");
  REQUIRE(commit_once(options, state_of(1)).ok());
  RegistryState state = state_of(2);
  state.policy.policy_name.assign(200, 'x');
  CHECK(!commit_once(options, state).ok());
  auto store = Store::bind(options);
  CHECK(!store.value()->compact(state, kSecond).ok());
  CHECK_EQ(opened_generation(options), std::uint64_t{1});
}

OCREG_TEST(a_written_snapshot_is_the_state_that_is_opened) {
  const StoreOptions options = store_at(fresh_dir("contract_snapshot") / "state");
  auto store = Store::bind(options);
  std::vector<ReasonCode> notes;
  REQUIRE(store.value()->commit(state_of(5, 1), kSecond, notes).ok());
  REQUIRE(store.value()->write_snapshot(state_of(5, 3), kSecond).ok());
  const auto report = Store::open(options);
  REQUIRE(report.ok());
  CHECK_EQ(report.value().state.records.size(), std::size_t{3});
}
