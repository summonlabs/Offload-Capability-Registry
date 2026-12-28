// Offload Capability Registry - contract of the shipped programs.
// Copyright 2026 Summon Software Labs.
#include "contract.hpp"
#include "ocreg/client.hpp"

using namespace ocreg;
using namespace ocreg::test;

namespace {

/// The exit code of a program that ends by itself.
int run(std::vector<std::string> argv) {
  auto child = ChildProcess::spawn(argv);
  if (child == nullptr) return -1;
  std::string line;
  while (child->read_line(line)) {
  }
  return child->wait();
}

/// The exit code of the service with an address that does not exist, so that it
/// never serves: 1 when it tried to, 2 when it refused its arguments.
int run_service(std::vector<std::string> arguments) {
  std::vector<std::string> argv{OCREG_SERVICE_EXE, "--store",
                                (fresh_dir("contract_service") / "state").string(), "--bind",
                                "256.0.0.1"};
  argv.insert(argv.end(), arguments.begin(), arguments.end());
  return run(std::move(argv));
}

std::string document_of(const Registry& registry, const std::filesystem::path& path) {
  const auto exported = export_registry(registry, ExportOptions{}, kSecond);
  CHECK(exported.ok() && write_file(path, exported.value().document));
  return path.string();
}

}  // namespace

OCREG_TEST(the_service_runs_with_the_named_policy_or_not_at_all) {
  const auto directory = fresh_dir("contract_policy");
  CHECK_EQ(run_service({}), 1);
  CHECK_EQ(run_service({"--policy", (directory / "absent.json").string()}), 2);
  REQUIRE(write_file(directory / "broken.json", "{\"policy\":{}}"));
  CHECK_EQ(run_service({"--policy", (directory / "broken.json").string()}), 2);
}

OCREG_TEST(a_number_is_used_as_given_or_refused) {
  CHECK_EQ(run_service({"--workers", "0"}), 2);
  CHECK_EQ(run_service({"--connections", "many"}), 2);
  CHECK_EQ(run_service({"--tick", "1x"}), 2);
  const std::string absent = (fresh_dir("contract_numbers") / "state").string();
  CHECK_EQ(run({OCREG_CLI_EXE, "stats", "--store", absent, "--tick", "12"}), 0);
  CHECK_EQ(run({OCREG_CLI_EXE, "stats", "--store", absent, "--tick", "99999999999999999999"}), 2);
}

OCREG_TEST(a_unit_is_never_cut_to_size) {
  const StoreOptions options = store_at(fresh_dir("contract_unit") / "state");
  REQUIRE(commit_once(options, state_of(1)).ok());
  const auto query = [&](const char* unit) {
    return run({OCREG_CLI_EXE, "query", "--store", options.base_path, "--provider", "fixture-sim",
                "--model", "sim-nic-store", "--unit", unit, "--incarnation", "1", "--kind",
                "checksum_offload"});
  };
  CHECK_EQ(query("0"), 0);
  CHECK_EQ(query("4294967296"), 2);
}

OCREG_TEST(an_import_with_a_broken_policy_writes_nothing) {
  const auto directory = fresh_dir("contract_import");
  const std::string document = document_of(Registry(make_lab_policy()), directory / "state.json");
  const std::string store = (directory / "state").string();
  CHECK_EQ(run({OCREG_CLI_EXE, "import", "--store", store, "--document", document, "--policy",
                (directory / "absent.json").string()}),
           1);
  CHECK(!std::filesystem::exists(store));
}

OCREG_TEST(an_ingest_adds_to_what_the_store_holds) {
  const auto directory = fresh_dir("contract_ingest");
  const StoreOptions options = store_at(directory / "state");
  REQUIRE(commit_once(options, state_of(7)).ok());
  Registry other(make_lab_policy());
  REQUIRE(deliver(other, reference("sim-other", 0, 1), "fixture-sim", 1, kSecond).ok());
  const std::string document = document_of(other, directory / "other.json");
  CHECK_EQ(run({OCREG_CLI_EXE, "ingest", "--store", options.base_path, "--document", document,
                "--tick", std::to_string(kSecond.value())}),
           0);
  const auto report = Store::open(options);
  REQUIRE(report.ok());
  CHECK_EQ(report.value().state.records.size(), std::size_t{2});
  CHECK_EQ(report.value().state.store_generation.value(), std::uint64_t{8});
}

OCREG_TEST(an_ingest_brings_no_retired_record_back) {
  const auto directory = fresh_dir("contract_retired");
  Registry source(make_lab_policy());
  const auto ended = reference("sim-ended", 0, 1);
  const auto revived = reference("sim-revived", 0, 1);
  for (const auto& device : {ended, revived}) {
    REQUIRE(deliver(source, device, "fixture-sim", 1, kSecond).ok());
    REQUIRE(source.retire(retirement(device, "fixture-sim", 2, kSecond), kSecond).ok());
  }
  REQUIRE(deliver(source, revived, "fixture-sim", 3, kSecond).ok());
  const std::string document = document_of(source, directory / "source.json");
  const StoreOptions options = store_at(directory / "state");
  CHECK_EQ(run({OCREG_CLI_EXE, "ingest", "--store", options.base_path, "--document", document,
                "--tick", std::to_string(kSecond.value())}),
           0);
  const auto report = Store::open(options);
  REQUIRE(report.ok());
  CHECK_EQ(report.value().state.tombstones.size(), std::size_t{2});
  const Registry ingested(report.value().state.policy, report.value().state);
  CHECK(ask(ingested, ended, kSecond).value().kind == DecisionKind::Unknown);
  CHECK(ask(ingested, revived, kSecond).value().kind == DecisionKind::Compatible);
}

OCREG_TEST(a_restart_keeps_a_revocation_without_any_record) {
  const StoreOptions options = store_at(fresh_dir("contract_revoked") / "state");
  Registry registry(make_lab_policy());
  REQUIRE(registry.revoke_source(source_id("fixture-sim"), kSecond).ok());
  auto store = Store::bind(options);
  REQUIRE(store.value()->compact(registry.snapshot_state().value(), kSecond).ok());
  auto child = ChildProcess::spawn({OCREG_SERVICE_EXE, "--store", options.base_path, "--port", "0"});
  REQUIRE(child != nullptr);
  std::string line;
  REQUIRE(child->read_line(line) && line.rfind("PORT ", 0) == 0);
  ClientOptions address;
  address.port = static_cast<std::uint16_t>(std::stoul(line.substr(5)));
  auto client = Client::connect(address);
  REQUIRE(client.ok());
  const auto refused = client.value()->admit(
      make_request(reference("sim-revoked", 0, 1), "fixture-sim", "1.4.0", 1, kSecond), kSecond);
  CHECK(refused.reason() == ReasonCode::RejectedSourceRevoked);
  CHECK(client.value()->shutdown(kSecond).ok());
  CHECK_EQ(child->wait(), 0);
}
