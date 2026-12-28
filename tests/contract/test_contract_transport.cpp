// Offload Capability Registry - contract of the service and its client.
// Copyright 2026 Summon Software Labs.
#include <array>
#include <thread>

#include "contract.hpp"
#include "net.hpp"
#include "ocreg/client.hpp"
#include "ocreg/protocol.hpp"
#include "ocreg/service.hpp"

using namespace ocreg;
using namespace ocreg::test;

namespace {

std::unique_ptr<Client> connect(std::uint16_t port) {
  ClientOptions options;
  options.port = port;
  return std::move(Client::connect(options).value());
}

/// A frame that answers \p request_id with a refusal.
std::vector<std::uint8_t> refusal(OpCode opcode, std::uint64_t request_id, ReasonCode reason) {
  ResponseEnvelope envelope;
  envelope.reason = reason;
  Writer writer;
  encode(writer, envelope);
  Frame frame;
  frame.header.opcode = opcode;
  frame.header.request_id = request_id;
  frame.header.flags = static_cast<std::uint16_t>(FrameFlags::Response) |
                       static_cast<std::uint16_t>(FrameFlags::Failure);
  frame.payload = writer.buffer();
  return serialize_frame(frame);
}

/// Accepts one connection and answers its first request with \p bytes.
class OneAnswer {
 public:
  explicit OneAnswer(std::vector<std::uint8_t> bytes) {
    net::ensure_initialised();
    listener_ = net::listen_on("127.0.0.1", 0, 1, true, port_).value();
    thread_ = std::thread([this, answer = std::move(bytes)] {
      const auto accepted = net::accept_one(listener_);
      if (!accepted.ok()) return;
      std::array<std::uint8_t, kFrameHeaderSize> header{};
      if (net::recv_exact(accepted.value(), header) == net::IoResult::Ok) {
        (void)net::send_all(accepted.value(), answer);
      }
      std::array<std::uint8_t, 1> rest{};
      while (net::recv_exact(accepted.value(), rest) == net::IoResult::Ok) {
      }
      net::close_socket(accepted.value());
    });
  }
  ~OneAnswer() {
    thread_.join();
    net::close_socket(listener_);
  }
  OneAnswer(const OneAnswer&) = delete;
  OneAnswer& operator=(const OneAnswer&) = delete;
  [[nodiscard]] std::uint16_t port() const { return port_; }

 private:
  net::Socket listener_ = net::kInvalidSocket;
  std::uint16_t port_ = 0;
  std::thread thread_;
};

/// Sends a ping with \p request_id and returns the reason of the reply.
ReasonCode raw_ping(net::Socket socket, std::uint64_t request_id) {
  Writer payload;
  payload.strong(kSecond);
  Frame frame;
  frame.header.request_id = request_id;
  frame.payload = payload.buffer();
  std::array<std::uint8_t, kFrameHeaderSize> bytes{};
  FrameHeader header;
  ReasonCode reason = ReasonCode::Ok;
  if (!net::send_all(socket, serialize_frame(frame)) ||
      net::recv_exact(socket, bytes) != net::IoResult::Ok ||
      !decode_frame_header(bytes, header, reason)) {
    return ReasonCode::TransportClosed;
  }
  std::vector<std::uint8_t> body(header.payload_len);
  ResponseEnvelope envelope;
  if (net::recv_exact(socket, body) != net::IoResult::Ok) return ReasonCode::TransportClosed;
  Reader reader(std::span<const std::uint8_t>(body.data(), body.size()));
  return decode(reader, envelope) ? envelope.reason : reader.failure();
}

}  // namespace

OCREG_TEST(the_tick_of_the_caller_travels_with_the_request) {
  Registry registry(make_lab_policy());
  Service service(registry, ServerOptions{});
  const auto client = connect(service.start().value());
  const auto device = reference("sim-remote", 0, 1);
  const auto ahead =
      client->admit(make_request(device, "fixture-sim", "1.4.0", 1, seconds(2)), kSecond);
  CHECK(!ahead.ok());
  CHECK(ahead.reason() == ReasonCode::RejectedFutureObservation);
  // An observation that is old when it arrives is no current fact.
  const auto late =
      client->admit(make_request(device, "fixture-sim", "1.4.0", 1, kSecond), seconds(5));
  REQUIRE(late.ok());
  CHECK(late.value().state == EvidenceState::Stale);
  const auto retired = client->retire(retirement(device, "fixture-sim", 2, kSecond), seconds(6));
  REQUIRE(retired.ok());
  CHECK(registry.tombstones().front().retired_at == seconds(6));
}

OCREG_TEST(a_refusal_keeps_its_name_on_the_way) {
  Registry registry(make_lab_policy());
  Service service(registry, ServerOptions{});
  const auto client = connect(service.start().value());
  CHECK(client->current_incarnation(synthetic_device("sim-unknown", 0), kSecond).reason() ==
        ReasonCode::UnknownDeviceNotRegistered);
  CHECK(client->explain(DecisionId{}).reason() == ReasonCode::UnknownNoEvidence);
  CHECK(client->revoke_source(source_id("nobody"), kSecond).reason() ==
        ReasonCode::UnknownSourceNotConfigured);
}

OCREG_TEST(a_late_delivery_is_an_outcome_here_and_there) {
  Registry registry(make_lab_policy());
  Service service(registry, ServerOptions{});
  const auto client = connect(service.start().value());
  const auto device = reference("sim-late", 0, 1);
  REQUIRE(client->admit(make_request(device, "fixture-sim", "1.4.0", 2, kSecond), kSecond).ok());
  const auto late = client->admit(make_request(device, "fixture-sim", "1.3.0", 1, kSecond), kSecond);
  REQUIRE(late.ok());
  CHECK(late.value().state == EvidenceState::Rejected);
  CHECK(late.value().reason == ReasonCode::RejectedSupersededGeneration);
}

OCREG_TEST(a_request_above_the_bound_is_told_so) {
  Registry registry(make_lab_policy());
  ServerOptions options;
  options.max_frame_payload = 64;
  Service service(registry, options);
  const auto client = connect(service.start().value());
  const auto refused = client->admit(
      make_request(reference("sim-wide", 0, 1), "fixture-sim", "1.4.0", 1, kSecond), kSecond);
  CHECK(!refused.ok());
  CHECK(refused.reason() == ReasonCode::ProtocolFrameTooLarge);
}

OCREG_TEST(a_refusal_without_an_identifier_is_understood) {
  const OneAnswer server(refusal(OpCode::Ping, 0, ReasonCode::ProtocolVersionUnsupported));
  const auto client = connect(server.port());
  CHECK(client->stats(kSecond).reason() == ReasonCode::ProtocolVersionUnsupported);
}

OCREG_TEST(a_failed_exchange_ends_the_connection) {
  // The answer to another request, and one that would fit the next request.
  std::vector<std::uint8_t> bytes = refusal(OpCode::Ping, 7, ReasonCode::RejectedUnknownSource);
  const std::vector<std::uint8_t> next = refusal(OpCode::Ping, 2, ReasonCode::RejectedUnknownSource);
  bytes.insert(bytes.end(), next.begin(), next.end());
  const OneAnswer server(std::move(bytes));
  const auto client = connect(server.port());
  CHECK(client->ping(kSecond).reason() == ReasonCode::ProtocolSequenceViolation);
  CHECK(client->ping(kSecond).reason() == ReasonCode::TransportClosed);
}

OCREG_TEST(a_replayed_frame_is_refused) {
  Registry registry(make_lab_policy());
  Service service(registry, ServerOptions{});
  const auto socket = net::connect_to("127.0.0.1", service.start().value());
  REQUIRE(socket.ok());
  CHECK(raw_ping(socket.value(), 5) == ReasonCode::Ok);
  CHECK(raw_ping(socket.value(), 6) == ReasonCode::Ok);
  CHECK(raw_ping(socket.value(), 5) == ReasonCode::ProtocolRequestIdReplay);
  net::close_socket(socket.value());
  service.stop();
  CHECK_EQ(service.frames_rejected(), std::uint64_t{1});
}

OCREG_TEST(the_ledger_is_cut_to_the_frame_and_says_so) {
  RegistryPolicy policy = make_lab_policy();
  policy.limits.max_records_per_stream = 1;
  Registry registry(policy);
  for (std::uint64_t generation = 1; generation <= 60; ++generation) {
    REQUIRE(deliver(registry, reference("sim-ledger", 0, 1), "fixture-sim", generation, kSecond).ok());
  }
  ServerOptions options;
  options.max_frame_payload = 2048;
  Service service(registry, options);
  const auto client = connect(service.start().value());
  const auto ledger = client->eviction_ledger(kSecond);
  REQUIRE(ledger.ok());
  CHECK(ledger.value().truncated);
  REQUIRE(!ledger.value().entries.empty());
  CHECK(ledger.value().entries.back().generation == RecordGeneration(59));
}

OCREG_TEST(the_service_bounds_what_it_exports) {
  Registry registry(make_lab_policy());
  ServerOptions options;
  options.max_export_bytes = 100;
  Service service(registry, options);
  const auto client = connect(service.start().value());
  const auto exported = client->export_state(ExportOptions{}, kSecond);
  CHECK(!exported.ok());
  CHECK(exported.reason() == ReasonCode::RejectedOversizedInput);
}

OCREG_TEST(the_queue_of_connections_is_bounded) {
  Registry registry(make_lab_policy());
  ServerOptions options;
  options.max_workers = 1;
  options.max_queued_requests = 1;
  Service service(registry, options);
  const std::uint16_t port = service.start().value();
  const auto served = net::connect_to("127.0.0.1", port);
  REQUIRE(served.ok());
  CHECK(raw_ping(served.value(), 1) == ReasonCode::Ok);
  const auto queued = net::connect_to("127.0.0.1", port);
  const auto refused = net::connect_to("127.0.0.1", port);
  REQUIRE(queued.ok() && refused.ok());
  std::array<std::uint8_t, 1> nothing{};
  CHECK(net::recv_exact(refused.value(), nothing) != net::IoResult::Ok);
  for (const auto socket : {served.value(), queued.value(), refused.value()}) {
    net::close_socket(socket);
  }
  service.stop();
  CHECK_EQ(service.connections_refused(), std::uint64_t{1});
}
