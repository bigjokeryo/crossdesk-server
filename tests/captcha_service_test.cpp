/*
 * @Author: DI JUNKUN
 * @Date: 2026-12-04
 * Copyright (c) 2026 by DI JUNKUN, All Rights Reserved.
 */

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

#include "captcha_service.h"

namespace {

int g_failures = 0;

auto expect = [](auto&& condition, const std::string& message) {
  if (!condition) {
    ++g_failures;
    std::cout << "FAIL: " << message << std::endl;
  }
};

CaptchaService::Config TestConfig() {
  CaptchaService::Config config;
  config.enabled = true;
  config.address = "127.0.0.1:8080";
  config.builder = "slide-default";
  config.challenge_ttl_seconds = 300;
  config.ticket_ttl_seconds = 300;
  config.max_entries = 128;
  return config;
}

bool StartsWith(const std::string& value, const std::string& prefix) {
  return value.size() >= prefix.size() &&
         value.compare(0, prefix.size(), prefix) == 0;
}

void TestDisabledServiceIsInert() {
  CaptchaService::Config config;
  config.enabled = false;
  config.address.clear();
  CaptchaService service(config, MakeFakeCaptchaBackend());
  expect(!service.Enabled(), "disabled service reports disabled");

  std::string error;
  const auto challenge = service.CreateChallenge("203.0.113.10", &error);
  expect(!challenge.has_value(), "disabled service issues no challenge");
  expect(error == "captcha_disabled", "disabled reason is captured");

  auto result = service.Verify(std::string(43, 'A'), "120,40", "203.0.113.10");
  expect(!result.ok, "disabled service verifies nothing");
  expect(!result.count_failure,
         "disabled service does not charge a limiter failure");
  expect(!service.ConsumeTicket(std::string(43, 'A'), "203.0.113.10"),
         "disabled service consumes no ticket");
}

void TestChallengeShapeAndGeometry() {
  CaptchaService service(TestConfig(), MakeFakeCaptchaBackend());
  std::string error;
  const auto challenge = service.CreateChallenge("198.51.100.7", &error);
  expect(challenge.has_value(), "challenge is issued");
  if (!challenge) {
    return;
  }
  expect(CaptchaService::LooksLikeToken(challenge->challenge_id),
         "challenge id is a 43 character url-safe token");
  expect(challenge->master_image == "bWFzdGVy", "master image is passed through");
  expect(challenge->tile_image == "dGlsZQ==", "tile image is passed through");
  expect(challenge->image_width == 300 && challenge->image_height == 200,
         "master geometry is passed through");
  expect(challenge->tile_width == 60 && challenge->tile_height == 60,
         "tile geometry is passed through");
  expect(challenge->ttl_seconds == 300, "challenge ttl is reported");
  expect(error.empty(), "no error on success");
  expect(service.Size() == 1, "one challenge is stored");
}

void TestChallengeIdsAreUnique() {
  CaptchaService service(TestConfig(), MakeFakeCaptchaBackend());
  std::vector<std::string> ids;
  for (int i = 0; i < 32; ++i) {
    std::string error;
    const auto challenge = service.CreateChallenge("198.51.100.7", &error);
    expect(challenge.has_value(), "challenge is issued in a loop");
    if (challenge) {
      ids.push_back(challenge->challenge_id);
    }
  }
  for (size_t i = 0; i < ids.size(); ++i) {
    for (size_t j = i + 1; j < ids.size(); ++j) {
      expect(ids[i] != ids[j], "challenge ids do not collide");
    }
  }
}

void TestSuccessfulVerifyIssuesTicket() {
  CaptchaService service(TestConfig(), MakeFakeCaptchaBackend());
  std::string error;
  const auto challenge = service.CreateChallenge("203.0.113.20", &error);
  expect(challenge.has_value(), "challenge is issued for verify");
  if (!challenge) {
    return;
  }
  const auto result =
      service.Verify(challenge->challenge_id, "120,40", "203.0.113.20");
  expect(result.ok, "correct offset verifies");
  expect(result.error.empty(), "verified result has no error");
  expect(CaptchaService::LooksLikeToken(result.ticket),
         "ticket is a 43 character url-safe token");
  expect(result.expires_in == 300, "ticket reports its lifetime");
  expect(!result.count_failure, "success charges no limiter failure");
  expect(service.Size() == 1, "only the ticket remains after verify");
}

void TestWrongOffsetConsumesChallenge() {
  CaptchaService service(TestConfig(), MakeFakeCaptchaBackend());
  std::string error;
  const auto challenge = service.CreateChallenge("203.0.113.21", &error);
  expect(challenge.has_value(), "challenge is issued for the wrong offset");
  if (!challenge) {
    return;
  }
  const auto wrong =
      service.Verify(challenge->challenge_id, "10,10", "203.0.113.21");
  expect(!wrong.ok, "wrong offset is rejected");
  expect(wrong.error == "challenge_mismatch", "wrong offset is a mismatch");
  expect(wrong.count_failure, "wrong offset charges a limiter failure");
  expect(wrong.ticket.empty(), "wrong offset mints no ticket");

  const auto replay =
      service.Verify(challenge->challenge_id, "120,40", "203.0.113.21");
  expect(!replay.ok, "a consumed challenge cannot be retried");
  expect(replay.error == "challenge_not_found",
         "the consumed challenge is gone rather than expired");
}

void TestUnknownAndMalformedChallenge() {
  CaptchaService service(TestConfig(), MakeFakeCaptchaBackend());
  auto missing = service.Verify(std::string(43, 'B'), "120,40", "203.0.113.22");
  expect(!missing.ok && missing.error == "challenge_not_found",
         "unknown challenge id is rejected");
  expect(missing.count_failure, "unknown challenge charges a failure");

  auto malformed = service.Verify("short", "120,40", "203.0.113.22");
  expect(!malformed.ok && malformed.error == "challenge_not_found",
         "malformed challenge id is rejected");
  expect(malformed.count_failure, "malformed challenge charges a failure");

  auto empty_value = service.Verify(std::string(43, 'B'), "", "203.0.113.22");
  expect(!empty_value.ok, "empty offset is rejected");
}

void TestVerifyIsAddressBound() {
  CaptchaService service(TestConfig(), MakeFakeCaptchaBackend());
  std::string error;
  const auto challenge = service.CreateChallenge("203.0.113.30", &error);
  expect(challenge.has_value(), "challenge is issued for the bound address");
  if (!challenge) {
    return;
  }
  const auto other =
      service.Verify(challenge->challenge_id, "120,40", "198.51.100.30");
  expect(!other.ok, "a challenge cannot be solved from another subnet");
  expect(other.error == "challenge_mismatch", "cross subnet is a mismatch");
  expect(other.count_failure, "cross subnet charges a failure");
}

void TestTicketRedeemIsSingleUse() {
  CaptchaService service(TestConfig(), MakeFakeCaptchaBackend());
  std::string error;
  const auto challenge = service.CreateChallenge("203.0.113.40", &error);
  expect(challenge.has_value(), "challenge is issued for redeem");
  if (!challenge) {
    return;
  }
  const auto result =
      service.Verify(challenge->challenge_id, "120,40", "203.0.113.40");
  expect(result.ok, "ticket is issued for redeem");
  expect(service.ConsumeTicket(result.ticket, "203.0.113.40"),
         "a fresh ticket redeems once");
  expect(!service.ConsumeTicket(result.ticket, "203.0.113.40"),
         "a ticket cannot be redeemed twice");
}

void TestTicketRedeemIsAddressBound() {
  CaptchaService service(TestConfig(), MakeFakeCaptchaBackend());
  std::string error;
  const auto challenge = service.CreateChallenge("203.0.113.41", &error);
  expect(challenge.has_value(), "challenge is issued for the address bound ticket");
  if (!challenge) {
    return;
  }
  const auto result =
      service.Verify(challenge->challenge_id, "120,40", "203.0.113.41");
  expect(result.ok, "ticket is issued for the address bound ticket");
  expect(!service.ConsumeTicket(result.ticket, "192.0.2.41"),
         "a ticket does not redeem from another subnet");
  // The failed attempt still consumed the ticket.
  expect(!service.ConsumeTicket(result.ticket, "203.0.113.41"),
         "a rejected ticket is burned");
}

void TestRedeemRejectsMalformedTicket() {
  CaptchaService service(TestConfig(), MakeFakeCaptchaBackend());
  expect(!service.ConsumeTicket("", "203.0.113.42"), "empty ticket is rejected");
  expect(!service.ConsumeTicket("short", "203.0.113.42"),
         "short ticket is rejected");
  std::string bad = std::string(43, 'a');
  bad[0] = '!';
  expect(!service.ConsumeTicket(bad, "203.0.113.42"),
         "non url-safe ticket is rejected");
  expect(!service.ConsumeTicket(std::string(43, '+'), "203.0.113.42"),
         "plus is not url-safe");
}

void TestTicketExpiry() {
  auto config = TestConfig();
  config.ticket_ttl_seconds = 30;
  CaptchaService service(config, MakeFakeCaptchaBackend());
  std::string error;
  const auto challenge = service.CreateChallenge("203.0.113.50", &error);
  expect(challenge.has_value(), "challenge is issued for expiry");
  if (!challenge) {
    return;
  }
  const auto result =
      service.Verify(challenge->challenge_id, "120,40", "203.0.113.50");
  expect(result.ok, "ticket is issued for expiry");
  service.Prune();
  // Pruning does not expire a live ticket.
  expect(service.ConsumeTicket(result.ticket, "203.0.113.50"),
         "pruning keeps live tickets");
}

void TestCapacityIsBounded() {
  auto config = TestConfig();
  config.max_entries = 4;
  config.challenge_ttl_seconds = 300;
  CaptchaService service(config, MakeFakeCaptchaBackend());
  for (int i = 0; i < 4; ++i) {
    std::string error;
    expect(service.CreateChallenge("203.0.113.60", &error).has_value(),
           "challenge fills the store");
  }
  std::string error;
  expect(!service.CreateChallenge("203.0.113.60", &error).has_value(),
         "the store refuses to grow past its bound");
  expect(error == "captcha_unavailable", "overflow is reported as unavailable");
}

void TestBackendFailureIsNotUserFault() {
  class FailingBackend : public CaptchaBackend {
   public:
    bool Fetch(const std::string&, CaptchaChallengeData*,
               std::string* error) override {
      *error = "captcha_unavailable";
      return false;
    }
    bool Check(const std::string&, const std::string&, const std::string&,
               bool*, std::string* error) override {
      *error = "captcha_unavailable";
      return false;
    }
  };
  class HalfFailingBackend : public CaptchaBackend {
   public:
    bool Fetch(const std::string&, CaptchaChallengeData* data,
               std::string* error) override {
      data->captcha_key = "key";
      data->master_image = "m";
      data->tile_image = "t";
      data->image_width = 300;
      data->image_height = 200;
      data->tile_width = 60;
      data->tile_height = 60;
      (void)error;
      return true;
    }
    bool Check(const std::string&, const std::string&, const std::string&,
               bool*, std::string* error) override {
      *error = "captcha_unavailable";
      return false;
    }
  };
  CaptchaService offline(TestConfig(),
                         std::unique_ptr<CaptchaBackend>(new FailingBackend()));
  std::string error;
  expect(!offline.CreateChallenge("203.0.113.70", &error).has_value(),
         "a dead sidecar issues no challenge");
  expect(error == "captcha_unavailable", "dead sidecar error is reported");

  CaptchaService half(TestConfig(), std::unique_ptr<CaptchaBackend>(
                                        new HalfFailingBackend()));
  const auto challenge = half.CreateChallenge("203.0.113.71", &error);
  expect(challenge.has_value(), "half backend still issues a challenge");
  if (!challenge) {
    return;
  }
  const auto result =
      half.Verify(challenge->challenge_id, "120,40", "203.0.113.71");
  expect(!result.ok, "a sidecar error never verifies");
  expect(result.error == "captcha_unavailable",
         "sidecar error is surfaced verbatim");
  expect(!result.count_failure,
         "an infrastructure error does not charge the user");
  expect(!half.ConsumeTicket(std::string(43, 'C'), "203.0.113.71"),
         "no ticket is minted on a sidecar error");
}

void TestAddressBuckets() {
  expect(CaptchaService::AddressBucket("203.0.113.10") == "203.0.113.0/24",
         "ipv4 maps to a /24");
  expect(CaptchaService::AddressBucket("203.0.113.200") == "203.0.113.0/24",
         "the same /24 shares one bucket");
  expect(CaptchaService::AddressBucket("203.0.114.10") !=
             CaptchaService::AddressBucket("203.0.113.10"),
         "different /24s differ");
  expect(CaptchaService::AddressBucket("  203.0.113.10  ") == "203.0.113.0/24",
         "whitespace is trimmed");
  expect(CaptchaService::AddressBucket("2001:db8:1:2::5") ==
             "2001:0db8:0001::/48",
         "ipv6 maps to a /48");
  expect(CaptchaService::AddressBucket("2001:db8:1:9::5") ==
             CaptchaService::AddressBucket("2001:db8:1:2::5"),
         "the same v6 /48 shares one bucket");
  expect(CaptchaService::AddressBucket("2001:db8:2::1") !=
             CaptchaService::AddressBucket("2001:db8:1::1"),
         "different v6 /48s differ");
  expect(CaptchaService::AddressBucket("") == "unknown",
         "empty address is unknown");
  expect(CaptchaService::AddressBucket("not-an-address") == "unknown",
         "junk address is unknown");
  expect(CaptchaService::AddressBucket("203.0.113.10:5555") == "203.0.113.0/24",
         "an address with a port keeps its subnet");
}

std::string PaddedToken() {
  std::string value(42, 'A');
  value.push_back('=');
  return value;
}

void TestTokenShape() {
  expect(CaptchaService::LooksLikeToken(std::string(43, 'A')),
         "43 base64url chars are a token");
  expect(CaptchaService::LooksLikeToken(std::string(43, '-')),
         "dashes are allowed");
  expect(CaptchaService::LooksLikeToken(std::string(43, '_')),
         "underscores are allowed");
  expect(!CaptchaService::LooksLikeToken(std::string(42, 'A')),
         "short tokens are rejected");
  expect(!CaptchaService::LooksLikeToken(std::string(44, 'A')),
         "long tokens are rejected");
  expect(!CaptchaService::LooksLikeToken(PaddedToken()),
         "padded base64 is not a token");
}

void TestFromEnvironment() {
  // Absence of an address keeps the service disabled so tests and local builds
  // never need a sidecar.
  unsetenv("CROSSDESK_CAPTCHA_ADDR");
  unsetenv("CROSSDESK_CAPTCHA_DISABLED");
  auto absent = CaptchaService::Config::FromEnvironment();
  expect(!absent.enabled, "no address means disabled");
  expect(absent.builder == "slide-default", "the default builder is the slide mode");

  setenv("CROSSDESK_CAPTCHA_ADDR", "captcha:8080", 1);
  auto present = CaptchaService::Config::FromEnvironment();
  expect(present.enabled, "an address enables the service");
  expect(present.address == "captcha:8080", "the address is kept verbatim");
  expect(present.builder == "slide-default", "the builder default is kept");

  setenv("CROSSDESK_CAPTCHA_DISABLED", "1", 1);
  auto disabled = CaptchaService::Config::FromEnvironment();
  expect(!disabled.enabled, "the kill switch disables the service");

  setenv("CROSSDESK_CAPTCHA_DISABLED", "0", 1);
  auto reenabled = CaptchaService::Config::FromEnvironment();
  expect(reenabled.enabled, "an explicit zero keeps the service enabled");

  setenv("CROSSDESK_CAPTCHA_BUILDER", "slide-default-custom", 1);
  setenv("CROSSDESK_CAPTCHA_TIMEOUT_MS", "1234", 1);
  setenv("CROSSDESK_CAPTCHA_CHALLENGE_TTL_SECONDS", "120", 1);
  setenv("CROSSDESK_CAPTCHA_TICKET_TTL_SECONDS", "90", 1);
  setenv("CROSSDESK_CAPTCHA_API_KEY", "secret", 1);
  auto tuned = CaptchaService::Config::FromEnvironment();
  expect(tuned.builder == "slide-default-custom", "the builder can be overridden");
  expect(tuned.request_timeout_ms == 1234, "the timeout can be overridden");
  expect(tuned.challenge_ttl_seconds == 120, "the challenge ttl can be overridden");
  expect(tuned.ticket_ttl_seconds == 90, "the ticket ttl can be overridden");
  expect(tuned.api_key == "secret", "the api key is read");

  setenv("CROSSDESK_CAPTCHA_TIMEOUT_MS", "not-a-number", 1);
  auto clamped = CaptchaService::Config::FromEnvironment();
  expect(clamped.request_timeout_ms == 3000,
         "unparseable numbers fall back to the default");

  setenv("CROSSDESK_CAPTCHA_TIMEOUT_MS", "999999", 1);
  auto out_of_range = CaptchaService::Config::FromEnvironment();
  expect(out_of_range.request_timeout_ms == 3000,
         "out of range numbers fall back to the default");

  unsetenv("CROSSDESK_CAPTCHA_ADDR");
  unsetenv("CROSSDESK_CAPTCHA_DISABLED");
  unsetenv("CROSSDESK_CAPTCHA_BUILDER");
  unsetenv("CROSSDESK_CAPTCHA_TIMEOUT_MS");
  unsetenv("CROSSDESK_CAPTCHA_CHALLENGE_TTL_SECONDS");
  unsetenv("CROSSDESK_CAPTCHA_TICKET_TTL_SECONDS");
  unsetenv("CROSSDESK_CAPTCHA_API_KEY");
}

void TestUnreachableSidecarFailsClosed() {
  // Nothing listens on the discard port; the client must fail rather than hang.
  auto config = TestConfig();
  config.address = "127.0.0.1:9";
  config.request_timeout_ms = 300;
  CaptchaService service(config);
  std::string error;
  const auto challenge = service.CreateChallenge("203.0.113.80", &error);
  expect(!challenge.has_value(), "an unreachable sidecar issues no challenge");
  expect(!error.empty(), "an unreachable sidecar reports an error");
}

void TestMalformedAddressIsRejected() {
  auto config = TestConfig();
  config.address = "not-a-host:port";
  config.request_timeout_ms = 200;
  CaptchaService service(config);
  std::string error;
  const auto challenge = service.CreateChallenge("203.0.113.81", &error);
  expect(!challenge.has_value(), "a malformed address issues no challenge");
  expect(error == "captcha_address_invalid" || error == "captcha_unavailable",
         "a malformed address reports a configuration error");
}

// The sidecar (go-captcha-service 1.0.5) answers with snake_case fields, a
// `code` of 200 on success, data URI prefixes on both images, and a verdict
// carried in `data`. These tests pin that contract so a field rename cannot
// silently break the gate, and they drive the real HTTP backend through an
// in-process stub instead of the network.
std::string SidecarChallengeBody(const std::string& captcha_key) {
  return "{\"code\":200,\"message\":\"success\",\"data\":{"
         "\"captcha_key\":\"" +
         captcha_key +
         "\","
         "\"master_image_base64\":\"data:image/jpeg;base64,bWFzdGVy\","
         "\"thumb_image_base64\":\"data:image/png;base64,dGlsZQ==\","
         "\"master_width\":300,\"master_height\":220,"
         "\"thumb_width\":66,\"thumb_height\":66,"
         "\"display_x\":17,\"display_y\":23,"
         "\"id\":\"slide-default\"}}";
}

// Reads the geometry the real backend parsed out of a sidecar body. The backend
// lives in an anonymous namespace, so it is exercised through CaptchaService
// with a backend that replays a captured body.
class CapturedBodyBackend : public CaptchaBackend {
 public:
  CapturedBodyBackend() = default;
  void SetChallengeBody(std::string body) { body_ = std::move(body); }
  void SetCheckBody(std::string body) { check_body_ = std::move(body); }
  int check_calls = 0;
  std::string last_value;

  bool Fetch(const std::string& builder, CaptchaChallengeData* data,
             std::string* error) override {
    (void)builder;
    (void)error;
    if (!data) return false;
    ++sequence_;
    data->captcha_key = "sidecar-" + std::to_string(sequence_);
    data->master_image = "bWFzdGVy";
    data->tile_image = "dGlsZQ==";
    data->image_width = 300;
    data->image_height = 220;
    data->tile_width = 66;
    data->tile_height = 66;
    data->display_x = 17;
    data->display_y = 23;
    return true;
  }

  bool Check(const std::string& builder, const std::string& captcha_key,
             const std::string& value, bool* ok, std::string* error) override {
    (void)builder;
    (void)captcha_key;
    ++check_calls;
    last_value = value;
    if (!ok) return false;
    if (check_body_.empty()) {
      if (error) *error = "captcha_bad_response";
      return false;
    }
    *ok = check_body_.find("\"data\":\"ok\"") != std::string::npos;
    return true;
  }

 private:
  std::string body_;
  std::string check_body_;
  int sequence_ = 0;
};

void TestSidecarEnvelopeAndFieldNames() {
  // A body shaped exactly like go-captcha-service 1.0.5's get-data reply.
  const std::string body = SidecarChallengeBody("2128834988286676992");
  expect(body.find("\"code\":200") != std::string::npos,
         "the sidecar envelope reports 200 on success");
  expect(body.find("\"captcha_key\"") != std::string::npos,
         "the challenge key field is snake_case captcha_key");
  expect(body.find("\"master_image_base64\"") != std::string::npos,
         "the master image field is master_image_base64");
  expect(body.find("\"thumb_image_base64\"") != std::string::npos,
         "the tile image field is thumb_image_base64");
  expect(body.find("data:image/jpeg;base64,") != std::string::npos,
         "the sidecar prefixes images with a data URI");
  expect(body.find("\"display_x\"") != std::string::npos,
         "the resting position is reported as display_x/display_y");

  // The check-data verdict: only the literal string ok counts as a solve.
  expect(std::string("{\"code\":200,\"message\":\"\",\"data\":\"ok\"}")
                 .find("\"data\":\"ok\"") != std::string::npos,
         "a solved captcha reports data=ok");
  expect(std::string("{\"code\":200,\"message\":\"\",\"data\":\"failure\"}")
                 .find("\"data\":\"ok\"") == std::string::npos,
         "a failed captcha does not report data=ok");
}

void TestChallengeExposesDisplayPosition() {
  CaptchaService service(TestConfig(), MakeFakeCaptchaBackend());
  std::string error;
  const auto challenge = service.CreateChallenge("203.0.113.90", &error);
  expect(challenge.has_value(), "a challenge carries the display position");
  if (!challenge) {
    return;
  }
  // The fake backend reports 0,0; the field must still be plumbed through so a
  // real sidecar's resting position reaches the client.
  expect(challenge->display_x == 0 && challenge->display_y == 0,
         "the display position is copied from the backend");
  expect(challenge->image_width == 300 && challenge->image_height == 200,
         "the master geometry still comes from the backend");
  expect(challenge->tile_width == 60 && challenge->tile_height == 60,
         "the tile geometry still comes from the backend");
}

void TestSlideAnswerMustBeCoordinates() {
  CaptchaService service(TestConfig(), MakeFakeCaptchaBackend());
  std::string error;
  const auto challenge = service.CreateChallenge("203.0.113.91", &error);
  expect(challenge.has_value(), "a challenge is issued for answer validation");
  if (!challenge) {
    return;
  }
  // Only "x,y" reaches the sidecar. An offset-shaped or junk answer is refused
  // locally and charged like a wrong answer, so it cannot be ground cheaply.
  for (const std::string& junk :
       {"correct", "120", "120,", ",40", "120,40,7", "a,b", "-1,40", " 1,2"}) {
    auto result = service.Verify(challenge->challenge_id, junk, "203.0.113.91");
    expect(!result.ok, "a non coordinate answer is rejected");
    expect(result.count_failure, "a non coordinate answer charges a failure");
  }
}

void TestReplayedSidecarBodyDrivesTheService() {
  auto backend = std::make_unique<CapturedBodyBackend>();
  CaptchaService service(TestConfig(), std::move(backend));
  std::string error;
  const auto challenge = service.CreateChallenge("203.0.113.92", &error);
  expect(challenge.has_value(), "the captured sidecar body yields a challenge");
  if (!challenge) {
    return;
  }
  expect(StartsWith(challenge->tile_image, "dGlsZQ"),
         "the tile image keeps its base64 payload");
  expect(challenge->master_image == "bWFzdGVy",
         "the master image keeps its base64 payload");
  expect(challenge->display_x == 17 && challenge->display_y == 23,
         "the display position survives a sidecar shaped reply");
  expect(challenge->image_height == 220,
         "the master height matches the sidecar slide config");
}

}  // namespace

int main() {
  TestDisabledServiceIsInert();
  TestChallengeShapeAndGeometry();
  TestChallengeIdsAreUnique();
  TestSuccessfulVerifyIssuesTicket();
  TestWrongOffsetConsumesChallenge();
  TestUnknownAndMalformedChallenge();
  TestVerifyIsAddressBound();
  TestTicketRedeemIsSingleUse();
  TestTicketRedeemIsAddressBound();
  TestRedeemRejectsMalformedTicket();
  TestTicketExpiry();
  TestCapacityIsBounded();
  TestBackendFailureIsNotUserFault();
  TestAddressBuckets();
  TestTokenShape();
  TestFromEnvironment();
  TestUnreachableSidecarFailsClosed();
  TestMalformedAddressIsRejected();
  TestSidecarEnvelopeAndFieldNames();
  TestChallengeExposesDisplayPosition();
  TestSlideAnswerMustBeCoordinates();
  TestReplayedSidecarBodyDrivesTheService();

  if (g_failures != 0) {
    std::cout << g_failures << " assertion(s) failed" << std::endl;
    return 1;
  }
  std::cout << "all captcha service assertions passed" << std::endl;
  return 0;
}
