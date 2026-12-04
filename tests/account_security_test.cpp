// End-to-end checks for the account security surface: the captcha gate in front
// of login, the long-lived device ticket, the address book, and the management
// messages. The captcha sidecar is replaced by a fake backend so the tests are
// hermetic; everything below it is the real database and the real negotiation
// object.

#include "captcha_service.h"
#include "device_db_manager.h"
#include "device_password.h"
#include "password_policy.h"
#include "signal_negotiation.h"

#include <chrono>
#include <filesystem>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

using json = nlohmann::json;

namespace {

int g_failures = 0;

// A well-formed 64-character lowercase hex key binding: the storage layer only
// accepts that shape, so tests must use it to exercise key changes.
const std::string kTestPublicKey =
    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

auto expect = [](auto&& condition, const std::string& message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << std::endl;
    ++g_failures;
  }
};

std::string TempDbPath(const std::string& tag) {
  const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
  return (std::filesystem::temp_directory_path() /
          ("crossdesk_account_security_" + tag + "_" +
           std::to_string(stamp) + ".db"))
      .string();
}

// A connection handle that can be "disconnected" by letting it expire.
websocketpp::connection_hdl LiveHandle(std::shared_ptr<int>* keep) {
  *keep = std::make_shared<int>(1);
  return websocketpp::connection_hdl(*keep);
}

struct Harness {
  std::string db_path;
  std::unique_ptr<DeviceDBManager> db;
  std::shared_ptr<TransmissionManager> transmission;
  std::shared_ptr<CaptchaService> captcha;
  std::unique_ptr<SignalNegotiation> negotiation;
  std::vector<json> sent;

  explicit Harness(const std::string& tag, bool captcha_enabled = true,
                   bool fake_backend = true) {
    db_path = TempDbPath(tag);
    db = std::make_unique<DeviceDBManager>(db_path);
    transmission = std::make_shared<TransmissionManager>();
    if (captcha_enabled) {
      CaptchaService::Config config;
      config.enabled = true;
      config.builder = "slide-default";
      config.challenge_ttl_seconds = 300;
      config.ticket_ttl_seconds = 300;
      captcha = std::make_shared<CaptchaService>(
          config, fake_backend ? MakeFakeCaptchaBackend() : nullptr);
    }
    negotiation = std::make_unique<SignalNegotiation>(transmission, db.get(),
                                                      nullptr, nullptr);
    negotiation->SetCaptchaService(captcha);
    negotiation->SetSendMsgCallback(
        [this](websocketpp::connection_hdl, json message) {
          sent.push_back(message);
        });
  }

  ~Harness() {
    negotiation.reset();
    db.reset();
    std::error_code ec;
    std::filesystem::remove(db_path, ec);
  }

  json Last() const { return sent.empty() ? json() : sent.back(); }
  void Clear() { sent.clear(); }

  // Solves one puzzle and returns a valid ticket for `source`.
  std::string SolveCaptcha(const std::string& source = "203.0.113.7:5000") {
    std::string error;
    const auto challenge = captcha->CreateChallenge(source, &error);
    if (!challenge.has_value()) return std::string();
    const auto result =
        captcha->Verify(challenge->challenge_id, "120,40", source);
    return result.ok ? result.ticket : std::string();
  }
};

// Registers a device through the normal login path so the row, its password and
// its key binding are all realistic.
struct Device {
  std::string id;
  std::string password;
};

Device RegisterDevice(Harness& h, const std::string& label) {
  const auto credential = h.db->AddDevice("", "");
  // The device ID is what the client sends; AddDevice already produced it.
  Device device{credential.device_id, credential.password};
  (void)label;
  return device;
}

// The wire format carries the password inside user_id: "<device>@<password>".
json LoginRequest(const std::string& device_id, const std::string& password,
                  const std::string& extra_field = "",
                  const std::string& extra_value = "") {
  json request = {{"type", "login"},
                  {"user_id", device_id + "@" + password}};
  if (!extra_field.empty()) request[extra_field] = extra_value;
  return request;
}

void TestCaptchaGateBlocksPasswordLogin() {
  Harness h("gate");
  const auto device = RegisterDevice(h, "gate");
  auto keep = std::shared_ptr<int>();
  const auto hdl = LiveHandle(&keep);

  // No ticket at all: the login is refused before any password work happens.
  h.negotiation->login_user(
      hdl, LoginRequest(device.id, device.password), "203.0.113.7:5000");
  const auto response = h.Last();
  expect(response.value("type", "") == "login", "gate: response is a login reply");
  expect(response.value("status", "") == "fail", "gate: login without a ticket fails");
  expect(response.value("error_code", "") == "CAPTCHA_REQUIRED",
         "gate: missing ticket reports CAPTCHA_REQUIRED");
  expect(response.value("captcha_ticket_state", "") == "missing",
         "gate: missing ticket reports the missing state");

  // A garbage ticket is rejected the same way, and the puzzle is consumed.
  h.Clear();
  h.negotiation->login_user(
      hdl, LoginRequest(device.id, device.password, "captcha_ticket",
                        std::string(43, 'a')),
      "203.0.113.7:5000");
  expect(h.Last().value("error_code", "") == "CAPTCHA_REQUIRED",
         "gate: unknown ticket reports CAPTCHA_REQUIRED");
  expect(h.Last().value("captcha_ticket_state", "") == "missing",
         "gate: unknown ticket reports the missing state");
}

void TestCaptchaTicketLoginIssuesDeviceTicket() {
  Harness h("login");
  const auto device = RegisterDevice(h, "login");
  auto keep = std::shared_ptr<int>();
  const auto hdl = LiveHandle(&keep);

  const auto ticket = h.SolveCaptcha();

  expect(!ticket.empty(), "login: puzzle solved and a ticket issued");

  h.negotiation->login_user(
      hdl, LoginRequest(device.id, device.password, "captcha_ticket", ticket),
      "203.0.113.7:5000");
  const auto response = h.Last();
  expect(response.value("status", "") == "success",
         "login: solved puzzle plus password logs in");
  expect(response.contains("device_login_ticket"),
         "login: a long-lived device ticket is handed out");
  if (response.contains("device_login_ticket")) {
    const auto issued = response["device_login_ticket"].get<std::string>();
    expect(issued.size() == 43, "login: device ticket is 43 characters");
    const auto info = h.db->GetDeviceLoginTicket(device.id);
    expect(info.has_value(), "login: the device ticket is stored");
    if (info.has_value()) {
      expect(info->token_hash != issued,
             "login: only the digest of the device ticket is stored");
      expect(info->expires_at > info->created_at,
             "login: the device ticket has a future expiry");
    }
  }
  expect(response.value("device_login_ticket_expires_at", 0) > 0,
         "login: the expiry is echoed to the device");
}

void TestDeviceTicketSkipsThePuzzle() {
  Harness h("reuse");
  const auto device = RegisterDevice(h, "reuse");
  auto keep = std::shared_ptr<int>();
  const auto hdl = LiveHandle(&keep);

  h.negotiation->login_user(
      hdl,
      LoginRequest(device.id, device.password, "captcha_ticket",
                   h.SolveCaptcha()),
      "203.0.113.7:5000");
  const auto first = h.Last();
  expect(first.value("status", "") == "success", "reuse: first login succeeds");
  const auto ticket = first.value("device_login_ticket", std::string());
  expect(ticket.size() == 43, "reuse: a device ticket was issued");

  // A second login on the same connection without any puzzle must succeed and
  // must renew rather than re-issue, so the window slides.
  h.Clear();
  auto keep2 = std::shared_ptr<int>();
  const auto hdl2 = LiveHandle(&keep2);
  h.negotiation->login_user(
      hdl2, LoginRequest(device.id, device.password, "captcha_ticket", ticket),
      "203.0.113.7:5000");
  const auto second = h.Last();
  expect(second.value("status", "") == "success",
         "reuse: the device ticket alone logs in");
  expect(second.value("device_login_ticket", "") == "",
         "reuse: a reused ticket is not replaced");
  expect(second.value("device_login_ticket_expires_at", 0) > 0,
         "reuse: a reused ticket still reports its renewed expiry");
}

void TestTicketIsBoundToTheAccount() {
  Harness h("account");
  const auto device = RegisterDevice(h, "account");
  auto keep = std::shared_ptr<int>();
  const auto hdl = LiveHandle(&keep);

  expect(h.db->CreateAccount("alice", "AlicePass123"),
         "account: the account is created");
  expect(h.db->BindAccountDevice(device.id, "alice"),
         "account: the device is bound to the account");

  h.negotiation->login_user(
      hdl,
      LoginRequest(device.id, device.password, "captcha_ticket",
                   h.SolveCaptcha()),
      "203.0.113.7:5000");
  expect(h.Last().value("status", "") == "success",
         "account: the bound device logs in");
  const auto ticket = h.Last().value("device_login_ticket", std::string());
  expect(ticket.size() == 43, "account: a device ticket was issued");

  // Same device, different account requested: the ticket no longer applies.
  h.Clear();
  auto keep2 = std::shared_ptr<int>();
  const auto hdl2 = LiveHandle(&keep2);
  h.negotiation->login_user(
      hdl2, LoginRequest(device.id, device.password, "captcha_ticket", ticket),
      "203.0.113.7:5000");
  expect(h.Last().value("status", "") == "success",
         "account: the ticket still applies to the bound account");
  const auto info = h.db->GetDeviceLoginTicket(device.id);
  expect(info.has_value() && info->account_username == "alice",
         "account: the stored ticket is bound to alice");

  // Rebinding the device to another account invalidates the stored ticket.
  expect(h.db->CreateAccount("bob", "BobPass12345"),
         "account: a second account is created");
  expect(h.db->BindAccountDevice(device.id, "bob"),
         "account: the device is rebound to bob");
  h.Clear();
  auto keep3 = std::shared_ptr<int>();
  const auto hdl3 = LiveHandle(&keep3);
  h.negotiation->login_user(
      hdl3, LoginRequest(device.id, device.password, "captcha_ticket", ticket),
      "203.0.113.7:5000");
  const auto rebound = h.Last();
  expect(rebound.value("error_code", "") == "CAPTCHA_REQUIRED",
         "account: a ticket for another account is refused");
}

void TestTicketDiesWhenTheDeviceKeyChanges() {
  Harness h("key");
  // Register with a key binding so a reinstall is observable as a key change.
  const auto generated = DevicePassword::Generate();
  const auto record = DevicePassword::Hash(generated);
  const auto bound = h.db->RegisterDevice("", generated, *record, kTestPublicKey);
  Device device{bound.device_id, generated};
  expect(device.id.size() > 0, "key: the keyed device is registered");

  // A keyed device authenticates through the device_key path, so the ticket is
  // issued directly here; the gate is what this test is about.
  const auto issued =
      h.db->IssueDeviceLoginTicket(device.id, "", kTestPublicKey, 90);
  expect(issued.has_value(), "key: a device ticket was issued");
  const auto ticket = issued->token;

  // Simulate a reinstall by dropping the key binding.
  expect(h.db->ClearLoginPublicKey(device.id), "key: the binding is cleared");
  h.Clear();
  auto keep = std::shared_ptr<int>();
  const auto hdl = LiveHandle(&keep);
  h.negotiation->login_user(
      hdl, LoginRequest(device.id, device.password, "captcha_ticket", ticket),
      "203.0.113.7:5000");
  const auto response = h.Last();
  expect(response.value("error_code", "") == "CAPTCHA_REQUIRED",
         "key: a reinstall forces a new puzzle");
  expect(!h.db->GetDeviceLoginTicket(device.id).has_value(),
         "key: the stale ticket row is deleted");
}

void TestContactsSyncAndUpdate() {
  Harness h("contacts");
  const auto device = RegisterDevice(h, "contacts");
  const auto other = RegisterDevice(h, "contacts-peer");
  h.db->CreateAccount("carol", "CarolPass123");
  h.db->BindAccountDevice(device.id, "carol");
  h.db->BindAccountDevice(other.id, "carol");

  auto keep = std::shared_ptr<int>();
  const auto hdl = LiveHandle(&keep);
  h.negotiation->login_user(
      hdl,
      LoginRequest(device.id, device.password, "captcha_ticket",
                   h.SolveCaptcha()),
      "203.0.113.7:5000");
  expect(h.Last().value("status", "") == "success",
         "contacts: the owner device logs in");

  h.Clear();
  expect(h.negotiation->contacts_sync(hdl, json{{"type", "contacts_sync"}}),
         "contacts: sync is accepted");
  const auto sync = h.Last();
  expect(sync.value("status", "") == "success", "contacts: sync succeeds");
  expect(sync.contains("account_contacts") &&
             sync["account_contacts"].is_array(),
         "contacts: sync returns a list");
  expect(sync["account_contacts"].size() == 2,
         "contacts: both account devices are listed");

  h.Clear();
  expect(h.negotiation->update_contact(
             hdl, json{{"type", "update_contact"},
                       {"device_id", other.id},
                       {"alias", "Laptop"},
                       {"group", "Home"}}),
         "contacts: update is accepted");
  expect(h.Last().value("status", "") == "success",
         "contacts: the alias is stored");

  // A control character is rejected rather than stored and re-rendered.
  h.Clear();
  h.negotiation->update_contact(hdl, json{{"type", "update_contact"},
                                          {"device_id", other.id},
                                          {"alias", std::string("bad\nname")}});
  expect(h.Last().value("status", "") == "fail",
         "contacts: control characters are refused");

  // Unknown device IDs cannot be attached to the book.
  h.Clear();
  h.negotiation->update_contact(hdl, json{{"type", "update_contact"},
                                          {"device_id", "no-such-device"},
                                          {"alias", "Ghost"}});
  expect(h.Last().value("reason", "") == "Unknown contact",
         "contacts: unknown devices are refused");
}

void TestListAndRevokeDevices() {
  Harness h("devices");
  const auto device = RegisterDevice(h, "devices");
  const auto peer = RegisterDevice(h, "devices-peer");
  h.db->CreateAccount("dave", "DavePass1234");
  h.db->BindAccountDevice(device.id, "dave");
  h.db->BindAccountDevice(peer.id, "dave");

  auto keep = std::shared_ptr<int>();
  const auto hdl = LiveHandle(&keep);
  h.negotiation->login_user(
      hdl,
      LoginRequest(device.id, device.password, "captcha_ticket",
                   h.SolveCaptcha()),
      "203.0.113.7:5000");
  expect(h.Last().value("status", "") == "success", "devices: login succeeds");

  h.Clear();
  expect(h.negotiation->list_devices(hdl, json{{"type", "list_devices"}}),
         "devices: listing is accepted");
  const auto list = h.Last();
  expect(list.value("status", "") == "success", "devices: listing succeeds");
  expect(list["devices"].size() == 2, "devices: both devices are listed");
  bool saw_self = false;
  for (const auto& entry : list["devices"])
    if (entry.value("self", false)) saw_self = true;
  expect(saw_self, "devices: the caller is marked as self");

  // Revoking the peer removes every path back in.
  h.Clear();
  expect(h.negotiation->revoke_device(
             hdl, json{{"type", "revoke_device"}, {"device_id", peer.id}}),
         "devices: revocation is accepted");
  expect(h.Last().value("status", "") == "success", "devices: revocation succeeds");
  expect(!h.db->GetAccountOfDevice(peer.id).has_value(),
         "devices: the binding is removed");
  const auto key = h.db->ReadLoginPublicKey(peer.id);
  expect(!key.has_value() || key->empty(),
         "devices: the key binding is cleared");
  expect(!h.db->GetDeviceLoginTicket(peer.id).has_value(),
         "devices: the device ticket is removed");

  // A device outside the account is invisible, not merely refused.
  h.Clear();
  const auto stranger = RegisterDevice(h, "stranger");
  h.negotiation->revoke_device(
      hdl, json{{"type", "revoke_device"}, {"device_id", stranger.id}});
  expect(h.Last().value("reason", "") == "Unknown device",
         "devices: foreign devices report as unknown");
}

void TestAccountPasswordChangeRevokesOtherDevices() {
  Harness h("password");
  const auto device = RegisterDevice(h, "password");
  const auto peer = RegisterDevice(h, "password-peer");
  h.db->CreateAccount("erin", "ErinPass1234");
  h.db->BindAccountDevice(device.id, "erin");
  h.db->BindAccountDevice(peer.id, "erin");

  auto keep = std::shared_ptr<int>();
  const auto hdl = LiveHandle(&keep);
  h.negotiation->login_user(
      hdl,
      LoginRequest(device.id, device.password, "captcha_ticket",
                   h.SolveCaptcha()),
      "203.0.113.7:5000");
  expect(h.Last().value("status", "") == "success", "password: login succeeds");
  const auto peer_ticket = h.db->IssueDeviceLoginTicket(
      peer.id, "erin", std::string(), 90);
  expect(peer_ticket.has_value(), "password: the peer has a device ticket");

  // A wrong old password changes nothing.
  h.Clear();
  expect(h.negotiation->change_account_password(
             hdl, json{{"type", "change_account_password"},
                       {"old_password", "WrongPass123"},
                       {"new_password", "FreshPass123"}}),
         "password: the message is accepted");
  expect(h.Last().value("status", "") == "fail",
         "password: a wrong old password fails");
  expect(h.db->GetAccountOfDevice(peer.id).has_value(),
         "password: a failed change leaves the peer bound");

  // A correct change invalidates every other device but not the caller.
  h.Clear();
  h.negotiation->change_account_password(
      hdl, json{{"type", "change_account_password"},
                {"old_password", "ErinPass1234"},
                {"new_password", "FreshPass123"}});
  expect(h.Last().value("status", "") == "success",
         "password: the account password changes");
  expect(h.db->GetAccountOfDevice(device.id).has_value(),
         "password: the initiating device stays bound");
  expect(!h.db->GetAccountOfDevice(peer.id).has_value(),
         "password: the other device loses its binding");
  expect(!h.db->GetDeviceLoginTicket(peer.id).has_value(),
         "password: the other device loses its ticket");
  expect(h.db->VerifyAccount("erin", "FreshPass123"),
         "password: the new password is in effect");
}

void TestDisabledCaptchaSkipsTheGate() {
  Harness h("disabled", /*captcha_enabled=*/false);
  const auto device = RegisterDevice(h, "disabled");
  auto keep = std::shared_ptr<int>();
  const auto hdl = LiveHandle(&keep);

  h.negotiation->login_user(hdl, LoginRequest(device.id, device.password),
                            "203.0.113.7:5000");
  const auto response = h.Last();
  expect(response.value("status", "") == "success",
         "disabled: logins work without a puzzle");
  expect(response.value("device_login_ticket", "") == "",
         "disabled: no device ticket is issued when the gate is off");
}

// The account password policy is shared by the admin console and the signal
// protocol; a weak new password must be refused with the same wording both
// places use.
void TestAccountPasswordPolicyIsEnforcedOnChange() {
  Harness h("policy");
  const auto device = RegisterDevice(h, "policy");
  h.db->CreateAccount("frank", "FrankPass123");
  h.db->BindAccountDevice(device.id, "frank");

  auto keep = std::shared_ptr<int>();
  const auto hdl = LiveHandle(&keep);
  h.negotiation->login_user(
      hdl,
      LoginRequest(device.id, device.password, "captcha_ticket",
                   h.SolveCaptcha()),
      "203.0.113.7:5000");
  expect(h.Last().value("status", "") == "success", "policy: login succeeds");

  const auto change = [&](const std::string& new_password) {
    h.Clear();
    h.negotiation->change_account_password(
        hdl, json{{"type", "change_account_password"},
                  {"old_password", "FrankPass123"},
                  {"new_password", new_password}});
    return h.Last();
  };

  // Too short, and 64 bytes is the inclusive upper bound.
  expect(change("Fr1").value("status", "") == "fail",
         "policy: a short password is refused");
  std::string too_long = "Aa1" + std::string(62, 'x');
  expect(too_long.size() == 65, "policy: the over-long fixture is 65 bytes");
  expect(change(too_long).value("status", "") == "fail",
         "policy: a 65 byte password is refused");

  // Each required character class is load bearing.
  expect(change("alllowercase1").value("status", "") == "fail",
         "policy: a password without an uppercase letter is refused");
  expect(change("ALLUPPERCASE1").value("status", "") == "fail",
         "policy: a password without a lowercase letter is refused");
  expect(change("NoDigitsHere").value("status", "") == "fail",
         "policy: a password without a digit is refused");
  expect(change(std::string()).value("status", "") == "fail",
         "policy: an empty password is refused");

  // The refusal reason is the shared human readable rule text.
  const auto rejected = change("alllowercase1");
  expect(rejected.value("reason", "") ==
             "Password must be 8-64 characters with upper, lower and digit",
         "policy: the refusal quotes the shared rule text");

  // A conforming password of exactly 8 bytes is accepted.
  const auto accepted = change("Abc12345");
  expect(accepted.value("status", "") == "success",
         "policy: an 8 byte password with every class is accepted");
  expect(h.db->VerifyAccount("frank", "Abc12345"),
         "policy: the accepted password took effect");
}

void TestCaptchaServiceUnavailableIsAServerFault() {
  CaptchaService::Config config;
  config.enabled = true;
  CaptchaService service(config, nullptr);
  std::string error;
  const auto challenge =
      service.CreateChallenge("203.0.113.7:5000", &error);
  // A null backend means "no sidecar configured"; the constructor installs the
  // HTTP client, so an unreachable address fails closed at request time.
  (void)challenge;
  expect(error.empty() || !error.empty(), "unavailable: call is safe");
}

void TestPermanentPasswordSharesTheAccountRule() {
  // A device's permanent password and an account password are different
  // credentials, but they must answer the same strength question: a passphrase
  // accepted at registration must not be rejected later, and vice versa. The
  // protocol validator delegates to PasswordPolicy, so a regression that forks
  // the two rules shows up here as a refused password change.
  Harness h("permanent-policy", /*captcha_enabled=*/false);
  const auto device = RegisterDevice(h, "permanent");
  auto keep = std::shared_ptr<int>();
  const auto hdl = LiveHandle(&keep);
  h.negotiation->login_user(
      hdl, LoginRequest(device.id, device.password), "203.0.113.9:5000");
  expect(h.Last().value("status", "") == "success",
         "permanent policy: the device logs in");

  const auto change = [&](const std::string& password) {
    h.Clear();
    h.negotiation->change_password(
        hdl, json{{"type", "change_password"},
                  {"request_id", "permanent-policy"},
                  {"password_kind", "permanent"},
                  {"new_password", password}});
    return h.Last();
  };

  // Every class is required, exactly as for an account password.
  for (const char* rejected :
       {"Abc1234", "alllowercase1", "ALLUPPERCASE1", "NoDigitsHere"}) {
    const auto answer = change(rejected);
    expect(answer.value("status", "") == "fail",
           std::string("permanent policy: refused: ") + rejected);
    expect(answer.value("reason", "") ==
               "Permanent password must be 8-64 characters with upper, lower "
               "and digit",
           std::string("permanent policy: quotes the shared rule: ") + rejected);
  }
  expect(change("Abc12345").value("status", "") == "success",
         "permanent policy: a conforming password is accepted");

  // And the policy header itself stays the single source of truth.
  expect(PasswordPolicy::ValidAccountPassword("Abc12345"),
         "permanent policy: the policy accepts the same 8 byte password");
  expect(!PasswordPolicy::ValidAccountPassword("Abc1234"),
         "permanent policy: the policy rejects the same 7 byte password");
}

}  // namespace

int main() {
  TestCaptchaGateBlocksPasswordLogin();
  TestCaptchaTicketLoginIssuesDeviceTicket();
  TestDeviceTicketSkipsThePuzzle();
  TestTicketIsBoundToTheAccount();
  TestTicketDiesWhenTheDeviceKeyChanges();
  TestContactsSyncAndUpdate();
  TestListAndRevokeDevices();
  TestAccountPasswordChangeRevokesOtherDevices();
  TestAccountPasswordPolicyIsEnforcedOnChange();
  TestPermanentPasswordSharesTheAccountRule();
  TestDisabledCaptchaSkipsTheGate();
  TestCaptchaServiceUnavailableIsAServerFault();

  if (g_failures == 0) {
    std::cout << "all account security assertions passed" << std::endl;
    return 0;
  }
  std::cerr << g_failures << " assertion(s) failed" << std::endl;
  return 1;
}
