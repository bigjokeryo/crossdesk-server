#include "signal_negotiation.h"
#include "captcha_service.h"
#include "controller_identity.h"
#include "password_policy.h"
#include "session_recovery.h"

#include <openssl/crypto.h>
#include <openssl/sha.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <utility>

#include "log.h"

namespace {

void SetFailure(json& message, const std::string& code,
                const std::string& reason) {
  message["error_code"] = code;
  message["reason"] = reason;
  // Released MiniRTC clients only recognize these legacy join reasons.
  // Keep unknown IDs indistinguishable from wrong passwords. New clients use
  // error_code so cooldowns and busy responses are not mistaken for offline.
  if (message.value("type", "") == "user_join_transmission") {
    message["reason"] =
        code == "AUTHENTICATION_FAILED" || code == "PASSWORD_REQUIRED"
            ? "Incorrect password"
            : "Remote unavailable";
  }
}

bool GetStringField(const json& j, const char* key, std::string& value) {
  if (!j.contains(key) || !j[key].is_string()) {
    return false;
  }
  value = j[key].get<std::string>();
  return true;
}

bool ValidDeviceCredentials(const std::string& device_id,
                            const std::string& password) {
  // SQLite binds IDs as C strings. Reject embedded NULs to prevent multiple
  // limiter keys from authenticating against the same database device.
  return device_id.size() <= 128 && password.size() <= 256 &&
         device_id.find('\0') == std::string::npos &&
         password.find('\0') == std::string::npos;
}

bool CopyOptionalIceUfrag(const json& source, json& destination) {
  const auto field = source.find("ufrag");
  if (field == source.end()) {
    return true;
  }
  if (!field->is_string()) {
    return false;
  }

  // Match the client's bounds without rewriting the ICE generation tag.
  // Missing/empty tags remain compatible with older clients; the receiver
  // checks a non-empty tag against its remote SDP.
  const auto& ufrag = field->get_ref<const std::string&>();
  if (ufrag.size() > 256 || ufrag.find('\0') != std::string::npos ||
      ufrag.find_first_of(" \t\r\n") != std::string::npos) {
    return false;
  }
  destination["ufrag"] = ufrag;
  return true;
}

bool ShouldTrackClientInfo(const std::string& user_id) {
  return !user_id.empty() && !IsTemporaryControllerId(user_id) &&
         user_id.rfind("C-", 0) != 0;
}

std::string PasswordFingerprint(const std::string& password) {
  unsigned char digest[SHA256_DIGEST_LENGTH];
  SHA256(reinterpret_cast<const unsigned char*>(password.data()),
         password.size(), digest);
  std::ostringstream stream;
  stream << std::hex << std::setfill('0');
  for (unsigned char byte : digest) {
    stream << std::setw(2) << static_cast<unsigned int>(byte);
  }
  return stream.str();
}

std::string AuthEnvString(const char* name) {
  const char* raw = std::getenv(name);
  return raw ? std::string(raw) : std::string();
}

bool EnvFlagEnabled(const std::string& value) {
  std::string lowered;
  lowered.reserve(value.size());
  for (unsigned char c : value) {
    lowered.push_back(static_cast<char>(std::tolower(c)));
  }
  return lowered == "1" || lowered == "true" || lowered == "on";
}

bool ValidAuthCode(const std::string& code) {
  return !code.empty() && code.size() <= 256 &&
         code.find('\0') == std::string::npos;
}

// 常量时间比较：两侧先各自算 SHA-256 得到固定 32 字节摘要，再用
// CRYPTO_memcmp 比较，避免长度差异与逐字节比较带来的时序泄露。
bool AuthCodeEqual(const std::string& a, const std::string& b) {
  unsigned char digest_a[SHA256_DIGEST_LENGTH];
  unsigned char digest_b[SHA256_DIGEST_LENGTH];
  SHA256(reinterpret_cast<const unsigned char*>(a.data()), a.size(), digest_a);
  SHA256(reinterpret_cast<const unsigned char*>(b.data()), b.size(), digest_b);
  return CRYPTO_memcmp(digest_a, digest_b, SHA256_DIGEST_LENGTH) == 0;
}

bool IsAsciiUpper(unsigned char c) { return c >= 'A' && c <= 'Z'; }
bool IsAsciiLower(unsigned char c) { return c >= 'a' && c <= 'z'; }
bool IsAsciiDigit(unsigned char c) { return c >= '0' && c <= '9'; }
bool IsAsciiAlnum(unsigned char c) {
  return IsAsciiUpper(c) || IsAsciiLower(c) || IsAsciiDigit(c);
}

// 6 位纯字母数字为历史临时密码，保留兼容。
bool ValidTemporaryPassword(const std::string& password) {
  if (password.size() != 6 || !DevicePassword::ValidInput(password)) {
    return false;
  }
  return std::all_of(password.begin(), password.end(), [](unsigned char c) {
    return IsAsciiAlnum(c);
  });
}

// 永久密码：与账号密码共用同一条强度规则（8..64 位，且大写、小写、数字各
// 至少一个），避免两处规则漂移。额外要求通过 DevicePassword::ValidInput。
bool ValidPermanentPassword(const std::string& password) {
  return DevicePassword::ValidInput(password) &&
         PasswordPolicy::ValidAccountPassword(password);
}

// "temporary"/"permanent" are strict; an omitted kind keeps the legacy
// behaviour of accepting either form into the historical temporary slot.
bool ValidPasswordForKind(const std::string& password,
                          const std::string& password_kind, bool kind_explicit) {
  if (!kind_explicit) {
    return ValidTemporaryPassword(password) || ValidPermanentPassword(password);
  }
  return password_kind == "permanent"
             ? ValidPermanentPassword(password)
             : ValidTemporaryPassword(password);
}

// The device ticket lifetime is a deployment policy, not a per-request option.
int DeviceTicketDaysFromEnvironment() {
  const auto raw = AuthEnvString("CROSSDESK_DEVICE_TICKET_DAYS");
  if (raw.empty()) return 90;
  char* end = nullptr;
  const long value = std::strtol(raw.c_str(), &end, 10);
  if (end == raw.c_str() || *end != '\0' || value < 1 || value > 3650) return 90;
  return static_cast<int>(value);
}

}  // namespace

AuthCodeConfig AuthCodeConfig::FromEnvironment() {
  AuthCodeConfig config;
  config.enabled = EnvFlagEnabled(AuthEnvString("CROSSDESK_AUTH_CODE_ENABLED"));
  if (!config.enabled) {
    return config;
  }
  config.code = AuthEnvString("CROSSDESK_AUTH_CODE");
  if (!ValidAuthCode(config.code)) {
    throw std::invalid_argument(
        "CROSSDESK_AUTH_CODE must be 1..256 characters without NUL when "
        "CROSSDESK_AUTH_CODE_ENABLED is set");
  }
  return config;
}

bool AuthCodeConfig::Accepts(const json& request) const {
  if (!enabled) {
    return true;
  }
  std::string submitted;
  if (!GetStringField(request, "server_auth_code", submitted) ||
      !ValidAuthCode(submitted)) {
    return false;
  }
  return AuthCodeEqual(submitted, code);
}

SignalNegotiation::SignalNegotiation(
    std::shared_ptr<TransmissionManager> transmission_manager,
    DeviceDBManager* device_db,
    std::shared_ptr<TurnCredentialIssuer> turn_credential_issuer,
    std::shared_ptr<IceServerConfigIssuer> ice_config_issuer,
    std::shared_ptr<DeviceAuthLimiter> device_auth_limiter,
    size_t source_credential_limit, AuthCodeConfig auth_code_config)
    : transmission_manager_(transmission_manager),
      device_db_manager_(device_db),
      turn_credential_issuer_(std::move(turn_credential_issuer)),
      ice_config_issuer_(std::move(ice_config_issuer)),
      device_auth_limiter_(device_auth_limiter
                               ? std::move(device_auth_limiter)
                               : std::make_shared<DeviceAuthLimiter>(
                                     DeviceAuthLimiter::Clock::now,
                                     DeviceAuthLimiter::kSourceFailures,
                                     DeviceAuthLimiter::kTargetFailures,
                                     DeviceAuthLimiter::Policy::Exponential)),
      auth_code_config_(std::move(auth_code_config)),
      credential_work_limiter_(DeviceAuthLimiter::Clock::now,
                               source_credential_limit) {}

SignalNegotiation::~SignalNegotiation() {}

bool SignalNegotiation::IsAuthorizedPeerSignal(
    websocketpp::connection_hdl hdl, const std::string& user_id,
    const std::string& remote_user_id, const std::string& transmission_id) const {
  if (hdl.expired() || user_id.empty() || remote_user_id.empty() ||
      transmission_id.empty() || user_id == remote_user_id ||
      transmission_manager_->GetUserId(hdl) != user_id) {
    return false;
  }

  const auto host_id =
      transmission_manager_->GetHostIdOfTransmission(transmission_id);
  if (host_id.empty() || (user_id != host_id && remote_user_id != host_id)) {
    return false;
  }

  return transmission_manager_->IsConnectionInTransmission(hdl,
                                                           transmission_id) &&
         !transmission_manager_->GetWsHandle(remote_user_id, transmission_id)
              .expired();
}

bool SignalNegotiation::AddTurnCredentials(json& message,
                                           const std::string& user_id) const {
  if (user_id.empty()) return false;
  if (ice_config_issuer_) {
    auto config = ice_config_issuer_->Issue(user_id);
    if (!config.contains("turn")) return false;
    message["turn"] = std::move(config["turn"]);
    return true;
  }
  if (!turn_credential_issuer_) return false;

  const TurnCredentials credentials = turn_credential_issuer_->Issue(user_id);
  message["turn"] = {{"host", credentials.host},
                     {"port", credentials.port},
                     {"username", credentials.username},
                     {"password", credentials.password},
                     {"expires_at", credentials.expires_at}};
  return true;
}

void SignalNegotiation::AddLoginIceConfig(json& message, const json& request,
                                          const std::string& user_id) const {
  if (ice_config_issuer_) message["ice_config_version"] = 1;
  const auto version = request.find("ice_config_version");
  if (!ice_config_issuer_ || version == request.end() ||
      !version->is_number_integer() || *version != 1)
    AddTurnCredentials(message, user_id);
}

void SignalNegotiation::AddConnectionIceConfig(
    json& message, const std::string& user_id) const {
  if (ice_config_issuer_) {
    message.update(ice_config_issuer_->Issue(user_id));
  } else {
    AddTurnCredentials(message, user_id);
  }
}

void SignalNegotiation::RunCredentialWork(websocketpp::connection_hdl hdl,
                                          const std::string& source_address,
                                          json failure, CredentialWork work,
                                          const CredentialDispatch& dispatch) {
  const auto controller = transmission_manager_->GetVerifiedDeviceId(hdl);
  const auto source_key = json::array({controller.empty() ? "ip" : "controller",
      controller.empty() ? (source_address.empty() ? "unknown" : source_address) : controller}).dump();
  auto admit = [this, source_key] {
    return credential_work_limiter_.Admit(source_key);
  };
  if (dispatch) {
    auto expired = [this, hdl, failure]() mutable {
      SetFailure(failure, "CREDENTIAL_SERVICE_BUSY", "Credential service busy");
      failure["retry_after"] = 1;
      send_msg_(hdl, failure);
    };
    if (!dispatch(std::move(work), std::move(admit), expired)) expired();
    return;
  }
  const int delay = admit();
  if (delay > 0) {
    SetFailure(failure, "CREDENTIAL_RATE_LIMITED", "Too many credential requests");
    failure["retry_after"] = delay;
    send_msg_(hdl, failure);
  } else {
    work()();
  }
}

void SignalNegotiation::AuthenticateDevice(
    websocketpp::connection_hdl hdl, const std::string& source_address,
    const std::string& device_id, const std::string& password, json failure,
    DeviceAuthLimiter::Operation operation,
    const CredentialDispatch& dispatch, std::function<void()> on_verified,
    const std::string& bind_login_key) {
  SetFailure(failure, "AUTHENTICATION_FAILED", "Authentication failed");
  if (!ValidDeviceCredentials(device_id, password) ||
      IsTemporaryControllerId(device_id)) {
    send_msg_(hdl, failure);
    return;
  }
  // A claimed target ID (including a legacy login ID) never owns a failure
  // bucket. Only a key-verified connection can use a device's source budget;
  // all other clients share their transport IP, irrespective of C-/web/cli ID.
  const auto controller = transmission_manager_->GetVerifiedDeviceId(hdl);
  const auto principal = json::array({controller.empty() ? "ip" : "controller",
      controller.empty() ? (source_address.empty() ? "unknown" : source_address) : controller});
  const auto source_key = principal.dump();
  auto pair = principal;
  pair.push_back(device_id);
  const auto pair_key = pair.dump();
  const auto manual = device_db_manager_->PasswordRiskDelay(source_address, controller);
  const int retry_after = std::max(manual.value_or(1),
      device_auth_limiter_->CooldownRemaining(source_key, pair_key));
  if (!manual || retry_after > 0) {
    SetFailure(failure, manual ? "AUTHENTICATION_THROTTLED" : "CREDENTIAL_SERVICE_BUSY",
               manual ? "Too many authentication attempts" : "Credential service busy");
    failure["retry_after"] = retry_after;
    send_msg_(hdl, failure);
    return;
  }
  const auto identity = transmission_manager_->GetUserId(hdl);
  const auto temp_record = device_db_manager_->ReadPassword(device_id);
  const auto permanent_record = device_db_manager_->ReadPermanentPassword(device_id);
  RunCredentialWork(
      hdl, source_address, failure,
      [this, hdl, source_address, device_id, password, temp_record, permanent_record, identity,
       controller, source_key, pair_key, failure, bind_login_key, operation,
       on_verified = std::move(on_verified)]() -> std::function<void()> {
        std::optional<DevicePasswordRecord> verified;
        bool permanent_match = false;
        const auto manual = device_db_manager_->PasswordRiskDelay(source_address, controller);
        DeviceAuthLimiter::Result result{false, manual.value_or(1)};
        if (manual && *manual == 0)
          result = device_auth_limiter_->Verify(source_key, pair_key, [&] {
              // Both credentials coexist: try the permanent slot first, then
              // the historical temporary slot so either password can log in.
              // An empty permanent slot has nothing to verify (and Verify on
              // an empty record is pointless expensive work).
              if (permanent_record &&
                  !(permanent_record->salt.empty() &&
                    permanent_record->hash.empty()))
                verified = DevicePassword::Verify(permanent_record, password);
              if (verified) permanent_match = true;
              else verified = DevicePassword::Verify(temp_record, password);
              return verified.has_value();
            }, operation);
        return [this, hdl, source_address, device_id, controller, temp_record,
                permanent_record, identity, verified, permanent_match, result,
                unavailable = !manual,
                failure = failure, on_verified, bind_login_key]() mutable {
          if (hdl.expired() ||
              transmission_manager_->GetUserId(hdl) != identity)
            return;
          // The administrator may have added a rule while hashing was running.
          if (result.authenticated) {
            const auto current = device_db_manager_->PasswordRiskDelay(source_address, controller);
            if (!current || *current > 0) {
              result = {false, current.value_or(1)};
              unavailable = !current;
            }
          }
          const auto& expected = permanent_match ? permanent_record : temp_record;
          if (result.authenticated && expected && verified &&
              !(expected->salt.empty() && expected->hash.empty()) &&
              (permanent_match
                   ? device_db_manager_->CommitPermanentPassword(device_id,
                         *permanent_record, *verified)
                   : device_db_manager_->CommitPassword(device_id, *temp_record,
                         *verified)) &&
              (bind_login_key.empty() || device_db_manager_->BindLoginPublicKey(
                  device_id, *verified, bind_login_key))) {
            on_verified();
          } else {
            if (result.retry_after > 0) {
              SetFailure(failure, unavailable ? "CREDENTIAL_SERVICE_BUSY" : "AUTHENTICATION_THROTTLED",
                         unavailable ? "Credential service busy" : "Too many authentication attempts");
              failure["retry_after"] = result.retry_after;
            }
            send_msg_(hdl, failure);
          }
        };
      },
      dispatch);
}

bool SignalNegotiation::login_user(websocketpp::connection_hdl hdl,
                                   const json& j,
                                   const std::string& source_address,
                                   const CredentialDispatch& dispatch,
                                   std::function<void()> on_login) {
  // Login and connection cleanup run on the same application worker. Check
  // its binding before registration/authentication, not the network thread's
  // asynchronously updated authenticated flag. Pin the handle through binding.
  const auto connection = hdl.lock();
  if (!connection) return false;
  if (!transmission_manager_->GetUserId(hdl).empty()) {
    // 账号闸门开启且本连接尚未通过账号校验时，允许同一连接重新登录
    // （例如补交账号密码）。其余情况维持原有 "Already authenticated" 行为。
    if (!(AccountsEnabled() && !IsAccountVerified(hdl))) {
      send_msg_(hdl, {{"type", "login"},
                      {"user_id", ""},
                      {"status", "fail"},
                      {"reason", "Already authenticated"}});
      return false;
    }
    transmission_manager_->ReleaseUserSession(hdl);
  }
  // 服务端连接授权码：启用后每次登录（含 device_key 与 reconnect_token）
  // 都必须在顶层提供匹配的 server_auth_code，否则拒绝。
  // 一旦服务端创建了账号，登录鉴权改由账号体系承担，授权码不再检查。
  if (!AccountsEnabled() && !auth_code_config_.Accepts(j)) {
    send_msg_(hdl, {{"type", "login"},
                    {"user_id", ""},
                    {"status", "fail"},
                    {"reason", "Remote unavailable"},
                    {"error_code", "AUTH_CODE_INVALID"}});
    return false;
  }

  if (j.contains("device_key"))
    return LoginWithKey(hdl, j, source_address, dispatch, std::move(on_login));

  std::string host_id_with_pwd;
  if (!GetStringField(j, "user_id", host_id_with_pwd)) {
    LOG_ERROR("login_user missing or invalid field: user_id");
    return false;
  }

  std::string host_id;
  std::string password;

  if (host_id_with_pwd.find("@") != std::string::npos) {
    host_id = host_id_with_pwd.substr(0, host_id_with_pwd.find("@"));
    password = host_id_with_pwd.substr(host_id_with_pwd.find("@") + 1);
  } else {
    host_id = host_id_with_pwd;
    password = "";
  }

  json failure = {{"type", "login"},
                  {"user_id", ""},
                  {"status", "fail"},
                  {"reason", "Authentication failed"}};
  if (!ValidDeviceCredentials(host_id, password)) {
    send_msg_(hdl, failure);
    return false;
  }

  const auto login_key = device_db_manager_->ReadLoginPublicKey(
      host_id.rfind("C-", 0) == 0 ? host_id.substr(2) : host_id);
  if (login_key && !login_key->empty()) {
    SetFailure(failure, "DEVICE_KEY_REQUIRED", "Device key authentication required");
    send_msg_(hdl, failure);
    return false;
  }

  // The puzzle gate runs before any credential work: an unsolved or expired
  // ticket must not consume a password-hash slot, and its failure has to be
  // reported even when the device would have had no credentials at all.
  // Temporary controller registrations carry no stable identity to bind a
  // ticket to, so they are exempt.
  if (captcha_service_ && captcha_service_->Enabled() &&
      !host_id.empty() && !IsTemporaryControllerRegistration(host_id)) {
    if (!ApplyDeviceCaptchaGate(hdl, host_id, j, source_address, failure))
      return false;
  }

  auto completed = std::make_shared<bool>(false);
  auto finish = [this, hdl, j, host_id, completed, on_login, source_address](
                    const DeviceCredential& credential, bool registration) {
    *completed = CompleteLogin(hdl, j, host_id, credential, registration,
                               std::nullopt, "", source_address);
    if (*completed && on_login) on_login();
  };
  if (j.contains("reconnect_token")) {
    const auto version = j.find("reconnect_version");
    std::optional<int64_t> expires;
    if (version != j.end() && version->is_number_integer() && *version == 1 &&
        j["reconnect_token"].is_string() &&
        host_id_with_pwd.find('@') == std::string::npos) {
      expires = device_db_manager_->VerifyReconnectCredential(
          host_id, j["reconnect_token"].get<std::string>());
    }
    if (!expires) {
      failure["reconnect_rejected"] = true;
      send_msg_(hdl, failure);
      return false;
    }
    // High-entropy credentials use a bounded digest lookup, not the password
    // work queue or its per-IP quota. Never silently fall back to Argon2 here.
    *completed = CompleteLogin(hdl, j, host_id, {host_id, "", false}, false,
                               expires, "", source_address);
    if (*completed && on_login) on_login();
  } else if (host_id.rfind("C-", 0) == 0) {
    finish({host_id, "", false}, false);
  } else if (host_id.empty() || IsTemporaryControllerRegistration(host_id)) {
    RegisterDevice(hdl, source_address, host_id, failure, dispatch, finish);
  } else {
    AuthenticateDevice(
        hdl, source_address, host_id, password, failure,
        DeviceAuthLimiter::Operation::DeviceLogin, dispatch,
        [finish, host_id] { finish({host_id, "", false}, false); });
  }
  return *completed;
}

void SignalNegotiation::RegisterDevice(
    websocketpp::connection_hdl hdl, const std::string& source,
    const std::string& kind, json failure, const CredentialDispatch& dispatch,
    std::function<void(const DeviceCredential&, bool)> finish,
    const std::string& login_public_key) {
  RunCredentialWork(hdl, source, failure,
      [this, hdl, kind, login_public_key, failure, finish]() -> std::function<void()> {
        const auto password = DevicePassword::Generate();
        const auto record = password.empty() ? std::nullopt : DevicePassword::Hash(password);
        return [this, hdl, kind, login_public_key, failure, finish, password, record] {
          if (hdl.expired() || !transmission_manager_->GetUserId(hdl).empty()) return;
          if (!record) {
            send_msg_(hdl, failure);
            return;
          }
          finish(device_db_manager_->RegisterDevice(kind, password, *record, login_public_key),
                 true);
        };
      }, dispatch);
}

void SignalNegotiation::AddLoginCapabilities(websocketpp::connection_hdl hdl,
    const json& request, json& reply) {
  if (request.contains("heartbeat_version") && request["heartbeat_version"] == 1) {
    const auto profile = request.find("heartbeat_profile");
    reply["heartbeat_seconds"] = profile != request.end() && *profile == "desktop" ? 60 : 20;
  }
  if (request.contains("join_delivery_version") && request["join_delivery_version"] == 1) {
    receipt_hosts_.insert(hdl);
    reply["join_delivery_version"] = 1;
  }
}

void SignalNegotiation::ForgetSignalingHandle(websocketpp::connection_hdl hdl) {
  receipt_hosts_.erase(hdl);
  account_verified_.erase(hdl);
}

bool SignalNegotiation::CompleteLogin(websocketpp::connection_hdl hdl,
                                      const json& j, const std::string& host_id,
                                      const DeviceCredential& dev_cred,
                                      bool registration,
                                      std::optional<int64_t> reconnect_expires,
                                      const std::string& verified_login_key,
                                      const std::string& source_address) {
  const auto connection = hdl.lock();
  if (!connection || !transmission_manager_->GetUserId(hdl).empty())
    return false;
  json failure = {{"type", "login"},
                  {"user_id", ""},
                  {"status", "fail"},
                  {"reason", "Authentication failed"}};
  std::string return_host_id;
  if (host_id.rfind("C-", 0) != 0) {
    std::string ret_host_id = dev_cred.device_id;
    std::string ret_password = dev_cred.password;
    bool update_password = dev_cred.update;

    if (ret_host_id.empty()) {
      send_msg_(hdl, failure);
      return false;
    }

    // Recheck at the binding boundary: queued legacy logins cannot cross a key
    // migration, and a deleted device or changed key cannot complete login.
    const auto login_key = device_db_manager_->ReadLoginPublicKey(ret_host_id);
    if (!login_key || *login_key != verified_login_key) {
      if (login_key && !login_key->empty())
        SetFailure(failure, "DEVICE_KEY_REQUIRED", "Device key authentication required");
      send_msg_(hdl, failure);
      return false;
    }

    if (!transmission_manager_->BindUserToWsHandle(ret_host_id, hdl,
          verified_login_key.empty() ? "" : ret_host_id)) {
      // Only remove credentials created by this request; an existing device
      // must survive a failed connection binding.
      if (registration && !device_db_manager_->RemoveDevice(ret_host_id)) {
        LOG_ERROR("Failed to remove unbound registration [{}]", ret_host_id);
      }
      send_msg_(hdl, failure);
      return false;
    }
    // The routing entry is created only after the account gate below: an
    // unverified device keeps a live websocket, but every signal it sends is
    // dropped server-side, so a binding created here could only answer joins
    // with silence. BindHostIfAccountVerified() decides after the gate.

    bool update_success = ret_host_id != "" && update_password;
    bool login_success =
        (ret_host_id != "" && ret_password == "") && !update_password;
    bool register_success =
        (ret_host_id != "" && ret_password != "") && (ret_host_id != host_id);

    if (register_success) {
      LOG_INFO("New client, assign id [{}] to it", ret_host_id);
      return_host_id = ret_host_id + "@" + ret_password;
    } else if (login_success) {
      LOG_INFO("Receive login request with id [{}]", ret_host_id);
      return_host_id = ret_host_id;
    } else if (update_success) {
      LOG_INFO("Client [{}] update password", ret_host_id);
      return_host_id = ret_host_id;
    }

    if (ShouldTrackClientInfo(ret_host_id) &&
        !device_db_manager_->UpdateDeviceClientInfo(ret_host_id, "", "")) {
      LOG_WARN("Failed to clear client information for [{}]", ret_host_id);
    }
    json message = {{"type", "login"},
                    {"user_id", return_host_id},
                    {"status", "success"}};
    if (!login_key->empty()) message["device_key_version"] = 1;
    const auto version = j.find("reconnect_version");
    if (reconnect_expires) {
      message["reconnected"] = true;
      message["reconnect_version"] = 1;
      message["reconnect_expires_at"] = *reconnect_expires;
    } else if (login_key->empty() && ShouldTrackClientInfo(ret_host_id) && version != j.end() &&
               version->is_number_integer() && *version == 1) {
      const auto credential = device_db_manager_->IssueReconnectCredential(ret_host_id);
      if (credential) {
        message["reconnect_version"] = 1;
        message["reconnect_token"] = credential->token;
        message["reconnect_expires_at"] = credential->expires_at;
      } else {
        LOG_WARN("Failed to issue reconnect credential for [{}]", ret_host_id);
      }
    }
    if (j.contains("announcement_sync_version") && j["announcement_sync_version"] == 2) {
      message["announcement_sync_version"] = 2;
      // The transport replaces the client's revision with the current public one.
      const auto id = j.find("catalog_id");
      if (id != j.end() && id->is_string() && id->get_ref<const std::string&>().size() == 32)
        message["catalog_id"] = *id;
      const auto rev = j.find("catalog_revision");
      message["catalog_revision"] = rev != j.end() && rev->is_number_integer() &&
          *rev >= 0 && *rev <= INT64_MAX ? *rev : json(-1);
    }
    AddLoginCapabilities(hdl, j, message);
    AddLoginIceConfig(message, j, ret_host_id);
    ApplyAccountGate(hdl, j, ret_host_id, message);
    if (!IsTemporaryControllerId(ret_host_id))
      BindHostIfAccountVerified(hdl, ret_host_id);
    FinishLoginTicket(hdl, message, ret_host_id, verified_login_key,
                      source_address);
    send_msg_(hdl, message);
  } else {
    const auto device_id = host_id.substr(2);
    const auto key = device_db_manager_->ReadLoginPublicKey(device_id);
    if ((!verified_login_key.empty() && (!key || *key != verified_login_key)) ||
        (verified_login_key.empty() && key && !key->empty())) {
      SetFailure(failure, "DEVICE_KEY_REQUIRED", "Device key authentication required");
      send_msg_(hdl, failure);
      return false;
    }
    if (!transmission_manager_->BindUserToWsHandle(host_id, hdl,
          verified_login_key.empty() ? "" : device_id)) {
      send_msg_(hdl, failure);
      return false;
    }
    LOG_INFO("Receive login request with id [{}]", host_id);

    json message = {
        {"type", "login"}, {"user_id", host_id}, {"status", "success"}};
    if (!verified_login_key.empty()) message["device_key_version"] = 1;
    AddLoginCapabilities(hdl, j, message);
    AddLoginIceConfig(message, j, host_id);
    ApplyAccountGate(hdl, j, device_id, message);
    BindHostIfAccountVerified(hdl, host_id);
    FinishLoginTicket(hdl, message, device_id, verified_login_key,
                      source_address);
    send_msg_(hdl, message);
  }

  return true;
}

// ---- Server-side account gate ------------------------------------------------

namespace {

// C- clone identities are registered under their base device id.
std::string BaseDeviceId(std::string id) {
  if (id.rfind("C-", 0) == 0) id = id.substr(2);
  return id;
}

}  // namespace

bool SignalNegotiation::AccountsEnabled() const {
  const auto now = std::chrono::steady_clock::now();
  if (account_cache_count_ >= 0 &&
      now - account_cache_time_ < std::chrono::seconds(5)) {
    return account_cache_count_ > 0;
  }
  const int count =
      device_db_manager_ ? device_db_manager_->CountAccounts() : 0;
  account_cache_count_ = count;
  account_cache_time_ = now;
  return count > 0;
}

bool SignalNegotiation::IsAccountVerified(
    websocketpp::connection_hdl hdl) const {
  const auto it = account_verified_.find(hdl);
  return it != account_verified_.end() && it->second;
}

void SignalNegotiation::MarkAccountVerified(websocketpp::connection_hdl hdl) {
  account_verified_[hdl] = true;
}

void SignalNegotiation::ApplyAccountGate(websocketpp::connection_hdl hdl,
                                         const json& request,
                                         const std::string& device_id,
                                         json& message) {
  if (!AccountsEnabled()) {
    message["account_verified"] = true;
    return;
  }

  std::string username;
  std::string account_password;
  const auto account = request.find("account");
  if (account != request.end() && account->is_string())
    username = account->get<std::string>();
  const auto password = request.find("account_password");
  if (password != request.end() && password->is_string())
    account_password = password->get<std::string>();

  bool verified = false;
  std::string error;
  // Devices already bound to an account (persisted from a previous login)
  // reconnect without resubmitting the account name or password. A submitted
  // password is always verified, and an empty one only reuses the recorded
  // binding for the same account: it never grants a new binding, so a missing
  // password cannot quietly turn into an authenticated account switch.
  const auto bound = device_db_manager_->GetAccountOfDevice(device_id);
  if (username.empty()) {
    if (bound) {
      username = *bound;
      verified = true;
    } else {
      error = "REQUIRED";
    }
  } else if (bound && *bound == username) {
    // Same account as the recorded binding: an empty password means the client
    // reconnects with the persisted binding. When a password is submitted it is
    // a fresh sign-in (for example the settings dialog checking edited
    // credentials), so a wrong one has to be reported instead of ignored.
    if (account_password.empty()) {
      verified = true;
    } else if (device_db_manager_->VerifyAccount(username, account_password)) {
      verified = true;
    } else {
      error = "INVALID";
    }
  } else {
    // A different account for this device is a real sign-in: the password is
    // mandatory, and the binding only persists after it verifies.
    if (account_password.empty()) {
      error = "PASSWORD_REQUIRED";
    } else if (!device_db_manager_->VerifyAccount(username, account_password)) {
      error = "INVALID";
    } else if (!device_db_manager_->BindAccountDevice(device_id, username)) {
      error = "BIND_FAILED";
    } else {
      verified = true;
    }
  }

  message["account_verified"] = verified;
  if (!verified) {
    message["account_error"] = error;
    LOG_WARN("Device [{}] login rejected by account gate ({})", device_id,
             error);
    // The puzzle may have been solved for a login that still failed; do not let
    // its gate result leak into a later attempt on the same connection.
    captcha_gates_.erase(hdl);
    return;
  }

  MarkAccountVerified(hdl);
  message["account_devices"] =
      device_db_manager_->GetAccountDevices(username);
  // Reaching this point means the account gate passed, which is the one moment
  // a member row can be recorded for the device.
  device_db_manager_->UpsertAccountContact(username, device_id, "member", 0);
  message["account_contacts"] = BuildContactList(username);
}

void SignalNegotiation::BindHostIfAccountVerified(
    websocketpp::connection_hdl hdl, const std::string& host_id) {
  if (host_id.empty() || IsTemporaryControllerId(host_id)) return;
  if (AccountsEnabled() && !IsAccountVerified(hdl)) {
    // The device stays connected so it can surface the gate failure, but every
    // signal it sends is dropped. Leaving a routing entry behind would make a
    // joiner wait for an answer that can never come.
    transmission_manager_->UnbindHostFromTransmission(host_id);
    return;
  }
  transmission_manager_->BindHostToTransmission(host_id, host_id);
}

bool SignalNegotiation::SameAccountControl(
    const std::string& controller_user_id, const std::string& target_id)
    const {
  if (!AccountsEnabled() || controller_user_id.empty() || target_id.empty())
    return false;
  const auto controller =
      device_db_manager_->GetAccountOfDevice(BaseDeviceId(controller_user_id));
  const auto target = device_db_manager_->GetAccountOfDevice(
      BaseDeviceId(target_id));
  return controller && target && *controller == *target;
}

// ---- Captcha gate and long-lived device tickets ------------------------------

int SignalNegotiation::DeviceTicketDays() const {
  return DeviceTicketDaysFromEnvironment();
}

bool SignalNegotiation::ApplyDeviceCaptchaGate(
    websocketpp::connection_hdl hdl, const std::string& device_id,
    const json& request, const std::string& source_address, json& failure) {
  // The same message doubles as the puzzle ticket and the long-lived device
  // ticket, so a client only ever has to persist one field.
  std::string ticket;
  const auto field = request.find("captcha_ticket");
  if (field != request.end() && field->is_string() && field->get_ref<const std::string&>().size() <= 64)
    ticket = field->get<std::string>();

  const auto bound = device_db_manager_->GetAccountOfDevice(device_id);
  const auto login_key = device_db_manager_->ReadLoginPublicKey(device_id);
  const std::string account_username = bound.value_or("");
  const std::string public_key = login_key.value_or("");

  if (!ticket.empty()) {
    // A device ticket already proves this exact device, account and key solved
    // a puzzle, so it is checked first: a valid one skips the puzzle entirely.
    std::string state;
    const auto expires = device_db_manager_->VerifyDeviceLoginTicket(
        device_id, ticket, account_username, public_key, &state);
    if (expires) {
      captcha_gates_[hdl] = CaptchaGate{device_id, true, *expires};
      return true;
    }
    // A one-off puzzle ticket is only good for this login, from this network.
    if (captcha_service_->ConsumeTicket(ticket, source_address)) {
      captcha_gates_[hdl] = CaptchaGate{device_id, false, 0};
      AuditLogin(account_username, device_id, "captcha_ok", source_address, "");
      return true;
    }
    captcha_gates_.erase(hdl);
    SetFailure(failure, "CAPTCHA_REQUIRED", "captcha_required");
    failure["captcha_ticket_state"] = state.empty() ? "expired" : state;
    LOG_WARN("Device [{}] login requires a captcha (ticket state {})", device_id,
             failure["captcha_ticket_state"].get<std::string>());
    // A failed puzzle is a failed login attempt: it shares the password window
    // so guessing captchas is no cheaper than guessing passwords.
    const auto principal = json::array(
        {transmission_manager_->GetVerifiedDeviceId(hdl).empty() ? "ip"
                                                                 : "controller",
         transmission_manager_->GetVerifiedDeviceId(hdl).empty()
             ? (source_address.empty() ? "unknown" : source_address)
             : transmission_manager_->GetVerifiedDeviceId(hdl)});
    auto pair = principal;
    pair.push_back(device_id);
    const auto retry = device_auth_limiter_->Verify(
        principal.dump(), pair.dump(), [] { return false; },
        DeviceAuthLimiter::Operation::DeviceLogin);
    if (retry.retry_after > 0) failure["retry_after"] = retry.retry_after;
    AuditLogin(account_username, device_id, "captcha_fail", source_address, "",
               std::string("state=") +
                   failure["captcha_ticket_state"].get<std::string>());
    send_msg_(hdl, failure);
    return false;
  }

  captcha_gates_.erase(hdl);
  SetFailure(failure, "CAPTCHA_REQUIRED", "captcha_required");
  failure["captcha_ticket_state"] = "missing";
  LOG_WARN("Device [{}] login rejected: no captcha ticket", device_id);
  AuditLogin(account_username, device_id, "captcha_fail", source_address, "",
             "state=missing");
  send_msg_(hdl, failure);
  return false;
}

void SignalNegotiation::FinishLoginTicket(
    websocketpp::connection_hdl hdl, json& message,
    const std::string& device_id, const std::string& login_public_key,
    const std::string& source_address) {
  const auto account = device_db_manager_->GetAccountOfDevice(device_id);
  const std::string account_username = account.value_or("");
  const auto gate = captcha_gates_.find(hdl);
  if (gate != captcha_gates_.end()) {
    if (gate->second.device_id == device_id) {
      const int days = DeviceTicketDays();
      // Solving a puzzle always yields a brand-new token; a routine login only
      // slides the existing expiry. Either way the device ends up exempt.
      if (!gate->second.used_device_ticket) {
        // The exemption belongs to the device and its key, so an unbound device
        // earns a ticket too; binding an account later invalidates it through
        // the account-mismatch branch, which re-prompts the puzzle.
        const auto issued = device_db_manager_->IssueDeviceLoginTicket(
            device_id, account_username, login_public_key, days);
        if (issued) {
          message["device_login_ticket"] = issued->token;
          message["device_login_ticket_expires_at"] = issued->expires_at;
          AuditLogin(account_username, device_id, "ticket_issued",
                     source_address, "");
        } else {
          LOG_WARN("Failed to issue a device login ticket for [{}]", device_id);
        }
      } else if (!device_db_manager_->TouchDeviceLoginTicket(device_id,
                                                             days)) {
        LOG_WARN("Failed to renew the device login ticket for [{}]", device_id);
      } else {
        const auto info = device_db_manager_->GetDeviceLoginTicket(device_id);
        if (info) message["device_login_ticket_expires_at"] = info->expires_at;
      }
    }
    captcha_gates_.erase(gate);
  }
  AuditLogin(account_username, device_id, "login_ok", source_address, "",
             message.value("account_verified", false) ? "" : "account_gate");
}

void SignalNegotiation::AuditLogin(const std::string& account_username,
                                   const std::string& device_id,
                                   const std::string& event,
                                   const std::string& source_address,
                                   const std::string& client_platform,
                                   const std::string& detail) {
  if (!DeviceDBManager::IsKnownLoginEvent(event)) return;
  // Auditing is best effort: a full disk or a locked database must never turn
  // a successful login into a failure.
  if (!device_db_manager_->RecordLoginAudit(account_username, device_id, event,
                                            source_address, client_platform,
                                            detail)) {
    LOG_WARN("Failed to record login audit event [{}] for [{}]", event,
             device_id);
  }
}

json SignalNegotiation::BuildContactList(const std::string& account_username) {
  json contacts = json::array();
  if (account_username.empty()) return contacts;
  const auto entries =
      device_db_manager_->ListAccountContacts(account_username);
  std::vector<std::string> ids;
  ids.reserve(entries.size());
  for (const auto& contact : entries) ids.push_back(contact.device_id);
  std::map<std::string, bool> live;
  for (const auto& entry : device_db_manager_->BatchQueryOnline(ids))
    live[entry.first] = entry.second;
  for (const auto& contact : entries) {
    const auto it = live.find(contact.device_id);
    contacts.push_back(
        {{"device_id", contact.device_id},
         {"relation", contact.relation},
         {"online", it != live.end() && it->second},
         {"last_connected_at", contact.last_connected_at},
         {"alias", contact.alias},
         {"group", contact.group_name}});
  }
  return contacts;
}

bool SignalNegotiation::revoke_reconnect_credential(websocketpp::connection_hdl hdl) {
  const auto id = transmission_manager_->GetUserId(hdl);
  const bool revoked = ShouldTrackClientInfo(id) &&
      device_db_manager_->RevokeReconnectCredential(id);
  json reply = {{"type", "revoke_reconnect_credential"}, {"user_id", id},
                {"status", revoked ? "success" : "fail"}};
  if (!revoked) reply["reason"] = "Unable to revoke reconnect credential";
  send_msg_(hdl, reply);
  return revoked;
}

// ---- Account management messages --------------------------------------------

namespace {

bool ValidContactLabel(const std::string& value) {
  // 32 bytes, no control characters: the alias is rendered by clients and the
  // admin console, so anything that could break a line or a JSON consumer is
  // rejected here rather than escaped five times downstream.
  if (value.size() > 32) return false;
  for (unsigned char c : value) {
    if (c < 0x20 || c == 0x7f) return false;
  }
  return true;
}

}  // namespace

bool SignalNegotiation::update_contact(websocketpp::connection_hdl hdl,
                                       const json& j) {
  json reply = {{"type", "update_contact"}, {"status", "fail"}};
  std::string request_id;
  if (GetStringField(j, "request_id", request_id) && !request_id.empty())
    reply["request_id"] = request_id;
  const auto user_id = transmission_manager_->GetUserId(hdl);
  reply["user_id"] = user_id;
  if (!AccountsEnabled() || user_id.empty() || !IsAccountVerified(hdl)) {
    reply["reason"] = "Not authenticated";
    send_msg_(hdl, reply);
    return true;
  }
  std::string device_id;
  if (!GetStringField(j, "device_id", device_id) || device_id.empty() ||
      device_id.size() > 128 || device_id.find('\0') != std::string::npos) {
    reply["reason"] = "Missing or invalid device_id";
    send_msg_(hdl, reply);
    return true;
  }
  reply["device_id"] = device_id;
  // Absent means "leave unchanged"; an empty string explicitly clears it.
  std::string alias;
  std::string group;
  bool has_alias = false, has_group = false;
  if (j.contains("alias")) {
    if (!GetStringField(j, "alias", alias) || !ValidContactLabel(alias)) {
      reply["reason"] = "Invalid alias";
      send_msg_(hdl, reply);
      return true;
    }
    has_alias = true;
  }
  if (j.contains("group")) {
    if (!GetStringField(j, "group", group) || !ValidContactLabel(group)) {
      reply["reason"] = "Invalid group";
      send_msg_(hdl, reply);
      return true;
    }
    has_group = true;
  }
  if (!has_alias && !has_group) {
    reply["reason"] = "Nothing to update";
    send_msg_(hdl, reply);
    return true;
  }
  const auto account = device_db_manager_->GetAccountOfDevice(
      BaseDeviceId(user_id));
  if (!account) {
    reply["reason"] = "Device is not bound to an account";
    send_msg_(hdl, reply);
    return true;
  }
  // Only an existing entry of this account may be edited; the address book is
  // not a place to attach arbitrary device IDs.
  bool known = false;
  std::string current_alias, current_group;
  for (const auto& contact :
       device_db_manager_->ListAccountContacts(*account)) {
    if (contact.device_id == device_id) {
      known = true;
      current_alias = contact.alias;
      current_group = contact.group_name;
      break;
    }
  }
  if (!known) {
    reply["reason"] = "Unknown contact";
    send_msg_(hdl, reply);
    return true;
  }
  const bool ok = device_db_manager_->UpdateAccountContact(
      *account, device_id, has_alias ? alias : current_alias,
      has_group ? group : current_group);
  reply["status"] = ok ? "success" : "fail";
  if (!ok) reply["reason"] = "Failed to update contact";
  send_msg_(hdl, reply);
  return true;
}

bool SignalNegotiation::contacts_sync(websocketpp::connection_hdl hdl,
                                      const json& j) {
  (void)j;
  json reply = {{"type", "contacts_sync"}, {"status", "fail"}};
  const auto user_id = transmission_manager_->GetUserId(hdl);
  reply["user_id"] = user_id;
  const auto account = user_id.empty()
                           ? std::optional<std::string>()
                           : device_db_manager_->GetAccountOfDevice(
                                 BaseDeviceId(user_id));
  if (!AccountsEnabled() || !account) {
    reply["reason"] = "Not authenticated";
    reply["account_contacts"] = json::array();
    send_msg_(hdl, reply);
    return true;
  }
  // A sync is also a reminder to record the caller's own member row: a device
  // that logged in before the address book existed would otherwise stay absent.
  device_db_manager_->UpsertAccountContact(*account, BaseDeviceId(user_id),
                                           "member", 0);
  reply["status"] = "success";
  reply["account_contacts"] = BuildContactList(*account);
  send_msg_(hdl, reply);
  return true;
}

bool SignalNegotiation::delete_contact(websocketpp::connection_hdl hdl,
                                       const json& j) {
  json reply = {{"type", "delete_contact"}, {"status", "fail"}};
  std::string request_id;
  if (GetStringField(j, "request_id", request_id) && !request_id.empty())
    reply["request_id"] = request_id;
  const auto user_id = transmission_manager_->GetUserId(hdl);
  reply["user_id"] = user_id;
  std::string target;
  if (!GetStringField(j, "device_id", target) || target.empty() ||
      target.size() > 128 || target.find('\0') != std::string::npos) {
    reply["reason"] = "Missing or invalid device_id";
    send_msg_(hdl, reply);
    return true;
  }
  target = BaseDeviceId(target);
  reply["device_id"] = target;
  if (!AccountsEnabled() || user_id.empty() || !IsAccountVerified(hdl)) {
    reply["reason"] = "Not authenticated";
    send_msg_(hdl, reply);
    return true;
  }
  const auto account =
      device_db_manager_->GetAccountOfDevice(BaseDeviceId(user_id));
  if (!account) {
    reply["reason"] = "Unknown device";
    send_msg_(hdl, reply);
    return true;
  }
  // Only the visited row of this account is removable here. A member row is
  // owned by the device binding and is removed by revoking the device.
  if (!device_db_manager_->DeleteAccountContact(*account, target)) {
    reply["reason"] = "Unknown contact";
    send_msg_(hdl, reply);
    return true;
  }
  reply["status"] = "success";
  send_msg_(hdl, reply);
  return true;
}

bool SignalNegotiation::list_devices(websocketpp::connection_hdl hdl,
                                     const json& j) {
  (void)j;
  json reply = {{"type", "list_devices"}, {"status", "fail"}, {"devices", json::array()}};
  const auto user_id = transmission_manager_->GetUserId(hdl);
  reply["user_id"] = user_id;
  const auto account = user_id.empty()
                           ? std::optional<std::string>()
                           : device_db_manager_->GetAccountOfDevice(
                                 BaseDeviceId(user_id));
  if (!AccountsEnabled() || !account) {
    reply["reason"] = "Not authenticated";
    send_msg_(hdl, reply);
    return true;
  }
  std::vector<std::string> ids;
  for (const auto& id : device_db_manager_->GetAccountDevices(*account))
    ids.push_back(id);
  std::map<std::string, bool> live;
  for (const auto& entry : device_db_manager_->BatchQueryOnline(ids))
    live[entry.first] = entry.second;
  json devices = json::array();
  std::string self = BaseDeviceId(user_id);
  for (const auto& id : ids) {
    const auto contact = [&]() -> std::optional<AccountContact> {
      for (const auto& entry : device_db_manager_->ListAccountContacts(*account))
        if (entry.device_id == id) return entry;
      return std::nullopt;
    }();
    const auto key = device_db_manager_->ReadLoginPublicKey(id);
    devices.push_back(
        {{"device_id", id},
         {"alias", contact ? contact->alias : std::string()},
         {"group", contact ? contact->group_name : std::string()},
         {"online", live[id]},
         {"last_connected_at", contact ? contact->last_connected_at : 0},
         {"key_bound", key.has_value() && !key->empty()},
         {"self", id == self}});
  }
  reply["status"] = "success";
  reply["devices"] = std::move(devices);
  send_msg_(hdl, reply);
  return true;
}

bool SignalNegotiation::revoke_device(websocketpp::connection_hdl hdl,
                                      const json& j) {
  json reply = {{"type", "revoke_device"}, {"status", "fail"}};
  std::string request_id;
  if (GetStringField(j, "request_id", request_id) && !request_id.empty())
    reply["request_id"] = request_id;
  const auto user_id = transmission_manager_->GetUserId(hdl);
  reply["user_id"] = user_id;
  std::string target;
  if (!GetStringField(j, "device_id", target) || target.empty() ||
      target.size() > 128 || target.find('\0') != std::string::npos) {
    reply["reason"] = "Missing or invalid device_id";
    send_msg_(hdl, reply);
    return true;
  }
  target = BaseDeviceId(target);
  reply["device_id"] = target;
  if (!AccountsEnabled() || user_id.empty() || !IsAccountVerified(hdl)) {
    reply["reason"] = "Not authenticated";
    send_msg_(hdl, reply);
    return true;
  }
  const auto account = device_db_manager_->GetAccountOfDevice(
      BaseDeviceId(user_id));
  const auto target_account = device_db_manager_->GetAccountOfDevice(target);
  if (!account || !target_account || *account != *target_account) {
    // Same answer whether the device is unknown, unbound or someone else's.
    reply["reason"] = "Unknown device";
    send_msg_(hdl, reply);
    return true;
  }
  if (target == BaseDeviceId(user_id)) {
    // Revoking yourself would delete the binding this connection is using.
    reply["reason"] = "Cannot revoke the device you are signed in on";
    send_msg_(hdl, reply);
    return true;
  }
  // Revocation is one logical deletion: the binding, the key, the reconnect
  // credential and the captcha exemption all have to go together, otherwise the
  // device keeps a path back in.
  const bool unbound = device_db_manager_->UnbindAccountDevice(target);
  const bool key_cleared = device_db_manager_->ClearLoginPublicKey(target);
  device_db_manager_->RevokeReconnectCredential(target);
  device_db_manager_->DeleteDeviceLoginTicket(target);
  if (!unbound || !key_cleared) {
    reply["reason"] = "Failed to revoke device";
    send_msg_(hdl, reply);
    return true;
  }
  AuditLogin(*account, target, "device_revoked", "", "",
             "by=" + BaseDeviceId(user_id));
  reply["status"] = "success";
  send_msg_(hdl, reply);
  // A revoked device must not keep a live connection: its binding, login key,
  // reconnect credential and ticket are all gone, so the session is a ghost.
  const auto revoked = transmission_manager_->GetWsHandle(target);
  if (!revoked.expired() && close_connection_) {
    close_connection_(revoked, "Device revoked");
  }
  return true;
}

bool SignalNegotiation::change_account_password(
    websocketpp::connection_hdl hdl, const json& j,
    const std::string& source_address, const CredentialDispatch& dispatch) {
  json message = {{"type", "change_account_password"}, {"status", "fail"}};
  std::string request_id;
  if (GetStringField(j, "request_id", request_id) && !request_id.empty())
    message["request_id"] = request_id;
  const auto user_id = transmission_manager_->GetUserId(hdl);
  message["user_id"] = user_id;
  if (!AccountsEnabled() || user_id.empty() || !IsAccountVerified(hdl)) {
    message["reason"] = "Not authenticated";
    send_msg_(hdl, message);
    return true;
  }
  const auto account = device_db_manager_->GetAccountOfDevice(
      BaseDeviceId(user_id));
  if (!account) {
    message["reason"] = "Device is not bound to an account";
    send_msg_(hdl, message);
    return true;
  }
  std::string old_password, new_password;
  if (!GetStringField(j, "old_password", old_password) ||
      !GetStringField(j, "new_password", new_password)) {
    message["reason"] = "Missing old_password or new_password";
    send_msg_(hdl, message);
    return true;
  }
  if (old_password == new_password) {
    message["reason"] = "The new password must differ from the old one";
    send_msg_(hdl, message);
    return true;
  }
  // The same account password policy the admin console enforces.
  if (!PasswordPolicy::ValidAccountPassword(new_password)) {
    message["reason"] = PasswordPolicy::RuleText();
    send_msg_(hdl, message);
    return true;
  }
  RunCredentialWork(
      hdl, source_address, message,
      [this, hdl, account = *account, user_id, old_password, new_password,
       message]() -> std::function<void()> {
        const auto verified =
            device_db_manager_->VerifyAccount(account, old_password);
        return [this, hdl, account, user_id, new_password, reply = message,
                verified]() mutable {
          if (hdl.expired() ||
              transmission_manager_->GetUserId(hdl) != user_id)
            return;
          if (!verified) {
            reply["reason"] = "Incorrect account password";
            AuditLogin(account, BaseDeviceId(user_id), "password_changed", "",
                       "", "result=verify_failed");
            send_msg_(hdl, reply);
            return;
          }
          if (!device_db_manager_->ResetAccountPassword(account, new_password)) {
            reply["reason"] = "Failed to update password";
            send_msg_(hdl, reply);
            return;
          }
          // Every other device loses its exemptions: the new password is a new
          // trust anchor, so old bindings, keys, tickets and reconnect
          // credentials on this account are all invalidated. The initiating
          // device keeps its binding so the user is not thrown out mid-session.
          const auto keep = BaseDeviceId(user_id);
          for (const auto& device_id :
               device_db_manager_->GetAccountDevices(account)) {
            if (device_id == keep) continue;
            device_db_manager_->UnbindAccountDevice(device_id);
            device_db_manager_->ClearLoginPublicKey(device_id);
            device_db_manager_->RevokeReconnectCredential(device_id);
          }
          device_db_manager_->DeleteDeviceLoginTicketsForAccount(account, keep);
          AuditLogin(account, keep, "password_changed", "", "", "by=self");
          reply["status"] = "success";
          send_msg_(hdl, reply);
        };
      },
      dispatch);
  return true;
}

bool SignalNegotiation::client_info(websocketpp::connection_hdl hdl,
                                    const json& j) {
  std::string version;
  std::string platform;
  if (!GetStringField(j, "version", version) || version.empty() ||
      version.size() > 64) {
    LOG_ERROR("client_info missing or invalid field: version");
    return false;
  }
  if (!GetStringField(j, "platform", platform) || platform.empty() ||
      platform.size() > 32) {
    LOG_ERROR("client_info missing or invalid field: platform");
    return false;
  }

  const std::string user_id = transmission_manager_->GetUserId(hdl);
  if (user_id.empty()) {
    LOG_WARN("Ignore client_info from unauthenticated connection");
    return false;
  }

  if (!ShouldTrackClientInfo(user_id)) {
    return true;
  }

  if (!device_db_manager_->UpdateDeviceClientInfo(user_id, version,
                                                   platform)) {
    LOG_ERROR("Failed to store client information for [{}]", user_id);
    return false;
  }

  LOG_INFO("Client [{}] reports version [{}] on [{}]", user_id, version,
           platform);
  return true;
}

bool SignalNegotiation::leave_transmission(websocketpp::connection_hdl hdl,
                                           const json& j) {
  std::string transmission_id;
  std::string user_id;
  if (!GetStringField(j, "transmission_id", transmission_id) ||
      !GetStringField(j, "user_id", user_id)) {
    LOG_ERROR("leave_transmission missing required fields");
    return false;
  }

  if (user_id.empty() || transmission_id.empty() ||
      transmission_manager_->GetUserId(hdl) != user_id) {
    LOG_WARN("Reject leave request with unauthenticated sender");
    return false;
  }

  if (!transmission_manager_->IsConnectionInTransmission(hdl, transmission_id)) {
    LOG_WARN("Reject leave request outside an authorized transmission");
    return false;
  }

  std::vector<websocketpp::connection_hdl> recipients;
  for (const auto& id :
       transmission_manager_->GetAllUserIdOfTransmission(transmission_id)) {
    if (id != user_id) {
      const auto recipient =
          transmission_manager_->GetWsHandle(id, transmission_id);
      if (!recipient.expired()) recipients.push_back(recipient);
    }
  }

  if (transmission_manager_->IsHostOfTransmission(user_id, transmission_id)) {
    transmission_manager_->ReleaseTransmission(transmission_id);
    LOG_INFO("Release transmission [{}] due to host leaves", transmission_id);
  } else if (!transmission_manager_->ReleaseGuestFromTransmission(
                 user_id, transmission_id)) {
    return false;
  }

  deliveries_.erase({transmission_id, user_id});
  LOG_INFO("[{}] leaves transmission [{}]", user_id.c_str(),
           transmission_id.c_str());

  json message = {{"type", "user_leave_transmission"},
                  {"transmission_id", transmission_id},
                  {"user_id", user_id}};

  for (const auto& recipient : recipients) {
    send_msg_(recipient, message);
  }

  return true;
}

bool SignalNegotiation::disconnect_peer(websocketpp::connection_hdl hdl,
                                         const json& j) {
  std::string transmission_id;
  std::string user_id;
  std::string remote_user_id;
  if (!GetStringField(j, "transmission_id", transmission_id) ||
      !GetStringField(j, "user_id", user_id) ||
      !GetStringField(j, "remote_user_id", remote_user_id) ||
      !IsAuthorizedPeerSignal(hdl, user_id, remote_user_id, transmission_id) ||
      !transmission_manager_->IsHostOfTransmission(user_id, transmission_id)) {
    LOG_WARN("Reject unauthorized peer disconnect request");
    return false;
  }

  const auto recipient =
      transmission_manager_->GetWsHandle(remote_user_id, transmission_id);
  if (!transmission_manager_->ReleaseGuestFromTransmission(remote_user_id,
                                                          transmission_id)) {
    return false;
  }
  // Preserve the host and other guests. Existing clients already understand
  // this notification as closure of their connection to the named peer.
  send_msg_(recipient, {{"type", "user_leave_transmission"},
                        {"transmission_id", transmission_id},
                        {"user_id", user_id}});
  LOG_INFO("[{}] disconnected [{}] from transmission [{}]", user_id,
           remote_user_id, transmission_id);
  return true;
}

bool SignalNegotiation::query_user_id_list(websocketpp::connection_hdl hdl,
                                           const json& j,
                                           const std::string& source_address,
                                           const CredentialDispatch& dispatch) {
  std::string transmission_id_pwd;
  if (!GetStringField(j, "transmission_id", transmission_id_pwd)) {
    LOG_ERROR("query_user_id_list missing or invalid field: transmission_id");
    return false;
  }

  std::string transmission_id;
  std::string password;

  if (transmission_id_pwd.find("@") != std::string::npos) {
    transmission_id =
        transmission_id_pwd.substr(0, transmission_id_pwd.find("@"));
    password = transmission_id_pwd.substr(transmission_id_pwd.find("@") + 1);
  } else {
    transmission_id = transmission_id_pwd;
    password = "";
  }

  json failure = {{"type", "user_id_list"},
                  {"transmission_id", transmission_id},
                  {"user_id_list", json::array()},
                  {"status", "failed"}};
  if (hdl.expired() || transmission_manager_->GetUserId(hdl).empty()) {
    failure["reason"] = "Not authenticated";
    send_msg_(hdl, failure);
    return true;
  }
  auto on_verified = [this, hdl, transmission_id] {
    std::vector<std::string> user_id_list =
        transmission_manager_->GetAllUserIdOfTransmission(transmission_id);

    json message = {{"type", "user_id_list"},
                    {"transmission_id", transmission_id},
                    {"user_id_list", user_id_list},
                    {"status", "success"}};

    send_msg_(hdl, message);
  };
  // 同账号设备免密：控制器与目标设备绑定同一账号时跳过目标密码校验。
  // 同一账号是信任根，因此这里不看 password 是否为空：客户端即使带了密码
  // （例如用户上次输入的旧密码）也不会被拒绝，服务端根本不校验它。
  if (SameAccountControl(transmission_manager_->GetUserId(hdl),
                         transmission_id)) {
    on_verified();
    return true;
  }
  AuthenticateDevice(
      hdl, source_address, transmission_id, password, failure,
      DeviceAuthLimiter::Operation::MemberQuery, dispatch, on_verified);

  return true;
}

bool SignalNegotiation::join_transmission(websocketpp::connection_hdl hdl,
                                          const json& j,
                                          const std::string& source_address,
                                          const CredentialDispatch& dispatch) {
  std::string transmission_id_pwd;
  if (!GetStringField(j, "transmission_id", transmission_id_pwd)) {
    LOG_ERROR("join_transmission missing or invalid field: transmission_id");
    return false;
  }

  std::string transmission_id;
  std::string password;

  if (transmission_id_pwd.find("@") != std::string::npos) {
    transmission_id =
        transmission_id_pwd.substr(0, transmission_id_pwd.find("@"));
    password = transmission_id_pwd.substr(transmission_id_pwd.find("@") + 1);
  } else {
    transmission_id = transmission_id_pwd;
    password = "";
  }

  std::string user_id;
  if (!GetStringField(j, "user_id", user_id) || user_id.empty()) {
    LOG_ERROR("join_transmission missing or invalid field: user_id");
    return false;
  }

  json failure = {{"type", "user_join_transmission"},
                  {"transmission_id", transmission_id},
                  {"status", "failed"}};
  if (hdl.expired() || transmission_manager_->GetUserId(hdl) != user_id) {
    SetFailure(failure, "NOT_AUTHENTICATED", "Not authenticated");
    send_msg_(hdl, failure);
    return true;
  }
  std::string request_id;
  if (j.contains("request_id") && (!GetStringField(j, "request_id", request_id) ||
      request_id.empty() || request_id.size() > 64)) return false;
  if (!request_id.empty()) failure["request_id"] = request_id;
  const auto previous = deliveries_.find({transmission_id, user_id});
  if (previous != deliveries_.end() && !request_id.empty()) {
    const auto& delivery = previous->second;
    const auto host = transmission_manager_->GetWsHandle(transmission_id);
    if (delivery.request_id == request_id && !hdl.owner_before(delivery.guest) &&
        !delivery.guest.owner_before(hdl) && !host.owner_before(delivery.host) &&
        !delivery.host.owner_before(host) &&
        (delivery.status == Delivery::Status::TimedOut ||
         transmission_manager_->IsConnectionInTransmission(hdl, transmission_id))) {
      if (delivery.status == Delivery::Status::TimedOut) {
        failure["error_code"] = "REMOTE_UNRESPONSIVE";
        failure["reason"] = "Remote did not respond";
        send_msg_(hdl, failure);
      } else if (delivery.status != Delivery::Status::Waiting) {
        send_msg_(hdl, {{"type", "join_delivery"}, {"request_id", request_id},
            {"transmission_id", transmission_id},
            {"status", delivery.status == Delivery::Status::Received ? "received" : "checking"}});
      }
      return true;
    }
  }
  auto on_verified = [this, hdl, transmission_id, user_id, request_id] {
    std::string host_id =
        transmission_manager_->GetHostIdOfTransmission(transmission_id);
    websocketpp::connection_hdl host_hdl =
        transmission_manager_->GetWsHandle(host_id);

    if (host_id.empty() || host_hdl.expired()) {
      LOG_WARN("Remote [{}] is unavailable, cannot join transmission",
               transmission_id.c_str());
      json message = {{"type", "user_join_transmission"},
                      {"transmission_id", transmission_id},
                      {"status", "failed"}};
      SetFailure(message, "REMOTE_UNAVAILABLE", "Remote unavailable");
      send_msg_(hdl, message);
      return;
    }

    const DeliveryKey key{transmission_id, user_id};
    if (!transmission_manager_->BindGuestToTransmission(
            user_id, transmission_id, hdl)) {
      LOG_WARN("Reject connection request without a valid guest binding");
      return;
    }

    // Also confirm an existing legacy routing entry restored at startup;
    // binding that entry does not emit a new session callback.
    std::string generation;
    device_db_manager_->StartRemoteControlSession(transmission_id, host_id,
                                                  user_id, &generation);

    // Address book: this account actively reached that device. Incoming
    // connections stay local to the target client, so only the controller's
    // account records a row. A member row keeps its relation and just gets a
    // fresher last_connected_at.
    if (const auto controller_account =
            device_db_manager_->GetAccountOfDevice(BaseDeviceId(user_id))) {
      device_db_manager_->UpsertAccountContact(
          *controller_account, BaseDeviceId(host_id), "visited", 0);
    }

    json message = {{"type", "user_join_transmission"},
                    {"transmission_id", transmission_id},
                    {"user_id", user_id},
                    {"status", "success"}};

    deliveries_.erase(key);
    if (!request_id.empty()) {
      const auto id = std::to_string(++delivery_sequence_);
      deliveries_.emplace(key, Delivery{hdl, host_hdl, request_id, id,
                                         std::chrono::steady_clock::now()});
      message["delivery_id"] = id;
    }
    if (!generation.empty()) message["route_generation"] = generation;
    if (recovery_) recovery_->Issue(transmission_id, host_id, user_id, hdl);
    AddConnectionIceConfig(message, host_id);
    send_msg_(host_hdl, message);
  };
  // 同账号设备免密：控制器与目标设备绑定同一账号时跳过目标密码校验。
  // 账号即信任根，密码在此完全不被读取，也不再要求为空。
  if (SameAccountControl(user_id, transmission_id)) {
    on_verified();
    return true;
  }
  if (password.empty() && ValidDeviceCredentials(transmission_id, password)) {
    // Older desktops probe with ID@ to open their password dialog. This is
    // not a password guess: never read the target record, spend a credential
    // worker slot, or consume a failure budget for it.
    SetFailure(failure, "PASSWORD_REQUIRED", "Password required");
    send_msg_(hdl, failure);
    return true;
  }
  AuthenticateDevice(
      hdl, source_address, transmission_id, password, failure,
      DeviceAuthLimiter::Operation::RemoteConnection, dispatch, on_verified);

  return true;
}

bool SignalNegotiation::ConfirmDelivery(const DeliveryKey& key,
    websocketpp::connection_hdl host, const std::string& delivery_id) {
  auto it = deliveries_.find(key);
  if (it == deliveries_.end()) return false;
  auto& d = it->second;
  if (d.status == Delivery::Status::Received || d.status == Delivery::Status::TimedOut ||
      host.owner_before(d.host) || d.host.owner_before(host) ||
      (!delivery_id.empty() && delivery_id != d.delivery_id) ||
      !transmission_manager_->IsConnectionInTransmission(d.guest, key.first) ||
      !transmission_manager_->IsConnectionInTransmission(host, key.first)) return false;
  d.status = Delivery::Status::Received;
  ++receipts_;
  if (receipt_times_ms_.size() < 8192)
    receipt_times_ms_.push_back(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - d.started).count());
  send_msg_(d.guest, {{"type", "join_delivery"}, {"status", "received"},
                      {"request_id", d.request_id}, {"transmission_id", key.first}});
  return true;
}

bool SignalNegotiation::JoinReceipt(websocketpp::connection_hdl host, const json& j) {
  std::string tx, guest, id;
  if (GetStringField(j, "transmission_id", tx) && GetStringField(j, "user_id", guest) &&
      GetStringField(j, "delivery_id", id) && !id.empty())
    return ConfirmDelivery({tx, guest}, host, id);
  return false;
}

bool SignalNegotiation::FirstFrame(websocketpp::connection_hdl guest, const json& j) {
  std::string tx, request;
  const auto ms = j.find("elapsed_ms");
  if (!GetStringField(j, "transmission_id", tx) || !GetStringField(j, "request_id", request) ||
      ms == j.end() || !ms->is_number_integer() || *ms < 0 || *ms > 3600000) return false;
  auto it = deliveries_.find({tx, transmission_manager_->GetUserId(guest)});
  if (it == deliveries_.end()) return false;
  auto& d = it->second;
  if (d.guest.owner_before(guest) || guest.owner_before(d.guest) || d.request_id != request ||
      d.status != Delivery::Status::Received || d.first_frame ||
      !transmission_manager_->IsConnectionInTransmission(guest, tx)) return false;
  d.first_frame = true;
  ++first_frames_;
  if (frame_times_ms_.size() < 8192) frame_times_ms_.push_back(ms->get<int64_t>());
  return true;
}

void SignalNegotiation::LogDeliveryDiagnostics() {
  const auto p95 = [](std::vector<int64_t>& samples) {
    if (samples.empty()) return int64_t{-1};
    const auto rank = (samples.size() * 95 + 99) / 100 - 1;
    std::nth_element(samples.begin(), samples.begin() + rank, samples.end());
    return samples[rank];
  };
  LOG_INFO("Join delivery: forwarded_total={} received_total={} unresponsive_total={} "
           "first_frame_total={} receipt_samples={} receipt_p95_ms={} "
           "first_frame_samples={} join_to_first_frame_p95_ms={}", delivery_sequence_,
           receipts_, delivery_timeouts_, first_frames_, receipt_times_ms_.size(),
           p95(receipt_times_ms_), frame_times_ms_.size(), p95(frame_times_ms_));
  receipt_times_ms_.clear();
  frame_times_ms_.clear();
}

void SignalNegotiation::TickJoinDeliveries(
    const std::function<void(websocketpp::connection_hdl)>& probe) {
  using namespace std::chrono;
  const auto now = steady_clock::now();
  for (auto it = deliveries_.begin(); it != deliveries_.end();) {
    const auto& [tx, guest] = it->first;
    auto& d = it->second;
    const auto age = now - d.started;
    if (d.guest.expired() || (d.status == Delivery::Status::TimedOut && age >= seconds(60))) {
      it = deliveries_.erase(it);
      continue;
    }
    if (age < seconds(3) || d.status == Delivery::Status::TimedOut) { ++it; continue; }
    const bool bound = transmission_manager_->IsConnectionInTransmission(d.guest, tx);
    if (d.status == Delivery::Status::Received) {
      // Keep the idempotency key for the lifetime of the current route.
      if (!bound) it = deliveries_.erase(it);
      else ++it;
      continue;
    }
    if (transmission_manager_->GetUserId(d.guest) != guest) {
      it = deliveries_.erase(it);
      continue;
    }
    if (age >= seconds(10) || !bound || d.host.expired()) {
      if (bound) transmission_manager_->ReleaseGuestFromTransmission(guest, tx);
      send_msg_(d.guest, {{"type", "user_join_transmission"}, {"status", "failed"},
          {"transmission_id", tx}, {"request_id", d.request_id},
          {"error_code", "REMOTE_UNRESPONSIVE"}, {"reason", "Remote did not respond"}});
      ++delivery_timeouts_;
      d.status = Delivery::Status::TimedOut;
      ++it;
      continue;
    }
    if (d.status == Delivery::Status::Waiting) {
      d.status = Delivery::Status::Checking;
      probe(d.host);
      send_msg_(d.guest, {{"type", "join_delivery"}, {"status", "checking"},
          {"request_id", d.request_id}, {"transmission_id", tx}});
    }
    ++it;
  }
}

bool SignalNegotiation::offer(websocketpp::connection_hdl hdl, const json& j) {
  std::string transmission_id;
  std::string remote_user_id;
  std::string user_id;
  if (!GetStringField(j, "transmission_id", transmission_id) ||
      !GetStringField(j, "remote_user_id", remote_user_id) ||
      !GetStringField(j, "user_id", user_id)) {
    LOG_ERROR("offer missing required fields");
    return false;
  }

  if (!IsAuthorizedPeerSignal(hdl, user_id, remote_user_id, transmission_id)) {
    LOG_WARN("Reject offer outside an authorized transmission");
    return false;
  }

  websocketpp::connection_hdl destination_hdl =
      transmission_manager_->GetWsHandle(remote_user_id, transmission_id);

  std::string sdp;
  if (GetStringField(j, "sdp", sdp)) {
    json message = {
        {"type", "offer"},
        {"transmission_id", transmission_id},
        {"remote_user_id", user_id},
        {"sdp", sdp},
    };
    const auto guest = transmission_manager_->IsHostOfTransmission(user_id, transmission_id)
                           ? remote_user_id : user_id;
    const auto generation =
        device_db_manager_->SessionRouteGeneration(transmission_id, guest);
    if (!generation.empty()) message["route_generation"] = generation;
    if (!sdp.empty() && !receipt_hosts_.count(hdl))
      ConfirmDelivery({transmission_id, remote_user_id}, hdl, {});
    AddConnectionIceConfig(message, remote_user_id);
    LOG_INFO("[{}] send offer to [{}]", user_id, remote_user_id);
    send_msg_(destination_hdl, message);

  } else {
    LOG_ERROR("Invalid offer msg");
  }

  return true;
}

bool SignalNegotiation::session_route(websocketpp::connection_hdl hdl, const json& j) {
  const auto user = transmission_manager_->GetUserId(hdl);
  std::string tx, peer, generation, route;
  if (user.empty() || !GetStringField(j, "transmission_id", tx) ||
      !GetStringField(j, "remote_user_id", peer) ||
      !GetStringField(j, "route_generation", generation) ||
      !GetStringField(j, "route", route) || user == peer ||
      tx.size() > 128 || peer.size() > 128) return false;
  // If the join has a live socket grant, reject reports from superseded sockets.
  const auto bound = transmission_manager_->GetWsHandle(user, tx);
  if (!bound.expired() && (hdl.owner_before(bound) || bound.owner_before(hdl))) return false;
  device_db_manager_->UpdateSessionRoute(tx, user, peer, generation, route);
  return true;
}

bool SignalNegotiation::answer(websocketpp::connection_hdl hdl, const json& j) {
  std::string transmission_id;
  std::string remote_user_id;
  std::string user_id;
  if (!GetStringField(j, "transmission_id", transmission_id) ||
      !GetStringField(j, "remote_user_id", remote_user_id) ||
      !GetStringField(j, "user_id", user_id)) {
    LOG_ERROR("answer missing required fields");
    return false;
  }

  if (!IsAuthorizedPeerSignal(hdl, user_id, remote_user_id, transmission_id)) {
    LOG_WARN("Reject answer outside an authorized transmission");
    return false;
  }

  websocketpp::connection_hdl destination_hdl =
      transmission_manager_->GetWsHandle(remote_user_id, transmission_id);

  std::string sdp;
  if (GetStringField(j, "sdp", sdp)) {
    json message = {{"type", "answer"},
                    {"sdp", sdp},
                    {"remote_user_id", user_id},
                    {"transmission_id", transmission_id}};
    LOG_INFO("[{}] send answer to [{}]", user_id, remote_user_id);
    send_msg_(destination_hdl, message);
  } else {
    LOG_ERROR("Invalid answer msg");
  }

  return true;
}

bool SignalNegotiation::new_candidate(websocketpp::connection_hdl hdl,
                                      const json& j) {
  std::string transmission_id;
  std::string candidate;
  std::string user_id;
  std::string remote_user_id;
  if (!GetStringField(j, "transmission_id", transmission_id) ||
      !GetStringField(j, "sdp", candidate) ||
      !GetStringField(j, "user_id", user_id) ||
      !GetStringField(j, "remote_user_id", remote_user_id)) {
    LOG_ERROR("new_candidate missing required fields");
    return false;
  }

  if (!IsAuthorizedPeerSignal(hdl, user_id, remote_user_id, transmission_id)) {
    LOG_WARN("Reject candidate outside an authorized transmission");
    return false;
  }

  websocketpp::connection_hdl destination_hdl =
      transmission_manager_->GetWsHandle(remote_user_id, transmission_id);

  // LOG_INFO("send candidate [{}]", candidate.c_str());
  json message = {{"type", "new_candidate"},
                  {"sdp", candidate},
                  {"remote_user_id", user_id},
                  {"transmission_id", transmission_id}};
  if (!CopyOptionalIceUfrag(j, message)) {
    LOG_WARN("new_candidate has an invalid ICE username fragment");
    return false;
  }
  send_msg_(destination_hdl, message);

  return true;
}

bool SignalNegotiation::new_candidate_mid(websocketpp::connection_hdl hdl,
                                          const json& j) {
  std::string transmission_id;
  std::string user_id;
  std::string remote_user_id;
  std::string candidate;
  std::string mid;
  if (!GetStringField(j, "transmission_id", transmission_id) ||
      !GetStringField(j, "user_id", user_id) ||
      !GetStringField(j, "remote_user_id", remote_user_id) ||
      !GetStringField(j, "candidate", candidate) ||
      !GetStringField(j, "mid", mid)) {
    LOG_ERROR("new_candidate_mid missing required fields");
    return false;
  }

  if (!IsAuthorizedPeerSignal(hdl, user_id, remote_user_id, transmission_id)) {
    LOG_WARN("Reject candidate outside an authorized transmission");
    return false;
  }

  websocketpp::connection_hdl destination_hdl =
      transmission_manager_->GetWsHandle(remote_user_id, transmission_id);

  // LOG_INFO("send candidate [{}]", candidate.c_str());
  json message = {{"type", "new_candidate_mid"},
                  {"remote_user_id", user_id},
                  {"transmission_id", transmission_id},
                  {"candidate", candidate},
                  {"mid", mid}};
  if (!CopyOptionalIceUfrag(j, message)) {
    LOG_WARN("new_candidate_mid has an invalid ICE username fragment");
    return false;
  }
  send_msg_(destination_hdl, message);

  return true;
}

bool SignalNegotiation::change_password(websocketpp::connection_hdl hdl,
                                        const json& j,
                                        const std::string& source_address,
                                        const CredentialDispatch& dispatch) {
  json message = {{"type", "change_password"}, {"status", "fail"}};
  std::string request_id;
  if (!GetStringField(j, "request_id", request_id) || request_id.empty() ||
      request_id.size() > 128 || request_id.find('\0') != std::string::npos) {
    message["reason"] = "Missing or invalid request ID";
    send_msg_(hdl, message);
    return true;
  }
  message["request_id"] = request_id;
  const std::string user_id = transmission_manager_->GetUserId(hdl);
  message["user_id"] = user_id;
  std::string password_kind = "temporary";
  bool kind_explicit = false;
  if (j.contains("password_kind") && !j["password_kind"].is_null()) {
    if (!GetStringField(j, "password_kind", password_kind) ||
        (password_kind != "temporary" && password_kind != "permanent")) {
      message["reason"] = "Invalid password_kind";
      send_msg_(hdl, message);
      return true;
    }
    kind_explicit = true;
  }
  std::string new_password;
  if (user_id.empty()) {
    message["reason"] = "Not authenticated";
  } else if (user_id.rfind("C-", 0) == 0 || IsTemporaryControllerId(user_id)) {
    message["reason"] = "Password changes are not allowed for this identity";
  } else if (!GetStringField(j, "new_password", new_password) ||
             !ValidPasswordForKind(new_password, password_kind, kind_explicit)) {
    message["reason"] = kind_explicit && password_kind == "permanent"
        ? "Permanent password must be 8-64 characters with upper, lower and digit"
        : "Temporary password must be exactly 6 alphanumeric characters";
  } else {
    // Include the kind in the cache key so the same request ID can address
    // each slot independently without replaying the other's response.
    const auto cache_key = request_id + ":" + password_kind + ":" + user_id;
    const auto fingerprint = PasswordFingerprint(new_password);
    {
      std::lock_guard<std::mutex> lock(password_change_mutex_);
      const auto cached = password_change_results_.find(cache_key);
      if (cached != password_change_results_.end()) {
        if (cached->second.password_fingerprint == fingerprint)
          message = cached->second.response;
        else
          message["reason"] = "Request ID was already used";
        send_msg_(hdl, message);
        return true;
      }
    }
    const auto permanent = password_kind == "permanent";
    const auto record = permanent
        ? device_db_manager_->ReadPermanentPassword(user_id)
        : device_db_manager_->ReadPassword(user_id);
    RunCredentialWork(
        hdl, source_address, message,
        [this, hdl, user_id, new_password, record, message, cache_key,
         fingerprint, password_kind, permanent]() -> std::function<void()> {
          const auto replacement = DevicePassword::Hash(new_password);
          return [this, hdl, user_id, record, replacement, message = message,
                  cache_key, fingerprint, password_kind, permanent]() mutable {
            if (hdl.expired() ||
                transmission_manager_->GetUserId(hdl) != user_id)
              return;
            std::lock_guard<std::mutex> lock(password_change_mutex_);
            const auto cached = password_change_results_.find(cache_key);
            if (cached != password_change_results_.end()) {
              if (cached->second.password_fingerprint == fingerprint)
                message = cached->second.response;
              else
                message["reason"] = "Request ID was already used";
            } else if (!record || !replacement ||
                       !(permanent
                             ? device_db_manager_->CommitPermanentPassword(
                                   user_id, *record, *replacement)
                             : device_db_manager_->CommitPassword(
                                   user_id, *record, *replacement))) {
              message["reason"] = "Failed to update password";
            } else {
              message["status"] = "success";
              password_change_results_.emplace(
                  cache_key, PasswordChangeResult{fingerprint, message});
              password_change_result_order_.push_back(cache_key);
              while (password_change_result_order_.size() > 4096) {
                password_change_results_.erase(
                    password_change_result_order_.front());
                password_change_result_order_.pop_front();
              }
              LOG_INFO("Authenticated client [{}] changed its {} device password",
                       user_id, password_kind);
            }
            send_msg_(hdl, message);
          };
        },
        dispatch);
    return true;
  }
  send_msg_(hdl, message);
  return true;
}

void SignalNegotiation::ForgetPasswordChangeResults(const std::string& device_id) {
  std::lock_guard<std::mutex> lock(password_change_mutex_);
  const auto suffix = ":" + device_id;
  for (auto it = password_change_result_order_.begin();
       it != password_change_result_order_.end();) {
    if (it->size() >= suffix.size() &&
        it->compare(it->size() - suffix.size(), suffix.size(), suffix) == 0) {
      password_change_results_.erase(*it);
      it = password_change_result_order_.erase(it);
    } else ++it;
  }
}

bool SignalNegotiation::turn_credentials(websocketpp::connection_hdl hdl,
                                         const json& j) {
  (void)j;
  json message = {{"type", "turn_credentials"}};
  const std::string user_id = transmission_manager_->GetUserId(hdl);
  if (user_id.empty()) {
    message["status"] = "fail";
    message["reason"] = "Not authenticated";
  } else if (AddTurnCredentials(message, user_id)) {
    message["status"] = "success";
  } else {
    message["status"] = "fail";
    message["reason"] = "TURN credentials are not configured";
  }
  send_msg_(hdl, message);
  return true;
}

void SignalNegotiation::OnTemporaryControllerDisconnect(
    const std::string& user_id) {
  // Extract pure user_id (remove password part if exists)
  std::string pure_user_id = user_id;
  size_t at_pos = user_id.find("@");
  if (at_pos != std::string::npos) {
    pure_user_id = user_id.substr(0, at_pos);
  }

  // Remove the temporary identity, presence and associations together after
  // session release/logout. Daily activity survives the WebSocket disconnect.
  if (IsTemporaryControllerId(pure_user_id)) {
    if (!device_db_manager_->RemoveDevice(pure_user_id)) {
      LOG_WARN("Failed to remove temporary controller [{}] from database",
               pure_user_id);
    }
  }
}
