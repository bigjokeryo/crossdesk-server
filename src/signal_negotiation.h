/*
 * @Author: DI JUNKUN
 * @Date: 2025-06-26
 * Copyright (c) 2025 by DI JUNKUN, All Rights Reserved.
 */

#ifndef _SIGNAL_NEGOTIATION_H_
#define _SIGNAL_NEGOTIATION_H_

#include <chrono>
#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <nlohmann/json.hpp>
#include <string>
#include <unordered_map>

#include "device_auth_limiter.h"
#include "device_db_manager.h"
#include "ice_server_config_issuer.h"
#include "transmission_manager.h"
#include "turn_credentials.h"

using nlohmann::json;
class SessionRecovery;
class CaptchaService;

// 服务端连接授权码配置。默认关闭，保持现有部署和测试行为不变。
struct AuthCodeConfig {
  bool enabled = false;
  std::string code;

  // 从环境变量读取配置；启用但码为空或非法时抛 std::invalid_argument。
  static AuthCodeConfig FromEnvironment();
  // 顶层 server_auth_code 是否匹配；未启用时直接通过。
  bool Accepts(const json& request) const;
};

class SignalNegotiation {
 public:
  // Run computation on a credential worker; run its returned continuation on
  // the application worker after checking that the connection is still alive.
  using CredentialWork = std::function<std::function<void()>()>;
  // Admission is invoked only with a reserved execution slot, never on enqueue.
  // Expiry sends the original protocol's failure response for legacy clients.
  using CredentialDispatch = std::function<bool(
      CredentialWork, std::function<int()>, std::function<void()>)>;
  SignalNegotiation(
      std::shared_ptr<TransmissionManager> transmission_manager,
      DeviceDBManager* device_db,
      std::shared_ptr<TurnCredentialIssuer> turn_credential_issuer = nullptr,
      std::shared_ptr<IceServerConfigIssuer> ice_config_issuer = nullptr,
      std::shared_ptr<DeviceAuthLimiter> device_auth_limiter = nullptr,
      size_t source_credential_limit = 60,
      AuthCodeConfig auth_code_config = AuthCodeConfig{});
  ~SignalNegotiation();

  void SetSendMsgCallback(
      std::function<void(websocketpp::connection_hdl, json)> send_msg) {
    send_msg_ = std::move(send_msg);
  }

  // Revoking a device must also drop its signaling connection; the server owns
  // the websocket registry, so negotiation only asks for the close.
  void SetCloseConnectionCallback(
      std::function<void(websocketpp::connection_hdl, const char*)>
          close_connection) {
    close_connection_ = std::move(close_connection);
  }

  // Returns true for synchronous success. With a dispatcher, success is
  // reported by on_login after binding, never when work is merely queued.
  bool login_user(websocketpp::connection_hdl hdl, const json& j,
                  const std::string& source_address = "",
                  const CredentialDispatch& dispatch = {},
                  std::function<void()> on_login = {});
  bool leave_transmission(websocketpp::connection_hdl hdl, const json& j);
  bool disconnect_peer(websocketpp::connection_hdl hdl, const json& j);
  bool query_user_id_list(websocketpp::connection_hdl hdl, const json& j,
                          const std::string& source_address = "",
                          const CredentialDispatch& dispatch = {});
  bool join_transmission(websocketpp::connection_hdl hdl, const json& j,
                         const std::string& source_address = "",
                         const CredentialDispatch& dispatch = {});
  void TickJoinDeliveries(const std::function<void(websocketpp::connection_hdl)>& probe);
  void ForgetSignalingHandle(websocketpp::connection_hdl hdl);
  bool FirstFrame(websocketpp::connection_hdl guest, const json& report);
  void LogDeliveryDiagnostics();
  bool JoinReceipt(websocketpp::connection_hdl host, const json& receipt);
  bool offer(websocketpp::connection_hdl hdl, const json& j);
  bool session_route(websocketpp::connection_hdl hdl, const json& j);
  bool answer(websocketpp::connection_hdl hdl, const json& j);
  bool new_candidate(websocketpp::connection_hdl hdl, const json& j);
  bool new_candidate_mid(websocketpp::connection_hdl hdl, const json& j);
  bool change_password(websocketpp::connection_hdl hdl, const json& j,
                       const std::string& source_address = "",
                       const CredentialDispatch& dispatch = {});
  bool turn_credentials(websocketpp::connection_hdl hdl, const json& j);
  bool client_info(websocketpp::connection_hdl hdl, const json& j);
  bool revoke_reconnect_credential(websocketpp::connection_hdl hdl);
  // Account-management messages (available once the gate has passed).
  bool update_contact(websocketpp::connection_hdl hdl, const json& j);
  bool contacts_sync(websocketpp::connection_hdl hdl, const json& j);
  bool delete_contact(websocketpp::connection_hdl hdl, const json& j);
  bool list_devices(websocketpp::connection_hdl hdl, const json& j);
  bool revoke_device(websocketpp::connection_hdl hdl, const json& j);
  bool change_account_password(websocketpp::connection_hdl hdl, const json& j,
                               const std::string& source_address = "",
                               const CredentialDispatch& dispatch = {});
  void OnTemporaryControllerDisconnect(const std::string& user_id);
  void ForgetPasswordChangeResults(const std::string& device_id);
  void SetSessionRecovery(SessionRecovery* recovery) { recovery_ = recovery; }
  void SetCaptchaService(std::shared_ptr<CaptchaService> captcha) {
    captcha_service_ = std::move(captcha);
  }
  std::shared_ptr<DeviceAuthLimiter> AuthLimiter() const { return device_auth_limiter_; }

  // Server-side account gate: a deployment is account-gated while at least one
  // account exists (cached for a few seconds). Connections are only marked
  // verified after a successful login whose account credentials passed.
  bool AccountsEnabled() const;
  bool IsAccountVerified(websocketpp::connection_hdl hdl) const;
  // True when both endpoints belong to the same account (password-free
  // control). Controller id may be a C- clone; the base id is used.
  bool SameAccountControl(const std::string& controller_user_id,
                          const std::string& target_id) const;

 private:
  struct PasswordChangeResult {
    std::string password_fingerprint;
    json response;
  };

  bool IsAuthorizedPeerSignal(websocketpp::connection_hdl hdl,
                              const std::string& user_id,
                              const std::string& remote_user_id,
                              const std::string& transmission_id) const;
  bool AddTurnCredentials(json& message, const std::string& user_id) const;
  void AddLoginIceConfig(json& message, const json& request,
                         const std::string& user_id) const;
  void AddConnectionIceConfig(json& message, const std::string& user_id) const;
  void AuthenticateDevice(websocketpp::connection_hdl hdl,
                          const std::string& source_address,
                          const std::string& device_id,
                          const std::string& password, json failure,
                          DeviceAuthLimiter::Operation operation,
                          const CredentialDispatch& dispatch,
                          std::function<void()> on_verified,
                          const std::string& bind_login_key = "");
  bool CompleteLogin(websocketpp::connection_hdl hdl, const json& request,
                     const std::string& host_id,
                     const DeviceCredential& credential, bool registration,
                     std::optional<int64_t> reconnect_expires = std::nullopt,
                     const std::string& verified_login_key = "",
                     const std::string& source_address = "");  void RegisterDevice(websocketpp::connection_hdl hdl,
                       const std::string& source, const std::string& kind,
                       json failure, const CredentialDispatch& dispatch,
                       std::function<void(const DeviceCredential&, bool)> finish,
                       const std::string& login_public_key = "");
  bool LoginWithKey(websocketpp::connection_hdl hdl, const json& request,
                    const std::string& source, const CredentialDispatch& dispatch,
                    std::function<void()> on_login);
  void RunCredentialWork(websocketpp::connection_hdl hdl,
                         const std::string& source_address, json failure,
                         CredentialWork work,
                         const CredentialDispatch& dispatch);

  std::shared_ptr<TransmissionManager> transmission_manager_;
  DeviceDBManager* device_db_manager_;
  std::shared_ptr<TurnCredentialIssuer> turn_credential_issuer_;
  std::shared_ptr<IceServerConfigIssuer> ice_config_issuer_;
  std::shared_ptr<DeviceAuthLimiter> device_auth_limiter_;
  AuthCodeConfig auth_code_config_;
  CredentialWorkLimiter credential_work_limiter_;
  struct LoginChallenge {
    std::string id, public_key, nonce;
    std::chrono::steady_clock::time_point expires;
  };
  // Application-worker owned; challenges belong to connections, never to an ID.
  std::map<websocketpp::connection_hdl, LoginChallenge,
           std::owner_less<websocketpp::connection_hdl>> login_challenges_;
  std::chrono::steady_clock::time_point next_login_challenge_cleanup_{};
  CredentialWorkLimiter key_login_limiter_{DeviceAuthLimiter::Clock::now, 120};
  std::function<void(websocketpp::connection_hdl, json)> send_msg_;
  std::function<void(websocketpp::connection_hdl, const char*)>
      close_connection_;
  std::mutex password_change_mutex_;
  std::unordered_map<std::string, PasswordChangeResult>
      password_change_results_;
  std::deque<std::string> password_change_result_order_;
  struct Delivery {
    websocketpp::connection_hdl guest, host;
    std::string request_id, delivery_id;
    std::chrono::steady_clock::time_point started;
    enum class Status { Waiting, Checking, Received, TimedOut };
    Status status = Status::Waiting;
    bool first_frame = false;
  };
  using DeliveryKey = std::pair<std::string, std::string>;  // transmission, guest ID
  std::map<DeliveryKey, Delivery> deliveries_;  // Application worker only.
  uint64_t delivery_sequence_ = 0, receipts_ = 0, delivery_timeouts_ = 0, first_frames_ = 0;
  std::vector<int64_t> frame_times_ms_, receipt_times_ms_;
  std::set<websocketpp::connection_hdl, std::owner_less<websocketpp::connection_hdl>> receipt_hosts_;
  void AddLoginCapabilities(websocketpp::connection_hdl hdl, const json& request, json& reply);
  bool ConfirmDelivery(const DeliveryKey& key, websocketpp::connection_hdl host,
                       const std::string& delivery_id);
  // Application-worker owned: per-connection account verification state.
  void MarkAccountVerified(websocketpp::connection_hdl hdl);
  void ApplyAccountGate(websocketpp::connection_hdl hdl, const json& request,
                        const std::string& device_id, json& message);
  // Bind the transmission->host routing entry, but only for a login that passed
  // the account gate. A rejected gate must leave no host binding behind,
  // otherwise joiners are routed to a connection whose signals are all dropped.
  void BindHostIfAccountVerified(websocketpp::connection_hdl hdl,
                                 const std::string& host_id);
  std::map<websocketpp::connection_hdl, bool,
           std::owner_less<websocketpp::connection_hdl>> account_verified_;
  mutable int account_cache_count_ = -1;
  mutable std::chrono::steady_clock::time_point account_cache_time_{};
  SessionRecovery* recovery_ = nullptr;
  std::shared_ptr<CaptchaService> captcha_service_;
  // Device tickets outlive a single connection: a device that solved the puzzle
  // once may reconnect for the ticket lifetime without solving it again.
  struct CaptchaGate {
    std::string device_id;
    bool used_device_ticket = false;
    int64_t ticket_expires_at = 0;
  };
  // Application-worker owned, keyed by connection: a gate result belongs to one
  // login attempt and is dropped once that attempt completes or fails.
  std::map<websocketpp::connection_hdl, CaptchaGate,
           std::owner_less<websocketpp::connection_hdl>> captcha_gates_;
  // Returns false when the gate rejected the login; failure is then filled with
  // the CAPTCHA_REQUIRED reply. On success the outcome is remembered for
  // CompleteLogin, which issues or renews the long-lived device ticket.
  bool ApplyDeviceCaptchaGate(websocketpp::connection_hdl hdl,
                              const std::string& device_id, const json& request,
                              const std::string& source_address, json& failure);  // Called once a login has been fully authorized: issue a fresh long-lived
  // ticket for a device that just solved a puzzle, or renew an existing one,
  // then record the login in the audit trail.
  void FinishLoginTicket(websocketpp::connection_hdl hdl, json& message,
                         const std::string& device_id,
                         const std::string& login_public_key,
                         const std::string& source_address);
  int DeviceTicketDays() const;
  void AuditLogin(const std::string& account_username,
                  const std::string& device_id, const std::string& event,
                  const std::string& source_address,
                  const std::string& client_platform,
                  const std::string& detail = "");
  // Contact list in the shape the clients consume, with liveness attached.
  json BuildContactList(const std::string& account_username);
};

#endif
