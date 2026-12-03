#include "signal_negotiation.h"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "device_db_manager.h"
#include "transmission_manager.h"

int main() {
  int failures = 0;

  auto expect = [&failures](bool condition, const std::string& message) {
    if (!condition) {
      std::cerr << "FAIL: " << message << std::endl;
      ++failures;
    }
  };

  const auto db_path =
      std::filesystem::temp_directory_path() /
      ("crossdesk_signal_negotiation_test_" +
       std::to_string(std::chrono::steady_clock::now()
                          .time_since_epoch()
                          .count()) +
       ".db");

  {
    DeviceDBManager db(db_path.string());
    DeviceCredential offline_host = db.AddDevice("", "");
    expect(!offline_host.device_id.empty(), "test host device is registered");
    expect(!offline_host.password.empty(), "test host password is registered");

    auto transmission = std::make_shared<TransmissionManager>();
    auto turn_issuer = std::make_shared<TurnCredentialIssuer>(
        "test-turn-secret", "turn.example.com", 3478, 3600);
    SignalNegotiation negotiation(transmission, &db, turn_issuer);

    std::vector<json> sent_messages;
    auto requester_connection = std::make_shared<int>(1);
    websocketpp::connection_hdl requester_hdl(requester_connection);
    transmission->BindUserToWsHandle("C-controller", requester_hdl);
    negotiation.SetSendMsgCallback(
        [&](websocketpp::connection_hdl, json message) {
          sent_messages.push_back(message);
        });

    json request = {
        {"type", "join_transmission"},
        {"user_id", "C-controller"},
        {"transmission_id", offline_host.device_id + "@" +
                                offline_host.password},
    };

    negotiation.join_transmission(requester_hdl, request);

    expect(sent_messages.size() == 1,
           "offline host join sends one failure response to requester");
    if (!sent_messages.empty()) {
      expect(sent_messages[0].value("type", "") == "user_join_transmission",
             "offline host join response has user_join_transmission type");
      expect(sent_messages[0].value("status", "") == "failed",
             "offline host join response fails");
      expect(sent_messages[0].value("reason", "") == "Remote unavailable",
             "offline host join response reports remote unavailable");
    }

    sent_messages.clear();
    auto attacker_connection = std::make_shared<int>(2);
    websocketpp::connection_hdl attacker_hdl(attacker_connection);
    json login_with_wrong_password = {
        {"type", "login"},
        {"user_id", offline_host.device_id + "@attacker-password"},
    };

    negotiation.login_user(attacker_hdl, login_with_wrong_password);

    expect(sent_messages.size() == 1,
           "wrong device password login sends one response");
    if (!sent_messages.empty()) {
      expect(sent_messages[0].value("type", "") == "login",
             "wrong device password login response has login type");
      expect(sent_messages[0].value("status", "") == "fail",
             "wrong device password login fails");
      expect(sent_messages[0].value("reason", "") == "Authentication failed",
             "wrong device password login reports a generic reason");
    }
    expect(db.VerifyDevice(offline_host.device_id, offline_host.password) == 0,
           "wrong device password login does not replace original password");
    expect(db.VerifyDevice(offline_host.device_id, "attacker-password") != 0,
           "wrong device password is not accepted after failed login");

    sent_messages.clear();
    negotiation.change_password(
        attacker_hdl,
        {{"type", "change_password"}, {"new_password", "654321"}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "fail" &&
               sent_messages[0].value("reason", "") ==
                   "Missing or invalid request ID",
           "password change requires a request id");

    sent_messages.clear();
    negotiation.change_password(
        attacker_hdl,
        {{"type", "change_password"},
         {"request_id", "unauthenticated"},
         {"new_password", "654321"}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "fail" &&
               sent_messages[0].value("reason", "") == "Not authenticated",
           "unauthenticated connection cannot change a device password");
    expect(db.VerifyDevice(offline_host.device_id, offline_host.password) == 0,
           "unauthenticated password change leaves the password unchanged");

    sent_messages.clear();
    auto controller_connection = std::make_shared<int>(5);
    websocketpp::connection_hdl controller_hdl(controller_connection);
    transmission->BindUserToWsHandle("C-controller", controller_hdl);
    negotiation.change_password(
        controller_hdl,
        {{"type", "change_password"},
         {"request_id", "controller"},
         {"new_password", "654321"}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "fail",
           "temporary controller identity cannot change a device password");
    expect(db.VerifyDevice(offline_host.device_id, offline_host.password) == 0,
           "controller password change leaves the device password unchanged");

    sent_messages.clear();
    auto authenticated_connection = std::make_shared<int>(3);
    websocketpp::connection_hdl authenticated_hdl(authenticated_connection);
    json valid_login = {
        {"type", "login"},
        {"user_id", offline_host.device_id + "@" + offline_host.password},
    };
    negotiation.login_user(authenticated_hdl, valid_login);

    expect(sent_messages.size() == 1,
           "successful login sends one response");
    if (!sent_messages.empty()) {
      const json& response = sent_messages[0];
      expect(response.value("status", "") == "success",
             "valid device password login succeeds");
      expect(response.contains("turn") && response["turn"].is_object(),
             "successful login includes dynamic TURN credentials");
      if (response.contains("turn") && response["turn"].is_object()) {
        const json& turn = response["turn"];
        expect(turn.value("host", "") == "turn.example.com",
               "TURN response includes configured public host");
        expect(turn.value("port", 0) == 3478,
               "TURN response includes configured port");
        const std::string username = turn.value("username", "");
        expect(username.size() > offline_host.device_id.size() + 1 &&
                   username.substr(username.size() -
                                   offline_host.device_id.size() - 1) ==
                       ":" + offline_host.device_id,
               "TURN username is scoped to the authenticated device");
        expect(!turn.value("password", "").empty(),
               "TURN response includes a temporary password");
      }
    }

    sent_messages.clear();
    negotiation.turn_credentials(authenticated_hdl,
                                 {{"type", "turn_credentials"}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "success" &&
               sent_messages[0].contains("turn"),
           "authenticated client can explicitly refresh TURN credentials");

    sent_messages.clear();
    negotiation.change_password(
        authenticated_hdl,
        {{"type", "change_password"},
         {"request_id", "malformed"},
         {"new_password", "short"}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "fail",
           "authenticated client cannot set a malformed password");
    expect(db.VerifyDevice(offline_host.device_id, offline_host.password) == 0,
           "malformed password change leaves the password unchanged");

    sent_messages.clear();
    const std::string new_password = "654321";
    negotiation.change_password(
        authenticated_hdl,
        {{"type", "change_password"},
         {"request_id", "successful"},
         {"new_password", new_password}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("type", "") == "change_password" &&
               sent_messages[0].value("status", "") == "success" &&
               sent_messages[0].value("request_id", "") == "successful" &&
               sent_messages[0].value("user_id", "") == offline_host.device_id,
           "authenticated device can change its own password");
    expect(db.VerifyDevice(offline_host.device_id, offline_host.password) != 0,
           "old password is rejected after a successful password change");
    expect(db.VerifyDevice(offline_host.device_id, new_password) == 0,
           "new password is accepted after a successful password change");

    sent_messages.clear();
    auto relogin_connection = std::make_shared<int>(4);
    websocketpp::connection_hdl relogin_hdl(relogin_connection);
    negotiation.login_user(
        relogin_hdl,
        {{"type", "login"},
         {"user_id", offline_host.device_id + "@" + new_password}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "success",
           "device can log in again with its changed password");

  }

  std::filesystem::remove(db_path);

  // 服务端连接授权码测试（单独数据库与连接，避免污染上面的测试）。
  const auto auth_db_path =
      std::filesystem::temp_directory_path() /
      ("crossdesk_auth_code_test_" +
       std::to_string(std::chrono::steady_clock::now()
                          .time_since_epoch()
                          .count()) +
       ".db");
  {
    DeviceDBManager db(auth_db_path.string());
    const auto host = db.AddDevice("", "");
    expect(!host.device_id.empty(), "auth-code test host device is registered");

    auto transmission = std::make_shared<TransmissionManager>();
    SignalNegotiation negotiation(
        transmission, &db, nullptr, nullptr, nullptr, 60,
        AuthCodeConfig{true, "s3cret-code"});
    std::vector<json> sent_messages;
    negotiation.SetSendMsgCallback(
        [&](websocketpp::connection_hdl, json message) {
          sent_messages.push_back(message);
        });

    // 1) 缺失授权码：拒绝，带 AUTH_CODE_INVALID 错误码。
    auto c1 = std::make_shared<int>(21);
    websocketpp::connection_hdl h1(c1);
    negotiation.login_user(
        h1, {{"type", "login"},
             {"user_id", host.device_id + "@" + host.password}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "fail" &&
               sent_messages[0].value("error_code", "") == "AUTH_CODE_INVALID" &&
               sent_messages[0].value("reason", "") == "Remote unavailable",
           "login without server_auth_code is rejected when auth code enabled");

    // 2) 错误授权码：同样拒绝。
    sent_messages.clear();
    auto c2 = std::make_shared<int>(22);
    websocketpp::connection_hdl h2(c2);
    negotiation.login_user(
        h2, {{"type", "login"},
             {"user_id", host.device_id + "@" + host.password},
             {"server_auth_code", "wrong-code"}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "fail" &&
               sent_messages[0].value("error_code", "") == "AUTH_CODE_INVALID",
           "login with wrong server_auth_code is rejected");

    // 3) 正确授权码：登录成功。
    sent_messages.clear();
    auto c3 = std::make_shared<int>(23);
    websocketpp::connection_hdl h3(c3);
    negotiation.login_user(
        h3, {{"type", "login"},
             {"user_id", host.device_id + "@" + host.password},
             {"server_auth_code", "s3cret-code"}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "success",
           "login with correct server_auth_code succeeds");

    // 4) 顶层超长授权码：拒绝（上限 256，避免资源消耗）。
    sent_messages.clear();
    auto c4 = std::make_shared<int>(24);
    websocketpp::connection_hdl h4(c4);
    negotiation.login_user(
        h4, {{"type", "login"},
             {"user_id", host.device_id + "@" + host.password},
             {"server_auth_code", std::string(257, 'x')}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "fail" &&
               sent_messages[0].value("error_code", "") == "AUTH_CODE_INVALID",
           "login with oversized server_auth_code is rejected");

    // 5) reconnect_token 路径：无效码被拒；有效码可重连。
    const auto credential = db.IssueReconnectCredential(host.device_id);
    expect(credential.has_value(), "reconnect credential issued for auth-code test");
    if (credential) {
      sent_messages.clear();
      auto c5 = std::make_shared<int>(25);
      websocketpp::connection_hdl h5(c5);
      negotiation.login_user(
          h5, {{"type", "login"},
               {"user_id", host.device_id},
               {"reconnect_token", credential->token},
               {"reconnect_version", 1}});
      expect(sent_messages.size() == 1 &&
                 sent_messages[0].value("status", "") == "fail" &&
                 sent_messages[0].value("error_code", "") == "AUTH_CODE_INVALID",
             "reconnect login without server_auth_code is rejected");

      sent_messages.clear();
      auto c6 = std::make_shared<int>(26);
      websocketpp::connection_hdl h6(c6);
      negotiation.login_user(
          h6, {{"type", "login"},
               {"user_id", host.device_id},
               {"reconnect_token", credential->token},
               {"reconnect_version", 1},
               {"server_auth_code", "s3cret-code"}});
      expect(sent_messages.size() == 1 &&
                 sent_messages[0].value("status", "") == "success" &&
                 sent_messages[0].value("reconnected", false),
             "reconnect login with correct server_auth_code succeeds");
    }
  }
  std::filesystem::remove(auth_db_path);

  // 永久密码（8..64 位、含大小写和数字）兼容测试；6 位临时密码仍可用。
  const auto pwd_db_path =
      std::filesystem::temp_directory_path() /
      ("crossdesk_permanent_password_test_" +
       std::to_string(std::chrono::steady_clock::now()
                          .time_since_epoch()
                          .count()) +
       ".db");
  {
    DeviceDBManager db(pwd_db_path.string());
    const auto host = db.AddDevice("", "");
    auto transmission = std::make_shared<TransmissionManager>();
    SignalNegotiation negotiation(transmission, &db);
    std::vector<json> sent_messages;
    negotiation.SetSendMsgCallback(
        [&](websocketpp::connection_hdl, json message) {
          sent_messages.push_back(message);
        });

    auto conn = std::make_shared<int>(31);
    websocketpp::connection_hdl hdl(conn);
    negotiation.login_user(
        hdl, {{"type", "login"},
              {"user_id", host.device_id + "@" + host.password}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "success",
           "permanent-password test login succeeds");

    // 8 位合规永久密码：应接受。
    sent_messages.clear();
    negotiation.change_password(
        hdl, {{"type", "change_password"},
              {"request_id", "permanent-ok"},
              {"new_password", "Abcd1234"}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "success",
           "8-char password with upper, lower and digit is accepted");
    expect(db.VerifyDevice(host.device_id, "Abcd1234") == 0,
           "permanent password is stored after change");

    // 8 位但缺少大写：应拒绝。
    sent_messages.clear();
    negotiation.change_password(
        hdl, {{"type", "change_password"},
              {"request_id", "permanent-missing-upper"},
              {"new_password", "abcd1234"}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "fail",
           "8-char password without uppercase is rejected");

    // 6 位纯字母数字临时密码仍受支持。
    sent_messages.clear();
    negotiation.change_password(
        hdl, {{"type", "change_password"},
              {"request_id", "temporary-ok"},
              {"new_password", "abc123"}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "success",
           "6-char alphanumeric temporary password is still accepted");
  }
  std::filesystem::remove(pwd_db_path);

  // 临时密码与永久密码共存：分别设置，两者都应能通过设备登录路径认证。
  const auto dual_db_path =
      std::filesystem::temp_directory_path() /
      ("crossdesk_dual_password_test_" +
       std::to_string(std::chrono::steady_clock::now()
                          .time_since_epoch()
                          .count()) +
       ".db");
  {
    DeviceDBManager db(dual_db_path.string());
    const auto host = db.AddDevice("", "");
    auto transmission = std::make_shared<TransmissionManager>();
    SignalNegotiation negotiation(transmission, &db);
    std::vector<json> sent_messages;
    negotiation.SetSendMsgCallback(
        [&](websocketpp::connection_hdl, json message) {
          sent_messages.push_back(message);
        });

    auto conn = std::make_shared<int>(41);
    websocketpp::connection_hdl hdl(conn);
    negotiation.login_user(
        hdl, {{"type", "login"},
              {"user_id", host.device_id + "@" + host.password}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "success",
           "dual-password test login succeeds");

    const std::string temporary = "abc123";
    sent_messages.clear();
    negotiation.change_password(
        hdl, {{"type", "change_password"},
              {"request_id", "dual-temporary"},
              {"new_password", temporary}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "success",
           "temporary password change (default kind) succeeds");

    const std::string permanent = "Abcd1234";
    sent_messages.clear();
    negotiation.change_password(
        hdl, {{"type", "change_password"},
              {"request_id", "dual-permanent"},
              {"password_kind", "permanent"},
              {"new_password", permanent}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "success",
           "permanent password change with password_kind succeeds");
    expect(db.VerifyDevice(host.device_id, temporary) == 0,
           "temporary password is kept when permanent password is set");
    const auto permanent_record = db.ReadPermanentPassword(host.device_id);
    expect(permanent_record && DevicePassword::Verify(permanent_record, permanent),
           "permanent password record is stored in the permanent slot");
    expect(db.VerifyDevice(host.device_id, permanent) != 0 &&
               DevicePassword::Verify(permanent_record, permanent),
           "permanent password lives in the permanent slot, not the temporary one");

    // The temporary password must still authenticate through the shared login
    // path (the same path guests use to join a host).
    auto temp_conn = std::make_shared<int>(42);
    websocketpp::connection_hdl temp_hdl(temp_conn);
    sent_messages.clear();
    negotiation.login_user(
        temp_hdl, {{"type", "login"},
                   {"user_id", host.device_id + "@" + temporary}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "success",
           "temporary password still authenticates after permanent is set");

    // The permanent password must authenticate through the very same path.
    auto perm_conn = std::make_shared<int>(43);
    websocketpp::connection_hdl perm_hdl(perm_conn);
    sent_messages.clear();
    negotiation.login_user(
        perm_hdl, {{"type", "login"},
                   {"user_id", host.device_id + "@" + permanent}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "success",
           "permanent password authenticates through device login");

    // Unknown password_kind is rejected.
    sent_messages.clear();
    negotiation.change_password(
        hdl, {{"type", "change_password"},
              {"request_id", "dual-bad-kind"},
              {"password_kind", "session"},
              {"new_password", "Abcd5678"}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "fail" &&
               sent_messages[0].value("reason", "") == "Invalid password_kind",
           "unknown password_kind is rejected");

    // A permanent password that fails complexity is rejected.
    // A failed attempt must not consume the request ID, so retry with the same
    // ID below after fixing the password.
    const auto permanent_before_weak = db.ReadPermanentPassword(host.device_id);
    sent_messages.clear();
    negotiation.change_password(
        hdl, {{"type", "change_password"},
              {"request_id", "dual-permanent-weak"},
              {"password_kind", "permanent"},
              {"new_password", "abcdefgh"}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "fail",
           "permanent password without upper/lower/digit is rejected");
    const auto stored_permanent = db.ReadPermanentPassword(host.device_id);
    expect(stored_permanent && *stored_permanent == permanent_before_weak,
           "weak permanent password does not clear the stored permanent slot");

    // The same request ID may be retried after a validation failure.
    sent_messages.clear();
    negotiation.change_password(
        hdl, {{"type", "change_password"},
              {"request_id", "dual-permanent-weak"},
              {"password_kind", "permanent"},
              {"new_password", "Abcd5678"}});
    expect(sent_messages.size() == 1 &&
               sent_messages[0].value("status", "") == "success",
           "same request ID can be reused after a rejected password");
    const auto updated_permanent = db.ReadPermanentPassword(host.device_id);
    expect(updated_permanent &&
               DevicePassword::Verify(updated_permanent, "Abcd5678"),
           "permanent password was updated after retrying the request ID");
  }
  std::filesystem::remove(dual_db_path);

  // 配置解析：启用但码为空/非法 => 抛异常；大小写开关键；关闭时不要求码。
#ifdef _WIN32
  auto set_env = [](const char* name, const std::string& value) {
    return _putenv_s(name, value.c_str()) == 0;
  };
#else
  auto set_env = [](const char* name, const std::string& value) {
    return ::setenv(name, value.c_str(), 1) == 0;
  };
#endif
  {
    const bool saved = set_env("CROSSDESK_AUTH_CODE_ENABLED", "TRUE") &&
                       set_env("CROSSDESK_AUTH_CODE", "code-from-env");
    expect(saved, "auth-code env vars are set");
    if (saved) {
      const auto config = AuthCodeConfig::FromEnvironment();
      expect(config.enabled && config.code == "code-from-env",
             "case-insensitive TRUE enables auth code from environment");
    }
    expect(set_env("CROSSDESK_AUTH_CODE_ENABLED", "on") &&
               set_env("CROSSDESK_AUTH_CODE", ""),
           "auth-code env vars are reset for empty-code test");
    bool threw = false;
    try {
      AuthCodeConfig::FromEnvironment();
    } catch (const std::invalid_argument&) {
      threw = true;
    }
    expect(threw, "enabled with empty code throws std::invalid_argument");
    expect(set_env("CROSSDESK_AUTH_CODE_ENABLED", "off") &&
               set_env("CROSSDESK_AUTH_CODE", ""),
           "auth-code env vars are reset for disabled test");
    const auto disabled = AuthCodeConfig::FromEnvironment();
    expect(!disabled.enabled, "non-matching enable flag keeps auth code off");
    expect(set_env("CROSSDESK_AUTH_CODE_ENABLED", "") &&
               set_env("CROSSDESK_AUTH_CODE", ""),
           "auth-code env vars are cleared after tests");
  }

  if (failures > 0) {
    std::cerr << failures << " failure(s)" << std::endl;
    return 1;
  }

  return 0;
}
