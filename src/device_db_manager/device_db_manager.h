/*
 * @Author: DI JUNKUN
 * @Date: 2025-06-19
 * Copyright (c) 2025 by DI JUNKUN, All Rights Reserved.
 */

#ifndef _DEVICE_DB_MANAGER_H_
#define _DEVICE_DB_MANAGER_H_

#include <sqlite3.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <nlohmann/json.hpp>
#include <string>
#include <utility>
#include <vector>

#include "device_password.h"
#include "session_routes.h"

struct DeviceCredential {
  std::string device_id;
  std::string password;
  bool update;
};

struct ReconnectCredential {
  std::string token;
  int64_t expires_at = 0;
};

struct OnlineDeviceInfo {
  std::string device_id;
  bool online = false;
  int64_t updated_at = 0;
  int64_t online_since = 0;
  int64_t online_duration_seconds = 0;
  int64_t current_control_seconds = 0;
  int64_t current_controlled_seconds = 0;
  int64_t active_control_count = 0;
  int64_t active_controlled_count = 0;
  std::vector<std::string> active_control_targets;
  std::vector<std::string> active_controlled_by;
  nlohmann::json control_routes = nlohmann::json::array();
  nlohmann::json controlled_by_routes = nlohmann::json::array();
  std::string client_version;
  std::string client_platform;
};

struct DevicePresenceCounts {
  int64_t all = 0;
  int64_t online = 0;
  int64_t offline = 0;
  int64_t active = 0;  // Distinct devices currently being controlled.
  int64_t web = 0;
  int64_t cli = 0;
};

struct DeviceClientFilterOptions {
  std::vector<std::string> platforms;
  std::vector<std::string> versions;
};

struct OnlineDurationStats {
  int64_t current_online_seconds = 0;
};

struct RemoteControlSessionInfo {
  std::string transmission_id;
  std::string host_id;
  std::vector<std::string> guest_ids;
  int64_t started_at = 0;
  nlohmann::json guest_routes = nlohmann::json::object();
};

struct RetentionCleanupResult {
  size_t devices = 0;
  size_t associations = 0;
  size_t credentials = 0;
  std::vector<std::string> device_ids;
  bool more = false;
};

// Server-side account. Accounts are created by the admin console; a
// deployment with at least one account requires every signaling login to be
// bound to an account (password or an already-bound device) before the
// device counts as online or may use any interface beyond login.
struct AccountInfo {
  std::string username;
  int64_t created_at = 0;
  std::vector<std::string> device_ids;
};

// A contact row is the address book of one account: the devices bound to it
// (member) plus the devices its own devices talked to (visited). The alias and
// group are the only editable parts; ordering stays on each client.
struct AccountContact {
  std::string device_id;
  std::string relation;  // member | visited
  int64_t first_seen_at = 0;
  int64_t last_connected_at = 0;
  std::string alias;
  std::string group_name;
};

// One append-only login/security event. Entries are written by the signaling
// worker and the admin console, and pruned by the maintenance sweep.
struct LoginAuditEntry {
  int64_t id = 0;
  std::string account_username;
  std::string device_id;
  std::string event;
  std::string source_address;
  std::string client_platform;
  std::string detail;
  int64_t created_at = 0;
};

// The bearer token is returned once at issue time; the database only keeps a
// digest. Verification is bound to device_id, account and login key so a
// reused token from another account or key cannot pass.
struct DeviceLoginTicket {
  std::string token;
  int64_t expires_at = 0;
};

struct DeviceLoginTicketInfo {
  std::string device_id;
  std::string account_username;
  std::string login_public_key;
  std::string token_hash;
  int64_t expires_at = 0;
  int64_t created_at = 0;
  int64_t last_used_at = 0;
};

class DeviceDBManager {
 public:
  enum class OpenMode { ReadWrite, ReadOnly };
  explicit DeviceDBManager(const std::string& db_path,
                           OpenMode mode = OpenMode::ReadWrite,
                           std::shared_ptr<SessionRoutes> routes =
                               std::make_shared<SessionRoutes>());
  ~DeviceDBManager();
  // Only the dedicated reader worker sets this; writers keep their existing
  // transaction behavior. SQLite's progress handler bounds expensive reads.
  void SetReadDeadline(std::chrono::steady_clock::time_point deadline);
  bool ClearReadDeadline();

  DeviceDBManager(const DeviceDBManager&) = delete;
  DeviceDBManager& operator=(const DeviceDBManager&) = delete;

  DeviceCredential AddDevice(const std::string& device_id,
                             const std::string& password);

  bool UpdatePassword(const std::string& device_id,
                      const std::string& new_password);

  int VerifyDevice(const std::string& device_id, const std::string& password);
  // Snapshot/compute/commit lets credential workers hash without holding the
  // SQLite mutex. The signaling worker rechecks identity before committing.
  std::optional<DevicePasswordRecord> ReadPassword(
      const std::string& device_id);
  bool CommitPassword(const std::string& device_id,
                      const DevicePasswordRecord& expected,
                      const DevicePasswordRecord& replacement);
  // The permanent password coexists with the temporary one. expected==empty
  // record (salt/hash both empty) means "set the first permanent password";
  // replacement may be empty to clear it, otherwise it must be a current
  // record. The commit is a CAS against expected.
  std::optional<DevicePasswordRecord> ReadPermanentPassword(
      const std::string& device_id);
  bool CommitPermanentPassword(const std::string& device_id,
                               const DevicePasswordRecord& expected,
                               const DevicePasswordRecord& replacement);
  DeviceCredential RegisterDevice(const std::string& kind,
                                  const std::string& password,
                                  const DevicePasswordRecord& record,
                                  const std::string& login_public_key = "");
  // nullopt means unavailable/missing; an empty key is a legacy identity.
  std::optional<std::string> ReadLoginPublicKey(const std::string& device_id);
  // Call only after password verification; never replaces an existing binding.
  bool BindLoginPublicKey(const std::string& device_id,
                         const DevicePasswordRecord& verified,
                         const std::string& public_key);
  // Drops a bound key. Used by device revocation and by account password
  // rotation, which invalidates every other device's key binding.
  bool ClearLoginPublicKey(const std::string& device_id);
  bool RemoveDevice(const std::string& device_id);
  // Only persistent device identities receive credentials. Store the digest,
  // never the bearer token; successful password login replaces the old token.
  std::optional<ReconnectCredential> IssueReconnectCredential(
      const std::string& device_id);
  std::optional<int64_t> VerifyReconnectCredential(
      const std::string& device_id, const std::string& token);
  bool RevokeReconnectCredential(const std::string& device_id);

  bool SetDeviceOnline(const std::string& device_id, bool online);
  bool UpdateDeviceClientInfo(const std::string& device_id,
                              const std::string& client_version,
                              const std::string& client_platform);
  bool RecordRuntimeHeartbeat();
  // Calendar-day controller counts, available only through the admin API.
  nlohmann::json GetDailyControllerStats();
  // Deletes expired offline identities, presence and associations together.
  // A device and its controller clone share the latest activity deadline.
  // Batches share the writer's transaction ordering with login/logout.
  RetentionCleanupResult CleanupExpiredDevices(int retention_days,
                                              size_t batch_size = 200);
  // Web/CLI identities last only for their connection. An optional exact ID
  // supports disconnect cleanup; batches drain old offline records. Neither
  // path removes daily activity or identities referenced by live sessions.
  RetentionCleanupResult CleanupTemporaryControllers(
      size_t batch_size = 200, const std::string& device_id = "");
  // Admin-only writer operation. All actions audit in the same transaction;
  // cleanup requires an unchanged preview and no online/recoverable sessions.
  nlohmann::json AdminDeviceData(const std::string& device_id,
      const std::string& action, const std::string& scope,
      const std::string& expected_revision, const std::string& actor,
      const std::string& request_ref);
  bool CleanupAdminDataAudit(int retention_days);
  nlohmann::json RiskRules();
  bool SetRiskRule(const std::string& scope, const std::string& target,
                   int64_t expires_at, const std::string& reason);
  bool DeleteRiskRule(const std::string& scope, const std::string& target);
  std::optional<int> PasswordRiskDelay(const std::string& source,
                                      const std::string& verified_controller);
  // A fresh join requests a new generation. Recovery confirms the existing one.
  bool StartRemoteControlSession(const std::string& transmission_id,
                                 const std::string& host_id,
                                 const std::string& guest_id,
                                 std::string* new_generation = nullptr);
  std::string SessionRouteGeneration(const std::string& transmission_id,
                                     const std::string& guest_id) const;
  void UpdateSessionRoute(const std::string& transmission_id,
                          const std::string& reporter, const std::string& peer,
                          const std::string& generation, const std::string& route);
  bool EndRemoteControlSession(const std::string& transmission_id,
                               const std::string& host_id,
                               const std::string& guest_id);
  bool EndRemoteControlTransmission(const std::string& transmission_id);
  int CountActiveRemoteControlConnections();
  int CountRemoteControlTransmissions(const std::string& search = "");
  std::vector<RemoteControlSessionInfo> ListRemoteControlSessions(
      size_t limit, size_t offset, const std::string& search = "");
  int GetOnlineDeviceCount();
  int CountOnlineDevices(const std::string& search = "");
  int CountDevicePresence(const std::string& search = "",
                          const std::string& filter = "all",
                          const std::string& kind = "pc",
                          const std::string& platform = "",
                          const std::string& version = "");
  DevicePresenceCounts CountDevicePresenceByFilters(
      const std::string& search = "", const std::string& kind = "pc",
      const std::string& platform = "", const std::string& version = "");
  DeviceClientFilterOptions ListDeviceClientFilterOptions(
      const std::string& kind = "pc");
  OnlineDurationStats GetOnlineDurationStats();
  std::vector<OnlineDeviceInfo> ListOnlineDevices();
  std::vector<OnlineDeviceInfo> ListOnlineDevices(
      size_t limit, size_t offset, const std::string& search);
  std::vector<OnlineDeviceInfo> ListDevicePresence(
      size_t limit, size_t offset, const std::string& search,
      const std::string& filter = "all",
      const std::string& sort = "status",
      const std::string& order = "desc", const std::string& kind = "pc",
      const std::string& platform = "", const std::string& version = "");
  std::vector<std::pair<std::string, bool>> BatchQueryOnline(
      const std::vector<std::string>& device_ids);
  bool SetUserDevices(const std::string& user_id,
                      const std::vector<std::string>& device_ids);
  std::vector<std::string> GetUserDevices(const std::string& user_id);

  // ---- Server-side accounts -------------------------------------------------
  // A deployment becomes account-gated the moment the first account exists.
  // All writers take the DB mutex; read paths are for the signaling worker.
  bool CreateAccount(const std::string& username, const std::string& password);
  bool DeleteAccount(const std::string& username);
  bool ResetAccountPassword(const std::string& username,
                            const std::string& password);
  // Fails for accounts created before the sealed copy existed.
  bool AccountPasswordRevealable(const std::string& username);
  bool AccountExists(const std::string& username);
  // Decrypts the sealed copy so the admin console can show the password.
  std::optional<std::string> RevealAccountPassword(const std::string& username);
  std::optional<std::string> VerifyAccount(const std::string& username,
                                           const std::string& password);
  int CountAccounts();
  std::vector<AccountInfo> ListAccounts();
  std::vector<std::string> GetAccountDevices(const std::string& username);
  // nullopt: device unknown or unbound. Caller strips the C- clone prefix.
  std::optional<std::string> GetAccountOfDevice(const std::string& device_id);
  // Binds the device to the account (replacing any prior binding). The
  // account must exist. Returns false when the device is unknown.
  bool BindAccountDevice(const std::string& device_id,
                         const std::string& username);
  bool UnbindAccountDevice(const std::string& device_id);
  // Unbinding also removes the device's member contact rows in every account:
  // a member row mirrors the binding, so the two are removed as one logical
  // step. Visited rows survive as history. DeleteAccount (above) also unbinds
  // the account's devices. A device removed from the database drops its
  // binding through a trigger.

  // ---- Address book (account contacts) --------------------------------------
  // member: the account's own bound devices. visited: devices this account's
  // devices connected to. Both upserts keep first_seen_at and the alias/group.
  bool UpsertAccountContact(const std::string& account_username,
                            const std::string& device_id,
                            const std::string& relation,
                            int64_t last_connected_at);
  std::vector<AccountContact> ListAccountContacts(
      const std::string& account_username);
  // Only alias/group change; returns false when the account does not list the
  // device. Empty values clear the field.
  bool UpdateAccountContact(const std::string& account_username,
                            const std::string& device_id,
                            const std::string& alias,
                            const std::string& group_name);
  // Removes this account's row for one device. Member rows of still-bound
  // devices never go through here: unbinding the device (revoke) owns those.
  // A stale member row whose device is no longer bound to this account is
  // removable, so the address book can shed records left by earlier
  // revocations.
  bool DeleteAccountContact(const std::string& account_username,
                            const std::string& device_id);
  // Drops visited rows whose device has been silent for retention_days.
  size_t CleanupAccountContacts(int retention_days);

  // ---- Login audit ----------------------------------------------------------
  // The event vocabulary is fixed so the console can filter on it.
  static bool IsKnownLoginEvent(const std::string& event);
  bool RecordLoginAudit(const std::string& account_username,
                        const std::string& device_id, const std::string& event,
                        const std::string& source_address,
                        const std::string& client_platform,
                        const std::string& detail);
  std::vector<LoginAuditEntry> ListLoginAudit(const std::string& account_username,
                                              const std::string& device_id,
                                              const std::string& event,
                                              size_t limit, size_t offset);
  size_t CountLoginAudit(const std::string& account_username,
                         const std::string& device_id,
                         const std::string& event);
  size_t CleanupLoginAudit(int retention_days);

  // ---- Long-lived device login tickets (captcha exemption) ------------------
  // Issued only after a captcha passed, bound to the device, its account and
  // its login key. Any login refreshes the expiry; a new issue replaces the
  // previous ticket, so a device holds at most one.
  std::optional<DeviceLoginTicket> IssueDeviceLoginTicket(
      const std::string& device_id, const std::string& account_username,
      const std::string& login_public_key, int lifetime_days);
  std::optional<DeviceLoginTicketInfo> GetDeviceLoginTicket(
      const std::string& device_id);
  // Constant-time digest comparison; a mismatch, an expiry or a changed
  // account/key invalidates the stored ticket and returns nullopt with
  // *state set to the reason (missing/expired/account_mismatch/
  // device_key_changed) so login can report it.
  std::optional<int64_t> VerifyDeviceLoginTicket(
      const std::string& device_id, const std::string& token,
      const std::string& account_username,
      const std::string& login_public_key, std::string* state);
  bool TouchDeviceLoginTicket(const std::string& device_id, int lifetime_days);
  bool DeleteDeviceLoginTicket(const std::string& device_id);
  size_t DeleteDeviceLoginTicketsForAccount(
      const std::string& account_username,
      const std::string& keep_device_id = "");
  size_t CleanupExpiredDeviceLoginTickets();

 private:
  void InitDB();
  std::string GenerateDeviceId();
  bool DeviceIdExists(const std::string& device_id);
  // Caller already holds db_mutex_.
  bool DeleteDeviceLoginTicketLocked(const std::string& device_id);
  int64_t GetRuntimeLastSeen();
  void InitDailyControllerActivity();
  void RefreshDailyControllerActivity(int64_t now);
  void RecordDailyControllerActivity(int64_t now,
                                    const std::string& transmission_id = "",
                                    const std::string& guest_id = "");
  void UpdateDailyControllerKind(const std::string& device_id,
                                 const std::string& platform);
  // Caller already holds db_mutex_ and an open transaction. Records a visited
  // row in each end's own address book when that end is bound to an account.
  void RecordVisitedContacts(const std::string& host_id,
                             const std::string& guest_id);

 private:
  std::chrono::steady_clock::time_point read_deadline_ = (std::chrono::steady_clock::time_point::max)();
  sqlite3* db_;
  std::string db_path_;
  std::shared_ptr<SessionRoutes> session_routes_;
  int64_t activity_day_ = 0;
  mutable std::recursive_mutex db_mutex_;
};

#endif  // _DEVICE_DB_MANAGER_H_
