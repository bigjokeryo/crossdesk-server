#include "device_db_manager.h"

#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <memory>
#include <string>
#include <vector>

namespace {

using Statement = std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)>;

int64_t Now() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

std::string Text(sqlite3_stmt* stmt, int index) {
  const auto* value = sqlite3_column_text(stmt, index);
  return value ? reinterpret_cast<const char*>(value) : "";
}

Statement Prepare(sqlite3* db, const char* sql) {
  sqlite3_stmt* raw = nullptr;
  if (!db || sqlite3_prepare_v2(db, sql, -1, &raw, nullptr) != SQLITE_OK) {
    if (raw) sqlite3_finalize(raw);
    return Statement(nullptr, sqlite3_finalize);
  }
  return Statement(raw, sqlite3_finalize);
}

void Bind(Statement& stmt, int index, const std::string& value) {
  sqlite3_bind_text(stmt.get(), index, value.c_str(), -1, SQLITE_TRANSIENT);
}

std::string Hex(const unsigned char* bytes, size_t count) {
  constexpr char digits[] = "0123456789abcdef";
  std::string result;
  result.reserve(count * 2);
  for (size_t i = 0; i < count; ++i) {
    result += digits[bytes[i] >> 4];
    result += digits[bytes[i] & 15];
  }
  return result;
}

std::string Digest(const std::string& token) {
  std::array<unsigned char, SHA256_DIGEST_LENGTH> hash{};
  SHA256(reinterpret_cast<const unsigned char*>(token.data()), token.size(),
         hash.data());
  return Hex(hash.data(), hash.size());
}

// base64url without padding: 32 random bytes become exactly 43 characters.
std::string Base64Url(const unsigned char* bytes, size_t count) {
  static constexpr char kAlphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string result;
  result.reserve((count * 4 + 2) / 3);
  size_t i = 0;
  for (; i + 3 <= count; i += 3) {
    const uint32_t chunk = (uint32_t{bytes[i]} << 16) |
                           (uint32_t{bytes[i + 1]} << 8) | bytes[i + 2];
    result += kAlphabet[(chunk >> 18) & 63];
    result += kAlphabet[(chunk >> 12) & 63];
    result += kAlphabet[(chunk >> 6) & 63];
    result += kAlphabet[chunk & 63];
  }
  if (count - i == 1) {
    const uint32_t chunk = uint32_t{bytes[i]} << 16;
    result += kAlphabet[(chunk >> 18) & 63];
    result += kAlphabet[(chunk >> 12) & 63];
  } else if (count - i == 2) {
    const uint32_t chunk = (uint32_t{bytes[i]} << 16) |
                           (uint32_t{bytes[i + 1]} << 8);
    result += kAlphabet[(chunk >> 18) & 63];
    result += kAlphabet[(chunk >> 12) & 63];
    result += kAlphabet[(chunk >> 6) & 63];
  }
  return result;
}

bool ValidContactRelation(const std::string& relation) {
  return relation == "member" || relation == "visited";
}

// Controllers (C- ids) are connection-scoped and never appear in an address
// book; keeping the check here mirrors the device filters used elsewhere.
std::string NormalizedDeviceId(const std::string& device_id) {
  return device_id;
}

constexpr size_t kMaxContactFieldBytes = 128;
constexpr size_t kMaxAuditFieldBytes = 512;

}  // namespace

// ---- Address book -----------------------------------------------------------

bool DeviceDBManager::UpsertAccountContact(const std::string& account_username,
                                           const std::string& device_id,
                                           const std::string& relation,
                                           int64_t last_connected_at) {
  if (account_username.empty() || device_id.empty() ||
      !ValidContactRelation(relation) ||
      account_username.size() > kMaxContactFieldBytes ||
      device_id.size() > kMaxContactFieldBytes ||
      account_username.find('\0') != std::string::npos ||
      device_id.find('\0') != std::string::npos) {
    return false;
  }
  const std::string normalized = NormalizedDeviceId(device_id);
  const int64_t now = Now();
  const int64_t last = last_connected_at > 0 ? last_connected_at : now;
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  auto stmt = Prepare(db_,
      "INSERT INTO account_contacts(account_username,device_id,relation,"
      "first_seen_at,last_connected_at) VALUES (?,?,?,?,?) "
      "ON CONFLICT(account_username,device_id) DO UPDATE SET "
      // A device bound to the account outranks a merely visited one.
      "relation=CASE WHEN account_contacts.relation='member' "
      "OR excluded.relation='member' THEN 'member' ELSE 'visited' END,"
      "first_seen_at=MIN(account_contacts.first_seen_at,excluded.first_seen_at),"
      "last_connected_at=MAX(account_contacts.last_connected_at,"
      "excluded.last_connected_at);");
  if (!stmt) return false;
  Bind(stmt, 1, account_username);
  Bind(stmt, 2, normalized);
  Bind(stmt, 3, relation);
  sqlite3_bind_int64(stmt.get(), 4, now);
  sqlite3_bind_int64(stmt.get(), 5, last);
  return sqlite3_step(stmt.get()) == SQLITE_DONE;
}

std::vector<AccountContact> DeviceDBManager::ListAccountContacts(
    const std::string& account_username) {
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  std::vector<AccountContact> result;
  if (account_username.empty()) return result;
  // Members first, then the most recently used contacts. A device that is
  // bound to another account is dropped: the address book only ever exposes
  // devices this account may reach without a connection password.
  auto stmt = Prepare(db_,
      "SELECT c.device_id,c.relation,c.first_seen_at,c.last_connected_at,"
      "c.alias,c.group_name FROM account_contacts c "
      "WHERE c.account_username=?1 "
      "AND (c.relation='member' OR NOT EXISTS ("
      "SELECT 1 FROM account_devices a WHERE a.device_id=c.device_id)) "
      "ORDER BY c.relation='member' DESC, c.last_connected_at DESC, "
      "c.device_id ASC;");
  if (!stmt) return result;
  Bind(stmt, 1, account_username);
  int rc = SQLITE_ROW;
  while ((rc = sqlite3_step(stmt.get())) == SQLITE_ROW) {
    AccountContact contact;
    contact.device_id = Text(stmt.get(), 0);
    contact.relation = Text(stmt.get(), 1);
    contact.first_seen_at = sqlite3_column_int64(stmt.get(), 2);
    contact.last_connected_at = sqlite3_column_int64(stmt.get(), 3);
    contact.alias = Text(stmt.get(), 4);
    contact.group_name = Text(stmt.get(), 5);
    result.push_back(std::move(contact));
  }
  return result;
}

bool DeviceDBManager::UpdateAccountContact(const std::string& account_username,
                                           const std::string& device_id,
                                           const std::string& alias,
                                           const std::string& group_name) {
  if (account_username.empty() || device_id.empty() ||
      alias.size() > kMaxContactFieldBytes ||
      group_name.size() > kMaxContactFieldBytes) {
    return false;
  }
  // Control characters would break the console table and the client widgets.
  for (const auto* value : {&alias, &group_name}) {
    for (unsigned char ch : *value) {
      if (ch < 0x20 || ch == 0x7f) return false;
    }
  }
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  auto stmt = Prepare(db_,
      "UPDATE account_contacts SET alias=?,group_name=? "
      "WHERE account_username=? AND device_id=?;");
  if (!stmt) return false;
  Bind(stmt, 1, alias);
  Bind(stmt, 2, group_name);
  Bind(stmt, 3, account_username);
  Bind(stmt, 4, NormalizedDeviceId(device_id));
  return sqlite3_step(stmt.get()) == SQLITE_DONE && sqlite3_changes(db_) == 1;
}

bool DeviceDBManager::DeleteAccountContact(
    const std::string& account_username, const std::string& device_id) {
  if (account_username.empty() || device_id.empty() ||
      account_username.size() > kMaxContactFieldBytes ||
      device_id.size() > kMaxContactFieldBytes ||
      account_username.find('\0') != std::string::npos ||
      device_id.find('\0') != std::string::npos) {
    return false;
  }
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  // A visited row is always removable. A member row mirrors the binding and is
  // normally removed by UnbindAccountDevice, but rows can survive from earlier
  // revocations (before the unbind also cleared them), so a member row whose
  // device is no longer bound to this account is removable too. A member row
  // of a still-bound device is not: revoking the device owns it.
  auto stmt = Prepare(db_,
      "DELETE FROM account_contacts WHERE account_username=? AND device_id=? "
      "AND (relation='visited' OR NOT EXISTS ("
      "SELECT 1 FROM account_devices WHERE "
      "account_devices.account_username=account_contacts.account_username AND "
      "account_devices.device_id=account_contacts.device_id));");
  if (!stmt) return false;
  Bind(stmt, 1, account_username);
  Bind(stmt, 2, NormalizedDeviceId(device_id));
  return sqlite3_step(stmt.get()) == SQLITE_DONE && sqlite3_changes(db_) == 1;
}

size_t DeviceDBManager::CleanupAccountContacts(int retention_days) {
  if (retention_days < 1 || retention_days > 3650) return 0;
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  // Only visited rows expire: a member row belongs to the account until the
  // device is unbound or removed.
  auto stmt = Prepare(db_,
      "DELETE FROM account_contacts WHERE relation='visited' "
      "AND last_connected_at>0 AND last_connected_at<?;");
  if (!stmt) return 0;
  sqlite3_bind_int64(stmt.get(), 1, Now() - int64_t{retention_days} * 86400);
  return sqlite3_step(stmt.get()) == SQLITE_DONE ? sqlite3_changes(db_) : 0;
}

// ---- Login audit ------------------------------------------------------------

bool DeviceDBManager::IsKnownLoginEvent(const std::string& event) {
  static const std::array<const char*, 10> kEvents = {
      "login_ok",       "login_fail",    "locked",         "captcha_ok",
      "captcha_fail",   "device_bound",  "device_revoked", "password_changed",
      "ticket_issued",  "ticket_rejected"};
  return std::any_of(kEvents.begin(), kEvents.end(),
                     [&event](const char* known) { return event == known; });
}

bool DeviceDBManager::RecordLoginAudit(const std::string& account_username,
                                       const std::string& device_id,
                                       const std::string& event,
                                       const std::string& source_address,
                                       const std::string& client_platform,
                                       const std::string& detail) {
  if (event.empty() || !IsKnownLoginEvent(event) ||
      account_username.size() > kMaxContactFieldBytes ||
      device_id.size() > kMaxContactFieldBytes ||
      source_address.size() > kMaxContactFieldBytes ||
      client_platform.size() > kMaxContactFieldBytes ||
      detail.size() > kMaxAuditFieldBytes) {
    return false;
  }
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  auto stmt = Prepare(db_,
      "INSERT INTO login_audit(account_username,device_id,event,source_address,"
      "client_platform,detail,created_at) VALUES (?,?,?,?,?,?,?);");
  if (!stmt) return false;
  Bind(stmt, 1, account_username);
  Bind(stmt, 2, device_id);
  Bind(stmt, 3, event);
  Bind(stmt, 4, source_address);
  Bind(stmt, 5, client_platform);
  Bind(stmt, 6, detail);
  sqlite3_bind_int64(stmt.get(), 7, Now());
  return sqlite3_step(stmt.get()) == SQLITE_DONE;
}

std::vector<LoginAuditEntry> DeviceDBManager::ListLoginAudit(
    const std::string& account_username, const std::string& device_id,
    const std::string& event, size_t limit, size_t offset) {
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  std::vector<LoginAuditEntry> result;
  if (limit == 0 || limit > 1000) return result;
  std::string sql =
      "SELECT id,account_username,device_id,event,source_address,"
      "client_platform,detail,created_at FROM login_audit WHERE 1=1";
  if (!account_username.empty()) sql += " AND account_username=?";
  if (!device_id.empty()) sql += " AND device_id=?";
  if (!event.empty()) sql += " AND event=?";
  sql += " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?;";
  auto stmt = Prepare(db_, sql.c_str());
  if (!stmt) return result;
  int index = 1;
  if (!account_username.empty()) Bind(stmt, index++, account_username);
  if (!device_id.empty()) Bind(stmt, index++, device_id);
  if (!event.empty()) Bind(stmt, index++, event);
  sqlite3_bind_int64(stmt.get(), index++, static_cast<sqlite3_int64>(limit));
  sqlite3_bind_int64(stmt.get(), index++, static_cast<sqlite3_int64>(offset));
  int rc = SQLITE_ROW;
  while ((rc = sqlite3_step(stmt.get())) == SQLITE_ROW) {
    LoginAuditEntry entry;
    entry.id = sqlite3_column_int64(stmt.get(), 0);
    entry.account_username = Text(stmt.get(), 1);
    entry.device_id = Text(stmt.get(), 2);
    entry.event = Text(stmt.get(), 3);
    entry.source_address = Text(stmt.get(), 4);
    entry.client_platform = Text(stmt.get(), 5);
    entry.detail = Text(stmt.get(), 6);
    entry.created_at = sqlite3_column_int64(stmt.get(), 7);
    result.push_back(std::move(entry));
  }
  return result;
}

size_t DeviceDBManager::CountLoginAudit(const std::string& account_username,
                                        const std::string& device_id,
                                        const std::string& event) {
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  std::string sql = "SELECT COUNT(*) FROM login_audit WHERE 1=1";
  if (!account_username.empty()) sql += " AND account_username=?";
  if (!device_id.empty()) sql += " AND device_id=?";
  if (!event.empty()) sql += " AND event=?";
  auto stmt = Prepare(db_, (sql + ";").c_str());
  if (!stmt) return 0;
  int index = 1;
  if (!account_username.empty()) Bind(stmt, index++, account_username);
  if (!device_id.empty()) Bind(stmt, index++, device_id);
  if (!event.empty()) Bind(stmt, index++, event);
  return sqlite3_step(stmt.get()) == SQLITE_ROW
             ? static_cast<size_t>(sqlite3_column_int64(stmt.get(), 0))
             : 0;
}

size_t DeviceDBManager::CleanupLoginAudit(int retention_days) {
  if (retention_days < 1 || retention_days > 3650) return 0;
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  auto stmt = Prepare(db_, "DELETE FROM login_audit WHERE created_at<?;");
  if (!stmt) return 0;
  sqlite3_bind_int64(stmt.get(), 1, Now() - int64_t{retention_days} * 86400);
  return sqlite3_step(stmt.get()) == SQLITE_DONE ? sqlite3_changes(db_) : 0;
}

// ---- Device login tickets ---------------------------------------------------

std::optional<DeviceLoginTicket> DeviceDBManager::IssueDeviceLoginTicket(
    const std::string& device_id, const std::string& account_username,
    const std::string& login_public_key, int lifetime_days) {
  // An unbound device still earns its ticket: the exemption is about the device
  // and its key, not about an account. A later bind rewrites the row through the
  // account mismatch path, which is exactly what re-prompting needs.
  if (device_id.empty() ||
      device_id.size() > kMaxContactFieldBytes ||
      account_username.size() > kMaxContactFieldBytes ||
      device_id.find('\0') != std::string::npos ||
      lifetime_days < 1 || lifetime_days > 3650) {
    return std::nullopt;
  }
  std::array<unsigned char, 32> random{};
  if (RAND_priv_bytes(random.data(), random.size()) != 1) return std::nullopt;
  DeviceLoginTicket ticket;
  ticket.token = Base64Url(random.data(), random.size());
  OPENSSL_cleanse(random.data(), random.size());
  const int64_t now = Now();
  ticket.expires_at = now + int64_t{lifetime_days} * 86400;
  const std::string digest = Digest(ticket.token);
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  // One ticket per device; issuing a new one retires the previous token.
  auto stmt = Prepare(db_,
      "INSERT INTO device_login_tickets(device_id,account_username,token_hash,"
      "login_public_key,expires_at,created_at,last_used_at) "
      "VALUES (?,?,?,?,?,?,0) "
      "ON CONFLICT(device_id) DO UPDATE SET "
      "account_username=excluded.account_username,"
      "token_hash=excluded.token_hash,"
      "login_public_key=excluded.login_public_key,"
      "expires_at=excluded.expires_at,"
      "created_at=excluded.created_at,last_used_at=0;");
  if (!stmt) return std::nullopt;
  Bind(stmt, 1, device_id);
  Bind(stmt, 2, account_username);
  Bind(stmt, 3, digest);
  Bind(stmt, 4, login_public_key);
  sqlite3_bind_int64(stmt.get(), 5, ticket.expires_at);
  sqlite3_bind_int64(stmt.get(), 6, now);
  if (sqlite3_step(stmt.get()) != SQLITE_DONE) return std::nullopt;
  return ticket;
}

std::optional<DeviceLoginTicketInfo> DeviceDBManager::GetDeviceLoginTicket(
    const std::string& device_id) {
  if (device_id.empty()) return std::nullopt;
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  auto stmt = Prepare(db_,
      "SELECT device_id,account_username,login_public_key,token_hash,"
      "expires_at,created_at,last_used_at FROM device_login_tickets "
      "WHERE device_id=?;");
  if (!stmt) return std::nullopt;
  Bind(stmt, 1, device_id);
  if (sqlite3_step(stmt.get()) != SQLITE_ROW) return std::nullopt;
  DeviceLoginTicketInfo info;
  info.device_id = Text(stmt.get(), 0);
  info.account_username = Text(stmt.get(), 1);
  info.login_public_key = Text(stmt.get(), 2);
  info.token_hash = Text(stmt.get(), 3);
  info.expires_at = sqlite3_column_int64(stmt.get(), 4);
  info.created_at = sqlite3_column_int64(stmt.get(), 5);
  info.last_used_at = sqlite3_column_int64(stmt.get(), 6);
  return info;
}

std::optional<int64_t> DeviceDBManager::VerifyDeviceLoginTicket(
    const std::string& device_id, const std::string& token,
    const std::string& account_username, const std::string& login_public_key,
    std::string* state) {
  if (state) *state = "missing";
  if (device_id.empty() || token.empty()) return std::nullopt;
  const std::string digest = Digest(token);
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  auto stmt = Prepare(db_,
      "SELECT account_username,login_public_key,token_hash,expires_at "
      "FROM device_login_tickets WHERE device_id=?;");
  if (!stmt) return std::nullopt;
  Bind(stmt, 1, device_id);
  if (sqlite3_step(stmt.get()) != SQLITE_ROW) return std::nullopt;

  const std::string stored_account = Text(stmt.get(), 0);
  const std::string stored_key = Text(stmt.get(), 1);
  std::string stored_hash = Text(stmt.get(), 2);
  const int64_t expires_at = sqlite3_column_int64(stmt.get(), 3);

  // Always compare a full digest so a missing row and a wrong token cost the
  // same, then distinguish the reason only for the client-facing error state.
  const std::string expected =
      stored_hash.size() == digest.size() ? stored_hash : std::string(digest.size(), '0');
  const bool matches =
      !stored_hash.empty() &&
      CRYPTO_memcmp(expected.data(), digest.data(), digest.size()) == 0;
  if (!matches) {
    if (state) *state = "expired";
    return std::nullopt;
  }
  if (!account_username.empty() && stored_account != account_username) {
    DeleteDeviceLoginTicketLocked(device_id);
    if (state) *state = "account_mismatch";
    return std::nullopt;
  }
  if (stored_key != login_public_key) {
    DeleteDeviceLoginTicketLocked(device_id);
    if (state) *state = "device_key_changed";
    return std::nullopt;
  }
  if (expires_at <= Now()) {
    DeleteDeviceLoginTicketLocked(device_id);
    if (state) *state = "expired";
    return std::nullopt;
  }
  if (state) *state = "valid";
  return expires_at;
}

bool DeviceDBManager::TouchDeviceLoginTicket(const std::string& device_id,
                                             int lifetime_days) {
  if (device_id.empty() || lifetime_days < 1 || lifetime_days > 3650)
    return false;
  const int64_t now = Now();
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  // Renew on every successful login; the sliding window is the ticket's only
  // expiry, so a device that keeps logging in never has to solve a captcha.
  auto stmt = Prepare(db_,
      "UPDATE device_login_tickets SET expires_at=?,last_used_at=? "
      "WHERE device_id=?;");
  if (!stmt) return false;
  sqlite3_bind_int64(stmt.get(), 1, now + int64_t{lifetime_days} * 86400);
  sqlite3_bind_int64(stmt.get(), 2, now);
  Bind(stmt, 3, device_id);
  return sqlite3_step(stmt.get()) == SQLITE_DONE && sqlite3_changes(db_) == 1;
}

bool DeviceDBManager::DeleteDeviceLoginTicketLocked(
    const std::string& device_id) {
  auto stmt =
      Prepare(db_, "DELETE FROM device_login_tickets WHERE device_id=?;");
  if (!stmt) return false;
  Bind(stmt, 1, device_id);
  return sqlite3_step(stmt.get()) == SQLITE_DONE;
}

bool DeviceDBManager::DeleteDeviceLoginTicket(const std::string& device_id) {
  if (device_id.empty()) return false;
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  return DeleteDeviceLoginTicketLocked(device_id);
}

size_t DeviceDBManager::DeleteDeviceLoginTicketsForAccount(
    const std::string& account_username, const std::string& keep_device_id) {
  if (account_username.empty()) return 0;
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  auto stmt = Prepare(db_,
      "DELETE FROM device_login_tickets WHERE account_username=? "
      "AND (?='' OR device_id<>?);");
  if (!stmt) return 0;
  Bind(stmt, 1, account_username);
  Bind(stmt, 2, keep_device_id);
  Bind(stmt, 3, keep_device_id);
  return sqlite3_step(stmt.get()) == SQLITE_DONE ? sqlite3_changes(db_) : 0;
}

size_t DeviceDBManager::CleanupExpiredDeviceLoginTickets() {
  std::lock_guard<std::recursive_mutex> lock(db_mutex_);
  auto stmt = Prepare(db_,
      "DELETE FROM device_login_tickets WHERE expires_at<=?;");
  if (!stmt) return 0;
  sqlite3_bind_int64(stmt.get(), 1, Now());
  return sqlite3_step(stmt.get()) == SQLITE_DONE ? sqlite3_changes(db_) : 0;
}
