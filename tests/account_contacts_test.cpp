#include "device_db_manager.h"

#include <chrono>
#include <filesystem>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>

namespace {
constexpr int64_t kDay = 86400;

int64_t Now() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch()).count();
}

class Fixture {
 public:
  explicit Fixture(bool legacy = false) {
    static int sequence = 0;
    path_ = std::filesystem::temp_directory_path() /
        ("crossdesk_account_contacts_" + std::to_string(
             std::chrono::steady_clock::now().time_since_epoch().count()) +
         "_" + std::to_string(++sequence) + ".db");
    if (sqlite3_open(path_.string().c_str(), &connection_) != SQLITE_OK)
      throw std::runtime_error("Cannot open fixture");
    if (legacy) {
      // A database created before this feature: accounts exist, the three new
      // tables do not.
      Exec("CREATE TABLE devices (id INTEGER PRIMARY KEY AUTOINCREMENT, "
           "device_id TEXT UNIQUE NOT NULL, password_salt TEXT NOT NULL, "
           "password_hash TEXT NOT NULL);"
           "INSERT INTO devices(device_id,password_salt,password_hash) "
           "VALUES ('legacy','salt','hash');");
    }
    Restart();
  }
  ~Fixture() {
    db.reset();
    sqlite3_close(connection_);
    for (const auto* suffix : {"", "-wal", "-shm"})
      std::filesystem::remove(path_.string() + suffix);
  }
  void Restart() {
    db.reset();
    db = std::make_unique<DeviceDBManager>(path_.string());
  }
  void Exec(const std::string& sql) {
    if (sqlite3_exec(connection_, sql.c_str(), nullptr, nullptr, nullptr) !=
        SQLITE_OK)
      throw std::runtime_error(sqlite3_errmsg(connection_));
  }
  int64_t Scalar(const std::string& sql) {
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(connection_, sql.c_str(), -1, &stmt, nullptr) !=
        SQLITE_OK)
      throw std::runtime_error(sqlite3_errmsg(connection_));
    if (sqlite3_step(stmt) != SQLITE_ROW) {
      sqlite3_finalize(stmt);
      throw std::runtime_error("Cannot read fixture");
    }
    const auto result = sqlite3_column_int64(stmt, 0);
    sqlite3_finalize(stmt);
    return result;
  }
  void Credential(const std::string& id, const std::string& key = "") {
    Exec("INSERT OR REPLACE INTO devices "
         "(device_id,password_salt,password_hash,retention_started_at,"
         "login_public_key) VALUES ('" + id + "','salt','hash'," +
         std::to_string(Now()) + ",'" + key + "');");
  }
  std::unique_ptr<DeviceDBManager> db;

 private:
  std::filesystem::path path_;
  sqlite3* connection_ = nullptr;
};
}  // namespace

int main() {
  int failures = 0;
  auto expect = [&](auto&& condition, const std::string& message) {
    if (!condition) {
      std::cerr << "FAIL: " << message << '\n';
      ++failures;
    }
  };

  // ---- Address book -------------------------------------------------------
  {
    Fixture f;
    expect(f.db->CreateAccount("alice", "password-alice-1"),
           "account creation works");
    expect(f.db->CreateAccount("bob", "password-bob-1"),
           "second account creation works");
    f.Credential("100000001");
    f.Credential("100000002");
    f.Credential("200000001");
    expect(f.db->BindAccountDevice("100000001", "alice"), "alice binds a device");
    expect(f.db->BindAccountDevice("100000002", "bob"), "bob binds a device");

    // Member rows come from the binding, visited rows from a connection.
    expect(f.db->UpsertAccountContact("alice", "100000001", "member", 0),
           "member contact is written");
    expect(f.db->UpsertAccountContact("alice", "200000001", "visited", Now()),
           "visited contact is written");
    auto contacts = f.db->ListAccountContacts("alice");
    expect(contacts.size() == 2, "alice sees both contacts");
    expect(contacts[0].device_id == "100000001" &&
               contacts[0].relation == "member",
           "member contacts are listed first");
    expect(contacts[0].first_seen_at > 0 && contacts[0].last_connected_at > 0,
           "contact timestamps are populated");

    // A visited device bound to another account is not exposed: alice could
    // not reach it without a password.
    expect(f.db->UpsertAccountContact("alice", "100000002", "visited", Now()),
           "cross-account visit is recorded");
    expect(f.db->ListAccountContacts("alice").size() == 2,
           "a device bound to another account is hidden");
    expect(f.db->ListAccountContacts("bob").size() == 0,
           "bob has no contacts of his own");

    // Revisiting must not regress a member row or reset first_seen_at.
    const int64_t first_seen = contacts[0].first_seen_at;
    expect(f.db->UpsertAccountContact("alice", "100000001", "visited", Now()),
           "member revisit upserts");
    contacts = f.db->ListAccountContacts("alice");
    expect(contacts[0].relation == "member",
           "a member row stays a member after a visit");
    expect(contacts[0].first_seen_at == first_seen,
           "first_seen_at is not reset by a revisit");

    expect(f.db->UpdateAccountContact("alice", "100000001", "desk", "home"),
           "alias and group are editable");
    contacts = f.db->ListAccountContacts("alice");
    expect(contacts[0].alias == "desk" && contacts[0].group_name == "home",
           "edited alias and group are returned");
    expect(!f.db->UpdateAccountContact("alice", "200000002", "x", "y"),
           "editing an unknown contact fails");
    expect(!f.db->UpdateAccountContact("alice", "100000001", "line\nbreak", ""),
           "control characters are rejected");
    expect(f.db->UpdateAccountContact("alice", "100000001", "", ""),
           "an empty alias clears the field");
    expect(f.db->ListAccountContacts("alice")[0].alias.empty(),
           "cleared alias is empty");

    // Retention only expires visited rows.
    f.Exec("UPDATE account_contacts SET last_connected_at=" +
           std::to_string(Now() - 181 * kDay) +
           " WHERE device_id='200000001';");
    expect(f.db->CleanupAccountContacts(180) == 1,
           "only the stale visited row is cleaned up");
    contacts = f.db->ListAccountContacts("alice");
    expect(contacts.size() == 1 && contacts[0].device_id == "100000001",
           "the member row survives cleanup");
  }

  // ---- Address book deletion ---------------------------------------------
  {
    Fixture f;
    expect(f.db->CreateAccount("alice", "password-alice-1"),
           "deletion fixture account exists");
    f.Credential("100000001");
    f.Credential("200000001");
    expect(f.db->BindAccountDevice("100000001", "alice"),
           "deletion fixture device is bound");
    expect(f.db->UpsertAccountContact("alice", "100000001", "member", 0),
           "deletion fixture member row exists");
    expect(f.db->UpsertAccountContact("alice", "200000001", "visited", Now()),
           "deletion fixture visited row exists");
    expect(!f.db->DeleteAccountContact("alice", "100000001"),
           "a member row cannot be deleted as a contact");
    expect(f.db->DeleteAccountContact("alice", "200000001"),
           "the visited row is deleted");
    expect(f.db->ListAccountContacts("alice").size() == 1,
           "only the member row remains after the delete");
    expect(!f.db->DeleteAccountContact("alice", "200000001"),
           "deleting the same contact twice fails");
    expect(!f.db->DeleteAccountContact("bob", "200000001"),
           "another account cannot delete the row");
    // A stale member row whose device is no longer bound is removable: it is
    // a leftover record, not a live binding.
    expect(f.db->UnbindAccountDevice("100000001"),
           "unbind succeeds for the stale-row case");
    expect(f.db->UpsertAccountContact("alice", "100000001", "member", 0),
           "stale orphan member row recreated");
    expect(f.db->DeleteAccountContact("alice", "100000001"),
           "an unbound member row is removable");
    expect(f.db->ListAccountContacts("alice").empty(),
           "no contact rows survive the unbound delete");
  }

  // ---- Unbind removes member rows -----------------------------------------
  {
    Fixture f;
    expect(f.db->CreateAccount("alice", "password-alice-1"),
           "unbind fixture account exists");
    expect(f.db->CreateAccount("bob", "password-bob-1"),
           "unbind fixture second account exists");
    f.Credential("100000001");
    f.Credential("200000001");
    expect(f.db->BindAccountDevice("100000001", "alice"),
           "unbind fixture device is bound");
    expect(f.db->UpsertAccountContact("alice", "100000001", "member", Now()),
           "unbind fixture member row exists");
    expect(f.db->UpsertAccountContact("bob", "100000001", "visited", Now()),
           "unbind fixture visited row in another account");
    expect(f.db->UnbindAccountDevice("100000001"),
           "unbind succeeds");
    expect(f.db->ListAccountContacts("alice").empty(),
           "unbinding removes the member row");
    expect(f.db->ListAccountContacts("bob").size() == 1,
           "visited rows survive the unbind");
  }

  // ---- Login audit --------------------------------------------------------
  {
    Fixture f;
    expect(!f.db->RecordLoginAudit("", "100000001", "not-an-event", "", "", ""),
           "unknown audit events are rejected");
    expect(f.db->RecordLoginAudit("alice", "100000001", "login_ok", "10.0.0.1",
                                  "windows", "first login"),
           "audit entry is recorded");
    expect(f.db->RecordLoginAudit("alice", "100000001", "captcha_fail",
                                  "10.0.0.2", "windows", ""),
           "second audit entry is recorded");
    expect(f.db->RecordLoginAudit("bob", "200000001", "login_fail", "", "", ""),
           "audit entry for another account is recorded");

    expect(f.db->CountLoginAudit("", "", "") == 3, "all audit entries counted");
    expect(f.db->CountLoginAudit("alice", "", "") == 2,
           "audit entries are filtered by account");
    expect(f.db->CountLoginAudit("alice", "100000001", "captcha_fail") == 1,
           "audit entries are filtered by account, device and event");

    auto entries = f.db->ListLoginAudit("alice", "", "", 10, 0);
    expect(entries.size() == 2, "alice has two audit entries");
    expect(entries[0].created_at >= entries[1].created_at,
           "audit entries are newest first");
    expect(entries[0].event == "captcha_fail" && entries[0].source_address == "10.0.0.2",
           "audit filters return the expected row");
    expect(f.db->ListLoginAudit("", "", "", 0, 0).empty(),
           "a zero limit returns nothing");
    expect(f.db->ListLoginAudit("alice", "", "", 10, 1).size() == 1,
           "offset pages through audit entries");

    f.Exec("UPDATE login_audit SET created_at=" +
           std::to_string(Now() - 186 * kDay) + " WHERE account_username='bob';");
    expect(f.db->CleanupLoginAudit(185) == 1,
           "audit entries older than the retention window are removed");
    expect(f.db->CountLoginAudit("bob", "", "") == 0,
           "the expired account audit is gone");
    expect(f.db->CountLoginAudit("alice", "", "") == 2,
           "recent audit entries are kept");
  }

  // ---- Device login tickets -----------------------------------------------
  {
    Fixture f;
    f.Credential("100000001", std::string(64, 'a'));
    f.Credential("100000002", std::string(64, 'b'));
    expect(f.db->CreateAccount("alice", "password-alice-1"), "account exists");

    expect(!f.db->IssueDeviceLoginTicket("", "alice", "", 90),
           "an empty device id cannot hold a ticket");
    expect(!f.db->IssueDeviceLoginTicket("100000001", "", "", 90),
           "an empty account cannot hold a ticket");
    const auto ticket = f.db->IssueDeviceLoginTicket(
        "100000001", "alice", std::string(64, 'a'), 90);
    expect(ticket && ticket->token.size() == 43,
           "a 32-byte token is issued as 43 base64url characters");
    expect(ticket->expires_at > Now() + 89 * kDay &&
               ticket->expires_at <= Now() + 91 * kDay,
           "the ticket expires after the configured number of days");
    expect(f.db->GetDeviceLoginTicket("100000001")->token_hash.size() == 64,
           "only a SHA-256 digest of the token is stored");
    expect(f.db->GetDeviceLoginTicket("100000001")->token_hash != ticket->token,
           "the bearer token itself is never stored");

    std::string state;
    expect(f.db->VerifyDeviceLoginTicket("100000001", ticket->token, "alice",
                                         std::string(64, 'a'), &state) &&
               state == "valid",
           "a matching ticket verifies");
    const auto expires_before_touch =
        f.db->GetDeviceLoginTicket("100000001")->expires_at;

    // A different token is rejected without touching the stored ticket.
    expect(!f.db->VerifyDeviceLoginTicket("100000001", std::string(43, 'z'),
                                          "alice", std::string(64, 'a'),
                                          &state) &&
               state == "expired",
           "a wrong token is rejected");
    expect(f.db->GetDeviceLoginTicket("100000001") &&
               f.db->GetDeviceLoginTicket("100000001")->expires_at ==
                   expires_before_touch,
           "a rejected token does not invalidate the stored ticket");

    // Re-issuing rotates the token: the old one stops working.
    const auto rotated = f.db->IssueDeviceLoginTicket(
        "100000001", "alice", std::string(64, 'a'), 90);
    expect(rotated && rotated->token != ticket->token,
           "issuing again rotates the token");
    expect(!f.db->VerifyDeviceLoginTicket("100000001", ticket->token, "alice",
                                          std::string(64, 'a'), &state) &&
               state == "expired",
           "the previous token is retired");
    expect(f.db->VerifyDeviceLoginTicket("100000001", rotated->token, "alice",
                                         std::string(64, 'a'), &state),
           "the new token verifies");

    // A changed login key invalidates the ticket and reports why.
    expect(!f.db->VerifyDeviceLoginTicket("100000001", rotated->token, "alice",
                                          std::string(64, 'c'), &state) &&
               state == "device_key_changed",
           "a changed device key invalidates the ticket");
    expect(!f.db->GetDeviceLoginTicket("100000001"),
           "the invalidated ticket row is removed");

    // A changed account invalidates and reports the mismatch.
    const auto second = f.db->IssueDeviceLoginTicket(
        "100000001", "alice", std::string(64, 'a'), 90);
    expect(!f.db->VerifyDeviceLoginTicket("100000001", second->token, "bob",
                                          std::string(64, 'a'), &state) &&
               state == "account_mismatch",
           "an account change invalidates the ticket");

    // Expiry is enforced and the stale row is removed.
    const auto third = f.db->IssueDeviceLoginTicket(
        "100000001", "alice", std::string(64, 'a'), 90);
    f.Exec("UPDATE device_login_tickets SET expires_at=" +
           std::to_string(Now() - 1) + " WHERE device_id='100000001';");
    expect(!f.db->VerifyDeviceLoginTicket("100000001", third->token, "alice",
                                          std::string(64, 'a'), &state) &&
               state == "expired",
           "an expired ticket is rejected");
    expect(!f.db->GetDeviceLoginTicket("100000001"),
           "the expired ticket row is removed");

    // Unknown devices and empty tokens report a missing ticket.
    expect(!f.db->VerifyDeviceLoginTicket("999999999", std::string(43, 'x'),
                                          "alice", "", &state) &&
               state == "missing",
           "an unknown device has no ticket");

    // Renewal slides the window and records the last use.
    const auto sliding = f.db->IssueDeviceLoginTicket(
        "100000001", "alice", std::string(64, 'a'), 90);
    f.Exec("UPDATE device_login_tickets SET expires_at=" +
           std::to_string(Now() + kDay) + " WHERE device_id='100000001';");
    const auto touched = f.db->TouchDeviceLoginTicket("100000001", 90);
    const auto info = f.db->GetDeviceLoginTicket("100000001");
    expect(touched && info && info->expires_at > Now() + 89 * kDay &&
               info->last_used_at >= Now() - 2,
           "a successful login renews the expiry");
    expect(f.db->VerifyDeviceLoginTicket("100000001", sliding->token, "alice",
                                         std::string(64, 'a'), &state),
           "the renewed ticket still verifies");
    expect(!f.db->TouchDeviceLoginTicket("999999999", 90),
           "renewing an unknown ticket fails");
    expect(!f.db->TouchDeviceLoginTicket("100000001", 0),
           "a non-positive lifetime is rejected");

    // Per-account invalidation keeps the device that changed the password.
    expect(f.db->IssueDeviceLoginTicket("100000002", "alice", std::string(64, 'b'), 90),
           "a second device gets a ticket");
    expect(f.db->DeleteDeviceLoginTicketsForAccount("alice", "100000001") == 1,
           "only the other device's ticket is invalidated");
    expect(f.db->GetDeviceLoginTicket("100000001") &&
               !f.db->GetDeviceLoginTicket("100000002"),
           "the initiating device keeps its ticket");
    expect(f.db->IssueDeviceLoginTicket("100000002", "alice", std::string(64, 'b'), 90),
           "the second device can be re-issued");
    expect(f.db->DeleteDeviceLoginTicketsForAccount("alice") == 2,
           "all of an account's tickets can be invalidated");

    // Explicit deletion and the expiry sweep.
    expect(f.db->IssueDeviceLoginTicket("100000001", "alice", std::string(64, 'a'), 1),
           "a short-lived ticket is issued");
    expect(f.db->DeleteDeviceLoginTicket("100000001"),
           "a ticket can be deleted by device");
    expect(!f.db->GetDeviceLoginTicket("100000001"), "the deleted ticket is gone");
    expect(f.db->IssueDeviceLoginTicket("100000001", "alice", std::string(64, 'a'), 1),
           "another ticket is issued for the sweep");
    f.Exec("UPDATE device_login_tickets SET expires_at=" +
           std::to_string(Now() - 1) + ";");
    expect(f.db->CleanupExpiredDeviceLoginTickets() == 1 &&
               !f.db->GetDeviceLoginTicket("100000001"),
           "the expiry sweep removes stale tickets");
  }

  // ---- Device removal cascades --------------------------------------------
  {
    Fixture f;
    f.Credential("100000001", std::string(64, 'a'));
    expect(f.db->CreateAccount("alice", "password-alice-1"), "account exists");
    expect(f.db->BindAccountDevice("100000001", "alice"), "device is bound");
    expect(f.db->UpsertAccountContact("alice", "100000001", "member", 0),
           "contact is written");
    expect(f.db->IssueDeviceLoginTicket("100000001", "alice", std::string(64, 'a'), 90),
           "ticket is issued");
    expect(f.db->RemoveDevice("100000001"), "device is removed");
    expect(f.db->ListAccountContacts("alice").empty(),
           "the device's contact row is removed with the device");
    expect(!f.db->GetDeviceLoginTicket("100000001"),
           "the device's ticket is removed with the device");
  }

  // ---- Upgrade from a database without the new tables ---------------------
  {
    Fixture f(true);
    expect(f.Scalar("SELECT COUNT(*) FROM devices WHERE device_id='legacy';") == 1,
           "legacy row survives the migration");
    expect(f.db->ListAccountContacts("alice").empty(),
           "contacts start empty on upgrade");
    expect(f.db->CountLoginAudit("", "", "") == 0,
           "the audit trail starts empty on upgrade");
    expect(!f.db->GetDeviceLoginTicket("legacy"),
           "no tickets exist on upgrade");
    expect(f.db->RecordLoginAudit("", "legacy", "login_ok", "", "", ""),
           "the audit table is usable right after the upgrade");
    expect(f.db->IssueDeviceLoginTicket("legacy", "alice", "", 90),
           "tickets are usable right after the upgrade");
    f.Restart();
    expect(f.db->CountLoginAudit("", "", "") == 1 &&
               f.db->GetDeviceLoginTicket("legacy"),
           "the new tables survive a restart");
  }

  return failures == 0 ? 0 : 1;
}
