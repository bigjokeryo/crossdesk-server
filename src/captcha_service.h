/*
 * @Author: DI JUNKUN
 * @Date: 2026-12-04
 * Copyright (c) 2026 by DI JUNKUN, All Rights Reserved.
 */

#ifndef _CAPTCHA_SERVICE_H_
#define _CAPTCHA_SERVICE_H_

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>

// The public behavioural captcha. This class never renders an image: it fronts
// the go-captcha-service sidecar and owns the two short-lived tokens the
// protocol needs.
//
//   challenge -- a server-side proxy for one sidecar captchaKey. The answer
//                fields the sidecar returns never reach the client; only the
//                two images and the geometry do.
//   ticket    -- proof that one challenge was solved. Single use, short lived
//                and bound to a source address bucket so a captured ticket
//                cannot be replayed from elsewhere.
//
// The long lived, password-free device login ticket lives in DeviceDBManager
// instead: it has to survive a restart and is bound to a device key.
//
// An optional backend is injected so the protocol logic can be tested without
// a running sidecar. Production always uses the HTTP/1.1 client below.
struct CaptchaChallengeData {
  std::string captcha_key;
  std::string master_image;  // base64, no data URI prefix
  std::string tile_image;    // base64, no data URI prefix
  int image_width = 0;
  int image_height = 0;
  int tile_width = 0;
  int tile_height = 0;
  // Where the sidecar drew the tile in the thumbnail strip (its display_x /
  // display_y). Not an answer: the client reports where the user actually
  // dropped the tile on the master image instead.
  int display_x = 0;
  int display_y = 0;
};

class CaptchaBackend {
 public:
  virtual ~CaptchaBackend() = default;
  // Asks the sidecar for one challenge. Never returns answer fields.
  virtual bool Fetch(const std::string& builder, CaptchaChallengeData* data,
                     std::string* error) = 0;
  // Asks the sidecar whether one submitted value solves the challenge.
  virtual bool Check(const std::string& builder,
                     const std::string& captcha_key, const std::string& value,
                     bool* ok, std::string* error) = 0;
};

class CaptchaService {
 public:
  // Kept below the 64 character protocol bound for every issued token.
  static constexpr size_t kTokenLength = 43;
  static constexpr size_t kMaxEntries = 16384;

  struct Config {
    bool enabled = false;
    // host[:port] of the sidecar, for example "captcha:8080".
    std::string address = "127.0.0.1:8080";
    std::string builder = "slide-default";
    std::string api_key;  // Sent as X-API-Key when the sidecar declares keys.
    int request_timeout_ms = 3000;
    int challenge_ttl_seconds = 300;
    int ticket_ttl_seconds = 300;
    size_t max_entries = kMaxEntries;

    // Reads CROSSDESK_CAPTCHA_ADDR and friends. Stays disabled when no address
    // is configured, which keeps local builds and tests sidecar-free.
    static Config FromEnvironment();
  };

  struct Challenge {
    std::string challenge_id;
    std::string master_image;
    std::string tile_image;
    int image_width = 0;
    int image_height = 0;
    int tile_width = 0;
    int tile_height = 0;
    // The tile's resting position in the thumbnail strip, so the client can
    // keep it visually aligned with the slot shape before the drag starts.
    int display_x = 0;
    int display_y = 0;
    int ttl_seconds = 0;
  };

  struct VerifyResult {
    bool ok = false;
    std::string ticket;
    int expires_in = 0;
    // challenge_not_found / challenge_expired / challenge_mismatch /
    // captcha_unavailable. Empty on success.
    std::string error;
    // True when the attempt must consume a DeviceAuthLimiter failure slot.
    bool count_failure = false;
  };

  // A null backend installs the HTTP/1.1 client built from config.
  explicit CaptchaService(Config config,
                          std::unique_ptr<CaptchaBackend> backend = nullptr);
  ~CaptchaService();
  CaptchaService(const CaptchaService&) = delete;
  CaptchaService& operator=(const CaptchaService&) = delete;

  bool Enabled() const { return config_.enabled; }
  const Config& config() const { return config_; }
  // Number of stored challenges plus tickets; diagnostics only.
  size_t Size() const;

  // Requests a challenge and returns the client-safe view. On failure returns
  // nullopt and fills *error.
  std::optional<Challenge> CreateChallenge(const std::string& source_address,
                                           std::string* error);

  // Verifies one answer for a challenge and, on success, issues a ticket.
  // `value` is what the client reports the user did: for slide captchas a
  // "x,y" absolute position of the dropped tile on the master image (NOT an
  // offset). An unparseable value is rejected without asking the sidecar.
  VerifyResult Verify(const std::string& challenge_id,
                      const std::string& value,
                      const std::string& source_address);

  // Redeems a ticket issued above. Single use and address bound.
  bool ConsumeTicket(const std::string& ticket,
                     const std::string& source_address);

  // True when token is syntactically a token this service could have issued.
  static bool LooksLikeToken(const std::string& ticket);

  // Drops expired challenges and tickets. Cheap; called opportunistically.
  void Prune();

  // /24 (IPv4) or /48 (IPv6) bucket a ticket is bound to. An unparseable
  // address maps to one shared bucket so tickets never become globally valid.
  static std::string AddressBucket(const std::string& address);

 private:
  struct ChallengeEntry {
    std::string captcha_key;
    std::string bucket;
    std::chrono::steady_clock::time_point expires;
  };
  struct TicketEntry {
    std::string bucket;
    std::chrono::steady_clock::time_point expires;
  };

  void PruneLocked(std::chrono::steady_clock::time_point now);
  bool StoreChallengeLocked(ChallengeEntry entry,
                            std::chrono::steady_clock::time_point now,
                            std::string* challenge_id);
  bool StoreTicketLocked(TicketEntry entry,
                         std::chrono::steady_clock::time_point now,
                         std::string* ticket);

  const Config config_;
  mutable std::mutex mutex_;
  std::unordered_map<std::string, ChallengeEntry> challenges_;
  std::unordered_map<std::string, TicketEntry> tickets_;
  std::chrono::steady_clock::time_point next_prune_{};
  std::unique_ptr<CaptchaBackend> backend_;
};

// Sidecar client: a bounded, blocking HTTP/1.1 exchange over a plain socket.
// Only the two public endpoints are reachable; /api/v1/manage is never proxied.
std::unique_ptr<CaptchaBackend> MakeHttpCaptchaBackend(
    const CaptchaService::Config& config);

// Deterministic backend for tests: every challenge succeeds when the submitted
// value is exactly "correct".
std::unique_ptr<CaptchaBackend> MakeFakeCaptchaBackend(
    const std::string& captcha_key_prefix = "fake-key-");

#endif  // _CAPTCHA_SERVICE_H_
