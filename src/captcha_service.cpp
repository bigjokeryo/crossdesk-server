/*
 * @Author: DI JUNKUN
 * @Date: 2026-12-04
 * Copyright (c) 2026 by DI JUNKUN, All Rights Reserved.
 */

#include "captcha_service.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iterator>
#include <sstream>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <openssl/rand.h>

#include "log.h"

namespace {

// The sidecar's envelope reports 200 on success, not 0.
constexpr int kCaptchaEnvelopeOk = 200;
// Loose upper bound for a slide answer coordinate: bigger than any master image
// the sidecar is configured with, small enough to stay an int.
constexpr int kMaxSlideCoordinate = 100000;

using Clock = std::chrono::steady_clock;

constexpr size_t kMaxResponseBytes = 512 * 1024;
constexpr size_t kMaxFieldBytes = 8 * 1024 * 1024;
constexpr int kMaxAddressLength = 128;

std::string Trim(const std::string& value) {
  const auto begin = value.find_first_not_of(" \t\r\n");
  if (begin == std::string::npos) {
    return {};
  }
  const auto end = value.find_last_not_of(" \t\r\n");
  return value.substr(begin, end - begin + 1);
}

std::string EnvString(const char* name) {
  const char* value = std::getenv(name);
  return value ? std::string(value) : std::string();
}

bool EnvFlag(const char* name) {
  const std::string value = EnvString(name);
  return value == "1" || value == "true" || value == "on" || value == "TRUE" ||
         value == "ON";
}

int EnvInt(const char* name, int fallback, int minimum, int maximum) {
  const std::string value = Trim(EnvString(name));
  if (value.empty()) {
    return fallback;
  }
  char* end = nullptr;
  errno = 0;
  const long parsed = std::strtol(value.c_str(), &end, 10);
  if (errno != 0 || end == value.c_str() || *end != '\0' || parsed < minimum ||
      parsed > maximum) {
    return fallback;
  }
  return static_cast<int>(parsed);
}

std::string Base64Url(const unsigned char* data, size_t size) {
  if (!data || size == 0) {
    return {};
  }
  static const char kAlphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string out;
  out.reserve((size * 4 + 2) / 3);
  size_t i = 0;
  while (i + 2 < size) {
    const uint32_t chunk = (static_cast<uint32_t>(data[i]) << 16) |
                           (static_cast<uint32_t>(data[i + 1]) << 8) |
                           static_cast<uint32_t>(data[i + 2]);
    out.push_back(kAlphabet[(chunk >> 18) & 0x3f]);
    out.push_back(kAlphabet[(chunk >> 12) & 0x3f]);
    out.push_back(kAlphabet[(chunk >> 6) & 0x3f]);
    out.push_back(kAlphabet[chunk & 0x3f]);
    i += 3;
  }
  if (i + 1 == size) {
    const uint32_t chunk = static_cast<uint32_t>(data[i]) << 16;
    out.push_back(kAlphabet[(chunk >> 18) & 0x3f]);
    out.push_back(kAlphabet[(chunk >> 12) & 0x3f]);
  } else if (i + 2 == size) {
    const uint32_t chunk = (static_cast<uint32_t>(data[i]) << 16) |
                           (static_cast<uint32_t>(data[i + 1]) << 8);
    out.push_back(kAlphabet[(chunk >> 18) & 0x3f]);
    out.push_back(kAlphabet[(chunk >> 12) & 0x3f]);
    out.push_back(kAlphabet[(chunk >> 6) & 0x3f]);
  }
  return out;
}

// Random opaque token, base64url encoded without padding. 32 bytes always
// produces exactly 43 characters.
bool RandomToken(size_t bytes, std::string* token) {
  if (!token || bytes == 0 || bytes > 96) {
    return false;
  }
  std::array<unsigned char, 96> buffer{};
  if (RAND_priv_bytes(buffer.data(), static_cast<int>(bytes)) != 1) {
    return false;
  }
  *token = Base64Url(buffer.data(), bytes);
  OPENSSL_cleanse(buffer.data(), buffer.size());
  return !token->empty();
}

// True when value is a base64url token of exactly `length` characters.
bool ValidTokenShape(const std::string& token, size_t length) {
  if (token.size() != length) {
    return false;
  }
  for (const char ch : token) {
    const bool ok = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                    (ch >= '0' && ch <= '9') || ch == '-' || ch == '_';
    if (!ok) {
      return false;
    }
  }
  return true;
}

// --- Minimal JSON field reader -------------------------------------------------
// The sidecar returns a small, flat object. A full parser would be a new
// dependency, so this walks the document to pull out the few string and number
// fields the protocol needs. It handles escapes defensively and never
// allocates more than kMaxFieldBytes per value.

bool ReadJsonString(const std::string& body, size_t& pos, std::string* out) {
  if (pos >= body.size() || body[pos] != '"') {
    return false;
  }
  ++pos;
  out->clear();
  while (pos < body.size()) {
    const char ch = body[pos++];
    if (ch == '"') {
      return true;
    }
    if (ch != '\\') {
      out->push_back(ch);
      if (out->size() > kMaxFieldBytes) {
        return false;
      }
      continue;
    }
    if (pos >= body.size()) {
      return false;
    }
    const char esc = body[pos++];
    switch (esc) {
      case '"': out->push_back('"'); break;
      case '\\': out->push_back('\\'); break;
      case '/': out->push_back('/'); break;
      case 'b': out->push_back('\b'); break;
      case 'f': out->push_back('\f'); break;
      case 'n': out->push_back('\n'); break;
      case 'r': out->push_back('\r'); break;
      case 't': out->push_back('\t'); break;
      case 'u': {
        // The sidecar only emits ASCII in the fields we read; keep a placeholder
        // rather than decoding surrogate pairs.
        if (pos + 4 > body.size()) {
          return false;
        }
        pos += 4;
        out->push_back('?');
        break;
      }
      default:
        return false;
    }
    if (out->size() > kMaxFieldBytes) {
      return false;
    }
  }
  return false;
}

void SkipJsonValue(const std::string& body, size_t& pos);

void SkipJsonWhitespace(const std::string& body, size_t& pos) {
  while (pos < body.size()) {
    const char ch = body[pos];
    if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r') {
      ++pos;
    } else {
      break;
    }
  }
}

void SkipJsonString(const std::string& body, size_t& pos) {
  std::string ignored;
  ReadJsonString(body, pos, &ignored);
}

void SkipJsonValue(const std::string& body, size_t& pos) {
  SkipJsonWhitespace(body, pos);
  if (pos >= body.size()) {
    return;
  }
  const char ch = body[pos];
  if (ch == '"') {
    SkipJsonString(body, pos);
    return;
  }
  if (ch == '{') {
    ++pos;
    while (pos < body.size()) {
      SkipJsonWhitespace(body, pos);
      if (pos < body.size() && body[pos] == '}') {
        ++pos;
        return;
      }
      SkipJsonString(body, pos);
      SkipJsonWhitespace(body, pos);
      if (pos < body.size() && body[pos] == ':') {
        ++pos;
      }
      SkipJsonValue(body, pos);
      SkipJsonWhitespace(body, pos);
      if (pos < body.size() && body[pos] == ',') {
        ++pos;
      }
    }
    return;
  }
  if (ch == '[') {
    ++pos;
    while (pos < body.size()) {
      SkipJsonWhitespace(body, pos);
      if (pos < body.size() && body[pos] == ']') {
        ++pos;
        return;
      }
      SkipJsonValue(body, pos);
      SkipJsonWhitespace(body, pos);
      if (pos < body.size() && body[pos] == ',') {
        ++pos;
      }
    }
    return;
  }
  // Number, true, false or null.
  while (pos < body.size()) {
    const char c = body[pos];
    if (c == ',' || c == '}' || c == ']' || c == ' ' || c == '\t' ||
        c == '\n' || c == '\r') {
      break;
    }
    ++pos;
  }
}

// Finds "<key>" anywhere in the document and reads the value that follows it.
// Returns false when the key is absent. Nested objects are searched too, which
// is what lets one reader serve both the envelope and the data object.
bool FindJsonField(const std::string& body, const std::string& key,
                   std::string* raw, char* kind) {
  const std::string needle = "\"" + key + "\"";
  size_t search = 0;
  while (true) {
    const size_t found = body.find(needle, search);
    if (found == std::string::npos) {
      return false;
    }
    search = found + needle.size();
    size_t pos = found + needle.size();
    SkipJsonWhitespace(body, pos);
    if (pos >= body.size() || body[pos] != ':') {
      continue;
    }
    ++pos;
    SkipJsonWhitespace(body, pos);
    if (pos >= body.size()) {
      return false;
    }
    const char ch = body[pos];
    if (ch == '"') {
      if (!raw) {
        return true;
      }
      if (!ReadJsonString(body, pos, raw)) {
        return false;
      }
      if (kind) {
        *kind = 's';
      }
      return true;
    }
    if (raw) {
      const size_t begin = pos;
      SkipJsonValue(body, pos);
      *raw = Trim(body.substr(begin, pos - begin));
    }
    if (kind) {
      *kind = ch == '{' || ch == '[' ? 'o' : 'p';
    }
    return true;
  }
}

int ParseJsonInt(const std::string& body, const std::string& key, int fallback) {
  std::string raw;
  if (!FindJsonField(body, key, &raw, nullptr) || raw.empty()) {
    return fallback;
  }
  // Values are integers, but tolerate a fractional form such as 200.0.
  const size_t dot = raw.find('.');
  const std::string integer = dot == std::string::npos ? raw : raw.substr(0, dot);
  char* end = nullptr;
  errno = 0;
  const long parsed = std::strtol(integer.c_str(), &end, 10);
  if (errno != 0 || end == integer.c_str() || *end != '\0') {
    return fallback;
  }
  if (parsed < 0 || parsed > 1000000) {
    return fallback;
  }
  return static_cast<int>(parsed);
}

// Reads one non-negative small integer that MUST be present, such as the five
// geometry fields the sidecar always returns for slide captchas.
bool ParseJsonRequiredInt(const std::string& body, const std::string& key,
                          int* out) {
  if (!out) {
    return false;
  }
  std::string raw;
  if (!FindJsonField(body, key, &raw, nullptr) || raw.empty()) {
    return false;
  }
  const size_t dot = raw.find('.');
  const std::string integer = dot == std::string::npos ? raw : raw.substr(0, dot);
  char* end = nullptr;
  errno = 0;
  const long parsed = std::strtol(integer.c_str(), &end, 10);
  if (errno != 0 || end == integer.c_str() || *end != '\0') {
    return false;
  }
  if (parsed < 0 || parsed > 1000000) {
    return false;
  }
  *out = static_cast<int>(parsed);
  return true;
}

// Strips the "data:image/jpeg;base64," prefix the sidecar puts in front of both
// images. Returns the payload untouched when no prefix is present.
std::string StripDataUriPrefix(const std::string& value) {
  if (value.rfind("data:", 0) != 0) {
    return value;
  }
  const size_t comma = value.find(',');
  if (comma == std::string::npos || comma + 1 >= value.size()) {
    return value;
  }
  // Only strip when the header actually declares base64, so a malformed value
  // is passed through and rejected by the emptiness check upstream.
  const size_t marker = value.find(";base64");
  if (marker == std::string::npos || marker > comma) {
    return value;
  }
  return value.substr(comma + 1);
}

// A slide answer is "x,y": two non-negative integers within the master image.
// The upper bound is generous but finite so junk cannot reach the sidecar as
// arbitrary text.
bool ParseSlideAnswer(const std::string& value, int* x, int* y) {
  if (!x || !y || value.empty() || value.size() > 64) {
    return false;
  }
  const size_t comma = value.find(',');
  if (comma == std::string::npos || comma == 0 || comma + 1 >= value.size()) {
    return false;
  }
  if (value.find(',', comma + 1) != std::string::npos) {
    return false;
  }
  const auto parse_part = [](const std::string& part, int* out) {
    if (part.empty() || part.size() > 6) {
      return false;
    }
    for (const char ch : part) {
      if (ch < '0' || ch > '9') {
        return false;
      }
    }
    const long parsed = std::strtol(part.c_str(), nullptr, 10);
    if (parsed < 0 || parsed > kMaxSlideCoordinate) {
      return false;
    }
    *out = static_cast<int>(parsed);
    return true;
  };
  return parse_part(value.substr(0, comma), x) &&
         parse_part(value.substr(comma + 1), y);
}


struct HttpAddress {
  std::string host;
  std::string port;
};

bool SplitAddress(const std::string& address, HttpAddress* out) {
  if (!out) {
    return false;
  }
  std::string value = Trim(address);
  if (value.empty() || value.size() > kMaxAddressLength) {
    return false;
  }
  if (value.rfind("http://", 0) == 0) {
    value = value.substr(7);
  }
  const size_t slash = value.find('/');
  if (slash != std::string::npos) {
    value = value.substr(0, slash);
  }
  std::string host;
  std::string port = "80";
  if (!value.empty() && value[0] == '[') {
    const size_t close = value.find(']');
    if (close == std::string::npos) {
      return false;
    }
    host = value.substr(1, close - 1);
    if (close + 1 < value.size()) {
      if (value[close + 1] != ':') {
        return false;
      }
      port = value.substr(close + 2);
    }
  } else {
    const size_t colon = value.rfind(':');
    if (colon == std::string::npos) {
      host = value;
    } else {
      host = value.substr(0, colon);
      port = value.substr(colon + 1);
    }
  }
  if (host.empty() || port.empty()) {
    return false;
  }
  for (const char ch : port) {
    if (ch < '0' || ch > '9') {
      return false;
    }
  }
  out->host = host;
  out->port = port;
  return true;
}

class SocketConnection {
 public:
  ~SocketConnection() { Close(); }

  bool Connect(const HttpAddress& address, int timeout_ms) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    addrinfo* results = nullptr;
    if (::getaddrinfo(address.host.c_str(), address.port.c_str(), &hints,
                      &results) != 0 ||
        !results) {
      return false;
    }
    bool connected = false;
    for (addrinfo* entry = results; entry && !connected;
         entry = entry->ai_next) {
      const int fd = ::socket(entry->ai_family, entry->ai_socktype,
                              entry->ai_protocol);
      if (fd < 0) {
        continue;
      }
      // Non-blocking connect so one dead sidecar cannot hold a worker for the
      // OS default SYN timeout.
      const int flags = ::fcntl(fd, F_GETFL, 0);
      if (flags >= 0) {
        ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
      }
      const int rc = ::connect(fd, entry->ai_addr, entry->ai_addrlen);
      if (rc == 0) {
        connected = true;
      } else if (errno == EINPROGRESS) {
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLOUT;
        if (::poll(&pfd, 1, timeout_ms) == 1) {
          int error = 0;
          socklen_t len = sizeof(error);
          if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) == 0 &&
              error == 0) {
            connected = true;
          }
        }
      }
      if (!connected) {
        ::close(fd);
        continue;
      }
      // Leave the socket non-blocking; every read and write is poll gated.
      fd_ = fd;
    }
    ::freeaddrinfo(results);
    return connected;
  }

  bool WriteAll(const std::string& payload, int timeout_ms,
                std::string* error) {
    size_t written = 0;
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    while (written < payload.size()) {
      const int remaining = RemainingMs(deadline);
      if (remaining <= 0) {
        if (error) {
          *error = "http_timeout";
        }
        return false;
      }
      pollfd pfd{};
      pfd.fd = fd_;
      pfd.events = POLLOUT;
      const int rc = ::poll(&pfd, 1, remaining);
      if (rc <= 0) {
        if (error) {
          *error = "http_timeout";
        }
        return false;
      }
      const ssize_t n = ::send(fd_, payload.data() + written,
                               payload.size() - written, MSG_NOSIGNAL);
      if (n > 0) {
        written += static_cast<size_t>(n);
        continue;
      }
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        continue;
      }
      if (error) {
        *error = "http_write_failed";
      }
      return false;
    }
    return true;
  }

  bool ReadAll(std::string* response, int timeout_ms, std::string* error) {
    if (!response) {
      return false;
    }
    response->clear();
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    std::array<char, 8192> buffer{};
    while (true) {
      const int remaining = RemainingMs(deadline);
      if (remaining <= 0) {
        if (error) {
          *error = "http_timeout";
        }
        return false;
      }
      pollfd pfd{};
      pfd.fd = fd_;
      pfd.events = POLLIN;
      const int rc = ::poll(&pfd, 1, remaining);
      if (rc <= 0) {
        if (error) {
          *error = "http_timeout";
        }
        return false;
      }
      const ssize_t n = ::recv(fd_, buffer.data(), buffer.size(), 0);
      if (n > 0) {
        if (response->size() + static_cast<size_t>(n) > kMaxResponseBytes) {
          if (error) {
            *error = "http_response_too_large";
          }
          return false;
        }
        response->append(buffer.data(), static_cast<size_t>(n));
        // Honour Content-Length and chunked framing minimally: stop as soon as
        // the body is complete.
        if (BodyComplete(*response)) {
          return true;
        }
        continue;
      }
      if (n == 0) {
        return true;
      }
      if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
        continue;
      }
      if (error) {
        *error = "http_read_failed";
      }
      return false;
    }
  }

 private:
  static int RemainingMs(const Clock::time_point& deadline) {
    const auto now = Clock::now();
    if (now >= deadline) {
      return 0;
    }
    return static_cast<int>(
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
            .count());
  }

  static bool BodyComplete(const std::string& response) {
    const size_t header_end = response.find("\r\n\r\n");
    if (header_end == std::string::npos) {
      return false;
    }
    const size_t body_start = header_end + 4;
    const size_t body_size = response.size() - body_start;
    const size_t length_at = response.find("Content-Length:");
    if (length_at != std::string::npos && length_at < header_end) {
      size_t pos = length_at + 15;
      while (pos < header_end && (response[pos] == ' ' || response[pos] == '\t')) {
        ++pos;
      }
      char* end = nullptr;
      const long declared = std::strtol(response.c_str() + pos, &end, 10);
      if (declared >= 0) {
        return body_size >= static_cast<size_t>(declared);
      }
    }
    if (response.find("Transfer-Encoding: chunked") != std::string::npos &&
        response.find("Transfer-Encoding: chunked") < header_end) {
      return response.compare(response.size() >= 5 ? response.size() - 5 : 0,
                              5, "0\r\n\r\n") == 0;
    }
    return false;
  }

  void Close() {
    if (fd_ >= 0) {
      ::close(fd_);
      fd_ = -1;
    }
  }

  int fd_ = -1;
};

// Returns the HTTP status line code and the decoded body.
bool Exchange(const CaptchaService::Config& config, const std::string& method,
              const std::string& path, const std::string& body,
              int* status, std::string* response_body, std::string* error) {
  HttpAddress address;
  if (!SplitAddress(config.address, &address)) {
    if (error) {
      *error = "captcha_address_invalid";
    }
    return false;
  }
  SocketConnection connection;
  if (!connection.Connect(address, config.request_timeout_ms)) {
    if (error) {
      *error = "captcha_unavailable";
    }
    return false;
  }
  std::ostringstream head;
  head << method << " " << path << " HTTP/1.1\r\n"
       << "Host: " << address.host << "\r\n"
       << "Accept: application/json\r\n"
       << "Connection: close\r\n"
       << "User-Agent: crossdesk-captcha/1\r\n";
  if (!config.api_key.empty()) {
    head << "X-API-Key: " << config.api_key << "\r\n";
  }
  if (!body.empty()) {
    head << "Content-Type: application/json\r\n"
         << "Content-Length: " << body.size() << "\r\n";
  }
  head << "\r\n";
  const std::string request = head.str() + body;
  if (!connection.WriteAll(request, config.request_timeout_ms, error)) {
    return false;
  }
  std::string response;
  if (!connection.ReadAll(&response, config.request_timeout_ms, error)) {
    return false;
  }
  const size_t header_end = response.find("\r\n\r\n");
  if (header_end == std::string::npos) {
    if (error) {
      *error = "captcha_bad_response";
    }
    return false;
  }
  // "HTTP/1.1 200 OK"
  const size_t first_space = response.find(' ');
  if (first_space == std::string::npos) {
    if (error) {
      *error = "captcha_bad_response";
    }
    return false;
  }
  const int code = std::atoi(response.c_str() + first_space + 1);
  *status = code;
  if (response_body) {
    *response_body = response.substr(header_end + 4);
  }
  return true;
}

class HttpCaptchaBackend : public CaptchaBackend {
 public:
  explicit HttpCaptchaBackend(CaptchaService::Config config)
      : config_(std::move(config)) {}

  bool Fetch(const std::string& builder, CaptchaChallengeData* data,
             std::string* error) override {
    if (!data) {
      return false;
    }
    const std::string path = "/api/v1/public/get-data?id=" + builder;
    int status = 0;
    std::string body;
    if (!Exchange(config_, "GET", path, {}, &status, &body, error)) {
      return false;
    }
    if (status != 200) {
      if (error) {
        *error = "captcha_unavailable";
      }
      return false;
    }
    // The envelope carries the status in `code`; 200 means accepted and anything
    // a 200 HTTP status would mislead about (400 missing id, 404 unknown builder)
    // arrives here as a non-200 code.
    const int code = ParseJsonInt(body, "code", 0);
    if (code != kCaptchaEnvelopeOk) {
      if (error) {
        *error = "captcha_unavailable";
      }
      return false;
    }
    CaptchaChallengeData parsed;
    std::string captcha_key;
    if (!FindJsonField(body, "captcha_key", &captcha_key, nullptr) ||
        captcha_key.empty() || captcha_key.size() > 256) {
      if (error) {
        *error = "captcha_bad_response";
      }
      return false;
    }
    parsed.captcha_key = std::move(captcha_key);
    std::string master_image;
    if (!FindJsonField(body, "master_image_base64", &master_image, nullptr) ||
        master_image.empty()) {
      if (error) {
        *error = "captcha_bad_response";
      }
      return false;
    }
    parsed.master_image = StripDataUriPrefix(master_image);
    if (parsed.master_image.empty()) {
      if (error) {
        *error = "captcha_bad_response";
      }
      return false;
    }
    std::string tile_image;
    if (!FindJsonField(body, "thumb_image_base64", &tile_image, nullptr) ||
        tile_image.empty()) {
      if (error) {
        *error = "captcha_bad_response";
      }
      return false;
    }
    parsed.tile_image = StripDataUriPrefix(tile_image);
    if (parsed.tile_image.empty()) {
      if (error) {
        *error = "captcha_bad_response";
      }
      return false;
    }
    // The sidecar names the master image size image_* and the tile size thumb_*.
    if (!ParseJsonRequiredInt(body, "master_width", &parsed.image_width) ||
        !ParseJsonRequiredInt(body, "master_height", &parsed.image_height) ||
        !ParseJsonRequiredInt(body, "thumb_width", &parsed.tile_width) ||
        !ParseJsonRequiredInt(body, "thumb_height", &parsed.tile_height)) {
      if (error) {
        *error = "captcha_bad_response";
      }
      return false;
    }
    if (parsed.image_width <= 0 || parsed.image_height <= 0 ||
        parsed.tile_width <= 0 || parsed.tile_height <= 0) {
      if (error) {
        *error = "captcha_bad_response";
      }
      return false;
    }
    // Optional: an older sidecar may omit the resting position, and a client can
    // still drag the tile without it.
    ParseJsonRequiredInt(body, "display_x", &parsed.display_x);
    ParseJsonRequiredInt(body, "display_y", &parsed.display_y);
    *data = std::move(parsed);
    return true;
  }

  bool Check(const std::string& builder, const std::string& captcha_key,
             const std::string& value, bool* ok, std::string* error) override {
    if (!ok) {
      return false;
    }
    *ok = false;
    int x = 0;
    int y = 0;
    if (captcha_key.empty() || !ParseSlideAnswer(value, &x, &y)) {
      if (error) {
        *error = "captcha_bad_response";
      }
      return false;
    }
    std::string payload;
    payload.reserve(builder.size() + captcha_key.size() + value.size() + 64);
    payload += "{\"id\":\"";
    payload += builder;
    payload += "\",\"captchaKey\":\"";
    payload += captcha_key;
    payload += "\",\"value\":\"";
    payload += value;
    payload += "\"}";
    int status = 0;
    std::string body;
    if (!Exchange(config_, "POST", "/api/v1/public/check-data", payload, &status,
                  &body, error)) {
      return false;
    }
    if (status != 200) {
      if (error) {
        *error = "captcha_unavailable";
      }
      return false;
    }
    // 200 means the sidecar accepted the request; the verdict is `data`. Any
    // other code is an infrastructure problem, not a wrong answer.
    const int code = ParseJsonInt(body, "code", 0);
    if (code != kCaptchaEnvelopeOk) {
      if (error) {
        *error = "captcha_unavailable";
      }
      return false;
    }
    std::string verdict;
    if (!FindJsonField(body, "data", &verdict, nullptr)) {
      if (error) {
        *error = "captcha_bad_response";
      }
      return false;
    }
    *ok = verdict == "ok";
    return true;
  }

 private:
  const CaptchaService::Config config_;
};

}  // namespace

CaptchaService::Config CaptchaService::Config::FromEnvironment() {
  Config config;
  config.address = Trim(EnvString("CROSSDESK_CAPTCHA_ADDR"));
  const std::string builder = Trim(EnvString("CROSSDESK_CAPTCHA_BUILDER"));
  if (!builder.empty()) {
    config.builder = builder;
  }
  config.api_key = Trim(EnvString("CROSSDESK_CAPTCHA_API_KEY"));
  config.request_timeout_ms =
      EnvInt("CROSSDESK_CAPTCHA_TIMEOUT_MS", config.request_timeout_ms, 100, 30000);
  config.challenge_ttl_seconds =
      EnvInt("CROSSDESK_CAPTCHA_CHALLENGE_TTL_SECONDS",
             config.challenge_ttl_seconds, 30, 3600);
  config.ticket_ttl_seconds =
      EnvInt("CROSSDESK_CAPTCHA_TICKET_TTL_SECONDS", config.ticket_ttl_seconds,
             30, 3600);
  // The sidecar is opt-in: an address turns it on unless the kill switch is set.
  // Any value other than an explicit "not disabled" word leaves it enabled so a
  // typo cannot silently remove the captcha from the login path.
  const std::string kill_switch = Trim(EnvString("CROSSDESK_CAPTCHA_DISABLED"));
  const bool disabled = kill_switch == "1" || kill_switch == "true" ||
                        kill_switch == "on" || kill_switch == "TRUE" ||
                        kill_switch == "ON";
  config.enabled = !config.address.empty() && !disabled;
  return config;
}

std::unique_ptr<CaptchaBackend> MakeHttpCaptchaBackend(
    const CaptchaService::Config& config) {
  return std::unique_ptr<CaptchaBackend>(new HttpCaptchaBackend(config));
}

CaptchaService::CaptchaService(Config config,
                               std::unique_ptr<CaptchaBackend> backend)
    : config_(std::move(config)),
      backend_(backend ? std::move(backend)
                       : MakeHttpCaptchaBackend(config_)) {}

CaptchaService::~CaptchaService() = default;

size_t CaptchaService::Size() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return challenges_.size() + tickets_.size();
}

bool CaptchaService::LooksLikeToken(const std::string& ticket) {
  return ValidTokenShape(ticket, kTokenLength);
}

std::string CaptchaService::AddressBucket(const std::string& address) {
  const std::string value = Trim(address);
  if (value.empty() || value.size() > kMaxAddressLength) {
    return "unknown";
  }
  // Strip an IPv6 scope id and any port already attached by the transport.
  std::string host = value;
  const size_t percent = host.find('%');
  if (percent != std::string::npos) {
    host = host.substr(0, percent);
  }
  std::array<unsigned char, 16> binary{};
  if (::inet_pton(AF_INET, host.c_str(), binary.data()) == 1) {
    // /24: keep the first three octets.
    char text[INET_ADDRSTRLEN] = {};
    std::snprintf(text, sizeof(text), "%u.%u.%u.0",
                  static_cast<unsigned>(binary[0]),
                  static_cast<unsigned>(binary[1]),
                  static_cast<unsigned>(binary[2]));
    return std::string(text) + "/24";
  }
  if (::inet_pton(AF_INET6, host.c_str(), binary.data()) == 1) {
    // /48: keep the first three 16 bit groups.
    char text[INET6_ADDRSTRLEN] = {};
    std::snprintf(text, sizeof(text), "%02x%02x:%02x%02x:%02x%02x::/48",
                  binary[0], binary[1], binary[2], binary[3], binary[4],
                  binary[5]);
    return std::string(text);
  }
  // Last resort: an IPv4-mapped literal such as 1.2.3.4:5678.
  const size_t colon = host.rfind(':');
  if (colon != std::string::npos) {
    const std::string without_port = host.substr(0, colon);
    if (::inet_pton(AF_INET, without_port.c_str(), binary.data()) == 1) {
      return AddressBucket(without_port);
    }
  }
  return "unknown";
}

void CaptchaService::Prune() {
  const auto now = Clock::now();
  std::lock_guard<std::mutex> lock(mutex_);
  PruneLocked(now);
}

void CaptchaService::PruneLocked(Clock::time_point now) {
  for (auto it = challenges_.begin(); it != challenges_.end();) {
    it = it->second.expires <= now ? challenges_.erase(it) : std::next(it);
  }
  for (auto it = tickets_.begin(); it != tickets_.end();) {
    it = it->second.expires <= now ? tickets_.erase(it) : std::next(it);
  }
  next_prune_ = now + std::chrono::seconds(30);
}

bool CaptchaService::StoreChallengeLocked(ChallengeEntry entry,
                                          Clock::time_point now,
                                          std::string* challenge_id) {
  if (challenges_.size() >= config_.max_entries) {
    PruneLocked(now);
    if (challenges_.size() >= config_.max_entries) {
      return false;
    }
  }
  std::string id;
  for (int attempt = 0; attempt < 4; ++attempt) {
    if (!RandomToken(32, &id)) {
      return false;
    }
    if (challenges_.find(id) == challenges_.end()) {
      challenges_.emplace(id, std::move(entry));
      *challenge_id = id;
      return true;
    }
  }
  return false;
}

bool CaptchaService::StoreTicketLocked(TicketEntry entry, Clock::time_point now,
                                       std::string* ticket) {
  if (tickets_.size() >= config_.max_entries) {
    PruneLocked(now);
    if (tickets_.size() >= config_.max_entries) {
      return false;
    }
  }
  std::string token;
  for (int attempt = 0; attempt < 4; ++attempt) {
    if (!RandomToken(32, &token)) {
      return false;
    }
    if (tickets_.find(token) == tickets_.end()) {
      tickets_.emplace(token, std::move(entry));
      *ticket = token;
      return true;
    }
  }
  return false;
}

std::optional<CaptchaService::Challenge> CaptchaService::CreateChallenge(
    const std::string& source_address, std::string* error) {
  if (!config_.enabled) {
    if (error) {
      *error = "captcha_disabled";
    }
    return std::nullopt;
  }
  CaptchaChallengeData data;
  if (!backend_ || !backend_->Fetch(config_.builder, &data, error)) {
    if (error && error->empty()) {
      *error = "captcha_unavailable";
    }
    return std::nullopt;
  }
  ChallengeEntry entry;
  entry.captcha_key = std::move(data.captcha_key);
  entry.bucket = AddressBucket(source_address);
  const auto now = Clock::now();
  entry.expires = now + std::chrono::seconds(config_.challenge_ttl_seconds);
  Challenge challenge;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (now >= next_prune_) {
      PruneLocked(now);
    }
    if (!StoreChallengeLocked(std::move(entry), now, &challenge.challenge_id)) {
      if (error) {
        *error = "captcha_unavailable";
      }
      return std::nullopt;
    }
  }
  challenge.master_image = std::move(data.master_image);
  challenge.tile_image = std::move(data.tile_image);
  challenge.image_width = data.image_width;
  challenge.image_height = data.image_height;
  challenge.tile_width = data.tile_width;
  challenge.tile_height = data.tile_height;
  challenge.display_x = data.display_x;
  challenge.display_y = data.display_y;
  challenge.ttl_seconds = config_.challenge_ttl_seconds;
  return challenge;
}

CaptchaService::VerifyResult CaptchaService::Verify(
    const std::string& challenge_id, const std::string& value,
    const std::string& source_address) {
  VerifyResult result;
  if (!config_.enabled) {
    result.error = "captcha_disabled";
    return result;
  }
  if (!ValidTokenShape(challenge_id, kTokenLength) || value.empty() ||
      value.size() > 64) {
    result.error = "challenge_not_found";
    result.count_failure = true;
    return result;
  }
  // Reject an unparseable answer before consuming the challenge state, so the
  // sidecar never sees junk and the client gets a specific error back.
  int answer_x = 0;
  int answer_y = 0;
  if (!ParseSlideAnswer(value, &answer_x, &answer_y)) {
    result.error = "challenge_mismatch";
    result.count_failure = true;
    return result;
  }
  ChallengeEntry entry;
  {
    const auto now = Clock::now();
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = challenges_.find(challenge_id);
    if (it == challenges_.end()) {
      result.error = "challenge_not_found";
      result.count_failure = true;
      return result;
    }
    if (it->second.expires <= now) {
      challenges_.erase(it);
      result.error = "challenge_expired";
      result.count_failure = true;
      return result;
    }
    // The challenge is consumed regardless of the answer, so one failure cannot
    // be ground against a single captcha.
    entry = it->second;
    challenges_.erase(it);
  }
  const std::string bucket = AddressBucket(source_address);
  if (entry.bucket != bucket) {
    result.error = "challenge_mismatch";
    result.count_failure = true;
    return result;
  }
  bool ok = false;
  std::string backend_error;
  if (!backend_ ||
      !backend_->Check(config_.builder, entry.captcha_key, value, &ok,
                       &backend_error)) {
    result.error = backend_error.empty() ? "captcha_unavailable"
                                         : backend_error;
    // An infrastructure failure is not the user's fault, but it still must not
    // mint a ticket.
    result.count_failure = false;
    return result;
  }
  if (!ok) {
    result.error = "challenge_mismatch";
    result.count_failure = true;
    return result;
  }
  TicketEntry ticket_entry;
  ticket_entry.bucket = bucket;
  const auto now = Clock::now();
  ticket_entry.expires = now + std::chrono::seconds(config_.ticket_ttl_seconds);
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!StoreTicketLocked(std::move(ticket_entry), now, &result.ticket)) {
      result.error = "captcha_unavailable";
      result.ticket.clear();
      return result;
    }
  }
  result.ok = true;
  result.expires_in = config_.ticket_ttl_seconds;
  return result;
}

bool CaptchaService::ConsumeTicket(const std::string& ticket,
                                   const std::string& source_address) {
  if (!config_.enabled) {
    return false;
  }
  if (!LooksLikeToken(ticket)) {
    return false;
  }
  TicketEntry entry;
  {
    const auto now = Clock::now();
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = tickets_.find(ticket);
    if (it == tickets_.end()) {
      return false;
    }
    if (it->second.expires <= now) {
      tickets_.erase(it);
      return false;
    }
    entry = it->second;
    // Single use: redeemed successfully or not, the ticket is gone.
    tickets_.erase(it);
  }
  return entry.bucket == AddressBucket(source_address);
}

std::unique_ptr<CaptchaBackend> MakeFakeCaptchaBackend(
    const std::string& captcha_key_prefix) {
  class FakeBackend : public CaptchaBackend {
   public:
    explicit FakeBackend(std::string prefix) : prefix_(std::move(prefix)) {}
    bool Fetch(const std::string& builder, CaptchaChallengeData* data,
               std::string* error) override {
      if (!data) {
        return false;
      }
      ++sequence_;
      data->captcha_key = prefix_ + std::to_string(sequence_);
      data->master_image = "bWFzdGVy";
      data->tile_image = "dGlsZQ==";
      data->image_width = 300;
      data->image_height = 200;
      data->tile_width = 60;
      data->tile_height = 60;
      data->display_x = 0;
      data->display_y = 0;
      (void)builder;
      (void)error;
      return true;
    }
    bool Check(const std::string& builder, const std::string& captcha_key,
               const std::string& value, bool* ok, std::string* error) override {
      (void)builder;
      (void)captcha_key;
      (void)error;
      if (ok) {
        *ok = value == "120,40";
      }
      return true;
    }

   private:
    std::string prefix_;
    int sequence_ = 0;
  };
  return std::unique_ptr<CaptchaBackend>(new FakeBackend(captcha_key_prefix));
}
