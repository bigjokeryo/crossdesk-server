/*
 * @Author: DI JUNKUN
 * @Date: 2026-12-03
 * Copyright (c) 2026 by DI JUNKUN, All Rights Reserved.
 */

#include "account_password_secret.h"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <vector>

#include "log.h"

namespace crossdesk {
namespace {

constexpr size_t kKeySize = 32;    // AES-256
constexpr size_t kNonceSize = 12;  // GCM standard nonce length
constexpr size_t kTagSize = 16;
constexpr size_t kMinSealedSize = kNonceSize + kTagSize;

std::filesystem::path KeyPath(const std::string& db_path) {
  std::filesystem::path path(db_path);
  auto directory = path.parent_path();
  if (directory.empty()) {
    directory = ".";
  }
  return directory / "account_password.key";
}

// Loads the sealing key, generating it on first use.
std::optional<std::array<unsigned char, kKeySize>> LoadKey(
    const std::string& db_path) {
  const auto key_path = KeyPath(db_path);
  std::array<unsigned char, kKeySize> key{};
  std::error_code ec;
  if (std::filesystem::exists(key_path, ec)) {
    std::ifstream in(key_path, std::ios::binary);
    if (!in) {
      LOG_ERROR("Cannot read the account password key at {}", key_path.string());
      return std::nullopt;
    }
    in.read(reinterpret_cast<char*>(key.data()),
            static_cast<std::streamsize>(kKeySize));
    if (in.gcount() != static_cast<std::streamsize>(kKeySize)) {
      LOG_ERROR("Account password key at {} is truncated", key_path.string());
      return std::nullopt;
    }
    return key;
  }
  if (RAND_bytes(key.data(), static_cast<int>(kKeySize)) != 1) {
    LOG_ERROR("Cannot generate an account password key");
    return std::nullopt;
  }
  std::ofstream out(key_path, std::ios::binary | std::ios::trunc);
  if (!out) {
    LOG_ERROR("Cannot create the account password key at {}",
              key_path.string());
    return std::nullopt;
  }
  out.write(reinterpret_cast<const char*>(key.data()),
            static_cast<std::streamsize>(kKeySize));
  out.close();
  std::filesystem::permissions(
      key_path,
      std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
      std::filesystem::perm_options::replace, ec);
  LOG_INFO("Account password key created at {}", key_path.string());
  return key;
}

std::string ToHex(const unsigned char* data, size_t size) {
  static constexpr char kDigits[] = "0123456789abcdef";
  std::string text(size * 2, '0');
  for (size_t i = 0; i < size; ++i) {
    text[i * 2] = kDigits[data[i] >> 4];
    text[i * 2 + 1] = kDigits[data[i] & 0x0F];
  }
  return text;
}

std::optional<std::vector<unsigned char>> FromHex(const std::string& text) {
  if (text.size() % 2 != 0) {
    return std::nullopt;
  }
  const auto digit = [](char ch) -> int {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
  };
  std::vector<unsigned char> data(text.size() / 2);
  for (size_t i = 0; i < data.size(); ++i) {
    const int high = digit(text[i * 2]);
    const int low = digit(text[i * 2 + 1]);
    if (high < 0 || low < 0) {
      return std::nullopt;
    }
    data[i] = static_cast<unsigned char>((high << 4) | low);
  }
  return data;
}

}  // namespace

std::optional<std::string> SealAccountPassword(const std::string& db_path,
                                               const std::string& password) {
  const auto key = LoadKey(db_path);
  if (!key) {
    return std::nullopt;
  }

  std::vector<unsigned char> sealed(kNonceSize + password.size() + kTagSize);
  unsigned char* nonce = sealed.data();
  unsigned char* ciphertext = nonce + kNonceSize;
  unsigned char* tag = ciphertext + password.size();
  if (RAND_bytes(nonce, static_cast<int>(kNonceSize)) != 1) {
    return std::nullopt;
  }

  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (ctx == nullptr) {
    return std::nullopt;
  }
  bool ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, key->data(),
                               nullptr) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                                static_cast<int>(kNonceSize), nullptr) == 1 &&
            EVP_EncryptInit_ex(ctx, nullptr, nullptr, nullptr, nonce) == 1;
  int produced = 0;
  if (ok) {
    ok = EVP_EncryptUpdate(
             ctx, ciphertext, &produced,
             reinterpret_cast<const unsigned char*>(password.data()),
             static_cast<int>(password.size())) == 1;
  }
  int final_bytes = 0;
  if (ok) {
    ok = EVP_EncryptFinal_ex(ctx, ciphertext + produced, &final_bytes) == 1 &&
         EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG,
                            static_cast<int>(kTagSize), tag) == 1;
  }
  EVP_CIPHER_CTX_free(ctx);
  if (!ok || final_bytes != 0) {
    LOG_ERROR("Cannot seal an account password");
    return std::nullopt;
  }
  return ToHex(sealed.data(), sealed.size());
}

std::optional<std::string> OpenAccountPassword(const std::string& db_path,
                                               const std::string& sealed) {
  const auto data = FromHex(sealed);
  if (!data || data->size() < kMinSealedSize) {
    return std::nullopt;
  }
  const auto key = LoadKey(db_path);
  if (!key) {
    return std::nullopt;
  }

  const unsigned char* nonce = data->data();
  const size_t cipher_size = data->size() - kNonceSize - kTagSize;
  const unsigned char* ciphertext = nonce + kNonceSize;
  const unsigned char* tag = ciphertext + cipher_size;

  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (ctx == nullptr) {
    return std::nullopt;
  }
  bool ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, key->data(),
                               nullptr) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                                static_cast<int>(kNonceSize), nullptr) == 1 &&
            EVP_DecryptInit_ex(ctx, nullptr, nullptr, nullptr, nonce) == 1;
  std::vector<unsigned char> plaintext(cipher_size + kTagSize);
  int produced = 0;
  if (ok && cipher_size > 0) {
    ok = EVP_DecryptUpdate(ctx, plaintext.data(), &produced, ciphertext,
                           static_cast<int>(cipher_size)) == 1;
  }
  if (ok) {
    ok = EVP_CIPHER_CTX_ctrl(
             ctx, EVP_CTRL_GCM_SET_TAG, static_cast<int>(kTagSize),
             const_cast<unsigned char*>(tag)) == 1;
  }
  int final_bytes = 0;
  if (ok) {
    ok = EVP_DecryptFinal_ex(ctx, plaintext.data() + produced, &final_bytes) ==
         1;
  }
  EVP_CIPHER_CTX_free(ctx);
  if (!ok) {
    LOG_WARN("Stored account password failed authentication");
    return std::nullopt;
  }
  plaintext.resize(static_cast<size_t>(produced) +
                   static_cast<size_t>(final_bytes));
  return std::string(plaintext.begin(), plaintext.end());
}

}  // namespace crossdesk
