/*
 * Copyright (c) 2026 by DI JUNKUN, All Rights Reserved.
 */

#ifndef _PASSWORD_POLICY_H_
#define _PASSWORD_POLICY_H_

#include <cstddef>
#include <string>

// The single password strength policy for *account* credentials, shared by the
// Web admin console (create/reset), the signal protocol
// (change_account_password) and the tests. Keeping one definition avoids the
// previous situation where the admin console accepted 8..128 characters with
// only "letter and digit" while change_account_password silently accepted any
// 8..64 byte string, so a password could be set by one path and rejected by
// another.
//
// Rules: 8..64 bytes, at least one ASCII uppercase letter, one ASCII lowercase
// letter and one ASCII digit. ASCII is deliberate: the hashing layer stores
// raw bytes, and accepting non-ASCII would make the byte-length limit depend on
// the client encoding.
namespace PasswordPolicy {

inline constexpr std::size_t kMinLength = 8;
inline constexpr std::size_t kMaxLength = 64;

// Human readable rule text, reused by admin responses and protocol reasons.
inline const char* RuleText() {
  return "Password must be 8-64 characters with upper, lower and digit";
}

// Returns true when `password` satisfies the account password policy.
inline bool ValidAccountPassword(const std::string& password) {
  if (password.size() < kMinLength || password.size() > kMaxLength) {
    return false;
  }
  bool upper = false, lower = false, digit = false;
  for (const unsigned char c : password) {
    if (c >= 'A' && c <= 'Z') {
      upper = true;
    } else if (c >= 'a' && c <= 'z') {
      lower = true;
    } else if (c >= '0' && c <= '9') {
      digit = true;
    }
  }
  return upper && lower && digit;
}

}  // namespace PasswordPolicy

#endif
