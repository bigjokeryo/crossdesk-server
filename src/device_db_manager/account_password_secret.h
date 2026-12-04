/*
 * @Author: DI JUNKUN
 * @Date: 2026-12-03
 * Copyright (c) 2026 by DI JUNKUN, All Rights Reserved.
 */

#ifndef _ACCOUNT_PASSWORD_SECRET_H_
#define _ACCOUNT_PASSWORD_SECRET_H_

#include <optional>
#include <string>

namespace crossdesk {

// Reversibly seals an account password so the admin console can reveal it.
// The AES-256-GCM key lives beside the database (account_password.key, mode
// 0600), so copying the database alone does not expose the plaintext.
std::optional<std::string> SealAccountPassword(const std::string& db_path,
                                               const std::string& password);

// Returns nullopt when the sealed value is missing or cannot be authenticated.
std::optional<std::string> OpenAccountPassword(const std::string& db_path,
                                               const std::string& sealed);

}  // namespace crossdesk

#endif  // _ACCOUNT_PASSWORD_SECRET_H_
