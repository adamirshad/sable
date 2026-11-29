// SPDX-License-Identifier: GPL-3.0-or-later
// Per-user settings, stored as key=value lines in
// ~/Library/Application Support/Sable/settings.ini
#pragma once
#include <filesystem>
#include <string>

namespace sable::settings {

std::filesystem::path file();
std::string get(const std::string& key);                      // "" when unset
bool set(const std::string& key, const std::string& value);  // false if it couldn't be saved

constexpr const char* kSystemLibs = "system_libs";

}  // namespace sable::settings
