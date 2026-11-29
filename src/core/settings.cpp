// SPDX-License-Identifier: GPL-3.0-or-later
#include "core/settings.h"

#include <cstdlib>
#include <fstream>
#include <map>

namespace fs = std::filesystem;

namespace sable::settings {
namespace {

std::map<std::string, std::string> load_all() {
  std::map<std::string, std::string> kv;
  std::ifstream in(file());
  std::string line;
  while (std::getline(in, line)) {
    if (line.empty() || line[0] == '#') continue;
    const size_t eq = line.find('=');
    if (eq != std::string::npos) kv[line.substr(0, eq)] = line.substr(eq + 1);
  }
  return kv;
}

}  // namespace

fs::path file() {
  const char* home = std::getenv("HOME");
  return fs::path(home ? home : ".") / "Library" / "Application Support" / "Sable" / "settings.ini";
}

std::string get(const std::string& key) {
  auto kv = load_all();
  auto it = kv.find(key);
  return it == kv.end() ? std::string{} : it->second;
}

bool set(const std::string& key, const std::string& value) {
  auto kv = load_all();
  kv[key] = value;
  std::error_code ec;
  fs::create_directories(file().parent_path(), ec);
  std::ofstream out(file(), std::ios::trunc);
  if (!out) return false;
  out << "# Sable settings\n";
  for (const auto& [k, v] : kv) out << k << "=" << v << "\n";
  return static_cast<bool>(out);
}

}  // namespace sable::settings
