// SPDX-License-Identifier: GPL-3.0-or-later
#include "loader/game_package.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>

namespace fs = std::filesystem;

namespace sable {
namespace {

std::string lower(std::string s) {
  std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return std::tolower(c); });
  return s;
}

// Minimal attribute lookup: finds `<tag ... attr="value"` in an XML string.
std::string xml_attr(const std::string& xml, const std::string& tag, const std::string& attr) {
  size_t t = xml.find("<" + tag);
  if (t == std::string::npos) return {};
  size_t end = xml.find('>', t);
  size_t a = xml.find(attr + "=\"", t);
  if (a == std::string::npos || a > end) return {};
  a += attr.size() + 2;
  size_t q = xml.find('"', a);
  return q == std::string::npos ? std::string{} : xml.substr(a, q - a);
}

bool is_pe(const fs::path& p) {
  std::ifstream in(p, std::ios::binary);
  char mz[2] = {};
  in.read(mz, 2);
  return in && mz[0] == 'M' && mz[1] == 'Z';
}

}  // namespace

const char* to_string(InputKind k) {
  switch (k) {
    case InputKind::GameFolder: return "game folder";
    case InputKind::Executable: return "executable";
    case InputKind::XvdContainer: return "XVD/XVC container";
    default: return "unknown";
  }
}

bool file_is_xvd(const fs::path& p) {
  // XVD headers carry the magic "msft-xvd" after a 0x200-byte signature block.
  std::ifstream in(p, std::ios::binary);
  if (!in) return false;
  in.seekg(0x200);
  char magic[8] = {};
  in.read(magic, 8);
  return in && std::memcmp(magic, "msft-xvd", 8) == 0;
}

uint32_t read_title_id(const fs::path& game_folder) {
  std::ifstream in(game_folder / "MicrosoftGame.config");
  std::stringstream ss;
  ss << in.rdbuf();
  const std::string xml = ss.str(), tag = "<TitleId>";
  const size_t t = xml.find(tag);
  return t == std::string::npos ? 0 : static_cast<uint32_t>(std::strtoul(xml.c_str() + t + tag.size(), nullptr, 16));
}

GamePackage resolve_game(const fs::path& input) {
  GamePackage g;
  std::error_code ec;
  if (!fs::exists(input, ec)) {
    g.note = "path does not exist: " + input.string();
    return g;
  }

  if (fs::is_regular_file(input, ec)) {
    if (file_is_xvd(input)) {
      g.kind = InputKind::XvdContainer;
      g.note =
          "This is an XVD/XVC package. Its contents are encrypted; Sable does not include or "
          "obtain decryption keys. Extract and decrypt your own dump first, then point Sable "
          "at the resulting folder.";
      return g;
    }
    if (is_pe(input)) {
      g.kind = InputKind::Executable;
      g.executable = input;
      g.title = input.stem().string();
      return g;
    }
    g.note = "file is neither a PE executable nor an XVD container";
    return g;
  }

  // Folder: prefer the executable named in MicrosoftGame.config.
  g.kind = InputKind::GameFolder;
  fs::path cfg = input / "MicrosoftGame.config";
  if (fs::exists(cfg, ec)) {
    std::ifstream in(cfg);
    std::stringstream ss;
    ss << in.rdbuf();
    const std::string xml = ss.str();
    g.title = xml_attr(xml, "ShellVisuals", "DefaultDisplayName");
    std::string exe = xml_attr(xml, "Executable", "Name");
    if (!exe.empty() && fs::exists(input / exe, ec)) g.executable = input / exe;
  }
  if (g.executable.empty()) {
    for (const auto& e : fs::directory_iterator(input, ec)) {
      if (e.is_regular_file() && lower(e.path().extension().string()) == ".exe" && is_pe(e.path())) {
        g.executable = e.path();
        break;
      }
    }
  }
  if (g.title.empty()) g.title = input.filename().string();
  if (g.executable.empty()) {
    g.kind = InputKind::Unknown;
    g.note = "no executable found in folder (expected MicrosoftGame.config or a .exe)";
  }
  return g;
}

}  // namespace sable
