// SPDX-License-Identifier: GPL-3.0-or-later
// Resolves what the user pointed us at into an executable to run.
//
// Accepted inputs:
//   * a decrypted, extracted game folder (contains MicrosoftGame.config + .exe)
//   * a single PE executable
//   * an XVD/XVC container - detected and rejected with an explanation, since
//     its contents are encrypted and Sable ships no keys.
#pragma once
#include <cstdint>
#include <filesystem>
#include <string>

namespace sable {

enum class InputKind { GameFolder, Executable, XvdContainer, Unknown };

struct GamePackage {
  InputKind kind = InputKind::Unknown;
  std::filesystem::path executable;  // set for GameFolder / Executable
  std::string title;                 // from MicrosoftGame.config if present
  std::string note;                  // human-readable explanation
};

GamePackage resolve_game(const std::filesystem::path& input);
uint32_t read_title_id(const std::filesystem::path& game_folder);  // <TitleId> in MicrosoftGame.config, or 0
bool file_is_xvd(const std::filesystem::path& p);
const char* to_string(InputKind k);

}  // namespace sable
