// SPDX-License-Identifier: GPL-3.0-or-later
// Builds a tiny, self-made x86-64 PE executable for smoke-testing the whole
// pipeline (start script -> executor -> loader -> CPU -> HLE) without any game.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace sable {

std::vector<uint8_t> build_demo_pe(const std::string& message, int exit_code);

}  // namespace sable
