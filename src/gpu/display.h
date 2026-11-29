// SPDX-License-Identifier: GPL-3.0-or-later
// Host display: a Metal-backed window (display_metal.mm). Apple Silicon only.
//
// The GPU emulation (command-processor parsing, shader translation of the
// console's RDNA2 shaders to Metal Shading Language) will render into this
// surface. Today it only presents a cleared frame so the pipeline is proven.
#pragma once
#include <atomic>
#include <string>

namespace sable {

struct DisplayOptions {
  std::string title = "Sable";
  int width = 1280, height = 720;
  int max_frames = 0;                         // 0 = until the window is closed
  const std::atomic<bool>* guest_done = nullptr;  // optional: updates title when set
};

// Runs on the main thread and returns when the window closes. Returns frames presented.
int run_display(const DisplayOptions& opts);
bool display_available();

}  // namespace sable
