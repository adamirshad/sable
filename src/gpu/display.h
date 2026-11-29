// SPDX-License-Identifier: GPL-3.0-or-later
// Host display: a Metal-backed window (display_metal.mm). Apple Silicon only.
//
// The GPU emulation (command-processor parsing, shader translation of the
// console's RDNA2 shaders to Metal Shading Language) will render into this
// surface. Today it only presents a cleared frame so the pipeline is proven.
//
// In launcher mode the window also shows an "Open Game…" button (standard
// macOS file picker for folders or files), accepts drag-and-drop, and has a
// File menu, so people never need the Terminal.
#pragma once
#include <atomic>
#include <functional>
#include <string>

namespace sable {

struct LauncherHooks {
  // Called on the main thread with the chosen folder/file. Return "" when the
  // game started, or an error message to show the user.
  std::function<std::string(const std::string& path)> open_path;
  std::function<void()> run_demo;
  // Saves the system libraries folder. Return "" on success or an error message.
  std::function<std::string(const std::string& dir)> set_system_libs;
  std::function<std::string()> system_libs_status;  // one line for the window
};

struct DisplayOptions {
  std::string title = "Sable";
  int width = 1280, height = 720;
  int max_frames = 0;                             // 0 = until the window is closed
  const std::atomic<bool>* guest_done = nullptr;  // optional: updates title when set
  LauncherHooks* launcher = nullptr;              // non-null = launcher mode
  std::string auto_open;                          // testing: open this path (or "demo") at startup
};

// Runs on the main thread and returns when the window closes. Returns frames presented.
int run_display(const DisplayOptions& opts);
bool display_available();

// Thread-safe. Updates the launcher's status text; show_buttons re-enables
// Open/Demo (use false while a game is running).
void display_post_status(const std::string& text, bool show_buttons);

}  // namespace sable
