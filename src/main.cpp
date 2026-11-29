// SPDX-License-Identifier: GPL-3.0-or-later
// sable - the executor. With no arguments it opens the launcher window, where
// people pick a game folder or file. The start scripts (start.command /
// start.sh) locate this binary and launch it.
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <thread>

#include "core/runtime.h"
#include "gpu/display.h"
#include "loader/game_package.h"
#include "tools/demo_pe.h"

using namespace sable;

static constexpr const char* kVersion = "0.1.0-dev";
static constexpr const char* kDemoMessage = "Hello from guest code running on Sable!";

static void usage() {
  std::cout <<
      R"(Sable )" << kVersion << R"( - experimental Xbox Series X|S emulator (research stage)

usage:
  sable                                 open the launcher window (pick a game folder or file)
  sable gui  [--open <path|demo>]       same, optionally opening a game straight away
  sable run  <game-folder|game.exe> [--window] [--max-steps N] [--trace] [--verbose]
  sable info <game-folder|game.exe>     inspect a dump: executable, sections, imports, HLE coverage
  sable make-demo <out.exe>             write a tiny test executable (no game needed)
  sable window [--frames N]             open the Metal display on its own (GPU smoke test)
  sable --version

Sable runs decrypted dumps you made from games you own. It does not include,
download or derive keys, firmware or game content.
)";
}

static bool has_flag(int argc, char** argv, const char* f) {
  for (int k = 2; k < argc; ++k)
    if (!std::strcmp(argv[k], f)) return true;
  return false;
}

static const char* flag_str(int argc, char** argv, const char* f) {
  for (int k = 2; k + 1 < argc; ++k)
    if (!std::strcmp(argv[k], f)) return argv[k + 1];
  return nullptr;
}

static long long flag_value(int argc, char** argv, const char* f, long long def) {
  const char* v = flag_str(argc, argv, f);
  return v ? std::atoll(v) : def;
}

// One-line, human-readable outcome of a run (used by the CLI and the launcher).
static std::string summarize(const RunResult& r, const Kernel& k) {
  std::ostringstream s;
  if (r.exited) s << "Exited with code " << r.exit_code;
  else if (r.hit_step_limit) s << "Stopped at the instruction limit";
  else if (r.stopped_by_host) s << "Stopped";
  else if (r.last == StepResult::Fault) s << "CPU fault: " << r.error;
  else if (r.last == StepResult::Breakpoint) s << "Hit an int3 breakpoint";
  else s << "CPU halted";
  s << " after " << r.steps << " instructions.";
  if (size_t m = k.missing_imports_called())
    s << " " << m << " unimplemented system call" << (m == 1 ? "" : "s") << " (details in the log).";
  return s.str();
}

static GamePackage resolve_or_explain(const char* path) {
  GamePackage g = resolve_game(path);
  if (g.executable.empty()) std::cerr << "error: " << (g.note.empty() ? "cannot use input" : g.note) << "\n";
  return g;
}

static int cmd_info(const char* path) {
  GamePackage g = resolve_or_explain(path);
  std::cout << "Input:      " << path << " (" << to_string(g.kind) << ")\n";
  if (g.executable.empty()) return 2;
  std::cout << "Title:      " << g.title << "\nExecutable: " << g.executable.string() << "\n";
  Runtime rt;
  rt.load_executable(g.executable);
  const PeImage& img = rt.image();
  std::printf("Image base: 0x%llx   Entry: 0x%llx   Size: 0x%x\n",
              static_cast<unsigned long long>(img.image_base),
              static_cast<unsigned long long>(img.image_base + img.entry_rva), img.size_of_image);
  std::cout << "Sections:\n";
  for (const auto& s : img.sections)
    std::printf("  %-8s va=0x%08x vsize=0x%08x raw=0x%08x\n", s.name.c_str(), s.virtual_address,
                s.virtual_size, s.raw_size);
  rt.kernel().print_report(std::cout);
  return 0;
}

static int cmd_run(int argc, char** argv) {
  GamePackage g = resolve_or_explain(argv[2]);
  if (g.executable.empty()) return 2;
  std::cout << "Loading " << g.title << " (" << g.executable.filename().string() << ")\n";

  Runtime rt;
  rt.kernel().verbose = has_flag(argc, argv, "--verbose");
  rt.load_executable(g.executable);

  RunOptions opts;
  opts.max_steps = static_cast<uint64_t>(flag_value(argc, argv, "--max-steps", 100'000'000));
  opts.trace = has_flag(argc, argv, "--trace");

  RunResult res;
  std::atomic<bool> guest_done{false};
  if (has_flag(argc, argv, "--window") && display_available()) {
    std::thread cpu([&] {
      res = rt.run(opts);
      guest_done = true;
    });
    DisplayOptions d;
    d.title = "Sable - " + g.title;
    d.guest_done = &guest_done;
    run_display(d);
    rt.stop_requested = true;  // window closed: stop the guest
    cpu.join();
  } else {
    res = rt.run(opts);
  }

  std::cout << "\n--- " << summarize(res, rt.kernel()) << "\n";
  rt.kernel().print_report(std::cout);
  return res.last == StepResult::Fault ? 3 : 0;
}

// ---------------------------------------------------------------- launcher

namespace {

struct GuiSession {
  std::unique_ptr<Runtime> rt;
  std::thread worker;
  std::atomic<bool> running{false};

  void stop() {
    if (rt) rt->stop_requested = true;
    if (worker.joinable()) worker.join();
  }

  void start(std::unique_ptr<Runtime> next, const std::string& title) {
    stop();
    rt = std::move(next);
    running = true;
    display_post_status("Running " + title + "…", false);
    std::cout << "\n=== " << title << " ===\n";
    worker = std::thread([this, title] {
      RunResult r = rt->run(RunOptions{});
      std::string summary = summarize(r, rt->kernel());
      std::cout << "--- " << summary << "\n";
      rt->kernel().print_report(std::cout);
      running = false;
      display_post_status(title + "\n" + summary, true);
    });
  }
};

}  // namespace

static int cmd_gui(int argc, char** argv) {
  if (!display_available()) {
    std::cerr << "error: Metal is not available on this Mac\n";
    return 1;
  }
  GuiSession session;
  LauncherHooks hooks;
  hooks.open_path = [&](const std::string& path) -> std::string {
    if (session.running) return "A game is already running.";
    GamePackage g = resolve_game(path);
    if (g.executable.empty()) return g.note.empty() ? "This isn't a game Sable can open." : g.note;
    auto rt = std::make_unique<Runtime>();
    try {
      rt->load_executable(g.executable);
    } catch (const std::exception& e) {
      return std::string("Couldn't load ") + g.executable.filename().string() + ": " + e.what();
    }
    session.start(std::move(rt), g.title);
    return "";
  };
  hooks.run_demo = [&] {
    if (session.running) return;
    auto rt = std::make_unique<Runtime>();
    rt->load_image(build_demo_pe(kDemoMessage, 0));
    session.start(std::move(rt), "Demo");
  };

  DisplayOptions d;
  d.launcher = &hooks;
  d.max_frames = static_cast<int>(flag_value(argc, argv, "--frames", 0));
  if (const char* p = flag_str(argc, argv, "--open")) d.auto_open = p;
  run_display(d);
  session.stop();
  return 0;
}

int main(int argc, char** argv) {
  const std::string cmd = argc >= 2 ? argv[1] : "gui";
  try {
    if (cmd == "gui") return cmd_gui(argc, argv);
    if (cmd == "--version" || cmd == "-v") {
      std::cout << "sable " << kVersion << "\n";
      return 0;
    }
    if (cmd == "run" && argc >= 3) return cmd_run(argc, argv);
    if (cmd == "info" && argc >= 3) return cmd_info(argv[2]);
    if (cmd == "make-demo" && argc >= 3) {
      auto bytes = build_demo_pe(kDemoMessage, 0);
      std::ofstream out(argv[2], std::ios::binary);
      out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
      std::cout << "wrote " << argv[2] << " (" << bytes.size() << " bytes)\n";
      return out ? 0 : 1;
    }
    if (cmd == "window") {
      if (!display_available()) {
        std::cerr << "no display backend available\n";
        return 1;
      }
      DisplayOptions d;
      d.max_frames = static_cast<int>(flag_value(argc, argv, "--frames", 0));
      int frames = run_display(d);
      std::cout << "presented " << frames << " frames\n";
      return 0;
    }
  } catch (const std::exception& e) {
    std::cerr << "error: " << e.what() << "\n";
    return 2;
  }
  usage();
  return 1;
}
