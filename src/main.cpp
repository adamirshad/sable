// SPDX-License-Identifier: GPL-3.0-or-later
// sable - the executor. The start scripts (start.command / start.sh)
// locate this binary and hand it the user's game path.
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>

#include "core/runtime.h"
#include "gpu/display.h"
#include "loader/game_package.h"
#include "tools/demo_pe.h"

using namespace sable;

static constexpr const char* kVersion = "0.1.0-dev";

static void usage() {
  std::cout <<
      R"(Sable )" << kVersion << R"( - experimental Xbox Series X|S emulator (research stage)

usage:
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

static long long flag_value(int argc, char** argv, const char* f, long long def) {
  for (int k = 2; k + 1 < argc; ++k)
    if (!std::strcmp(argv[k], f)) return std::atoll(argv[k + 1]);
  return def;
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

  std::cout << "\n--- run finished after " << res.steps << " instructions ---\n";
  if (res.exited) std::cout << "Guest exited with code " << res.exit_code << "\n";
  else if (res.hit_step_limit) std::cout << "Stopped at --max-steps limit\n";
  else if (res.stopped_by_host) std::cout << "Stopped by host (window closed)\n";
  else if (res.last == StepResult::Fault) std::cout << "CPU fault: " << res.error << "\n";
  else if (res.last == StepResult::Breakpoint) std::cout << "Hit int3 breakpoint\n";
  else if (res.last == StepResult::Halt) std::cout << "CPU halted\n";
  rt.kernel().print_report(std::cout);
  return res.last == StepResult::Fault ? 3 : 0;
}

int main(int argc, char** argv) {
  if (argc < 2) {
    usage();
    return 1;
  }
  const std::string cmd = argv[1];
  try {
    if (cmd == "--version" || cmd == "-v") {
      std::cout << "sable " << kVersion << "\n";
      return 0;
    }
    if (cmd == "run" && argc >= 3) return cmd_run(argc, argv);
    if (cmd == "info" && argc >= 3) return cmd_info(argv[2]);
    if (cmd == "make-demo" && argc >= 3) {
      auto bytes = build_demo_pe("Hello from guest code running on Sable!", 0);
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
