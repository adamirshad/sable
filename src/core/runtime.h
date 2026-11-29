// SPDX-License-Identifier: GPL-3.0-or-later
// Ties memory, CPU, loader and HLE kernel together into a runnable guest.
#pragma once
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <initializer_list>
#include <string>
#include <vector>

#include "core/memory.h"
#include "core/module_loader.h"
#include "cpu/x64_interpreter.h"
#include "kernel/hle_kernel.h"
#include "loader/pe.h"

namespace sable {

struct RunOptions {
  uint64_t max_steps = 100'000'000;
  bool trace = false;
};

struct RunResult {
  StepResult last = StepResult::Ok;
  uint64_t steps = 0;
  bool exited = false;
  int exit_code = 0;
  bool hit_step_limit = false;
  bool stopped_by_host = false;
  bool deadlock = false;  // every guest thread is blocked with no timeout
  std::string error;
};

class Runtime {
 public:
  static constexpr uint64_t kStackTop = 0x70000000;
  static constexpr uint64_t kStackSize = 1 << 20;
  // Main thread block: must stay clear of the main stack [kStackTop - kStackSize, kStackTop).
  static constexpr uint64_t kTebBase = 0x6F000000;
  static_assert(kTebBase + 0x2000 <= kStackTop - kStackSize, "TEB overlaps the main thread's stack");
  static constexpr uint64_t kMaxGuestCallSteps = 200'000'000;
  static constexpr uint64_t kTimeSlice = 20'000;  // instructions per thread before switching
  static constexpr uint64_t kTebSize = 0x2000;  // includes the 64 TLS slots at +0x1480

  Runtime();

  // Folder of system DLLs dumped from the user's own console (optional).
  void set_system_libs(const std::filesystem::path& dir) { system_libs_ = dir; }

  void load_executable(const std::filesystem::path& exe);
  void load_image(const std::vector<uint8_t>& file, const std::string& name = "main.exe");

  // Calls guest code with the Windows x64 ABI and waits for it to return.
  bool call_guest(uint64_t fn, const std::vector<uint64_t>& args, std::string* err = nullptr,
                  uint64_t* result = nullptr);

  // Handle returned for emulated system DLLs (kernel32, API sets...).
  static constexpr uint64_t kHleModuleHandle = 0x7FFC0000;
  RunResult run(const RunOptions& opts);

  Memory& memory() { return mem_; }
  X64Interpreter& cpu() { return cpu_; }
  Kernel& kernel() { return kernel_; }
  const PeImage& image() const { return image_; }
  ModuleLoader& loader() { return loader_; }

  std::atomic<bool> stop_requested{false};

 private:
  Memory mem_;
  X64Interpreter cpu_;
  Kernel kernel_;
  ModuleLoader loader_{mem_, kernel_};
  PeImage image_;
  std::filesystem::path system_libs_;
  std::filesystem::path game_dir_;  // mounted as G:\ for the guest
  void install_kernel_host();
  void run_new_dll_inits();
  void setup_static_tls(LoadedModule& m);
  void run_tls_callbacks(LoadedModule& m);
  std::vector<uint64_t> tls_blocks_;  // per-module static TLS blocks, indexed by _tls_index
  size_t inits_done_ = 0;
};

}  // namespace sable
