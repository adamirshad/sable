// SPDX-License-Identifier: GPL-3.0-or-later
// Ties memory, CPU, loader and HLE kernel together into a runnable guest.
#pragma once
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "core/memory.h"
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
  std::string error;
};

class Runtime {
 public:
  static constexpr uint64_t kStackTop = 0x70000000;
  static constexpr uint64_t kStackSize = 1 << 20;
  static constexpr uint64_t kTebBase = 0x6FFF0000;

  Runtime();

  void load_executable(const std::filesystem::path& exe);
  void load_image(const std::vector<uint8_t>& file);
  RunResult run(const RunOptions& opts);

  Memory& memory() { return mem_; }
  X64Interpreter& cpu() { return cpu_; }
  Kernel& kernel() { return kernel_; }
  const PeImage& image() const { return image_; }

  std::atomic<bool> stop_requested{false};

 private:
  Memory mem_;
  X64Interpreter cpu_;
  Kernel kernel_;
  PeImage image_;
};

}  // namespace sable
