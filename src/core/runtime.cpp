// SPDX-License-Identifier: GPL-3.0-or-later
#include "core/runtime.h"

#include <cstdio>
#include <fstream>
#include <iterator>

#include "loader/game_package.h"

namespace sable {

Runtime::Runtime() : cpu_(mem_), kernel_(mem_) {
  cpu_.set_trap_range(Kernel::kThunkBase, Kernel::kMaxThunks * Kernel::kThunkStride,
                      [this](X64Interpreter& c) { return kernel_.handle_trap(c); });
}

void Runtime::load_executable(const std::filesystem::path& exe) {
  if (file_is_xvd(exe))
    throw LoaderError("XVD/XVC containers are encrypted; extract and decrypt your dump first");
  std::ifstream in(exe, std::ios::binary);
  if (!in) throw LoaderError("cannot open " + exe.string());
  std::vector<uint8_t> file((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  load_image(file);
}

void Runtime::load_image(const std::vector<uint8_t>& file) {
  image_ = parse_pe(file);
  if (image_.machine != kMachineAmd64) throw LoaderError("executable is not x86-64");
  map_pe(image_, file, mem_);

  // Resolve every import to an HLE thunk and patch the import address table.
  for (const auto& imp : image_.imports) {
    std::string name = imp.by_ordinal ? ("#" + std::to_string(imp.ordinal)) : imp.name;
    mem_.write<uint64_t>(image_.image_base + imp.iat_rva, kernel_.bind_import(imp.dll, name));
  }

  // Stack + thread environment block (GS-relative on Windows x64).
  mem_.map(kStackTop - kStackSize, kStackSize);
  mem_.map(kTebBase, Memory::kPageSize);
  mem_.write<uint64_t>(kTebBase + 0x08, kStackTop);               // StackBase
  mem_.write<uint64_t>(kTebBase + 0x10, kStackTop - kStackSize);  // StackLimit
  mem_.write<uint64_t>(kTebBase + 0x30, kTebBase);                // Self

  auto& s = cpu_.state();
  s = CpuState{};
  s.gs_base = kTebBase;
  s.gpr[RSP] = (kStackTop - 0x100) & ~0xFull;
  cpu_.push64(Kernel::kExitThunk);  // returning from the entry point ends the run
  s.rip = image_.image_base + image_.entry_rva;
}

RunResult Runtime::run(const RunOptions& opts) {
  RunResult r;
  const uint64_t start = cpu_.steps();
  while (true) {
    if (stop_requested.load(std::memory_order_relaxed)) {
      r.stopped_by_host = true;
      break;
    }
    if (cpu_.steps() - start >= opts.max_steps) {
      r.hit_step_limit = true;
      break;
    }
    if (opts.trace) std::fprintf(stderr, "%016llx\n", static_cast<unsigned long long>(cpu_.state().rip));
    r.last = cpu_.step();
    if (r.last != StepResult::Ok) break;
  }
  r.steps = cpu_.steps() - start;
  r.exited = kernel_.exited();
  r.exit_code = kernel_.exit_code();
  if (r.last == StepResult::Fault) r.error = cpu_.last_error();
  return r;
}

}  // namespace sable
