// SPDX-License-Identifier: GPL-3.0-or-later
#include "core/runtime.h"

#include <cstdio>
#include <fstream>
#include <iostream>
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
  std::vector<std::filesystem::path> dirs = {exe.parent_path()};
  if (!system_libs_.empty()) dirs.push_back(system_libs_);
  loader_.set_search_paths(dirs);
  load_image(file, exe.filename().string());
}

void Runtime::load_image(const std::vector<uint8_t>& file, const std::string& name) {
  // Map the executable, then load and link every DLL it needs.
  LoadedModule& main = loader_.load_main(file, name);
  image_ = main.image;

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

  // DllMain(hinstDLL, DLL_PROCESS_ATTACH, NULL) for each DLL, dependencies first.
  for (LoadedModule* m : loader_.init_order()) {
    if (!m->image.entry_rva) continue;
    std::string err;
    uint64_t ok = 0;
    if (!call_guest(m->base + m->image.entry_rva, {m->base, 1, 0}, &err, &ok))
      std::cerr << "[loader] DllMain of " << m->name << " did not complete: " << err << " (continuing)\n";
    else if (!(ok & 0xFFFFFFFF))
      std::cerr << "[loader] DllMain of " << m->name << " returned FALSE (continuing)\n";
  }

  s.gpr[RSP] = (kStackTop - 0x100) & ~0xFull;
  cpu_.push64(Kernel::kExitThunk);  // returning from the entry point ends the run
  s.rip = main.base + image_.entry_rva;
}

bool Runtime::call_guest(uint64_t fn, std::initializer_list<uint64_t> args, std::string* err, uint64_t* result) {
  static const Reg kArgRegs[] = {RCX, RDX, R8, R9};
  const CpuState saved = cpu_.state();
  auto& s = cpu_.state();
  int k = 0;
  for (uint64_t a : args)
    if (k < 4) s.gpr[kArgRegs[k++]] = a;
  s.gpr[RSP] = ((s.gpr[RSP] - 0x100) & ~0xFull) - 0x20;  // aligned, with shadow space
  cpu_.push64(Kernel::kCallReturnThunk);
  s.rip = fn;
  kernel_.clear_call_returned();

  StepResult r = StepResult::Ok;
  uint64_t n = 0;
  while (r == StepResult::Ok && n++ < kMaxGuestCallSteps) r = cpu_.step();
  const bool ok = r == StepResult::Halt && kernel_.call_returned();
  if (!ok && err) {
    if (r == StepResult::Fault) *err = cpu_.last_error();
    else if (kernel_.exited()) *err = "it called ExitProcess";
    else if (r == StepResult::Ok) *err = "it did not return within the step limit";
    else *err = "it stopped unexpectedly";
  }
  if (result) *result = s.gpr[RAX];
  s = saved;
  return ok;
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
