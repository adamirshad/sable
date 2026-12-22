// SPDX-License-Identifier: GPL-3.0-or-later
#include "core/runtime.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <iterator>
#include <sstream>

#include "loader/game_package.h"

namespace sable {

namespace {
std::string normalize_module_name(std::string n) {
  const size_t slash = n.find_last_of("\\/");
  if (slash != std::string::npos) n = n.substr(slash + 1);
  for (auto& ch : n) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
  if (n.find('.') == std::string::npos) n += ".dll";
  return n;
}

// dir/name; on case-sensitive volumes falls back to an entry differing only in (ASCII) case.
std::filesystem::path child_ignoring_case(const std::filesystem::path& dir, const std::string& name) {
  std::error_code ec;
  if (std::filesystem::exists(dir / name, ec)) return dir / name;
  auto same = [](const std::string& a, const std::string& b) {
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](unsigned char x, unsigned char y) {
             return std::tolower(x) == std::tolower(y);
           });
  };
  for (std::filesystem::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec))
    if (same(it->path().filename().string(), name)) return it->path();
  return dir / name;
}
}  // namespace

Runtime::Runtime() : cpu_(mem_), kernel_(mem_) {
  cpu_.set_trap_range(Kernel::kThunkBase, Kernel::kMaxThunks * Kernel::kThunkStride,
                      [this](X64Interpreter& c) { return kernel_.handle_trap(c); });
  install_kernel_host();
}

void Runtime::install_kernel_host() {
  KernelHost& h = kernel_.host;
  h.teb = kTebBase;
  h.call = [this](uint64_t fn, std::vector<uint64_t> args, uint64_t* result) {
    std::string err;
    const bool ok = call_guest(fn, args, &err, result);
    if (!ok) std::cerr << "[hle] guest callback did not complete: " << err << "\n";
    return ok;
  };
  h.module_handle = [this](const std::string& name) -> uint64_t {
    if (name.empty()) return loader_.modules().empty() ? 0 : loader_.modules()[0]->base;
    const std::string n = normalize_module_name(name);
    if (LoadedModule* m = loader_.find_loaded(n)) return m->base;
    if (ModuleLoader::physical_dll_name(n).empty()) return kHleModuleHandle;
    return 0;
  };
  h.load_library = [this](const std::string& name) -> uint64_t {
    const std::string n = normalize_module_name(name);
    const std::string phys = ModuleLoader::physical_dll_name(n);
    if (phys.empty()) return kHleModuleHandle;
    LoadedModule* m = loader_.load_library(phys);
    if (!m) return 0;
    run_new_dll_inits();
    return m->base;
  };
  h.host_path = [this](const std::string& guest) -> std::string {
    if (game_dir_.empty() || guest.empty()) return {};
    std::string p = guest;
    for (auto& ch : p)
      if (ch == '\\') ch = '/';
    if (p.rfind("//?/", 0) == 0) p = p.substr(4);
    if (p.size() >= 2 && p[1] == ':') {
      if (std::tolower(static_cast<unsigned char>(p[0])) != 'g') return {};
      p = p.substr(2);
    } else if (p.rfind("//", 0) == 0) {
      return {};  // UNC and device paths
    }
    if (p.find(':') != std::string::npos) return {};  // alternate data streams
    // The current directory is always G:\, so relative paths start at the game folder too.
    std::vector<std::string> parts;
    std::stringstream ss(p);
    for (std::string part; std::getline(ss, part, '/');) {
      if (part.empty() || part == ".") continue;
      if (part != "..") {
        parts.push_back(part);
        continue;
      }
      if (parts.empty()) return {};  // stay inside the game folder
      parts.pop_back();
    }
    std::filesystem::path host = game_dir_;
    for (const auto& part : parts) host = child_ignoring_case(host, part);
    return host.string();
  };
  h.image_for_pc = [this](uint64_t pc, uint64_t* base, uint64_t* pdata, uint32_t* size) {
    for (const auto& m : loader_.modules())
      if (pc >= m->base && pc < m->base + m->image.size_of_image) {
        *base = m->base;
        *pdata = m->image.pdata_rva ? m->base + m->image.pdata_rva : 0;
        *size = m->image.pdata_size;
        return true;
      }
    return false;
  };
  h.proc_address = [this](uint64_t module, const std::string& name) -> uint64_t {
    uint64_t p = 0;
    if (module != kHleModuleHandle)
      if (LoadedModule* m = loader_.module_at(module)) p = loader_.export_address(*m, name);
    if (!p && Kernel::is_implemented(name)) p = kernel_.bind_import("(GetProcAddress)", name);
    return p;
  };
}

// Static TLS (__declspec(thread) / thread_local): give the module a TLS index,
// copy its template into a fresh block, and publish the block array at
// TEB.ThreadLocalStoragePointer (gs:[0x58]). Single thread for now.
void Runtime::setup_static_tls(LoadedModule& m) {
  if (!m.image.tls_rva) return;
  const uint64_t dir = m.base + m.image.tls_rva;
  const uint64_t start = mem_.read<uint64_t>(dir), end = mem_.read<uint64_t>(dir + 8);
  const uint64_t index_va = mem_.read<uint64_t>(dir + 16);
  const uint32_t zero_fill = mem_.read<uint32_t>(dir + 32);
  const uint64_t tmpl = end > start ? end - start : 0;
  if (tmpl > (64ull << 20)) throw LoaderError(m.name + ": implausible TLS template size");

  const uint32_t index = static_cast<uint32_t>(tls_blocks_.size());
  const uint64_t block = kernel_.heap().alloc(tmpl + zero_fill + 16, true);
  if (tmpl) {
    std::vector<uint8_t> bytes(tmpl);
    mem_.read(start, bytes.data(), tmpl);
    mem_.write(block, bytes.data(), tmpl);
  }
  tls_blocks_.push_back(block);
  kernel_.tls_templates.push_back({start, tmpl, zero_fill});  // new threads copy these
  if (index_va) mem_.write<uint32_t>(index_va, index);

  const uint64_t array = kernel_.heap().alloc(8 * tls_blocks_.size(), true);
  for (size_t k = 0; k < tls_blocks_.size(); ++k) mem_.write<uint64_t>(array + 8 * k, tls_blocks_[k]);
  mem_.write<uint64_t>(kTebBase + 0x58, array);
}

void Runtime::run_tls_callbacks(LoadedModule& m) {
  if (!m.image.tls_rva) return;
  uint64_t cb_list = mem_.read<uint64_t>(m.base + m.image.tls_rva + 24);
  for (int n = 0; cb_list && n < 64; ++n, cb_list += 8) {
    const uint64_t cb = mem_.read<uint64_t>(cb_list);
    if (!cb) break;
    std::string err;
    if (!call_guest(cb, {m.base, 1, 0}, &err))
      std::cerr << "[loader] TLS callback of " << m.name << " did not complete: " << err << " (continuing)\n";
  }
}

void Runtime::run_new_dll_inits() {
  // TLS setup + callbacks, then DllMain(hinstDLL, DLL_PROCESS_ATTACH, NULL),
  // for DLLs not yet initialised, dependencies first.
  const auto& order = loader_.init_order();
  while (inits_done_ < order.size()) {
    LoadedModule* m = order[inits_done_++];
    setup_static_tls(*m);
    run_tls_callbacks(*m);
    if (!m->image.entry_rva) continue;
    std::string err;
    uint64_t ok = 0;
    if (!call_guest(m->base + m->image.entry_rva, {m->base, 1, 0}, &err, &ok))
      std::cerr << "[loader] DllMain of " << m->name << " did not complete: " << err << " (continuing)\n";
    else if (!(ok & 0xFFFFFFFF))
      std::cerr << "[loader] DllMain of " << m->name << " returned FALSE (continuing)\n";
  }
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
  kernel_.host.exe_name = exe.filename().string();
  game_dir_ = exe.parent_path();
  kernel_.host.title_id = read_title_id(game_dir_);
  load_image(file, exe.filename().string());
}

void Runtime::load_image(const std::vector<uint8_t>& file, const std::string& name) {
  // Map the executable, then load and link every DLL it needs.
  LoadedModule& main = loader_.load_main(file, name);
  image_ = main.image;

  // Stack + thread environment block (GS-relative on Windows x64).
  mem_.map(kStackTop - kStackSize, kStackSize);
  mem_.map(kTebBase, kTebSize);
  mem_.write<uint64_t>(kTebBase + 0x08, kStackTop);               // StackBase
  mem_.write<uint64_t>(kTebBase + 0x10, kStackTop - kStackSize);  // StackLimit
  mem_.write<uint64_t>(kTebBase + 0x30, kTebBase);                // Self

  auto& s = cpu_.state();
  s = CpuState{};
  s.gs_base = kTebBase;
  s.gpr[RSP] = (kStackTop - 0x100) & ~0xFull;
  kernel_.threads().create_main(kTebBase, kStackTop, kStackTop - kStackSize);

  setup_static_tls(main);  // the executable gets TLS index 0, as on Windows
  run_new_dll_inits();
  run_tls_callbacks(main);

  s.gpr[RSP] = (kStackTop - 0x100) & ~0xFull;
  cpu_.push64(Kernel::kExitThunk);  // returning from the entry point ends the run
  s.rip = main.base + image_.entry_rva;
}

bool Runtime::call_guest(uint64_t fn, const std::vector<uint64_t>& args, std::string* err, uint64_t* result) {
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
  ++kernel_.host_call_depth;
  while (r == StepResult::Ok && n++ < kMaxGuestCallSteps) r = cpu_.step();
  --kernel_.host_call_depth;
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
  uint64_t slice = 0;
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

    // Thread switching: on a time slice, or when the running thread blocked/yielded/exited.
    ThreadManager& tm = kernel_.threads();
    if (tm.switch_requested || ++slice >= kTimeSlice) {
      slice = 0;
      const auto sched = tm.schedule(cpu_);
      if (sched == ThreadManager::Sched::AllExited) {  // the process ends with its last thread
        kernel_.request_exit(static_cast<int>(tm.last_exit_code));
        r.last = StepResult::Halt;
        break;
      }
      if (sched == ThreadManager::Sched::Deadlock) {
        r.deadlock = true;
        r.error = tm.describe();
        r.last = StepResult::Halt;
        break;
      }
    }
  }
  r.steps = cpu_.steps() - start;
  r.exited = kernel_.exited();
  r.exit_code = kernel_.exit_code();
  if (r.last == StepResult::Fault) r.error = cpu_.last_error();
  return r;
}

}  // namespace sable
