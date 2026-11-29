// SPDX-License-Identifier: GPL-3.0-or-later
#include "core/module_loader.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>

namespace fs = std::filesystem;

namespace sable {
namespace {

std::string lower(std::string s) {
  std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return std::tolower(c); });
  return s;
}

bool starts_with(const std::string& s, const char* p) { return s.rfind(p, 0) == 0; }

// OS DLLs Sable emulates instead of loading: the Windows core, and the console's
// own system components (GDK runtime, graphics/memory/audio drivers).
const std::unordered_set<std::string>& core_os_dlls() {
  static const std::unordered_set<std::string> s = {
      "ntdll.dll", "kernel32.dll", "kernelbase.dll", "kernelx.dll", "user32.dll", "gdi32.dll", "win32u.dll",
      "xgameruntime.dll", "d3d12_xs.dll", "xmem.dll", "xg_xs.dll", "xapu.dll", "chad.dll", "acphal.dll",
  };
  return s;
}

}  // namespace

std::string ModuleLoader::physical_dll_name(const std::string& import_name) {
  std::string n = lower(import_name);
  if (n.find('.') == std::string::npos) n += ".dll";
  if (starts_with(n, "api-ms-win-crt-")) return "ucrtbase.dll";
  if (starts_with(n, "api-ms-") || starts_with(n, "ext-ms-")) return {};
  if (core_os_dlls().count(n)) return {};
  return n;
}

void ModuleLoader::set_search_paths(const std::vector<fs::path>& dirs) {
  search_paths_ = dirs;
  files_.clear();
  missing_.clear();
  for (const auto& dir : dirs) {
    std::error_code ec;
    for (const auto& e : fs::directory_iterator(dir, ec)) {
      if (!e.is_regular_file(ec)) continue;
      files_.emplace(lower(e.path().filename().string()), e.path());  // first folder wins
    }
  }
}

uint64_t ModuleLoader::pick_base(const PeImage& img) const {
  const uint64_t size = (static_cast<uint64_t>(img.size_of_image) + 0xFFFF) & ~0xFFFFull;
  auto free_at = [&](uint64_t b) {
    for (const auto& m : modules_)
      if (b < m->base + m->image.size_of_image && m->base < b + size) return false;
    return !mem_.is_mapped(b) && !mem_.is_mapped(b + size - 1);
  };
  if (free_at(img.image_base)) return img.image_base;
  uint64_t b = 0x200000000ull;
  for (const auto& m : modules_) b = std::max(b, (m->base + m->image.size_of_image + 0xFFFF) & ~0xFFFFull);
  while (!free_at(b)) b += 0x10000;
  return b;
}

LoadedModule& ModuleLoader::add_module(const std::vector<uint8_t>& file, const std::string& name,
                                       const fs::path& path, bool is_main) {
  auto m = std::make_unique<LoadedModule>();
  m->name = name;
  m->path = path;
  m->image = parse_pe(file);
  if (m->image.machine != kMachineAmd64) throw LoaderError(name + " is not an x86-64 image");
  m->base = is_main ? m->image.image_base : pick_base(m->image);
  map_pe(m->image, file, mem_, m->base);
  for (const auto& e : m->image.exports) {
    if (!e.name.empty()) m->by_name.emplace(e.name, &e);
    m->by_ordinal.emplace(e.ordinal, &e);
  }
  LoadedModule& ref = *m;
  modules_.push_back(std::move(m));
  loaded_[name] = &ref;
  resolve_imports(ref);  // may load further DLLs
  if (!is_main) init_order_.push_back(&ref);
  return ref;
}

LoadedModule& ModuleLoader::load_main(const std::vector<uint8_t>& file, const std::string& name) {
  return add_module(file, lower(name), {}, true);
}

LoadedModule* ModuleLoader::find_or_load(const std::string& name) {
  if (auto it = loaded_.find(name); it != loaded_.end()) return it->second;
  if (missing_.count(name)) return nullptr;
  auto f = files_.find(name);
  if (f == files_.end()) {
    missing_.insert(name);
    return nullptr;
  }
  std::ifstream in(f->second, std::ios::binary);
  std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  try {
    return &add_module(bytes, name, f->second, false);
  } catch (const std::exception& e) {
    warnings_.push_back(name + ": " + e.what());
    std::cerr << "[loader] could not load " << f->second.string() << ": " << e.what() << "\n";
    missing_.insert(name);
    return nullptr;
  }
}

uint64_t ModuleLoader::resolve_export(LoadedModule& m, bool by_ordinal, uint16_t ordinal, const std::string& name,
                                      int depth) {
  const PeExport* e = nullptr;
  if (by_ordinal) {
    if (auto it = m.by_ordinal.find(ordinal); it != m.by_ordinal.end()) e = it->second;
  } else if (auto it = m.by_name.find(name); it != m.by_name.end()) {
    e = it->second;
  }
  if (!e) return 0;
  if (e->forwarder.empty()) return m.base + e->rva;

  // Forwarded export: "TARGETDLL.Function" or "TARGETDLL.#ordinal"
  if (depth > 8) return 0;
  const size_t dot = e->forwarder.rfind('.');
  if (dot == std::string::npos) return 0;
  const std::string target_dll = e->forwarder.substr(0, dot);
  const std::string fn = e->forwarder.substr(dot + 1);
  const bool fwd_ord = !fn.empty() && fn[0] == '#';
  if (!fwd_ord && Kernel::is_implemented(fn)) return kernel_.bind_import(target_dll, fn);
  const std::string phys = physical_dll_name(target_dll);
  LoadedModule* t = phys.empty() ? nullptr : find_or_load(phys);
  if (!t) return 0;
  return resolve_export(*t, fwd_ord, fwd_ord ? static_cast<uint16_t>(std::strtoul(fn.c_str() + 1, nullptr, 10)) : 0, fn,
                        depth + 1);
}

void ModuleLoader::resolve_imports(LoadedModule& m) {
  for (const auto& imp : m.image.imports) {
    const std::string fn = imp.by_ordinal ? ("#" + std::to_string(imp.ordinal)) : imp.name;
    uint64_t addr = 0;
    if (!imp.by_ordinal && Kernel::is_implemented(imp.name)) {
      addr = kernel_.bind_import(imp.dll, imp.name);
    } else {
      const std::string phys = physical_dll_name(imp.dll);
      LoadedModule* dep = phys.empty() ? nullptr : find_or_load(phys);
      if (dep) addr = resolve_export(*dep, imp.by_ordinal, imp.ordinal, imp.name, 0);
      if (addr) ++native_imports_;
      else addr = kernel_.bind_import(imp.dll, fn);
    }
    mem_.write<uint64_t>(m.base + imp.iat_rva, addr);
  }
}

LoadedModule* ModuleLoader::find_loaded(const std::string& name) const {
  auto it = loaded_.find(name);
  return it == loaded_.end() ? nullptr : it->second;
}

LoadedModule* ModuleLoader::module_at(uint64_t base) const {
  for (const auto& m : modules_)
    if (m->base == base) return m.get();
  return nullptr;
}

void ModuleLoader::print_report(std::ostream& os) const {
  os << "Modules: " << modules_.size() << " loaded, " << native_imports_ << " imports linked to real DLLs\n";
  for (const auto& m : modules_) {
    char base[32];
    std::snprintf(base, sizeof base, "0x%llx", static_cast<unsigned long long>(m->base));
    os << "  " << m->name << " at " << base;
    if (m->base != m->image.image_base) os << " (relocated)";
    if (!m->path.empty()) os << "  " << m->path.string();
    os << "\n";
  }
  if (!search_paths_.empty()) {
    os << "Searched:";
    for (const auto& p : search_paths_) os << "  " << p.string();
    os << "\n";
  }
  for (const auto& w : warnings_) os << "  warning: " << w << "\n";
}

}  // namespace sable
