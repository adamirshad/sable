// SPDX-License-Identifier: GPL-3.0-or-later
// Loads the game executable and the DLLs it needs.
//
// Each import is resolved in this order:
//   1. Sable's own HLE implementation, if it has one (OS-level functions)
//   2. the real export of a DLL found in the search folders (the game's own
//      folder first, then the user's system libraries folder), loaded,
//      relocated and linked recursively
//   3. an HLE stub that returns 0 and shows up as [todo] in the report
//
// API-set names (api-ms-win-*, ext-ms-*) are virtual: api-ms-win-crt-* maps to
// ucrtbase.dll when present; the rest go to HLE. Core OS DLLs (ntdll, kernel32,
// kernelbase, kernelx, user32...) and console system components
// (xgameruntime, d3d12_xs, xmem...) are never loaded from disk; Sable emulates them.
#pragma once
#include <filesystem>
#include <memory>
#include <ostream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "core/memory.h"
#include "kernel/hle_kernel.h"
#include "loader/pe.h"

namespace sable {

struct LoadedModule {
  std::string name;             // lower-case file name, e.g. "bink2scarlett.dll"
  std::filesystem::path path;   // empty for an image loaded from memory
  PeImage image;
  uint64_t base = 0;
  std::unordered_map<std::string, const PeExport*> by_name;
  std::unordered_map<uint16_t, const PeExport*> by_ordinal;
};

class ModuleLoader {
 public:
  ModuleLoader(Memory& mem, Kernel& kernel) : mem_(mem), kernel_(kernel) {}

  // Folders searched for DLLs, in priority order.
  void set_search_paths(const std::vector<std::filesystem::path>& dirs);

  LoadedModule& load_main(const std::vector<uint8_t>& file, const std::string& name);

  const std::vector<std::unique_ptr<LoadedModule>>& modules() const { return modules_; }
  // DLLs in dependency order (dependencies before the modules that use them).
  const std::vector<LoadedModule*>& init_order() const { return init_order_; }
  size_t native_imports() const { return native_imports_; }
  void print_report(std::ostream& os) const;

  static std::string physical_dll_name(const std::string& import_name);

  // Runtime lookups (GetModuleHandle / LoadLibrary / GetProcAddress)
  LoadedModule* find_loaded(const std::string& lower_name) const;
  LoadedModule* load_library(const std::string& lower_name) { return find_or_load(lower_name); }
  LoadedModule* module_at(uint64_t base) const;
  uint64_t export_address(LoadedModule& m, const std::string& name) { return resolve_export(m, false, 0, name, 0); }

 private:
  LoadedModule* find_or_load(const std::string& lower_name);
  LoadedModule& add_module(const std::vector<uint8_t>& file, const std::string& name,
                           const std::filesystem::path& path, bool is_main);
  void resolve_imports(LoadedModule& m);
  // Returns 0 if the export does not exist (or a forwarder chain can't be followed).
  uint64_t resolve_export(LoadedModule& m, bool by_ordinal, uint16_t ordinal, const std::string& name, int depth);
  uint64_t pick_base(const PeImage& img) const;

  Memory& mem_;
  Kernel& kernel_;
  std::unordered_map<std::string, std::filesystem::path> files_;  // lower-case name -> first match
  std::vector<std::filesystem::path> search_paths_;
  std::vector<std::unique_ptr<LoadedModule>> modules_;
  std::unordered_map<std::string, LoadedModule*> loaded_;
  std::unordered_set<std::string> missing_;
  std::vector<LoadedModule*> init_order_;
  std::vector<std::string> warnings_;
  size_t native_imports_ = 0;
};

}  // namespace sable
