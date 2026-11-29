// SPDX-License-Identifier: GPL-3.0-or-later
// Minimal PE32+ writer for self-made test/demo executables and DLLs.
//
// Usage: add_import() for everything, finish_imports(), then add data and emit
// code (iat()/data RVAs are final at that point), add exports, build().
#pragma once
#include <cstdint>
#include <initializer_list>
#include <map>
#include <string>
#include <vector>

namespace sable {

class PeBuilder {
 public:
  static constexpr uint32_t kTextRva = 0x1000;
  static constexpr uint32_t kDataRva = 0x10000;  // .text may use up to 60 KiB

  PeBuilder(std::string file_name, uint64_t image_base, bool dll);

  void add_import(const std::string& dll, const std::string& fn);
  void finish_imports();
  uint32_t iat(const std::string& fn) const;

  uint32_t add_data(const void* p, size_t n, size_t align = 8);
  uint32_t add_string(const std::string& s) { return add_data(s.c_str(), s.size() + 1, 1); }
  uint32_t add_zeros(size_t n, size_t align = 8);
  uint32_t add_code_pointer(uint32_t code_rva);  // 8-byte absolute address, base-relocated

  uint32_t here() const { return kTextRva + static_cast<uint32_t>(code_.size()); }
  void emit(std::initializer_list<uint8_t> b) { code_.insert(code_.end(), b); }
  void emit32(uint32_t v);
  // rel32 for a RIP-relative operand/branch; trailing_imm = immediate bytes after it.
  void rel32(uint32_t target_rva, int trailing_imm = 0);

  void add_export(const std::string& name, uint32_t code_rva) { exports_[name] = code_rva; }
  void set_entry(uint32_t code_rva) { entry_ = code_rva; }

  std::vector<uint8_t> build() const;

 private:
  std::string file_name_;
  uint64_t image_base_;
  bool dll_;
  std::vector<std::pair<std::string, std::vector<std::string>>> imports_;
  std::map<std::string, uint32_t> iat_;
  uint32_t import_dir_size_ = 0;
  bool imports_done_ = false;
  std::vector<uint8_t> code_, data_;
  std::vector<uint32_t> relocs_;
  std::map<std::string, uint32_t> exports_;
  uint32_t entry_ = 0;
};

}  // namespace sable
