// SPDX-License-Identifier: GPL-3.0-or-later
// Sparse guest address space: 4 KiB pages allocated on demand by map().
#pragma once
#include <array>
#include <cstdint>
#include <cstring>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <unordered_map>

namespace sable {

struct MemoryFault : std::runtime_error {
  uint64_t addr;
  MemoryFault(uint64_t a, const std::string& what) : std::runtime_error(what), addr(a) {}
};

class Memory {
 public:
  static constexpr uint64_t kPageSize = 0x1000;

  // Maps [addr, addr+size) as zero-filled read/write memory. Already-mapped pages are kept.
  // Lazy: host memory for a page is only allocated when it is first touched,
  // so games can reserve gigabytes of address space cheaply.
  void map(uint64_t addr, uint64_t size);
  bool is_mapped(uint64_t addr) const;

  void read(uint64_t addr, void* dst, size_t n) const;
  void write(uint64_t addr, const void* src, size_t n);

  template <class T>
  T read(uint64_t addr) const {
    T v;
    read(addr, &v, sizeof v);
    return v;
  }
  template <class T>
  void write(uint64_t addr, T v) {
    write(addr, &v, sizeof v);
  }

  std::string read_cstring(uint64_t addr, size_t max_len = 4096) const;
  size_t mapped_pages() const { return pages_.size(); }  // pages actually backed by host memory

 private:
  using Page = std::array<uint8_t, kPageSize>;
  uint8_t* page_ptr(uint64_t addr) const;  // throws MemoryFault if unmapped
  bool in_reserved(uint64_t page) const;
  mutable std::unordered_map<uint64_t, std::unique_ptr<Page>> pages_;
  std::map<uint64_t, uint64_t> ranges_;  // start page -> end (exclusive), non-overlapping
};

}  // namespace sable
