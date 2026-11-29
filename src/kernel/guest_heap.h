// SPDX-License-Identifier: GPL-3.0-or-later
// Guest memory allocation: the process heap (malloc/HeapAlloc) and
// page-granular allocations (VirtualAlloc). Single-threaded for now.
#pragma once
#include <cstdint>
#include <unordered_map>
#include <vector>

#include "core/memory.h"

namespace sable {

class GuestHeap {
 public:
  static constexpr uint64_t kHeapBase = 0x10000000000ull;     // 1 TiB
  static constexpr uint64_t kVirtualBase = 0x20000000000ull;  // 2 TiB

  explicit GuestHeap(Memory& mem) : mem_(mem) {}

  uint64_t alloc(uint64_t size, bool zero);
  void free(uint64_t p);
  uint64_t realloc(uint64_t p, uint64_t size);
  uint64_t size_of(uint64_t p) const;  // requested size, or ~0 if unknown

  // VirtualAlloc-style: 64 KiB-aligned, zero-filled.
  uint64_t alloc_pages(uint64_t size);

 private:
  static uint64_t bucket_for(uint64_t size);
  Memory& mem_;
  uint64_t top_ = kHeapBase, mapped_ = kHeapBase;
  uint64_t vtop_ = kVirtualBase;
  std::unordered_map<uint64_t, std::vector<uint64_t>> free_;  // bucket size -> blocks
  std::unordered_map<uint64_t, std::pair<uint64_t, uint64_t>> live_;  // ptr -> (bucket, requested)
};

}  // namespace sable
