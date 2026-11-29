// SPDX-License-Identifier: GPL-3.0-or-later
#include "core/memory.h"

#include <algorithm>
#include <cstdio>

namespace sable {

static std::string hex(uint64_t v) {
  char buf[32];
  std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(v));
  return buf;
}

void Memory::map(uint64_t addr, uint64_t size) {
  if (size == 0) return;
  uint64_t first = addr & ~(kPageSize - 1);
  uint64_t last = ((addr + size - 1) & ~(kPageSize - 1)) + kPageSize;
  // Merge with any overlapping or adjacent ranges.
  auto it = ranges_.upper_bound(first);
  if (it != ranges_.begin()) {
    auto prev = std::prev(it);
    if (prev->second >= first) {
      first = prev->first;
      last = std::max(last, prev->second);
      it = ranges_.erase(prev);
    }
  }
  while (it != ranges_.end() && it->first <= last) {
    last = std::max(last, it->second);
    it = ranges_.erase(it);
  }
  ranges_[first] = last;
}

bool Memory::in_reserved(uint64_t page) const {
  auto it = ranges_.upper_bound(page);
  if (it == ranges_.begin()) return false;
  --it;
  return page < it->second;
}

bool Memory::is_mapped(uint64_t addr) const { return in_reserved(addr & ~(kPageSize - 1)); }

uint8_t* Memory::page_ptr(uint64_t addr) const {
  const uint64_t page = addr & ~(kPageSize - 1);
  auto it = pages_.find(page);
  if (it != pages_.end()) return it->second->data();
  if (!in_reserved(page)) throw MemoryFault(addr, "access to unmapped guest address " + hex(addr));
  auto p = std::make_unique<Page>();
  p->fill(0);
  uint8_t* data = p->data();
  pages_.emplace(page, std::move(p));
  return data;
}

void Memory::read(uint64_t addr, void* dst, size_t n) const {
  auto* out = static_cast<uint8_t*>(dst);
  while (n) {
    uint64_t off = addr & (kPageSize - 1);
    size_t chunk = std::min<size_t>(n, kPageSize - off);
    std::memcpy(out, page_ptr(addr) + off, chunk);
    out += chunk;
    addr += chunk;
    n -= chunk;
  }
}

void Memory::write(uint64_t addr, const void* src, size_t n) {
  auto* in = static_cast<const uint8_t*>(src);
  while (n) {
    uint64_t off = addr & (kPageSize - 1);
    size_t chunk = std::min<size_t>(n, kPageSize - off);
    std::memcpy(page_ptr(addr) + off, in, chunk);
    in += chunk;
    addr += chunk;
    n -= chunk;
  }
}

std::string Memory::read_cstring(uint64_t addr, size_t max_len) const {
  std::string s;
  for (size_t i = 0; i < max_len; ++i) {
    char c = static_cast<char>(read<uint8_t>(addr + i));
    if (!c) break;
    s.push_back(c);
  }
  return s;
}

}  // namespace sable
