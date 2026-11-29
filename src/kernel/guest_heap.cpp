// SPDX-License-Identifier: GPL-3.0-or-later
#include "kernel/guest_heap.h"

#include <algorithm>

namespace sable {
namespace {
constexpr uint64_t kChunk = 1ull << 20;  // map the heap 1 MiB at a time
uint64_t round_up(uint64_t v, uint64_t a) { return (v + a - 1) / a * a; }
}  // namespace

uint64_t GuestHeap::bucket_for(uint64_t size) {
  if (size <= 16) return 16;
  if (size <= (1ull << 20)) {
    uint64_t b = 16;
    while (b < size) b <<= 1;
    return b;
  }
  return round_up(size, 0x10000);
}

uint64_t GuestHeap::alloc(uint64_t size, bool zero) {
  const uint64_t bucket = bucket_for(size);
  uint64_t p;
  auto& list = free_[bucket];
  if (!list.empty()) {
    p = list.back();
    list.pop_back();
    if (zero) {
      static const std::vector<uint8_t> zeros(1 << 16, 0);
      for (uint64_t off = 0; off < bucket; off += zeros.size())
        mem_.write(p + off, zeros.data(), std::min<uint64_t>(zeros.size(), bucket - off));
    }
  } else {
    p = top_;
    top_ += bucket;
    if (top_ > mapped_) {
      const uint64_t grow = round_up(top_ - mapped_, kChunk);
      mem_.map(mapped_, grow);  // fresh pages are already zero
      mapped_ += grow;
    }
  }
  live_[p] = {bucket, size};
  return p;
}

void GuestHeap::free(uint64_t p) {
  auto it = live_.find(p);
  if (it == live_.end()) return;  // free(NULL) or a pointer we don't own
  free_[it->second.first].push_back(p);
  live_.erase(it);
}

uint64_t GuestHeap::realloc(uint64_t p, uint64_t size) {
  if (!p) return alloc(size, false);
  auto it = live_.find(p);
  if (it == live_.end()) return 0;
  if (size == 0) {
    free(p);
    return 0;
  }
  if (size <= it->second.first) {
    it->second.second = size;
    return p;
  }
  const uint64_t old = it->second.second;
  const uint64_t q = alloc(size, false);
  std::vector<uint8_t> buf(old);
  mem_.read(p, buf.data(), old);
  mem_.write(q, buf.data(), old);
  free(p);
  return q;
}

uint64_t GuestHeap::size_of(uint64_t p) const {
  auto it = live_.find(p);
  return it == live_.end() ? ~0ull : it->second.second;
}

uint64_t GuestHeap::alloc_pages(uint64_t size) {
  const uint64_t p = vtop_;
  const uint64_t span = round_up(std::max<uint64_t>(size, 1), 0x10000);
  mem_.map(p, span);
  vtop_ += span;
  return p;
}

}  // namespace sable
