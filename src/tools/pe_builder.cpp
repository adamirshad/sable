// SPDX-License-Identifier: GPL-3.0-or-later
#include "tools/pe_builder.h"

#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace sable {
namespace {

constexpr uint32_t kFileAlign = 0x200;
constexpr uint32_t kSectAlign = 0x1000;

uint32_t align_up(uint32_t v, uint32_t a) { return (v + a - 1) & ~(a - 1); }

template <class T>
void put(std::vector<uint8_t>& b, size_t off, T v) {
  if (b.size() < off + sizeof v) b.resize(off + sizeof v, 0);
  std::memcpy(b.data() + off, &v, sizeof v);
}

void put_str(std::vector<uint8_t>& b, size_t off, const std::string& s) {
  if (b.size() < off + s.size() + 1) b.resize(off + s.size() + 1, 0);
  std::memcpy(b.data() + off, s.data(), s.size());
  b[off + s.size()] = 0;
}

}  // namespace

PeBuilder::PeBuilder(std::string file_name, uint64_t image_base, bool dll)
    : file_name_(std::move(file_name)), image_base_(image_base), dll_(dll) {}

void PeBuilder::add_import(const std::string& dll, const std::string& fn) {
  if (imports_done_) throw std::logic_error("add_import after finish_imports");
  for (auto& [name, fns] : imports_)
    if (name == dll) {
      fns.push_back(fn);
      return;
    }
  imports_.push_back({dll, {fn}});
}

void PeBuilder::finish_imports() {
  imports_done_ = true;
  if (imports_.empty()) return;
  import_dir_size_ = static_cast<uint32_t>((imports_.size() + 1) * 20);
  size_t off = import_dir_size_;
  std::vector<size_t> ilt(imports_.size()), iat(imports_.size());
  for (size_t d = 0; d < imports_.size(); ++d) {
    off = (off + 7) & ~size_t(7);
    ilt[d] = off;
    off += (imports_[d].second.size() + 1) * 8;
    iat[d] = off;
    off += (imports_[d].second.size() + 1) * 8;
  }
  for (size_t d = 0; d < imports_.size(); ++d) {
    const size_t name_off = off;
    put_str(data_, name_off, imports_[d].first);
    off += imports_[d].first.size() + 1;
    for (size_t f = 0; f < imports_[d].second.size(); ++f) {
      off = (off + 1) & ~size_t(1);
      const uint64_t hint_rva = kDataRva + off;
      put<uint16_t>(data_, off, 0);
      put_str(data_, off + 2, imports_[d].second[f]);
      off += 2 + imports_[d].second[f].size() + 1;
      put<uint64_t>(data_, ilt[d] + f * 8, hint_rva);
      put<uint64_t>(data_, iat[d] + f * 8, hint_rva);
      iat_[imports_[d].second[f]] = static_cast<uint32_t>(kDataRva + iat[d] + f * 8);
    }
    put<uint32_t>(data_, d * 20 + 0, static_cast<uint32_t>(kDataRva + ilt[d]));
    put<uint32_t>(data_, d * 20 + 12, static_cast<uint32_t>(kDataRva + name_off));
    put<uint32_t>(data_, d * 20 + 16, static_cast<uint32_t>(kDataRva + iat[d]));
  }
  if (data_.size() < off) data_.resize(off, 0);
}

uint32_t PeBuilder::iat(const std::string& fn) const {
  auto it = iat_.find(fn);
  if (it == iat_.end()) throw std::logic_error("unknown import " + fn);
  return it->second;
}

uint32_t PeBuilder::add_data(const void* p, size_t n, size_t align) {
  if (!imports_done_) throw std::logic_error("add_data before finish_imports");
  size_t off = (data_.size() + align - 1) / align * align;
  data_.resize(off + n, 0);
  if (p) std::memcpy(data_.data() + off, p, n);
  return static_cast<uint32_t>(kDataRva + off);
}

uint32_t PeBuilder::add_zeros(size_t n, size_t align) { return add_data(nullptr, n, align); }

uint32_t PeBuilder::add_code_pointer(uint32_t code_rva) {
  const uint64_t va = image_base_ + code_rva;
  const uint32_t rva = add_data(&va, 8);
  relocs_.push_back(rva);
  return rva;
}

uint32_t PeBuilder::set_tls(uint32_t template_rva, uint32_t template_size, uint32_t zero_fill, uint32_t index_rva,
                           uint32_t callbacks_rva) {
  const uint32_t dir = add_zeros(40, 8);
  const size_t off = dir - kDataRva;
  auto ptr = [&](size_t field, uint32_t rva) {
    if (!rva) return;
    put<uint64_t>(data_, off + field, image_base_ + rva);
    relocs_.push_back(static_cast<uint32_t>(dir + field));
  };
  ptr(0, template_rva);
  ptr(8, template_rva + template_size);
  ptr(16, index_rva);
  ptr(24, callbacks_rva);
  put<uint32_t>(data_, off + 32, zero_fill);
  tls_dir_ = dir;
  return dir;
}

void PeBuilder::emit32(uint32_t v) {
  for (int k = 0; k < 4; ++k) code_.push_back(static_cast<uint8_t>(v >> (k * 8)));
}

void PeBuilder::rel32(uint32_t target_rva, int trailing_imm) {
  emit32(static_cast<uint32_t>(static_cast<int32_t>(target_rva - (here() + 4 + trailing_imm))));
}

std::vector<uint8_t> PeBuilder::build() const {
  if (code_.size() > kDataRva - kTextRva) throw std::logic_error("code too large");
  struct Sec {
    const char* name;
    uint32_t rva, vsize, characteristics;
    std::vector<uint8_t> bytes;
  };
  std::vector<Sec> secs;
  secs.push_back({".text", kTextRva, static_cast<uint32_t>(code_.size()), 0x60000020, code_});
  std::vector<uint8_t> data = data_;
  if (data.empty()) data.resize(8, 0);
  secs.push_back({".data", kDataRva, static_cast<uint32_t>(data.size()), 0xC0000040, data});
  uint32_t va = kDataRva + align_up(static_cast<uint32_t>(data.size()), kSectAlign);

  uint32_t exp_rva = 0, exp_size = 0;
  if (!exports_.empty()) {  // std::map keeps names sorted, as the format requires
    exp_rva = va;
    const uint32_t n = static_cast<uint32_t>(exports_.size());
    std::vector<uint8_t> e;
    const uint32_t funcs = 40, names = funcs + 4 * n, ords = names + 4 * n;
    uint32_t str = ords + 2 * n;
    put<uint32_t>(e, 12, exp_rva + str);  // DLL name
    put_str(e, str, file_name_);
    str += static_cast<uint32_t>(file_name_.size()) + 1;
    put<uint32_t>(e, 16, 1);  // ordinal base
    put<uint32_t>(e, 20, n);
    put<uint32_t>(e, 24, n);
    put<uint32_t>(e, 28, exp_rva + funcs);
    put<uint32_t>(e, 32, exp_rva + names);
    put<uint32_t>(e, 36, exp_rva + ords);
    uint32_t j = 0;
    for (const auto& [name, rva] : exports_) {
      put<uint32_t>(e, funcs + 4 * j, rva);
      put<uint32_t>(e, names + 4 * j, exp_rva + str);
      put<uint16_t>(e, ords + 2 * j, static_cast<uint16_t>(j));
      put_str(e, str, name);
      str += static_cast<uint32_t>(name.size()) + 1;
      ++j;
    }
    exp_size = static_cast<uint32_t>(e.size());
    secs.push_back({".edata", exp_rva, exp_size, 0x40000040, e});
    va += align_up(exp_size, kSectAlign);
  }

  uint32_t rel_rva = 0, rel_size = 0;
  if (!relocs_.empty()) {
    rel_rva = va;
    std::vector<uint32_t> sorted = relocs_;
    std::sort(sorted.begin(), sorted.end());
    std::vector<uint8_t> r;
    for (size_t k = 0; k < sorted.size();) {
      const uint32_t page = sorted[k] & ~0xFFFu;
      std::vector<uint16_t> entries;
      while (k < sorted.size() && (sorted[k] & ~0xFFFu) == page)
        entries.push_back(static_cast<uint16_t>((10u << 12) | (sorted[k++] & 0xFFF)));
      if (entries.size() % 2) entries.push_back(0);  // pad to 4 bytes
      const size_t at = r.size();
      put<uint32_t>(r, at, page);
      put<uint32_t>(r, at + 4, static_cast<uint32_t>(8 + 2 * entries.size()));
      for (size_t e = 0; e < entries.size(); ++e) put<uint16_t>(r, at + 8 + 2 * e, entries[e]);
    }
    rel_size = static_cast<uint32_t>(r.size());
    secs.push_back({".reloc", rel_rva, rel_size, 0x42000040, r});
    va += align_up(rel_size, kSectAlign);
  }

  // ---- headers
  const uint32_t hdr_size = kFileAlign;
  std::vector<uint8_t> f(hdr_size, 0);
  put<uint16_t>(f, 0, 0x5A4D);
  put<uint32_t>(f, 0x3C, 0x40);
  put<uint32_t>(f, 0x40, 0x00004550);
  const size_t coff = 0x44, opt = coff + 20;
  put<uint16_t>(f, coff + 0, 0x8664);
  put<uint16_t>(f, coff + 2, static_cast<uint16_t>(secs.size()));
  put<uint16_t>(f, coff + 16, 0xF0);
  put<uint16_t>(f, coff + 18, dll_ ? 0x2022 : 0x22);
  put<uint16_t>(f, opt + 0, 0x20B);
  put<uint32_t>(f, opt + 16, entry_);
  put<uint32_t>(f, opt + 20, kTextRva);
  put<uint64_t>(f, opt + 24, image_base_);
  put<uint32_t>(f, opt + 32, kSectAlign);
  put<uint32_t>(f, opt + 36, kFileAlign);
  put<uint16_t>(f, opt + 40, 6);
  put<uint16_t>(f, opt + 48, 6);
  put<uint32_t>(f, opt + 56, va);
  put<uint32_t>(f, opt + 60, hdr_size);
  put<uint16_t>(f, opt + 68, 3);
  put<uint64_t>(f, opt + 72, 0x100000);
  put<uint64_t>(f, opt + 80, 0x1000);
  put<uint64_t>(f, opt + 88, 0x100000);
  put<uint64_t>(f, opt + 96, 0x1000);
  put<uint32_t>(f, opt + 108, 16);
  put<uint32_t>(f, opt + 112 + 0, exp_rva);
  put<uint32_t>(f, opt + 112 + 4, exp_size);
  if (import_dir_size_) {
    put<uint32_t>(f, opt + 112 + 8, kDataRva);
    put<uint32_t>(f, opt + 112 + 12, import_dir_size_);
  }
  put<uint32_t>(f, opt + 112 + 40, rel_rva);
  put<uint32_t>(f, opt + 112 + 44, rel_size);
  if (tls_dir_) {
    put<uint32_t>(f, opt + 112 + 72, tls_dir_);
    put<uint32_t>(f, opt + 112 + 76, 40);
  }

  uint32_t raw = hdr_size;
  size_t sh = opt + 0xF0;
  for (const auto& sct : secs) {
    const uint32_t raw_size = align_up(static_cast<uint32_t>(sct.bytes.size()), kFileAlign);
    std::memcpy(f.data() + sh, sct.name, std::strlen(sct.name));
    put<uint32_t>(f, sh + 8, sct.vsize);
    put<uint32_t>(f, sh + 12, sct.rva);
    put<uint32_t>(f, sh + 16, raw_size);
    put<uint32_t>(f, sh + 20, raw);
    put<uint32_t>(f, sh + 36, sct.characteristics);
    f.resize(raw + raw_size, 0);
    std::memcpy(f.data() + raw, sct.bytes.data(), sct.bytes.size());
    raw += raw_size;
    sh += 40;
  }
  return f;
}

}  // namespace sable
