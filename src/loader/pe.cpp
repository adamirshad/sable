// SPDX-License-Identifier: GPL-3.0-or-later
#include "loader/pe.h"

#include <algorithm>
#include <cstring>

namespace sable {
namespace {

template <class T>
T rd(const std::vector<uint8_t>& f, uint64_t off) {
  if (off > f.size() || f.size() - off < sizeof(T)) throw LoaderError("truncated PE file");
  T v;
  std::memcpy(&v, f.data() + off, sizeof v);
  return v;
}

std::string rd_cstr(const std::vector<uint8_t>& f, uint64_t off, size_t max = 512) {
  std::string s;
  for (size_t i = 0; i < max; ++i) {
    char c = static_cast<char>(rd<uint8_t>(f, off + i));
    if (!c) return s;
    s.push_back(c);
  }
  throw LoaderError("unterminated string in PE file");
}

uint64_t rva_to_off(const PeImage& img, uint32_t rva) {
  if (rva < img.size_of_headers) return rva;
  for (const auto& s : img.sections) {
    uint32_t span = std::max(s.virtual_size, s.raw_size);
    if (rva >= s.virtual_address && rva < s.virtual_address + span) {
      uint32_t delta = rva - s.virtual_address;
      if (delta >= s.raw_size) throw LoaderError("RVA points into uninitialized section data");
      return static_cast<uint64_t>(s.raw_offset) + delta;
    }
  }
  throw LoaderError("RVA outside of all sections");
}

}  // namespace

bool looks_like_pe(const std::vector<uint8_t>& f) {
  if (f.size() < 0x40 || f[0] != 'M' || f[1] != 'Z') return false;
  uint32_t lfanew = 0;
  std::memcpy(&lfanew, f.data() + 0x3C, 4);
  return lfanew + 4 <= f.size() && std::memcmp(f.data() + lfanew, "PE\0\0", 4) == 0;
}

PeImage parse_pe(const std::vector<uint8_t>& f) {
  if (!looks_like_pe(f)) throw LoaderError("not a PE executable (missing MZ/PE signature)");
  PeImage img;
  const uint64_t nt = rd<uint32_t>(f, 0x3C);
  const uint64_t coff = nt + 4;
  img.machine = rd<uint16_t>(f, coff + 0);
  const uint16_t nsec = rd<uint16_t>(f, coff + 2);
  const uint16_t opt_size = rd<uint16_t>(f, coff + 16);
  const uint64_t opt = coff + 20;

  if (rd<uint16_t>(f, opt) != 0x20B) throw LoaderError("not a PE32+ (64-bit) image");
  img.entry_rva = rd<uint32_t>(f, opt + 16);
  img.image_base = rd<uint64_t>(f, opt + 24);
  img.size_of_image = rd<uint32_t>(f, opt + 56);
  img.size_of_headers = rd<uint32_t>(f, opt + 60);
  img.subsystem = rd<uint16_t>(f, opt + 68);
  const uint32_t ndirs = rd<uint32_t>(f, opt + 108);

  if (img.size_of_image == 0 || img.size_of_image > (1u << 31))
    throw LoaderError("implausible SizeOfImage");

  uint64_t sh = opt + opt_size;
  for (uint16_t k = 0; k < nsec; ++k, sh += 40) {
    PeSection s;
    char name[9] = {};
    for (int c = 0; c < 8; ++c) name[c] = static_cast<char>(rd<uint8_t>(f, sh + c));
    s.name = name;
    s.virtual_size = rd<uint32_t>(f, sh + 8);
    s.virtual_address = rd<uint32_t>(f, sh + 12);
    s.raw_size = rd<uint32_t>(f, sh + 16);
    s.raw_offset = rd<uint32_t>(f, sh + 20);
    s.characteristics = rd<uint32_t>(f, sh + 36);
    img.sections.push_back(s);
  }

  // Import directory (data directory index 1)
  if (ndirs > 1) {
    const uint32_t imp_rva = rd<uint32_t>(f, opt + 112 + 8);
    if (imp_rva) {
      uint64_t desc = rva_to_off(img, imp_rva);
      for (int d = 0; d < 4096; ++d, desc += 20) {
        const uint32_t oft = rd<uint32_t>(f, desc + 0);
        const uint32_t name_rva = rd<uint32_t>(f, desc + 12);
        const uint32_t ft = rd<uint32_t>(f, desc + 16);
        if (!name_rva && !ft) break;
        const std::string dll = rd_cstr(f, rva_to_off(img, name_rva));
        const uint32_t lookup = oft ? oft : ft;
        uint64_t th = rva_to_off(img, lookup);
        for (uint32_t n = 0; n < 65536; ++n, th += 8) {
          const uint64_t entry = rd<uint64_t>(f, th);
          if (!entry) break;
          PeImport imp;
          imp.dll = dll;
          imp.iat_rva = ft + n * 8;
          if (entry >> 63) {
            imp.by_ordinal = true;
            imp.ordinal = static_cast<uint16_t>(entry & 0xFFFF);
          } else {
            imp.name = rd_cstr(f, rva_to_off(img, static_cast<uint32_t>(entry & 0x7FFFFFFF)) + 2);
          }
          img.imports.push_back(std::move(imp));
        }
      }
    }
  }
  return img;
}

void map_pe(const PeImage& img, const std::vector<uint8_t>& f, Memory& mem) {
  // Images are placed at their preferred base, so base relocations are not
  // needed yet. (Relocation support is on the roadmap for DLL loading.)
  mem.map(img.image_base, img.size_of_image);
  const size_t hdr = std::min<size_t>(img.size_of_headers, f.size());
  mem.write(img.image_base, f.data(), hdr);
  for (const auto& s : img.sections) {
    if (s.raw_offset >= f.size()) continue;
    size_t n = std::min<size_t>(s.raw_size, f.size() - s.raw_offset);
    if (s.virtual_size) n = std::min<size_t>(n, s.virtual_size);
    if (static_cast<uint64_t>(s.virtual_address) + n > img.size_of_image)
      throw LoaderError("section '" + s.name + "' extends past SizeOfImage");
    mem.write(img.image_base + s.virtual_address, f.data() + s.raw_offset, n);
  }
}

}  // namespace sable
