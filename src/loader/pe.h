// SPDX-License-Identifier: GPL-3.0-or-later
// PE32+ (x86-64) executable parser and mapper.
//
// Game executables inside a decrypted dump are standard PE32+ images that
// import functions from system DLLs / API sets. All reads are bounds-checked:
// input files are untrusted.
#pragma once
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

#include "core/memory.h"

namespace sable {

struct LoaderError : std::runtime_error {
  using std::runtime_error::runtime_error;
};

struct PeSection {
  std::string name;
  uint32_t virtual_address = 0, virtual_size = 0;
  uint32_t raw_offset = 0, raw_size = 0;
  uint32_t characteristics = 0;
};

struct PeImport {
  std::string dll;
  std::string name;  // empty when imported by ordinal
  uint16_t ordinal = 0;
  bool by_ordinal = false;
  uint32_t iat_rva = 0;  // where the resolved address must be written
};

struct PeExport {
  std::string name;  // empty for ordinal-only exports
  uint16_t ordinal = 0;
  uint32_t rva = 0;
  std::string forwarder;  // "OTHERDLL.Function" or "OTHERDLL.#12" when forwarded
};

struct PeReloc {
  uint32_t rva = 0;
  uint8_t type = 0;  // 10 = DIR64, 3 = HIGHLOW
};

struct PeImage {
  uint16_t machine = 0;
  uint16_t subsystem = 0;
  uint64_t image_base = 0;
  uint32_t entry_rva = 0;
  uint32_t size_of_image = 0;
  uint32_t size_of_headers = 0;
  std::vector<PeSection> sections;
  std::vector<PeImport> imports;
  std::vector<PeExport> exports;
  std::vector<PeReloc> relocs;
  uint32_t pdata_rva = 0, pdata_size = 0;  // RUNTIME_FUNCTION table (exception directory)
  uint32_t tls_rva = 0;  // IMAGE_TLS_DIRECTORY64, read from mapped memory (its pointers are relocated)
};

constexpr uint16_t kMachineAmd64 = 0x8664;

bool looks_like_pe(const std::vector<uint8_t>& file);
PeImage parse_pe(const std::vector<uint8_t>& file);
// Maps at the preferred base, or at `base` applying base relocations.
void map_pe(const PeImage& img, const std::vector<uint8_t>& file, Memory& mem);
void map_pe(const PeImage& img, const std::vector<uint8_t>& file, Memory& mem, uint64_t base);

}  // namespace sable
