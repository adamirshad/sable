// SPDX-License-Identifier: GPL-3.0-or-later
// HLE of file access: Win32 handles, directory searches and the basic C stdio
// calls, all reading the game folder (G:\). The game drive is read-only, as on
// the console, so a title can never modify the user's dump.
//
// Overlapped reads complete before ReadFile returns, which Win32 allows.
// shortcut: no I/O completion ports or completion routines (ReadFileEx); add
// them when a title's run report asks for CreateIoCompletionPort/ReadFileEx.
#include <sys/stat.h>

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <unordered_map>
#include <vector>

#include "kernel/hle_kernel.h"

namespace sable {

namespace fs = std::filesystem;

struct FileInfo {
  uint32_t attributes = 0;  // 0 = doesn't exist
  uint64_t size = 0;
  uint64_t write_time = 0;  // FILETIME
};

struct OpenFile {
  std::ifstream in;
  std::string host_path;
  FileInfo info;
  uint64_t pos = 0;
  bool eof = false, error = false;  // stdio stream state
};

struct FindState {
  struct Entry {
    std::string name;
    FileInfo info;
  };
  std::vector<Entry> entries;
  size_t next = 0;
};

namespace {

constexpr uint32_t kFileNotFound = 2, kPathNotFound = 3, kAccessDenied = 5, kInvalidHandle = 6, kNoMoreFiles = 18,
                   kReadFault = 30, kHandleEof = 38, kFileExists = 80, kInvalidParameter = 87, kNegativeSeek = 131,
                   kAlreadyExists = 183;
constexpr uint32_t kAttrDirectory = 0x10, kAttrNormal = 0x80;
constexpr uint64_t kInvalidHandleValue = ~0ull;

uint64_t arg(X64Interpreter& c, int n) {
  static const Reg regs[] = {RCX, RDX, R8, R9};
  if (n < 4) return c.state().gpr[regs[n]];
  return c.memory().read<uint64_t>(c.state().gpr[RSP] + 8 + 8ull * n);
}
uint32_t arg32(X64Interpreter& c, int n) { return static_cast<uint32_t>(arg(c, n)); }

void set_last_error(Kernel& k, uint32_t e) { k.memory().write<uint32_t>(k.current_teb() + teb::kLastError, e); }
uint64_t fail(Kernel& k, uint32_t error, uint64_t result = 0) {
  set_last_error(k, error);
  return result;
}

std::string path_arg(Kernel& k, uint64_t p, bool wide) {
  if (!p) return {};
  return wide ? k.read_wstring(p) : k.memory().read_cstring(p);
}

FileInfo stat_host(const std::string& host) {
  FileInfo i;
  std::error_code ec;
  if (host.empty() || !fs::exists(host, ec)) return i;
  i.attributes = fs::is_directory(host, ec) ? kAttrDirectory : kAttrNormal;
  if (i.attributes == kAttrNormal) {
    i.size = fs::file_size(host, ec);
    if (ec) i.size = 0;
  }
  struct stat st {};
  if (::stat(host.c_str(), &st) == 0)
    i.write_time = 116444736000000000ull + static_cast<uint64_t>(st.st_mtime) * 10'000'000ull;
  return i;
}

std::string to_host(Kernel& k, const std::string& guest) {
  return k.host.host_path ? k.host.host_path(guest) : std::string{};
}

uint32_t missing_error(const std::string& host) {
  std::error_code ec;
  return !host.empty() && fs::is_directory(fs::path(host).parent_path(), ec) ? kFileNotFound : kPathNotFound;
}

std::shared_ptr<OpenFile> find_file(Kernel& k, uint64_t handle) {
  auto it = k.files.find(handle);
  return it == k.files.end() ? nullptr : it->second;
}

// Reads at `offset` straight into guest memory; returns the bytes read. False on a host I/O error.
bool read_at(Kernel& k, OpenFile& f, uint64_t offset, uint64_t dst, uint64_t n, uint64_t* done) {
  *done = 0;
  if (offset >= f.info.size) return true;
  n = std::min(n, f.info.size - offset);
  f.in.clear();
  f.in.seekg(static_cast<std::streamoff>(offset));
  std::vector<char> buf(std::min<uint64_t>(n, 1u << 20));
  while (*done < n) {
    f.in.read(buf.data(), static_cast<std::streamsize>(std::min<uint64_t>(buf.size(), n - *done)));
    const uint64_t got = static_cast<uint64_t>(f.in.gcount());
    if (!got) return false;
    k.memory().write(dst + *done, buf.data(), got);
    *done += got;
  }
  return true;
}

// ---------------------------------------------------------------- open

uint64_t create_file(Kernel& k, const std::string& guest, uint32_t access, uint32_t disposition, uint32_t flags) {
  enum { kCreateNew = 1, kCreateAlways, kOpenExisting, kOpenAlways, kTruncateExisting };
  // GENERIC_WRITE | GENERIC_ALL | DELETE | FILE_WRITE_DATA | FILE_APPEND_DATA
  constexpr uint32_t kWriteAccess = 0x40000000 | 0x10000000 | 0x10000 | 0x2 | 0x4;
  if (disposition < kCreateNew || disposition > kTruncateExisting) return fail(k, kInvalidParameter, kInvalidHandleValue);

  const std::string host = to_host(k, guest);
  const FileInfo info = stat_host(host);
  if (k.verbose) std::cerr << "[file] open " << guest << (info.attributes ? "\n" : ": not found\n");
  if (!info.attributes) {
    const bool only_existing = disposition == kOpenExisting || disposition == kTruncateExisting;
    return fail(k, only_existing || host.empty() ? missing_error(host) : kAccessDenied, kInvalidHandleValue);
  }
  if (disposition == kCreateNew) return fail(k, kFileExists, kInvalidHandleValue);
  if ((access & kWriteAccess) || disposition == kCreateAlways || disposition == kTruncateExisting)
    return fail(k, kAccessDenied, kInvalidHandleValue);

  auto f = std::make_shared<OpenFile>();
  f->host_path = host;
  f->info = info;
  if (info.attributes == kAttrDirectory) {
    if (!(flags & 0x02000000)) return fail(k, kAccessDenied, kInvalidHandleValue);  // FILE_FLAG_BACKUP_SEMANTICS
  } else {
    f->in.open(host, std::ios::binary);
    if (!f->in) return fail(k, kAccessDenied, kInvalidHandleValue);
  }
  KObject o;  // file handles are waitable; reads never stay pending, so always signalled
  o.manual_reset = o.signaled = true;
  const uint64_t h = k.threads().create_object(o);
  k.files[h] = std::move(f);
  set_last_error(k, disposition == kOpenAlways ? kAlreadyExists : 0);
  return h;
}

// CreateFile(name, access, share, security, disposition, flags, template)
uint64_t hle_CreateFileW(Kernel& k, X64Interpreter& c) {
  return create_file(k, path_arg(k, arg(c, 0), true), arg32(c, 1), arg32(c, 4), arg32(c, 5));
}
uint64_t hle_CreateFileA(Kernel& k, X64Interpreter& c) {
  return create_file(k, path_arg(k, arg(c, 0), false), arg32(c, 1), arg32(c, 4), arg32(c, 5));
}
// CreateFile2(name, access, share, disposition, CREATEFILE2_EXTENDED_PARAMETERS*)
uint64_t hle_CreateFile2(Kernel& k, X64Interpreter& c) {
  const uint32_t flags = arg(c, 4) ? k.memory().read<uint32_t>(arg(c, 4) + 8) : 0;  // dwFileFlags
  return create_file(k, path_arg(k, arg(c, 0), true), arg32(c, 1), arg32(c, 3), flags);
}

// ---------------------------------------------------------------- read and seek

// ReadFile(handle, buffer, size, &read, OVERLAPPED*)
uint64_t hle_ReadFile(Kernel& k, X64Interpreter& c) {
  auto& m = k.memory();
  const uint64_t read_out = arg(c, 3), ov = arg(c, 4);
  if (read_out) m.write<uint32_t>(read_out, 0);
  auto f = find_file(k, arg(c, 0));
  if (!f) return fail(k, kInvalidHandle);
  if (!f->in.is_open()) return fail(k, kInvalidParameter);  // a directory

  const uint64_t n = arg32(c, 2);
  const uint64_t offset = ov ? m.read<uint64_t>(ov + 16) : f->pos;
  uint64_t done = 0;
  if (!read_at(k, *f, offset, arg(c, 1), n, &done)) return fail(k, kReadFault);
  f->pos = offset + done;
  if (read_out) m.write<uint32_t>(read_out, static_cast<uint32_t>(done));
  if (!ov) return 1;  // a synchronous read at the end of the file succeeds with 0 bytes

  const bool eof = done == 0 && n != 0;
  m.write<uint64_t>(ov, eof ? 0xC0000011 : 0);  // Internal: STATUS_END_OF_FILE / STATUS_SUCCESS
  m.write<uint64_t>(ov + 8, done);              // InternalHigh
  if (KObject* ev = k.threads().object(m.read<uint64_t>(ov + 24) & ~1ull)) ev->signaled = true;
  return eof ? fail(k, kHandleEof) : 1;
}

// GetOverlappedResult(handle, OVERLAPPED*, &transferred, wait): reads are always complete already
uint64_t hle_GetOverlappedResult(Kernel& k, X64Interpreter& c) {
  auto& m = k.memory();
  if (arg(c, 2)) m.write<uint32_t>(arg(c, 2), static_cast<uint32_t>(m.read<uint64_t>(arg(c, 1) + 8)));
  return m.read<uint32_t>(arg(c, 1)) == 0xC0000011 ? fail(k, kHandleEof) : 1;
}

// Moves the file position; false (with last-error set) if the arguments are invalid.
bool seek(Kernel& k, OpenFile& f, int64_t distance, uint32_t method) {
  if (method > 2) return fail(k, kInvalidParameter);
  const uint64_t base = method == 0 ? 0 : method == 1 ? f.pos : f.info.size;
  const int64_t target = static_cast<int64_t>(base + static_cast<uint64_t>(distance));
  if (target < 0) return fail(k, kNegativeSeek);
  f.pos = static_cast<uint64_t>(target);
  return true;
}

// SetFilePointer(handle, low, LONG* high, method)
uint64_t hle_SetFilePointer(Kernel& k, X64Interpreter& c) {
  auto f = find_file(k, arg(c, 0));
  if (!f) return fail(k, kInvalidHandle, 0xFFFFFFFFu);
  int64_t distance = static_cast<int32_t>(arg32(c, 1));
  if (arg(c, 2))
    distance = static_cast<int64_t>(static_cast<uint64_t>(k.memory().read<uint32_t>(arg(c, 2))) << 32 | arg32(c, 1));
  if (!seek(k, *f, distance, arg32(c, 3))) return 0xFFFFFFFFu;
  if (arg(c, 2)) k.memory().write<uint32_t>(arg(c, 2), static_cast<uint32_t>(f->pos >> 32));
  set_last_error(k, 0);  // tells a real position of 0xFFFFFFFF from a failure
  return static_cast<uint32_t>(f->pos);
}

// SetFilePointerEx(handle, distance, int64* new_position, method)
uint64_t hle_SetFilePointerEx(Kernel& k, X64Interpreter& c) {
  auto f = find_file(k, arg(c, 0));
  if (!f) return fail(k, kInvalidHandle);
  if (!seek(k, *f, static_cast<int64_t>(arg(c, 1)), arg32(c, 3))) return 0;
  if (arg(c, 2)) k.memory().write<uint64_t>(arg(c, 2), f->pos);
  return 1;
}

// ---------------------------------------------------------------- size and attributes

uint64_t hle_GetFileSizeEx(Kernel& k, X64Interpreter& c) {
  auto f = find_file(k, arg(c, 0));
  if (!f) return fail(k, kInvalidHandle);
  k.memory().write<uint64_t>(arg(c, 1), f->info.size);
  return 1;
}
uint64_t hle_GetFileSize(Kernel& k, X64Interpreter& c) {
  auto f = find_file(k, arg(c, 0));
  if (!f) return fail(k, kInvalidHandle, 0xFFFFFFFFu);
  if (arg(c, 1)) k.memory().write<uint32_t>(arg(c, 1), static_cast<uint32_t>(f->info.size >> 32));
  set_last_error(k, 0);
  return static_cast<uint32_t>(f->info.size);
}

// The layout WIN32_FILE_ATTRIBUTE_DATA, BY_HANDLE_FILE_INFORMATION and WIN32_FIND_DATA start with.
void write_times(Memory& m, uint64_t p, const FileInfo& i) {
  m.write<uint32_t>(p, i.attributes);
  for (int t = 0; t < 3; ++t) m.write<uint64_t>(p + 4 + 8ull * t, i.write_time);  // creation, access, write
}
void write_size(Memory& m, uint64_t p, uint64_t size) {  // high DWORD first
  m.write<uint32_t>(p, static_cast<uint32_t>(size >> 32));
  m.write<uint32_t>(p + 4, static_cast<uint32_t>(size));
}

uint64_t hle_GetFileInformationByHandle(Kernel& k, X64Interpreter& c) {
  auto f = find_file(k, arg(c, 0));
  if (!f) return fail(k, kInvalidHandle);
  auto& m = k.memory();
  const uint64_t p = arg(c, 1);
  write_times(m, p, f->info);
  m.write<uint32_t>(p + 28, 1);  // volume serial number
  write_size(m, p + 32, f->info.size);
  m.write<uint32_t>(p + 40, 1);  // links
  write_size(m, p + 44, std::hash<std::string>{}(f->host_path));  // file index: tells files apart
  return 1;
}

// GetFileInformationByHandleEx(handle, class, buffer, size)
uint64_t hle_GetFileInformationByHandleEx(Kernel& k, X64Interpreter& c) {
  auto f = find_file(k, arg(c, 0));
  if (!f) return fail(k, kInvalidHandle);
  auto& m = k.memory();
  const uint32_t cls = arg32(c, 1), size = arg32(c, 3);
  const uint64_t p = arg(c, 2);
  if (cls == 0 && size >= 40) {  // FileBasicInfo
    for (int t = 0; t < 4; ++t) m.write<uint64_t>(p + 8ull * t, f->info.write_time);
    m.write<uint64_t>(p + 32, f->info.attributes);
    return 1;
  }
  if (cls == 1 && size >= 24) {  // FileStandardInfo
    m.write<uint64_t>(p, (f->info.size + 0xFFF) & ~0xFFFull);
    m.write<uint64_t>(p + 8, f->info.size);
    m.write<uint32_t>(p + 16, 1);  // links
    m.write<uint32_t>(p + 20, f->info.attributes == kAttrDirectory ? 0x100 : 0);  // DeletePending, Directory
    return 1;
  }
  return fail(k, kInvalidParameter);
}

uint64_t file_attributes(Kernel& k, X64Interpreter& c, bool wide) {
  const std::string host = to_host(k, path_arg(k, arg(c, 0), wide));
  const FileInfo i = stat_host(host);
  return i.attributes ? i.attributes : fail(k, missing_error(host), 0xFFFFFFFFu);  // INVALID_FILE_ATTRIBUTES
}
uint64_t hle_GetFileAttributesW(Kernel& k, X64Interpreter& c) { return file_attributes(k, c, true); }
uint64_t hle_GetFileAttributesA(Kernel& k, X64Interpreter& c) { return file_attributes(k, c, false); }

// GetFileAttributesEx(name, GetFileExInfoStandard, WIN32_FILE_ATTRIBUTE_DATA*)
uint64_t file_attributes_ex(Kernel& k, X64Interpreter& c, bool wide) {
  const std::string host = to_host(k, path_arg(k, arg(c, 0), wide));
  const FileInfo i = stat_host(host);
  if (!i.attributes) return fail(k, missing_error(host));
  write_times(k.memory(), arg(c, 2), i);
  write_size(k.memory(), arg(c, 2) + 28, i.size);
  return 1;
}
uint64_t hle_GetFileAttributesExW(Kernel& k, X64Interpreter& c) { return file_attributes_ex(k, c, true); }
uint64_t hle_GetFileAttributesExA(Kernel& k, X64Interpreter& c) { return file_attributes_ex(k, c, false); }

// ---------------------------------------------------------------- directory searches

bool wildcard_match(const char* p, const char* s) {
  for (; *p; ++p, ++s) {
    if (*p == '*') {
      do {
        if (wildcard_match(p + 1, s)) return true;
      } while (*s++);
      return false;
    }
    if (!*s) return false;
    if (*p != '?' && std::tolower(static_cast<unsigned char>(*p)) != std::tolower(static_cast<unsigned char>(*s)))
      return false;
  }
  return !*s;
}

std::vector<uint16_t> to_utf16(const std::string& s) {
  std::vector<uint16_t> out;
  for (size_t i = 0; i < s.size();) {
    const uint8_t b = static_cast<uint8_t>(s[i++]);
    const int extra = b < 0xC0 ? 0 : b < 0xE0 ? 1 : b < 0xF0 ? 2 : 3;
    uint32_t cp = extra ? b & (0x3F >> extra) : b;
    for (int j = 0; j < extra && i < s.size(); ++j) cp = cp << 6 | (static_cast<uint8_t>(s[i++]) & 0x3F);
    if (cp >= 0x10000) {
      out.push_back(static_cast<uint16_t>(0xD800 + ((cp - 0x10000) >> 10)));
      cp = 0xDC00 + ((cp - 0x10000) & 0x3FF);
    }
    out.push_back(static_cast<uint16_t>(cp));
  }
  return out;
}

// WIN32_FIND_DATA: the A and W versions differ in the name fields only.
void write_find_data(Memory& m, uint64_t p, const FindState::Entry& e, bool wide) {
  constexpr size_t kMaxPath = 260;
  const std::vector<uint8_t> zeros(wide ? 592 : 320, 0);
  m.write(p, zeros.data(), zeros.size());
  write_times(m, p, e.info);
  write_size(m, p + 28, e.info.size);
  if (wide) {
    const std::vector<uint16_t> name = to_utf16(e.name);
    m.write(p + 44, name.data(), 2 * std::min(name.size(), kMaxPath - 1));
  } else {
    m.write(p + 44, e.name.data(), std::min(e.name.size(), kMaxPath - 1));
  }
}

uint64_t find_first(Kernel& k, const std::string& guest, uint64_t data, bool wide) {
  const size_t slash = guest.find_last_of("\\/");
  const std::string dir = slash == std::string::npos ? "." : guest.substr(0, slash + 1);
  std::string pattern = slash == std::string::npos ? guest : guest.substr(slash + 1);
  if (pattern == "*.*") pattern = "*";  // matches names without a dot too

  const std::string host = to_host(k, dir);
  std::error_code ec;
  if (host.empty() || !fs::is_directory(host, ec)) return fail(k, kPathNotFound, kInvalidHandleValue);

  auto state = std::make_shared<FindState>();
  auto add = [&](const std::string& name, const std::string& path) {
    if (wildcard_match(pattern.c_str(), name.c_str())) state->entries.push_back({name, stat_host(path)});
  };
  for (fs::directory_iterator it(host, ec), end; !ec && it != end; it.increment(ec))
    add(it->path().filename().string(), it->path().string());
  std::sort(state->entries.begin(), state->entries.end(), [](const auto& a, const auto& b) {  // NTFS order
    return std::lexicographical_compare(
        a.name.begin(), a.name.end(), b.name.begin(), b.name.end(),
        [](unsigned char x, unsigned char y) { return std::toupper(x) < std::toupper(y); });
  });
  if (host != to_host(k, "G:\\")) {  // every folder but the root lists itself and its parent
    std::vector<FindState::Entry> found = std::move(state->entries);
    state->entries.clear();
    add(".", host);
    add("..", host);
    state->entries.insert(state->entries.end(), found.begin(), found.end());
  }
  if (state->entries.empty()) return fail(k, kFileNotFound, kInvalidHandleValue);

  write_find_data(k.memory(), data, state->entries[0], wide);
  state->next = 1;
  const uint64_t h = k.threads().create_object(KObject{});
  k.finds[h] = std::move(state);
  return h;
}
uint64_t hle_FindFirstFileW(Kernel& k, X64Interpreter& c) {
  return find_first(k, path_arg(k, arg(c, 0), true), arg(c, 1), true);
}
uint64_t hle_FindFirstFileA(Kernel& k, X64Interpreter& c) {
  return find_first(k, path_arg(k, arg(c, 0), false), arg(c, 1), false);
}
// FindFirstFileEx(name, info_level, data, search_op, filter, flags)
uint64_t hle_FindFirstFileExW(Kernel& k, X64Interpreter& c) {
  return find_first(k, path_arg(k, arg(c, 0), true), arg(c, 2), true);
}

uint64_t find_next(Kernel& k, X64Interpreter& c, bool wide) {
  auto it = k.finds.find(arg(c, 0));
  if (it == k.finds.end()) return fail(k, kInvalidHandle);
  FindState& s = *it->second;
  if (s.next >= s.entries.size()) return fail(k, kNoMoreFiles);
  write_find_data(k.memory(), arg(c, 1), s.entries[s.next++], wide);
  return 1;
}
uint64_t hle_FindNextFileW(Kernel& k, X64Interpreter& c) { return find_next(k, c, true); }
uint64_t hle_FindNextFileA(Kernel& k, X64Interpreter& c) { return find_next(k, c, false); }
uint64_t hle_FindClose(Kernel& k, X64Interpreter& c) {
  if (!k.finds.erase(arg(c, 0))) return fail(k, kInvalidHandle);
  k.threads().close(arg(c, 0));
  return 1;
}

// ---------------------------------------------------------------- C stdio
// FILE* is a guest allocation used as the key into k.files.

uint64_t open_stream(Kernel& k, const std::string& guest, const std::string& mode, uint32_t* err) {
  constexpr uint32_t kENOENT = 2, kEACCES = 13;
  const std::string host = to_host(k, guest);
  const FileInfo info = stat_host(host);
  if (k.verbose) std::cerr << "[file] fopen " << guest << (info.attributes ? "\n" : ": not found\n");
  if (mode.empty() || mode[0] != 'r' || mode.find('+') != std::string::npos || info.attributes == kAttrDirectory) {
    *err = kEACCES;  // read-only drive
    return 0;
  }
  auto f = std::make_shared<OpenFile>();
  f->host_path = host;
  f->info = info;
  if (info.attributes) f->in.open(host, std::ios::binary);
  if (!f->in.is_open()) {
    *err = info.attributes ? kEACCES : kENOENT;
    return 0;
  }
  const uint64_t fp = k.heap().alloc(0x58, true);
  k.files[fp] = std::move(f);
  *err = 0;
  return fp;
}

uint64_t stdio_open(Kernel& k, X64Interpreter& c, bool wide) {  // fopen(name, mode)
  uint32_t err = 0;
  const uint64_t fp = open_stream(k, path_arg(k, arg(c, 0), wide), path_arg(k, arg(c, 1), wide), &err);
  if (!fp) {
    auto& p = k.named_statics["errno"];
    if (!p) p = k.heap().alloc(4, true);
    k.memory().write<uint32_t>(p, err);
  }
  return fp;
}
uint64_t stdio_open_s(Kernel& k, X64Interpreter& c, bool wide) {  // fopen_s(FILE**, name, mode) -> errno_t
  uint32_t err = 0;
  k.memory().write<uint64_t>(arg(c, 0), open_stream(k, path_arg(k, arg(c, 1), wide), path_arg(k, arg(c, 2), wide), &err));
  return err;
}
uint64_t hle_fopen(Kernel& k, X64Interpreter& c) { return stdio_open(k, c, false); }
uint64_t hle_wfopen(Kernel& k, X64Interpreter& c) { return stdio_open(k, c, true); }
uint64_t hle_fopen_s(Kernel& k, X64Interpreter& c) { return stdio_open_s(k, c, false); }
uint64_t hle_wfopen_s(Kernel& k, X64Interpreter& c) { return stdio_open_s(k, c, true); }

// fread(buffer, size, count, FILE*). Text mode's CR LF translation isn't done.
uint64_t hle_fread(Kernel& k, X64Interpreter& c) {
  auto f = find_file(k, arg(c, 3));
  const uint64_t size = arg(c, 1), count = arg(c, 2);
  if (!f || !size || !count || count > ~0ull / size) return 0;
  uint64_t done = 0;
  if (!read_at(k, *f, f->pos, arg(c, 0), size * count, &done)) f->error = true;
  else if (done < size * count) f->eof = true;
  f->pos += done;
  return done / size;
}
uint64_t stdio_seek(Kernel& k, uint64_t fp, int64_t distance, uint32_t origin) {
  auto f = find_file(k, fp);
  if (!f || !seek(k, *f, distance, origin)) return 0xFFFFFFFFu;
  f->eof = false;
  return 0;
}
uint64_t hle_fseek(Kernel& k, X64Interpreter& c) {
  return stdio_seek(k, arg(c, 0), static_cast<int32_t>(arg32(c, 1)), arg32(c, 2));  // `long` is 32-bit on Windows
}
uint64_t hle_fseeki64(Kernel& k, X64Interpreter& c) {
  return stdio_seek(k, arg(c, 0), static_cast<int64_t>(arg(c, 1)), arg32(c, 2));
}
uint64_t hle_ftell(Kernel& k, X64Interpreter& c) {
  auto f = find_file(k, arg(c, 0));
  return f ? f->pos : ~0ull;
}
uint64_t hle_feof(Kernel& k, X64Interpreter& c) {
  auto f = find_file(k, arg(c, 0));
  return f && f->eof;
}
uint64_t hle_ferror(Kernel& k, X64Interpreter& c) {
  auto f = find_file(k, arg(c, 0));
  return f && f->error;
}
uint64_t hle_fclose(Kernel& k, X64Interpreter& c) {
  if (!k.files.erase(arg(c, 0))) return 0xFFFFFFFFu;  // EOF
  k.heap().free(arg(c, 0));
  return 0;
}

}  // namespace

void register_file_hle(std::unordered_map<std::string, HleFn>& t) {
  t["CreateFileW"] = hle_CreateFileW;
  t["CreateFileA"] = hle_CreateFileA;
  t["CreateFile2"] = hle_CreateFile2;
  t["ReadFile"] = hle_ReadFile;
  t["GetOverlappedResult"] = hle_GetOverlappedResult;
  t["GetOverlappedResultEx"] = hle_GetOverlappedResult;
  t["SetFilePointer"] = hle_SetFilePointer;
  t["SetFilePointerEx"] = hle_SetFilePointerEx;
  t["GetFileSize"] = hle_GetFileSize;
  t["GetFileSizeEx"] = hle_GetFileSizeEx;
  t["GetFileInformationByHandle"] = hle_GetFileInformationByHandle;
  t["GetFileInformationByHandleEx"] = hle_GetFileInformationByHandleEx;
  t["GetFileAttributesW"] = hle_GetFileAttributesW;
  t["GetFileAttributesA"] = hle_GetFileAttributesA;
  t["GetFileAttributesExW"] = hle_GetFileAttributesExW;
  t["GetFileAttributesExA"] = hle_GetFileAttributesExA;
  t["FindFirstFileW"] = hle_FindFirstFileW;
  t["FindFirstFileA"] = hle_FindFirstFileA;
  t["FindFirstFileExW"] = hle_FindFirstFileExW;
  t["FindNextFileW"] = hle_FindNextFileW;
  t["FindNextFileA"] = hle_FindNextFileA;
  t["FindClose"] = hle_FindClose;

  t["fopen"] = hle_fopen;
  t["fopen_s"] = hle_fopen_s;
  t["_wfopen"] = hle_wfopen;
  t["_wfopen_s"] = hle_wfopen_s;
  t["fread"] = hle_fread;
  t["fseek"] = hle_fseek;
  t["_fseeki64"] = hle_fseeki64;
  t["ftell"] = hle_ftell;
  t["_ftelli64"] = hle_ftell;
  t["feof"] = hle_feof;
  t["ferror"] = hle_ferror;
  t["fclose"] = hle_fclose;
}

}  // namespace sable
