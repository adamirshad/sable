// SPDX-License-Identifier: GPL-3.0-or-later
// Guest threads and waitable kernel objects.
//
// All guest threads run on one host thread, cooperatively: the runtime
// switches threads every time slice, and whenever the running thread blocks
// (a wait on an unsignalled object, a contended lock, Sleep...) or exits.
// This is deterministic and needs no host synchronisation; parallel
// execution on host threads can come later with the JIT.
#pragma once
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "core/memory.h"
#include "cpu/x64_interpreter.h"
#include "kernel/guest_heap.h"

namespace sable {

using SteadyClock = std::chrono::steady_clock;

// Thread environment block layout (the parts Sable fills in).
namespace teb {
constexpr uint64_t kStackBase = 0x08, kStackLimit = 0x10, kSelf = 0x30, kProcessId = 0x40, kThreadId = 0x48,
                   kTlsPointer = 0x58, kLastError = 0x68, kTlsSlots = 0x1480, kSize = 0x2000;
}

enum class ObjType { Event, Mutex, Semaphore, Thread };

struct KObject {
  ObjType type = ObjType::Event;
  bool manual_reset = false, signaled = false;  // events
  uint32_t owner = 0, recursion = 0;            // mutexes
  int64_t count = 0, max = 0;                   // semaphores
  uint32_t thread_id = 0;                       // threads
};

enum class WaitKind { None, Objects, Sleep, CritSec, SrwExclusive, SrwShared, CondVar, Address, Poll };

struct Wait {
  WaitKind kind = WaitKind::None;
  const char* api = "";
  std::vector<uint64_t> handles;
  bool wait_all = false;
  bool has_deadline = false;
  SteadyClock::time_point deadline;
  uint64_t addr = 0;     // critical section / SRW lock / condition variable / address
  uint64_t lock = 0;     // condition variable: lock to re-acquire after waking
  bool lock_is_srw = false, lock_shared = false;
  uint64_t compare = 0;  // WaitOnAddress: value the guest is waiting to change
  int size = 0;
  bool woken = false, timed_out = false;
  // Poll: satisfied when this returns true. It owns the deadline: it may update
  // has_deadline/deadline to say when it wants to be asked again.
  std::function<bool(Wait&)> poll;

  void set_timeout_ms(uint32_t ms);  // 0xFFFFFFFF = INFINITE
};

enum class ThreadState { Ready, Blocked, Suspended, Exited };

// Host code to resume when a guest callback returns or a wait completes
// (see Kernel::run_guest / Kernel::block_then). `rax` is the callback's return value.
struct Continuation {
  uint64_t resume_rsp = 0;    // RSP when the continuation thunk is reached
  uint64_t original_rsp = 0;  // RSP to restore: points at the original caller's return address
  std::function<uint64_t(uint64_t rax)> fn;
};

struct GuestThread {
  uint32_t id = 0;
  uint64_t handle = 0;
  CpuState cpu;
  uint64_t teb = 0, stack_base = 0, stack_limit = 0;
  ThreadState state = ThreadState::Ready;
  Wait wait;
  uint32_t suspend_count = 0;
  uint32_t exit_code = 0x103;  // STILL_ACTIVE
  std::vector<uint64_t> fls;   // fiber-local storage values
  std::vector<Continuation> continuations;
  bool background = false;     // Sable's own service threads don't keep the process alive
};

struct TlsTemplate {
  uint64_t start = 0, size = 0;
  uint32_t zero_fill = 0;
};

class ThreadManager {
 public:
  ThreadManager(Memory& mem, GuestHeap& heap) : mem_(mem), heap_(heap) {}

  GuestThread& create_main(uint64_t teb, uint64_t stack_base, uint64_t stack_limit);
  GuestThread& create_thread(uint64_t start, uint64_t param, uint64_t stack_size, bool suspended,
                             const std::vector<TlsTemplate>& tls, uint64_t exit_thunk);
  GuestThread* current() { return cur_ < threads_.size() ? threads_[cur_].get() : nullptr; }
  uint32_t current_id() { return current() ? current()->id : 1; }
  GuestThread* by_handle(uint64_t h);
  GuestThread* by_id(uint32_t id);
  size_t count() const { return threads_.size(); }

  uint64_t create_object(const KObject& o);
  KObject* object(uint64_t h);
  void close(uint64_t h);
  bool is_signaled(uint64_t h, uint32_t tid);  // without acquiring it; false for unknown handles

  // Evaluates `w` for thread `t`; if satisfiable, takes ownership (resets
  // auto-reset events, acquires mutexes/locks...) and stores the API result.
  bool try_wait(GuestThread& t, Wait& w, uint64_t* result);
  void block(Wait w);  // block the current thread; the runtime switches away
  void yield() { switch_requested = true; }
  void exit_current(uint32_t code);
  void exit_thread(GuestThread& t, uint32_t code);
  void wake_address(uint64_t addr, bool all);  // condition variables / WaitOnAddress

  enum class Sched { Ok, AllExited, Deadlock };
  Sched schedule(X64Interpreter& cpu);  // save the current thread, run the next runnable one
  bool switch_requested = false;
  uint32_t last_exit_code = 0;

  std::string describe() const;

 private:
  bool signaled_for(const KObject& o, uint32_t tid) const;
  void acquire(KObject& o, uint32_t tid);
  bool try_lock(uint64_t lock, bool srw, bool shared, uint32_t tid);
  void set_last_error(GuestThread& t, uint32_t e) { mem_.write<uint32_t>(t.teb + teb::kLastError, e); }

  Memory& mem_;
  GuestHeap& heap_;
  std::vector<std::unique_ptr<GuestThread>> threads_;
  size_t cur_ = 0;
  uint32_t next_tid_ = 4;
  uint64_t next_handle_ = 0x2000;
  std::unordered_map<uint64_t, KObject> objects_;
};

}  // namespace sable
