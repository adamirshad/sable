// SPDX-License-Identifier: GPL-3.0-or-later
// HLE of threads and synchronisation: CreateThread and friends, waits,
// events, mutexes, semaphores, critical sections, SRW locks, condition
// variables and WaitOnAddress. Blocking calls park the calling guest thread
// in the ThreadManager; the runtime then switches to another thread and the
// result is delivered in RAX when the wait is satisfied.
//
// Code running inside a host-initiated call (DllMain, CRT initialisers) can't
// be parked, so there waits fall back to succeeding immediately.
#include <algorithm>
#include <iostream>
#include <string>
#include <unordered_map>

#include "kernel/hle_kernel.h"

namespace sable {
namespace {

uint64_t arg(X64Interpreter& c, int n) {
  static const Reg regs[] = {RCX, RDX, R8, R9};
  if (n < 4) return c.state().gpr[regs[n]];
  return c.memory().read<uint64_t>(c.state().gpr[RSP] + 8 + 8ull * n);
}
uint32_t arg32(X64Interpreter& c, int n) { return static_cast<uint32_t>(arg(c, n)); }

void set_last_error(Kernel& k, uint32_t e) { k.memory().write<uint32_t>(k.current_teb() + teb::kLastError, e); }

// Try now; otherwise park the thread (or, inside a host call, give up waiting).
uint64_t wait_or_block(Kernel& k, Wait w, uint64_t fallback) {
  auto& tm = k.threads();
  uint64_t res = 0;
  if (tm.current() && tm.try_wait(*tm.current(), w, &res)) return res;
  if (k.host_call_depth > 0 || !tm.current()) return fallback;
  tm.block(std::move(w));
  return 0;  // replaced by the real result when the thread is woken
}

// ---------------------------------------------------------------- threads

// CreateThread(attrs, stack_size, start, param, flags, &tid); _beginthreadex has the same shape.
uint64_t hle_CreateThread(Kernel& k, X64Interpreter& c) {
  const bool suspended = arg32(c, 4) & 0x4;  // CREATE_SUSPENDED
  GuestThread& t =
      k.threads().create_thread(arg(c, 2), arg(c, 3), arg(c, 1), suspended, k.tls_templates, Kernel::kThreadExitThunk);
  if (arg(c, 5)) k.memory().write<uint32_t>(arg(c, 5), t.id);
  ++k.threads_created;
  return t.handle;
}

uint64_t hle_ExitThread(Kernel& k, X64Interpreter& c) {
  k.threads().exit_current(arg32(c, 0));
  return 0;
}

uint64_t hle_GetCurrentThreadId(Kernel& k, X64Interpreter&) { return k.threads().current_id(); }

uint64_t hle_GetThreadId(Kernel& k, X64Interpreter& c) {
  GuestThread* t = k.threads().by_handle(arg(c, 0));
  return t ? t->id : 0;
}

uint64_t hle_GetExitCodeThread(Kernel& k, X64Interpreter& c) {
  GuestThread* t = k.threads().by_handle(arg(c, 0));
  if (!t) return 0;
  if (arg(c, 1)) k.memory().write<uint32_t>(arg(c, 1), t->exit_code);
  return 1;
}

uint64_t hle_ResumeThread(Kernel& k, X64Interpreter& c) {
  GuestThread* t = k.threads().by_handle(arg(c, 0));
  if (!t) return 0xFFFFFFFFu;
  const uint32_t prev = t->suspend_count;
  if (t->suspend_count && --t->suspend_count == 0 && t->state == ThreadState::Suspended) t->state = ThreadState::Ready;
  return prev;
}

uint64_t hle_SuspendThread(Kernel& k, X64Interpreter& c) {
  GuestThread* t = k.threads().by_handle(arg(c, 0));
  if (!t) return 0xFFFFFFFFu;
  const uint32_t prev = t->suspend_count++;
  if (t != k.threads().current() && t->state == ThreadState::Ready) t->state = ThreadState::Suspended;
  return prev;
}

uint64_t hle_TerminateThread(Kernel& k, X64Interpreter& c) {
  GuestThread* t = k.threads().by_handle(arg(c, 0));
  if (!t) return 0;
  if (t == k.threads().current()) k.threads().exit_current(arg32(c, 1));
  else k.threads().exit_thread(*t, arg32(c, 1));
  return 1;
}

uint64_t hle_OpenThread(Kernel& k, X64Interpreter& c) {
  GuestThread* t = k.threads().by_id(arg32(c, 2));
  return t ? t->handle : 0;
}

uint64_t hle_SwitchToThread(Kernel& k, X64Interpreter&) {
  if (k.host_call_depth == 0) k.threads().yield();
  return 1;
}

uint64_t hle_Sleep(Kernel& k, X64Interpreter& c) {
  const uint32_t ms = arg32(c, 0);
  if (k.host_call_depth > 0) return 0;
  if (ms == 0) {
    k.threads().yield();
    return 0;
  }
  Wait w;
  w.kind = WaitKind::Sleep;
  w.api = "Sleep";
  w.set_timeout_ms(ms);
  return wait_or_block(k, std::move(w), 0);
}

// GetLogicalProcessorInformation(buffer, &length): 8 cores, one entry each.
uint64_t hle_GetLogicalProcessorInformation(Kernel& k, X64Interpreter& c) {
  constexpr uint32_t kEntry = 32, kCores = 8;
  const uint64_t buf = arg(c, 0), len_ptr = arg(c, 1);
  const uint32_t have = len_ptr ? k.memory().read<uint32_t>(len_ptr) : 0;
  if (len_ptr) k.memory().write<uint32_t>(len_ptr, kEntry * kCores);
  if (!buf || have < kEntry * kCores) {
    set_last_error(k, 122);  // ERROR_INSUFFICIENT_BUFFER
    return 0;
  }
  const uint8_t zeros[kEntry * kCores] = {};
  k.memory().write(buf, zeros, sizeof zeros);
  for (uint32_t i = 0; i < kCores; ++i) {
    k.memory().write<uint64_t>(buf + kEntry * i, 1ull << i);  // ProcessorMask
    k.memory().write<uint32_t>(buf + kEntry * i + 8, 0);       // RelationProcessorCore
  }
  return 1;
}

// ---------------------------------------------------------------- waits

uint64_t hle_WaitForSingleObject(Kernel& k, X64Interpreter& c) {
  Wait w;
  w.kind = WaitKind::Objects;
  w.api = "WaitForSingleObject";
  w.handles = {arg(c, 0)};
  w.set_timeout_ms(arg32(c, 1));
  return wait_or_block(k, std::move(w), 0);
}

uint64_t hle_WaitForMultipleObjects(Kernel& k, X64Interpreter& c) {
  Wait w;
  w.kind = WaitKind::Objects;
  w.api = "WaitForMultipleObjects";
  const uint32_t n = std::min<uint32_t>(arg32(c, 0), 64);
  for (uint32_t i = 0; i < n; ++i) w.handles.push_back(k.memory().read<uint64_t>(arg(c, 1) + 8ull * i));
  w.wait_all = arg32(c, 2) != 0;
  w.set_timeout_ms(arg32(c, 3));
  return wait_or_block(k, std::move(w), 0);
}

// ---------------------------------------------------------------- events, mutexes, semaphores

uint64_t make_event(Kernel& k, bool manual, bool initial) {
  KObject o;
  o.type = ObjType::Event;
  o.manual_reset = manual;
  o.signaled = initial;
  return k.threads().create_object(o);
}
uint64_t hle_CreateEvent(Kernel& k, X64Interpreter& c) { return make_event(k, arg32(c, 1), arg32(c, 2)); }
uint64_t hle_CreateEventEx(Kernel& k, X64Interpreter& c) {
  const uint32_t f = arg32(c, 2);
  return make_event(k, f & 1, f & 2);  // CREATE_EVENT_MANUAL_RESET / CREATE_EVENT_INITIAL_SET
}
uint64_t set_event(Kernel& k, uint64_t h, bool v) {
  KObject* o = k.threads().object(h);
  if (!o || o->type != ObjType::Event) {
    set_last_error(k, 6);
    return 0;
  }
  o->signaled = v;
  return 1;
}
uint64_t hle_SetEvent(Kernel& k, X64Interpreter& c) { return set_event(k, arg(c, 0), true); }
uint64_t hle_ResetEvent(Kernel& k, X64Interpreter& c) { return set_event(k, arg(c, 0), false); }

uint64_t make_mutex(Kernel& k, bool owned) {
  KObject o;
  o.type = ObjType::Mutex;
  if (owned) {
    o.owner = k.threads().current_id();
    o.recursion = 1;
  }
  return k.threads().create_object(o);
}
uint64_t hle_CreateMutex(Kernel& k, X64Interpreter& c) { return make_mutex(k, arg32(c, 1)); }
uint64_t hle_CreateMutexEx(Kernel& k, X64Interpreter& c) { return make_mutex(k, arg32(c, 2) & 1); }
uint64_t hle_ReleaseMutex(Kernel& k, X64Interpreter& c) {
  KObject* o = k.threads().object(arg(c, 0));
  if (!o || o->type != ObjType::Mutex || o->owner != k.threads().current_id()) {
    set_last_error(k, 288);  // ERROR_NOT_OWNER
    return 0;
  }
  if (--o->recursion == 0) o->owner = 0;
  return 1;
}

uint64_t make_semaphore(Kernel& k, int64_t initial, int64_t max) {
  KObject o;
  o.type = ObjType::Semaphore;
  o.count = initial;
  o.max = max;
  return k.threads().create_object(o);
}
uint64_t hle_CreateSemaphore(Kernel& k, X64Interpreter& c) {
  return make_semaphore(k, static_cast<int32_t>(arg32(c, 1)), static_cast<int32_t>(arg32(c, 2)));
}
uint64_t hle_ReleaseSemaphore(Kernel& k, X64Interpreter& c) {
  KObject* o = k.threads().object(arg(c, 0));
  const int64_t n = static_cast<int32_t>(arg32(c, 1));
  if (!o || o->type != ObjType::Semaphore || n <= 0 || o->count + n > o->max) {
    set_last_error(k, 298);  // ERROR_TOO_MANY_POSTS
    return 0;
  }
  if (arg(c, 2)) k.memory().write<int32_t>(arg(c, 2), static_cast<int32_t>(o->count));
  o->count += n;
  return 1;
}

uint64_t hle_CloseHandle(Kernel& k, X64Interpreter& c) {
  k.files.erase(arg(c, 0));
  k.threads().close(arg(c, 0));
  return 1;
}

// DuplicateHandle(src_process, handle, dst_process, &out, access, inherit, options)
uint64_t hle_DuplicateHandle(Kernel& k, X64Interpreter& c) {
  uint64_t h = arg(c, 1);
  if (h == ~0ull - 1 && k.threads().current()) h = k.threads().current()->handle;
  if (auto f = k.files.find(h); f != k.files.end()) {  // both handles share one file position
    const std::shared_ptr<OpenFile> file = f->second;
    h = make_event(k, true, true);
    k.files[h] = file;
  }
  if (arg(c, 3)) k.memory().write<uint64_t>(arg(c, 3), h);
  return 1;
}

// ---------------------------------------------------------------- critical sections

uint64_t hle_InitializeCriticalSection(Kernel& k, X64Interpreter& c) {
  const uint8_t zeros[40] = {};
  if (arg(c, 0)) k.memory().write(arg(c, 0), zeros, sizeof zeros);
  return 1;
}
uint64_t hle_EnterCriticalSection(Kernel& k, X64Interpreter& c) {
  Wait w;
  w.kind = WaitKind::CritSec;
  w.api = "EnterCriticalSection";
  w.addr = arg(c, 0);
  return wait_or_block(k, std::move(w), 0);
}
uint64_t hle_TryEnterCriticalSection(Kernel& k, X64Interpreter& c) {
  Wait w;
  w.kind = WaitKind::CritSec;
  w.addr = arg(c, 0);
  uint64_t r;
  return (k.threads().current() && k.threads().try_wait(*k.threads().current(), w, &r)) ? 1 : 0;
}
uint64_t hle_LeaveCriticalSection(Kernel& k, X64Interpreter& c) {
  auto& m = k.memory();
  const uint64_t cs = arg(c, 0);
  int32_t rec = m.read<int32_t>(cs + 0x0C) - 1;
  if (rec <= 0) {
    rec = 0;
    m.write<uint64_t>(cs + 0x10, 0);
  }
  m.write<int32_t>(cs + 0x0C, rec);
  return 0;
}

// ---------------------------------------------------------------- SRW locks and condition variables

uint64_t srw_acquire(Kernel& k, X64Interpreter& c, bool shared, bool try_only) {
  Wait w;
  w.kind = shared ? WaitKind::SrwShared : WaitKind::SrwExclusive;
  w.api = shared ? "AcquireSRWLockShared" : "AcquireSRWLockExclusive";
  w.addr = arg(c, 0);
  if (try_only) {
    uint64_t r;
    return (k.threads().current() && k.threads().try_wait(*k.threads().current(), w, &r)) ? 1 : 0;
  }
  return wait_or_block(k, std::move(w), 0);
}
uint64_t hle_AcquireSRWLockExclusive(Kernel& k, X64Interpreter& c) { return srw_acquire(k, c, false, false); }
uint64_t hle_AcquireSRWLockShared(Kernel& k, X64Interpreter& c) { return srw_acquire(k, c, true, false); }
uint64_t hle_TryAcquireSRWLockExclusive(Kernel& k, X64Interpreter& c) { return srw_acquire(k, c, false, true); }
uint64_t hle_TryAcquireSRWLockShared(Kernel& k, X64Interpreter& c) { return srw_acquire(k, c, true, true); }

void srw_release(Kernel& k, uint64_t lock, bool shared) {
  const uint64_t v = k.memory().read<uint64_t>(lock);
  k.memory().write<uint64_t>(lock, shared ? (v >= 2 ? v - 2 : 0) : 0);
}
uint64_t hle_ReleaseSRWLockExclusive(Kernel& k, X64Interpreter& c) {
  srw_release(k, arg(c, 0), false);
  return 0;
}
uint64_t hle_ReleaseSRWLockShared(Kernel& k, X64Interpreter& c) {
  srw_release(k, arg(c, 0), true);
  return 0;
}
uint64_t hle_zero_pointer(Kernel& k, X64Interpreter& c) {  // InitializeSRWLock / InitializeConditionVariable
  if (arg(c, 0)) k.memory().write<uint64_t>(arg(c, 0), 0);
  return 0;
}

// SleepConditionVariableSRW(cv, lock, ms, flags) / SleepConditionVariableCS(cv, cs, ms)
uint64_t sleep_cv(Kernel& k, X64Interpreter& c, bool srw) {
  if (k.host_call_depth > 0) return 1;
  const uint64_t cv = arg(c, 0), lock = arg(c, 1);
  const bool shared = srw && (arg32(c, 3) & 1);  // CONDITION_VARIABLE_LOCKMODE_SHARED
  if (srw) {
    srw_release(k, lock, shared);
  } else {
    k.memory().write<int32_t>(lock + 0x0C, 0);  // release the critical section completely
    k.memory().write<uint64_t>(lock + 0x10, 0);
  }
  Wait w;
  w.kind = WaitKind::CondVar;
  w.api = srw ? "SleepConditionVariableSRW" : "SleepConditionVariableCS";
  w.addr = cv;
  w.lock = lock;
  w.lock_is_srw = srw;
  w.lock_shared = shared;
  w.set_timeout_ms(arg32(c, 2));
  k.threads().block(std::move(w));
  return 0;
}
uint64_t hle_SleepConditionVariableSRW(Kernel& k, X64Interpreter& c) { return sleep_cv(k, c, true); }
uint64_t hle_SleepConditionVariableCS(Kernel& k, X64Interpreter& c) { return sleep_cv(k, c, false); }
uint64_t hle_WakeConditionVariable(Kernel& k, X64Interpreter& c) {
  k.threads().wake_address(arg(c, 0), false);
  return 0;
}
uint64_t hle_WakeAllConditionVariable(Kernel& k, X64Interpreter& c) {
  k.threads().wake_address(arg(c, 0), true);
  return 0;
}

// WaitOnAddress(addr, compare_addr, size, ms)
uint64_t hle_WaitOnAddress(Kernel& k, X64Interpreter& c) {
  const int size = static_cast<int>(std::min<uint64_t>(arg(c, 2), 8));
  Wait w;
  w.kind = WaitKind::Address;
  w.api = "WaitOnAddress";
  w.addr = arg(c, 0);
  w.size = size;
  k.memory().read(arg(c, 1), &w.compare, size);
  w.set_timeout_ms(arg32(c, 3));
  return wait_or_block(k, std::move(w), 1);
}
uint64_t hle_WakeByAddressSingle(Kernel& k, X64Interpreter& c) {
  k.threads().wake_address(arg(c, 0), false);
  return 0;
}
uint64_t hle_WakeByAddressAll(Kernel& k, X64Interpreter& c) {
  k.threads().wake_address(arg(c, 0), true);
  return 0;
}

// GetThreadGroupAffinity(thread, GROUP_AFFINITY*): all 8 cores, group 0.
uint64_t hle_GetThreadGroupAffinity(Kernel& k, X64Interpreter& c) {
  const uint8_t zeros[16] = {};
  k.memory().write(arg(c, 1), zeros, sizeof zeros);
  k.memory().write<uint64_t>(arg(c, 1), 0xFF);
  return 1;
}

uint64_t ret0(Kernel&, X64Interpreter&) { return 0; }
uint64_t ret1(Kernel&, X64Interpreter&) { return 1; }

}  // namespace

void register_thread_hle(std::unordered_map<std::string, HleFn>& t) {
  t["CreateThread"] = hle_CreateThread;
  t["_beginthreadex"] = hle_CreateThread;
  t["ExitThread"] = hle_ExitThread;
  t["_endthreadex"] = hle_ExitThread;
  t["GetCurrentThreadId"] = hle_GetCurrentThreadId;
  t["GetThreadId"] = hle_GetThreadId;
  t["GetExitCodeThread"] = hle_GetExitCodeThread;
  t["ResumeThread"] = hle_ResumeThread;
  t["SuspendThread"] = hle_SuspendThread;
  t["TerminateThread"] = hle_TerminateThread;
  t["OpenThread"] = hle_OpenThread;
  t["SwitchToThread"] = hle_SwitchToThread;
  t["Sleep"] = hle_Sleep;
  t["SleepEx"] = hle_Sleep;
  t["GetLogicalProcessorInformation"] = hle_GetLogicalProcessorInformation;
  t["GetThreadGroupAffinity"] = hle_GetThreadGroupAffinity;
  for (const char* n : {"SetThreadPriority", "SetThreadPriorityBoost", "SetProcessPriorityBoost", "SetThreadAffinityMask",
                        "SetThreadGroupAffinity", "SetThreadSelectedCpuSets", "SetPriorityClass"})
    t[n] = ret1;
  for (const char* n : {"GetThreadPriority", "SetThreadDescription", "SetThreadIdealProcessor"}) t[n] = ret0;

  t["WaitForSingleObject"] = hle_WaitForSingleObject;
  t["WaitForSingleObjectEx"] = hle_WaitForSingleObject;
  t["WaitForMultipleObjects"] = hle_WaitForMultipleObjects;
  t["WaitForMultipleObjectsEx"] = hle_WaitForMultipleObjects;

  t["CreateEventA"] = hle_CreateEvent;
  t["CreateEventW"] = hle_CreateEvent;
  t["CreateEventExA"] = hle_CreateEventEx;
  t["CreateEventExW"] = hle_CreateEventEx;
  t["SetEvent"] = hle_SetEvent;
  t["ResetEvent"] = hle_ResetEvent;
  t["CreateMutexA"] = hle_CreateMutex;
  t["CreateMutexW"] = hle_CreateMutex;
  t["CreateMutexExW"] = hle_CreateMutexEx;
  t["ReleaseMutex"] = hle_ReleaseMutex;
  t["CreateSemaphoreW"] = hle_CreateSemaphore;
  t["CreateSemaphoreExW"] = hle_CreateSemaphore;
  t["ReleaseSemaphore"] = hle_ReleaseSemaphore;
  t["CloseHandle"] = hle_CloseHandle;
  t["DuplicateHandle"] = hle_DuplicateHandle;

  t["InitializeCriticalSection"] = hle_InitializeCriticalSection;
  t["InitializeCriticalSectionAndSpinCount"] = hle_InitializeCriticalSection;
  t["InitializeCriticalSectionEx"] = hle_InitializeCriticalSection;
  t["EnterCriticalSection"] = hle_EnterCriticalSection;
  t["TryEnterCriticalSection"] = hle_TryEnterCriticalSection;
  t["LeaveCriticalSection"] = hle_LeaveCriticalSection;
  t["DeleteCriticalSection"] = ret0;

  t["InitializeSRWLock"] = hle_zero_pointer;
  t["AcquireSRWLockExclusive"] = hle_AcquireSRWLockExclusive;
  t["AcquireSRWLockShared"] = hle_AcquireSRWLockShared;
  t["TryAcquireSRWLockExclusive"] = hle_TryAcquireSRWLockExclusive;
  t["TryAcquireSRWLockShared"] = hle_TryAcquireSRWLockShared;
  t["ReleaseSRWLockExclusive"] = hle_ReleaseSRWLockExclusive;
  t["ReleaseSRWLockShared"] = hle_ReleaseSRWLockShared;
  t["InitializeConditionVariable"] = hle_zero_pointer;
  t["SleepConditionVariableSRW"] = hle_SleepConditionVariableSRW;
  t["SleepConditionVariableCS"] = hle_SleepConditionVariableCS;
  t["WakeConditionVariable"] = hle_WakeConditionVariable;
  t["WakeAllConditionVariable"] = hle_WakeAllConditionVariable;
  t["WaitOnAddress"] = hle_WaitOnAddress;
  t["WakeByAddressSingle"] = hle_WakeByAddressSingle;
  t["WakeByAddressAll"] = hle_WakeByAddressAll;
}

}  // namespace sable
