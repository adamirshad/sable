// SPDX-License-Identifier: GPL-3.0-or-later
#include "kernel/threads.h"

#include <algorithm>
#include <cstdio>
#include <thread>

namespace sable {

namespace {
constexpr uint64_t kWaitTimeout = 0x102;
constexpr uint32_t kErrorTimeout = 1460;
// Critical section fields (RTL_CRITICAL_SECTION)
constexpr uint64_t kCsRecursion = 0x0C, kCsOwner = 0x10;
}  // namespace

void Wait::set_timeout_ms(uint32_t ms) {
  if (ms == 0xFFFFFFFFu) {
    has_deadline = false;
    return;
  }
  has_deadline = true;
  deadline = SteadyClock::now() + std::chrono::milliseconds(ms);
}

// ---------------------------------------------------------------- threads

GuestThread& ThreadManager::create_main(uint64_t teb_addr, uint64_t stack_base, uint64_t stack_limit) {
  auto t = std::make_unique<GuestThread>();
  t->id = next_tid_;
  next_tid_ += 4;
  t->teb = teb_addr;
  t->stack_base = stack_base;
  t->stack_limit = stack_limit;
  KObject o;
  o.type = ObjType::Thread;
  o.thread_id = t->id;
  t->handle = create_object(o);
  mem_.write<uint64_t>(teb_addr + teb::kProcessId, 1);
  mem_.write<uint64_t>(teb_addr + teb::kThreadId, t->id);
  threads_.push_back(std::move(t));
  cur_ = threads_.size() - 1;
  return *threads_.back();
}

GuestThread& ThreadManager::create_thread(uint64_t start, uint64_t param, uint64_t stack_size, bool suspended,
                                          const std::vector<TlsTemplate>& tls, uint64_t exit_thunk) {
  auto t = std::make_unique<GuestThread>();
  t->id = next_tid_;
  next_tid_ += 4;

  // Stack (lazily backed, so generous sizes cost nothing until touched)
  const uint64_t size = (std::max<uint64_t>(stack_size, 1ull << 20) + 0xFFFF) & ~0xFFFFull;
  t->stack_limit = heap_.alloc_pages(size);
  t->stack_base = t->stack_limit + size;

  // Thread environment block
  t->teb = heap_.alloc_pages(teb::kSize);
  mem_.write<uint64_t>(t->teb + teb::kStackBase, t->stack_base);
  mem_.write<uint64_t>(t->teb + teb::kStackLimit, t->stack_limit);
  mem_.write<uint64_t>(t->teb + teb::kSelf, t->teb);
  mem_.write<uint64_t>(t->teb + teb::kProcessId, 1);
  mem_.write<uint64_t>(t->teb + teb::kThreadId, t->id);

  // Static TLS: a fresh copy of every module's template
  if (!tls.empty()) {
    const uint64_t array = heap_.alloc(8 * tls.size(), true);
    for (size_t k = 0; k < tls.size(); ++k) {
      const uint64_t block = heap_.alloc(tls[k].size + tls[k].zero_fill + 16, true);
      if (tls[k].size) {
        std::vector<uint8_t> bytes(tls[k].size);
        mem_.read(tls[k].start, bytes.data(), bytes.size());
        mem_.write(block, bytes.data(), bytes.size());
      }
      mem_.write<uint64_t>(array + 8 * k, block);
    }
    mem_.write<uint64_t>(t->teb + teb::kTlsPointer, array);
  }

  // Initial register state: as if `start(param)` had just been called and
  // will return into the thread-exit thunk.
  t->cpu = CpuState{};
  t->cpu.gs_base = t->teb;
  t->cpu.gpr[RSP] = ((t->stack_base - 0x100) & ~0xFull) - 8;
  mem_.write<uint64_t>(t->cpu.gpr[RSP], exit_thunk);
  t->cpu.gpr[RCX] = param;
  t->cpu.rip = start;

  t->suspend_count = suspended ? 1 : 0;
  t->state = suspended ? ThreadState::Suspended : ThreadState::Ready;
  KObject o;
  o.type = ObjType::Thread;
  o.thread_id = t->id;
  t->handle = create_object(o);
  threads_.push_back(std::move(t));
  return *threads_.back();
}

GuestThread* ThreadManager::by_id(uint32_t id) {
  for (auto& t : threads_)
    if (t->id == id) return t.get();
  return nullptr;
}

GuestThread* ThreadManager::by_handle(uint64_t h) {
  if (h == ~0ull - 1) return current();  // GetCurrentThread() pseudo handle
  KObject* o = object(h);
  return (o && o->type == ObjType::Thread) ? by_id(o->thread_id) : nullptr;
}

void ThreadManager::exit_thread(GuestThread& t, uint32_t code) {
  t.state = ThreadState::Exited;
  t.exit_code = code;
  last_exit_code = code;
}

void ThreadManager::exit_current(uint32_t code) {
  if (GuestThread* t = current()) exit_thread(*t, code);
  switch_requested = true;
}

// ---------------------------------------------------------------- objects

uint64_t ThreadManager::create_object(const KObject& o) {
  next_handle_ += 4;
  objects_[next_handle_] = o;
  return next_handle_;
}

KObject* ThreadManager::object(uint64_t h) {
  auto it = objects_.find(h);
  return it == objects_.end() ? nullptr : &it->second;
}

void ThreadManager::close(uint64_t h) { objects_.erase(h); }

bool ThreadManager::signaled_for(const KObject& o, uint32_t tid) const {
  switch (o.type) {
    case ObjType::Event: return o.signaled;
    case ObjType::Mutex: return o.owner == 0 || o.owner == tid;
    case ObjType::Semaphore: return o.count > 0;
    case ObjType::Thread:
      for (const auto& t : threads_)
        if (t->id == o.thread_id) return t->state == ThreadState::Exited;
      return true;
  }
  return true;
}

bool ThreadManager::is_signaled(uint64_t h, uint32_t tid) {
  const KObject* o = object(h);
  return o && signaled_for(*o, tid);
}

void ThreadManager::acquire(KObject& o, uint32_t tid) {
  switch (o.type) {
    case ObjType::Event:
      if (!o.manual_reset) o.signaled = false;
      break;
    case ObjType::Mutex:
      o.owner = tid;
      ++o.recursion;
      break;
    case ObjType::Semaphore: --o.count; break;
    case ObjType::Thread: break;
  }
}

bool ThreadManager::try_lock(uint64_t lock, bool srw, bool shared, uint32_t tid) {
  if (srw) {
    const uint64_t v = mem_.read<uint64_t>(lock);  // 0 free, 1 exclusive, 2n = n shared holders
    if (shared) {
      if (v == 1) return false;
      mem_.write<uint64_t>(lock, v + 2);
      return true;
    }
    if (v != 0) return false;
    mem_.write<uint64_t>(lock, 1);
    return true;
  }
  const uint64_t owner = mem_.read<uint64_t>(lock + kCsOwner);
  if (owner != 0 && owner != tid) return false;
  mem_.write<uint64_t>(lock + kCsOwner, tid);
  mem_.write<int32_t>(lock + kCsRecursion, mem_.read<int32_t>(lock + kCsRecursion) + 1);
  return true;
}

// ---------------------------------------------------------------- waits

bool ThreadManager::try_wait(GuestThread& t, Wait& w, uint64_t* result) {
  const bool expired = w.has_deadline && SteadyClock::now() >= w.deadline;
  switch (w.kind) {
    case WaitKind::None: *result = 0; return true;
    case WaitKind::Sleep:
      if (!expired) return false;
      *result = 0;
      return true;
    case WaitKind::Objects: {
      std::vector<KObject*> objs;
      for (uint64_t h : w.handles) objs.push_back(object(h));  // unknown handles count as signalled
      auto ok = [&](size_t i) { return !objs[i] || signaled_for(*objs[i], t.id); };
      if (w.wait_all) {
        bool all = true;
        for (size_t i = 0; i < objs.size(); ++i) all = all && ok(i);
        if (all) {
          for (auto* o : objs)
            if (o) acquire(*o, t.id);
          *result = 0;
          return true;
        }
      } else {
        for (size_t i = 0; i < objs.size(); ++i)
          if (ok(i)) {
            if (objs[i]) acquire(*objs[i], t.id);
            *result = i;  // WAIT_OBJECT_0 + i
            return true;
          }
      }
      if (!expired) return false;
      *result = kWaitTimeout;
      return true;
    }
    case WaitKind::CritSec:
      if (!try_lock(w.addr, false, false, t.id)) return false;
      *result = 0;
      return true;
    case WaitKind::SrwExclusive:
    case WaitKind::SrwShared:
      if (!try_lock(w.addr, true, w.kind == WaitKind::SrwShared, t.id)) return false;
      *result = 0;
      return true;
    case WaitKind::Poll:
      if (!w.poll(w)) return false;
      *result = 0;
      return true;
    case WaitKind::CondVar:
      if (!w.woken && expired) w.woken = w.timed_out = true;
      if (!w.woken) return false;
      if (!try_lock(w.lock, w.lock_is_srw, w.lock_shared, t.id)) return false;  // wake, then re-acquire
      if (w.timed_out) set_last_error(t, kErrorTimeout);
      *result = w.timed_out ? 0 : 1;
      return true;
    case WaitKind::Address: {
      uint64_t v = 0;
      mem_.read(w.addr, &v, w.size);
      if (w.woken || v != w.compare) {
        *result = 1;
        return true;
      }
      if (!expired) return false;
      set_last_error(t, kErrorTimeout);
      *result = 0;
      return true;
    }
  }
  return false;
}

void ThreadManager::block(Wait w) {
  GuestThread* t = current();
  if (!t) return;
  t->wait = std::move(w);
  t->state = ThreadState::Blocked;
  switch_requested = true;
}

void ThreadManager::wake_address(uint64_t addr, bool all) {
  for (auto& t : threads_) {
    if (t->state != ThreadState::Blocked || t->wait.woken || t->wait.addr != addr) continue;
    if (t->wait.kind != WaitKind::CondVar && t->wait.kind != WaitKind::Address) continue;
    t->wait.woken = true;
    if (!all) return;
  }
}

// ---------------------------------------------------------------- scheduling

ThreadManager::Sched ThreadManager::schedule(X64Interpreter& cpu) {
  switch_requested = false;
  if (threads_.empty()) return Sched::Ok;
  if (current() && current()->state != ThreadState::Exited) current()->cpu = cpu.state();

  const size_t n = threads_.size();
  for (;;) {
    bool any_alive = false, have_deadline = false;  // any_alive: threads of the title itself
    SteadyClock::time_point earliest = SteadyClock::time_point::max();
    for (size_t k = 1; k <= n; ++k) {  // round robin, current thread last
      const size_t idx = (cur_ + k) % n;
      GuestThread& t = *threads_[idx];
      if (t.state == ThreadState::Exited) continue;
      any_alive = any_alive || !t.background;
      if (t.state == ThreadState::Blocked) {
        uint64_t res = 0;
        if (try_wait(t, t.wait, &res)) {
          t.cpu.gpr[RAX] = res;
          t.state = ThreadState::Ready;
          t.wait = Wait{};
        } else if (t.wait.has_deadline) {
          have_deadline = true;
          earliest = std::min(earliest, t.wait.deadline);
        }
      }
      if (t.state == ThreadState::Ready) {
        cur_ = idx;
        cpu.state() = t.cpu;
        return Sched::Ok;
      }
    }
    if (!any_alive) return Sched::AllExited;
    if (!have_deadline) return Sched::Deadlock;
    std::this_thread::sleep_until(earliest);  // everyone is sleeping or waiting with a timeout
  }
}

std::string ThreadManager::describe() const {
  static const char* kStates[] = {"ready", "blocked", "suspended", "exited"};
  std::string s;
  for (size_t i = 0; i < threads_.size(); ++i) {
    const GuestThread& t = *threads_[i];
    char line[160];
    std::snprintf(line, sizeof line, "  thread %u%s: %s", t.id, i == cur_ ? " (current)" : "",
                  kStates[static_cast<int>(t.state)]);
    s += line;
    if (t.state == ThreadState::Blocked) {
      std::snprintf(line, sizeof line, " in %s", t.wait.api);
      s += line;
      if (t.wait.addr) {
        std::snprintf(line, sizeof line, " (0x%llx)", static_cast<unsigned long long>(t.wait.addr));
        s += line;
      }
      for (uint64_t h : t.wait.handles) {
        std::snprintf(line, sizeof line, " h=0x%llx", static_cast<unsigned long long>(h));
        s += line;
      }
    }
    if (t.state == ThreadState::Exited) {
      std::snprintf(line, sizeof line, " (code %u)", t.exit_code);
      s += line;
    }
    s += "\n";
  }
  return s;
}

}  // namespace sable
