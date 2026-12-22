// SPDX-License-Identifier: GPL-3.0-or-later
// Emulated xgameruntime.dll: the Xbox GDK runtime.
//
// Titles link a small loader that LoadLibrary()s xgameruntime.dll, looks up
// the entry points below, calls InitializeApiImplEx2, and then obtains every
// GDK API (XUser, XTaskQueue, XGameSave...) as a COM-style interface through
// QueryApiImpl(provider GUID, interface GUID, &object).
//
// Provided here: XTaskQueue/XAsync/XThread, XSystem, XGame and
// XGameRuntimeFeature. Anything else is answered with REGDB_E_CLASSNOTREG and
// recorded, so the run report lists exactly which interfaces to build next.
//
// Sources: behaviour follows the public GDK documentation and Microsoft's
// MIT-licensed libHttpClient, which contains XTaskQueue and XAsync. Microsoft
// doesn't document the interface GUIDs and method order; those facts come from
// the open-source xodus-gaming/xgameruntime project, which found them by
// observing which slots titles call.
//
// Title callbacks always run as ordinary guest code on a guest thread (see
// Kernel::run_guest), so they can block like any other code. Handlers that may
// run one are written in continuation-passing style: `then` receives the
// result and returns the value for RAX.
#include <algorithm>
#include <cstdio>
#include <deque>
#include <iostream>
#include <list>
#include <set>
#include <string>
#include <unordered_map>

#include "kernel/hle_kernel.h"

namespace sable {
namespace {

using Then = Kernel::Then;

constexpr uint64_t kOk = 0, kPending = 0x8000000A, kIllegalMethodCall = 0x8000000E, kNotImpl = 0x80004001,
                   kNoInterface = 0x80004002, kAbort = 0x80004004, kFail = 0x80004005, kUnexpected = 0x8000FFFF,
                   kClassNotRegistered = 0x80040154, kInvalidHandle = 0x80070006, kNotSupported = 0x80070032,
                   kInvalidArg = 0x80070057, kInsufficientBuffer = 0x8007007A, kNoTaskQueue = 0x800701AB,
                   kGdkInvalidHandle = 0x8924010C;
bool failed(uint64_t hr) { return hr & 0x80000000; }

struct TaskQueue;

struct TaskItem {
  std::function<uint64_t(Kernel&, X64Interpreter&, bool canceled, Then)> run;
  std::shared_ptr<TaskQueue> queue;
  int port = 0;  // 0 = work, 1 = completion (of `queue`; composite queues borrow ports)
};

enum DispatchMode : uint32_t { kManual, kThreadPool, kSerialized, kImmediate };

struct TaskPort {
  uint64_t handle = 0;
  uint32_t mode = kManual;
  std::deque<TaskItem> ready;
  uint32_t workers = 0, busy = 0;  // pool threads serving this port
};

struct TaskQueue {
  uint64_t handle = 0;
  uint32_t refs = 1;
  std::shared_ptr<TaskPort> ports[2];
  uint64_t outstanding[2] = {0, 0};  // callbacks submitted but not finished
  uint32_t async_ops = 0;            // XAsync operations in flight hold off termination
  bool terminating = false, final_queued = false, terminated = false;
  uint64_t final_fn = 0, final_ctx = 0;
  struct Monitor {
    uint64_t token, fn, ctx;
  };
  std::vector<Monitor> monitors;
};
using QueuePtr = std::shared_ptr<TaskQueue>;

struct DelayedItem {
  SteadyClock::time_point due;
  TaskItem item;
};

struct Waiter {
  uint64_t token, handle, fn, ctx;
  QueuePtr queue;
  int port;
  bool armed = true;  // re-armed after its callback has run
};

struct AsyncOp {
  uint64_t id = 0;
  uint64_t block = 0;     // the title's XAsyncBlock
  uint64_t data = 0;      // guest XAsyncProviderData, followed by our own copy of the block
  uint64_t provider = 0;  // XAsyncProvider*, or 0 for XAsyncRun
  uint64_t work = 0;      // XAsyncRun's function
  uint64_t callback = 0, identity = 0;
  QueuePtr queue;
  uint64_t status = kPending;
  bool detached = false;  // no longer reachable from the block (finished, or results fetched)
  bool scheduled = false, working = false, signaled = false, cleaned = false;
};
using AsyncPtr = std::shared_ptr<AsyncOp>;

}  // namespace

struct GdkState {
  uint64_t next_id = 1;  // tokens and async operations
  std::unordered_map<uint64_t, QueuePtr> queues;  // by handle
  std::unordered_map<uint64_t, std::weak_ptr<TaskPort>> ports;
  std::list<DelayedItem> delayed;
  std::list<Waiter> waiters;
  bool timer_running = false;
  bool process_queue_set = false;
  QueuePtr process_queue;  // null after XTaskQueueSetCurrentProcessTaskQueue(NULL)
  std::unordered_map<uint64_t, AsyncPtr> async_ops;
  std::set<uint32_t> time_sensitive;               // thread ids
  std::unordered_map<std::string, uint64_t> objects;  // provider name -> COM object
};

namespace {

GdkState& gdk(Kernel& k) {
  if (!k.gdk) k.gdk = std::make_shared<GdkState>();
  return *k.gdk;
}

// Interface methods: argument 0 is `this`.
uint64_t arg(X64Interpreter& c, int n) {
  static const Reg regs[] = {RCX, RDX, R8, R9};
  if (n < 4) return c.state().gpr[regs[n]];
  return c.memory().read<uint64_t>(c.state().gpr[RSP] + 8 + 8ull * n);
}
uint32_t arg32(X64Interpreter& c, int n) { return static_cast<uint32_t>(arg(c, n)); }
bool arg_bool(X64Interpreter& c, int n) { return arg(c, n) & 0xFF; }

// ---------------------------------------------------------------- task queues: running callbacks

uint64_t start_service_thread(Kernel& k, const char* name, uint64_t param) {
  GuestThread& t = k.threads().create_thread(k.bind_import("<sable>", name), param, 0, false, k.tls_templates,
                                             Kernel::kThreadExitThunk);
  t.background = true;
  return t.handle;
}

uint64_t deliver(Kernel& k, X64Interpreter& c, TaskItem item, Then then);

// Finishes XTaskQueueTerminate once everything submitted earlier has run.
uint64_t advance_termination(Kernel& k, X64Interpreter& c, const QueuePtr& q, Then then) {
  if (!q->terminating || q->final_queued || q->outstanding[0] || q->outstanding[1] || q->async_ops) return then(0);
  q->final_queued = true;
  if (!q->final_fn) {
    q->terminated = true;
    return then(0);
  }
  TaskItem last;
  last.queue = q;
  last.port = 1;
  last.run = [q](Kernel& k2, X64Interpreter& c2, bool, Then done) {
    return k2.run_guest(c2, q->final_fn, {q->final_ctx}, [q, done](uint64_t) {
      q->terminated = true;
      return done(0);
    });
  };
  ++q->outstanding[1];
  return deliver(k, c, std::move(last), std::move(then));
}

uint64_t run_next(Kernel& k, X64Interpreter& c, TaskPort& port, Then then) {
  TaskItem item = std::move(port.ready.front());
  port.ready.pop_front();
  const QueuePtr q = item.queue;
  const int which = item.port;
  return item.run(k, c, q->terminating, [&k, &c, q, which, then](uint64_t) {
    --q->outstanding[which];
    return advance_termination(k, c, q, then);
  });
}

// Pool thread: serves one port until every queue using it is gone.
uint64_t pool_loop(Kernel& k, X64Interpreter& c, std::weak_ptr<TaskPort> weak) {
  auto port = weak.lock();
  if (!port) return 0;  // returning ends the thread
  if (port->ready.empty()) {
    Wait w;
    w.kind = WaitKind::Poll;
    w.api = "GDK pool thread (idle)";
    w.poll = [weak](Wait&) {
      auto p = weak.lock();
      return !p || !p->ready.empty();
    };
    return k.block_then(c, std::move(w), [&k, &c, weak](uint64_t) { return pool_loop(k, c, weak); });
  }
  ++port->busy;
  return run_next(k, c, *port, [&k, &c, weak](uint64_t) {
    if (auto p = weak.lock()) --p->busy;
    return pool_loop(k, c, weak);
  });
}
uint64_t hle_pool_thread(Kernel& k, X64Interpreter& c) {
  auto it = gdk(k).ports.find(arg(c, 0));
  return it == gdk(k).ports.end() ? 0 : pool_loop(k, c, it->second);
}

uint64_t call_monitors(Kernel& k, X64Interpreter& c, const QueuePtr& q, int port, size_t index, Then then) {
  if (index >= q->monitors.size()) return then(0);
  const auto m = q->monitors[index];
  return k.run_guest(c, m.fn, {m.ctx, q->handle, static_cast<uint64_t>(port)}, [&k, &c, q, port, index, then](uint64_t) {
    return call_monitors(k, c, q, port, index + 1, then);
  });
}

// Makes a callback available on its port (and runs it right here in Immediate mode).
uint64_t deliver(Kernel& k, X64Interpreter& c, TaskItem item, Then then) {
  constexpr uint32_t kPoolThreadsPerPort = 4;
  const QueuePtr q = item.queue;
  const int which = item.port;
  const auto port = q->ports[which];
  port->ready.push_back(std::move(item));
  if (port->mode == kThreadPool || port->mode == kSerialized) {
    const uint32_t limit = port->mode == kSerialized ? 1 : kPoolThreadsPerPort;
    if (port->workers < limit && port->workers - port->busy < port->ready.size()) {
      ++port->workers;
      start_service_thread(k, "GDK pool thread", port->handle);
    }
  }
  return call_monitors(k, c, q, which, 0, [&k, &c, port, then](uint64_t) {
    if (port->mode == kImmediate && !port->ready.empty()) return run_next(k, c, *port, then);
    return then(0);
  });
}

uint64_t deliver_all(Kernel& k, X64Interpreter& c, std::shared_ptr<std::deque<TaskItem>> items, Then then) {
  if (items->empty()) return then(0);
  TaskItem item = std::move(items->front());
  items->pop_front();
  return deliver(k, c, std::move(item), [&k, &c, items, then](uint64_t) { return deliver_all(k, c, items, then); });
}

TaskItem guest_item(const QueuePtr& q, int port, uint64_t fn, uint64_t ctx) {
  TaskItem item;
  item.queue = q;
  item.port = port;
  item.run = [fn, ctx](Kernel& k, X64Interpreter& c, bool canceled, Then done) {
    return k.run_guest(c, fn, {ctx, canceled ? 1ull : 0ull}, std::move(done));
  };
  return item;
}

// A waiter's callback; afterwards the waiter watches its handle again.
TaskItem waiter_item(Waiter& w) {
  w.armed = false;
  ++w.queue->outstanding[w.port];
  TaskItem item;
  item.queue = w.queue;
  item.port = w.port;
  item.run = [fn = w.fn, ctx = w.ctx, token = w.token](Kernel& k, X64Interpreter& c, bool canceled, Then done) {
    return k.run_guest(c, fn, {ctx, canceled ? 1ull : 0ull}, [&k, token, done](uint64_t) {
      for (auto& other : gdk(k).waiters)
        if (other.token == token) other.armed = true;
      return done(0);
    });
  };
  return item;
}

// Service thread that delivers delayed callbacks and watches registered wait handles.
uint64_t timer_loop(Kernel& k, X64Interpreter& c) {
  GdkState& g = gdk(k);
  auto due = std::make_shared<std::deque<TaskItem>>();
  const auto now = SteadyClock::now();
  for (auto it = g.delayed.begin(); it != g.delayed.end();) {
    if (it->due <= now) {
      due->push_back(std::move(it->item));
      it = g.delayed.erase(it);
    } else {
      ++it;
    }
  }
  GuestThread& self = *k.threads().current();
  for (auto& w : g.waiters) {
    if (!w.armed || !k.threads().is_signaled(w.handle, self.id)) continue;
    Wait acquire;
    acquire.kind = WaitKind::Objects;
    acquire.handles = {w.handle};
    uint64_t ignored = 0;
    if (k.threads().try_wait(self, acquire, &ignored)) due->push_back(waiter_item(w));
  }
  if (!due->empty()) return deliver_all(k, c, due, [&k, &c](uint64_t) { return timer_loop(k, c); });

  Wait w;
  w.kind = WaitKind::Poll;
  w.api = "GDK timer thread (idle)";
  w.poll = [&k, id = self.id](Wait& wait) {
    GdkState& s = gdk(k);
    wait.has_deadline = !s.delayed.empty();
    wait.deadline = SteadyClock::time_point::max();
    for (const auto& d : s.delayed) wait.deadline = std::min(wait.deadline, d.due);
    if (wait.has_deadline && SteadyClock::now() >= wait.deadline) return true;
    return std::any_of(s.waiters.begin(), s.waiters.end(),
                       [&](const Waiter& x) { return x.armed && k.threads().is_signaled(x.handle, id); });
  };
  return k.block_then(c, std::move(w), [&k, &c](uint64_t) { return timer_loop(k, c); });
}
uint64_t hle_timer_thread(Kernel& k, X64Interpreter& c) { return timer_loop(k, c); }

void need_timer(Kernel& k) {
  if (gdk(k).timer_running) return;
  gdk(k).timer_running = true;
  start_service_thread(k, "GDK timer thread", 0);
}

// `then` receives the HRESULT.
uint64_t submit(Kernel& k, X64Interpreter& c, TaskItem item, uint32_t delay_ms, Then then) {
  TaskQueue& q = *item.queue;
  // While terminating, work still in flight may report its completion.
  if (q.terminating && (item.port == 0 || (!q.outstanding[0] && !q.async_ops))) return then(kAbort);
  ++q.outstanding[item.port];
  if (delay_ms && !q.terminating) {
    gdk(k).delayed.push_back({SteadyClock::now() + std::chrono::milliseconds(delay_ms), std::move(item)});
    need_timer(k);
    return then(kOk);
  }
  return deliver(k, c, std::move(item), [then](uint64_t) { return then(kOk); });
}

// ---------------------------------------------------------------- XTaskQueue API

QueuePtr find_queue(Kernel& k, uint64_t handle) {
  auto it = gdk(k).queues.find(handle);
  return it == gdk(k).queues.end() ? nullptr : it->second;
}

std::shared_ptr<TaskPort> make_port(Kernel& k, uint32_t mode) {
  auto p = std::make_shared<TaskPort>();
  p->mode = mode;
  p->handle = k.heap().alloc(16, true);  // an opaque, unique guest pointer
  gdk(k).ports[p->handle] = p;
  return p;
}

QueuePtr make_queue(Kernel& k, std::shared_ptr<TaskPort> work, std::shared_ptr<TaskPort> completion) {
  auto q = std::make_shared<TaskQueue>();
  q->ports[0] = std::move(work);
  q->ports[1] = std::move(completion);
  q->handle = k.heap().alloc(16, true);
  gdk(k).queues[q->handle] = q;
  return q;
}

void release_queue(Kernel& k, const QueuePtr& q) {
  if (--q->refs == 0) gdk(k).queues.erase(q->handle);  // pending callbacks keep the queue itself alive
}

QueuePtr process_queue(Kernel& k) {
  GdkState& g = gdk(k);
  if (!g.process_queue_set) {
    g.process_queue_set = true;
    g.process_queue = make_queue(k, make_port(k, kThreadPool), make_port(k, kThreadPool));
  }
  return g.process_queue;
}

uint64_t hle_XTaskQueueCreate(Kernel& k, X64Interpreter& c) {
  if (arg32(c, 1) > kImmediate || arg32(c, 2) > kImmediate || !arg(c, 3)) return kInvalidArg;
  const uint64_t out = arg(c, 3);
  k.memory().write<uint64_t>(out, make_queue(k, make_port(k, arg32(c, 1)), make_port(k, arg32(c, 2)))->handle);
  return kOk;
}

uint64_t hle_XTaskQueueCreateComposite(Kernel& k, X64Interpreter& c) {
  std::shared_ptr<TaskPort> ports[2];
  for (int i = 0; i < 2; ++i) {
    auto it = gdk(k).ports.find(arg(c, 1 + i));
    if (it != gdk(k).ports.end()) ports[i] = it->second.lock();
    if (!ports[i]) return kGdkInvalidHandle;
  }
  k.memory().write<uint64_t>(arg(c, 3), make_queue(k, ports[0], ports[1])->handle);
  return kOk;
}

uint64_t hle_XTaskQueueGetPort(Kernel& k, X64Interpreter& c) {
  const QueuePtr q = find_queue(k, arg(c, 1));
  if (!q) return kGdkInvalidHandle;
  if (arg32(c, 2) > 1) return kInvalidArg;
  k.memory().write<uint64_t>(arg(c, 3), q->ports[arg32(c, 2)]->handle);
  return kOk;
}

uint64_t hle_XTaskQueueDuplicateHandle(Kernel& k, X64Interpreter& c) {
  const QueuePtr q = find_queue(k, arg(c, 1));
  if (!q) return kGdkInvalidHandle;
  ++q->refs;
  k.memory().write<uint64_t>(arg(c, 2), q->handle);
  return kOk;
}

uint64_t hle_XTaskQueueCloseHandle(Kernel& k, X64Interpreter& c) {
  if (const QueuePtr q = find_queue(k, arg(c, 1))) release_queue(k, q);
  return 0;
}

// Runs one callback on the calling thread, waiting for one if needed. RAX: whether one ran.
uint64_t dispatch(Kernel& k, X64Interpreter& c, const QueuePtr& q, int which, bool forever,
                  SteadyClock::time_point deadline) {
  const auto port = q->ports[which];
  if (!port->ready.empty()) return run_next(k, c, *port, [](uint64_t) { return 1; });
  if (q->terminated || (!forever && SteadyClock::now() >= deadline) || k.host_call_depth > 0) return 0;
  Wait w;
  w.kind = WaitKind::Poll;
  w.api = "XTaskQueueDispatch";
  w.has_deadline = !forever;
  w.deadline = deadline;
  w.poll = [q, port](Wait& wait) {
    return !port->ready.empty() || q->terminated || (wait.has_deadline && SteadyClock::now() >= wait.deadline);
  };
  return k.block_then(c, std::move(w), [&k, &c, q, which, forever, deadline](uint64_t) {
    return dispatch(k, c, q, which, forever, deadline);
  });
}
uint64_t hle_XTaskQueueDispatch(Kernel& k, X64Interpreter& c) {
  const QueuePtr q = find_queue(k, arg(c, 1));
  if (!q || arg32(c, 2) > 1) return 0;
  const uint32_t ms = arg32(c, 3);
  return dispatch(k, c, q, static_cast<int>(arg32(c, 2)), ms == 0xFFFFFFFF,
                  SteadyClock::now() + std::chrono::milliseconds(ms));
}

uint64_t submit_callback(Kernel& k, X64Interpreter& c, uint32_t delay_ms, uint64_t ctx, uint64_t fn) {
  const QueuePtr q = find_queue(k, arg(c, 1));
  if (!q) return kGdkInvalidHandle;
  if (arg32(c, 2) > 1 || !fn) return kInvalidArg;
  return submit(k, c, guest_item(q, static_cast<int>(arg32(c, 2)), fn, ctx), delay_ms, [](uint64_t hr) { return hr; });
}
uint64_t hle_XTaskQueueSubmitCallback(Kernel& k, X64Interpreter& c) {
  return submit_callback(k, c, 0, arg(c, 3), arg(c, 4));
}
uint64_t hle_XTaskQueueSubmitDelayedCallback(Kernel& k, X64Interpreter& c) {
  return submit_callback(k, c, arg32(c, 3), arg(c, 4), arg(c, 5));
}

// (queue, port, handle, context, callback, token*)
uint64_t hle_XTaskQueueRegisterWaiter(Kernel& k, X64Interpreter& c) {
  const QueuePtr q = find_queue(k, arg(c, 1));
  if (!q) return kGdkInvalidHandle;
  if (arg32(c, 2) > 1 || !arg(c, 5)) return kInvalidArg;
  if (!k.threads().object(arg(c, 3))) return kInvalidHandle;
  if (q->terminating) return kAbort;
  Waiter w{gdk(k).next_id++, arg(c, 3), arg(c, 5), arg(c, 4), q, static_cast<int>(arg32(c, 2))};
  k.memory().write<uint64_t>(arg(c, 6), w.token);
  gdk(k).waiters.push_back(std::move(w));
  need_timer(k);
  return kOk;
}
uint64_t hle_XTaskQueueUnregisterWaiter(Kernel& k, X64Interpreter& c) {
  gdk(k).waiters.remove_if([token = arg(c, 2)](const Waiter& w) { return w.token == token; });
  return 0;
}

// (queue, wait, context, callback): pending callbacks run with canceled = true, then `callback`.
uint64_t hle_XTaskQueueTerminate(Kernel& k, X64Interpreter& c) {
  GdkState& g = gdk(k);
  const QueuePtr q = find_queue(k, arg(c, 1));
  if (!q) return kGdkInvalidHandle;
  if (q->terminating) return kAbort;
  const bool wait = arg_bool(c, 2);
  q->terminating = true;
  q->final_ctx = arg(c, 3);
  q->final_fn = arg(c, 4);

  auto canceled = std::make_shared<std::deque<TaskItem>>();
  for (auto it = g.delayed.begin(); it != g.delayed.end();) {
    if (it->item.queue == q) {
      canceled->push_back(std::move(it->item));
      it = g.delayed.erase(it);
    } else {
      ++it;
    }
  }
  for (auto it = g.waiters.begin(); it != g.waiters.end();) {
    if (it->queue == q) {
      if (it->armed) canceled->push_back(waiter_item(*it));
      it = g.waiters.erase(it);
    } else {
      ++it;
    }
  }
  return deliver_all(k, c, canceled, [&k, &c, q, wait](uint64_t) {
    return advance_termination(k, c, q, [&k, &c, q, wait](uint64_t) -> uint64_t {
      if (!wait || q->terminated) return kOk;
      Wait w;
      w.kind = WaitKind::Poll;
      w.api = "XTaskQueueTerminate";
      w.poll = [q](Wait&) { return q->terminated; };
      return k.block_then(c, std::move(w), [](uint64_t) { return kOk; });
    });
  });
}

uint64_t hle_XTaskQueueRegisterMonitor(Kernel& k, X64Interpreter& c) {
  const QueuePtr q = find_queue(k, arg(c, 1));
  if (!q) return kGdkInvalidHandle;
  if (!arg(c, 3)) return kInvalidArg;
  const uint64_t token = gdk(k).next_id++;
  q->monitors.push_back({token, arg(c, 3), arg(c, 2)});
  k.memory().write<uint64_t>(arg(c, 4), token);
  return kOk;
}
uint64_t hle_XTaskQueueUnregisterMonitor(Kernel& k, X64Interpreter& c) {
  const QueuePtr q = find_queue(k, arg(c, 1));
  if (!q) return 0;
  auto& m = q->monitors;
  m.erase(std::remove_if(m.begin(), m.end(), [t = arg(c, 2)](const auto& x) { return x.token == t; }), m.end());
  return 0;
}

uint64_t hle_XTaskQueueGetCurrentProcessTaskQueue(Kernel& k, X64Interpreter& c) {
  const QueuePtr q = process_queue(k);
  if (q) ++q->refs;  // the title closes the handle it gets
  k.memory().write<uint64_t>(arg(c, 1), q ? q->handle : 0);
  return q ? 1 : 0;
}
uint64_t hle_XTaskQueueSetCurrentProcessTaskQueue(Kernel& k, X64Interpreter& c) {
  GdkState& g = gdk(k);
  const QueuePtr previous = g.process_queue;
  g.process_queue = find_queue(k, arg(c, 1));  // NULL means "no process queue"
  g.process_queue_set = true;
  if (g.process_queue) ++g.process_queue->refs;
  if (previous) release_queue(k, previous);
  return 0;
}

uint64_t hle_XTaskQueueIsEmpty(Kernel& k, X64Interpreter& c) {
  const QueuePtr q = find_queue(k, arg(c, 1));
  if (!q || arg32(c, 2) > 1) return 1;
  const auto& port = q->ports[arg32(c, 2)];
  const auto& delayed = gdk(k).delayed;
  return port->ready.empty() && std::none_of(delayed.begin(), delayed.end(), [&](const DelayedItem& d) {
           return d.item.queue->ports[d.item.port] == port;
         });
}

uint64_t hle_XThreadSetTimeSensitive(Kernel& k, X64Interpreter& c) {
  if (arg_bool(c, 1)) gdk(k).time_sensitive.insert(k.threads().current_id());
  else gdk(k).time_sensitive.erase(k.threads().current_id());
  return kOk;
}
uint64_t hle_XThreadIsTimeSensitive(Kernel& k, X64Interpreter&) {
  return gdk(k).time_sensitive.count(k.threads().current_id());
}

// ---------------------------------------------------------------- XAsync
// XAsyncBlock:        queue, context, callback, internal[32]
// XAsyncProviderData: async, bufferSize, buffer, context

constexpr uint64_t kBlockSize = 56, kBlockCallback = 16, kBlockId = 24, kBlockStatus = 32, kBlockState = 36;
constexpr uint64_t kDataSize = 32, kDataBufferSize = 8, kDataBuffer = 16, kDataContext = 24;
constexpr uint32_t kBlockActive = 0x41424C45, kBlockResultTaken = 0x54414B4E;  // kBlockState values
enum AsyncOpCode : uint64_t { kBegin, kDoWork, kGetResult, kCancel, kCleanup };

// Works for the title's block and for the copy providers get. Null once finished or never started.
AsyncPtr find_async(Kernel& k, uint64_t block) {
  if (k.memory().read<uint32_t>(block + kBlockState) != kBlockActive) return nullptr;
  auto it = gdk(k).async_ops.find(k.memory().read<uint64_t>(block + kBlockId));
  return it == gdk(k).async_ops.end() ? nullptr : it->second;
}

void detach(Kernel& k, AsyncOp& op, uint32_t final_state) {
  op.detached = true;
  for (uint64_t block : {op.block, op.data + kDataSize}) k.memory().write<uint32_t>(block + kBlockState, final_state);
  gdk(k).async_ops.erase(op.id);
}

uint64_t async_schedule(Kernel& k, X64Interpreter& c, const AsyncPtr& op, uint32_t delay_ms, Then then);
uint64_t async_complete(Kernel& k, X64Interpreter& c, const AsyncPtr& op, uint64_t hr, uint64_t size, Then then);

uint64_t call_provider(Kernel& k, X64Interpreter& c, const AsyncPtr& op, AsyncOpCode code, Then then) {
  if (op->provider) return k.run_guest(c, op->provider, {code, op->data}, std::move(then));
  // XAsyncRun: a provider whose work is one function returning the final status.
  if (code == kBegin) return async_schedule(k, c, op, 0, std::move(then));
  if (code == kDoWork)
    return k.run_guest(c, op->work, {op->data + kDataSize}, [&k, &c, op, then](uint64_t hr) {
      return async_complete(k, c, op, hr, 0, then);
    });
  return then(kOk);
}

// Once nothing can use the operation any more, lets the provider free its context.
uint64_t async_cleanup(Kernel& k, X64Interpreter& c, const AsyncPtr& op, Then then) {
  if (!op->detached || !op->signaled || op->scheduled || op->working || op->cleaned) return then(0);
  op->cleaned = true;
  return call_provider(k, c, op, kCleanup, [&k, op, then](uint64_t) {
    k.heap().free(op->data);
    return then(0);
  });
}

uint64_t async_signal(Kernel& k, X64Interpreter& c, const AsyncPtr& op, Then then) {
  op->signaled = true;
  --op->queue->async_ops;
  return advance_termination(k, c, op->queue,
                             [&k, &c, op, then](uint64_t) { return async_cleanup(k, c, op, then); });
}

uint64_t async_complete(Kernel& k, X64Interpreter& c, const AsyncPtr& op, uint64_t hr, uint64_t size, Then then) {
  hr &= 0xFFFFFFFF;
  if (hr == kPending || op->status != kPending) return then(0);
  auto& m = k.memory();
  op->status = hr;
  for (uint64_t block : {op->block, op->data + kDataSize})
    m.write<uint32_t>(block + kBlockStatus, static_cast<uint32_t>(hr));
  if (failed(hr)) size = 0;
  m.write<uint64_t>(op->data + kDataBufferSize, size);
  if (!size) detach(k, *op, 0);  // no results to fetch: the title may reuse the block

  if (!op->callback) return async_signal(k, c, op, std::move(then));
  TaskItem item;
  item.queue = op->queue;
  item.port = 1;
  item.run = [op](Kernel& k2, X64Interpreter& c2, bool, Then done) {  // runs even if canceled: it frees title data
    return k2.run_guest(c2, op->callback, {op->block},
                        [&k2, &c2, op, done](uint64_t) { return async_signal(k2, c2, op, done); });
  };
  return submit(k, c, std::move(item), 0, std::move(then));
}

uint64_t async_work(Kernel& k, X64Interpreter& c, const AsyncPtr& op, bool canceled, Then then) {
  op->scheduled = false;
  if (op->detached) return async_cleanup(k, c, op, std::move(then));
  op->working = true;
  Then finish = [&k, &c, op, then](uint64_t) {
    op->working = false;
    return async_cleanup(k, c, op, then);
  };
  if (canceled)
    return call_provider(k, c, op, kCancel, [&k, &c, op, finish](uint64_t) {
      return async_complete(k, c, op, kAbort, 0, finish);
    });
  return call_provider(k, c, op, kDoWork, [&k, &c, op, finish](uint64_t hr) {
    // A provider either completes the operation itself or returns E_PENDING or a failure.
    return async_complete(k, c, op, op->provider && !failed(hr) ? kUnexpected : hr, 0, finish);
  });
}

uint64_t async_schedule(Kernel& k, X64Interpreter& c, const AsyncPtr& op, uint32_t delay_ms, Then then) {
  if (op->scheduled) return then(kUnexpected);
  op->scheduled = true;
  TaskItem item;
  item.queue = op->queue;
  item.port = 0;
  item.run = [op](Kernel& k2, X64Interpreter& c2, bool canceled, Then done) {
    return async_work(k2, c2, op, canceled, std::move(done));
  };
  return submit(k, c, std::move(item), delay_ms, [op, then](uint64_t hr) {
    if (failed(hr)) op->scheduled = false;
    return then(hr);
  });
}

uint64_t async_begin(Kernel& k, X64Interpreter& c, uint64_t block, uint64_t context, uint64_t identity,
                     uint64_t provider, uint64_t work) {
  auto& m = k.memory();
  if (!block || (!provider && !work) || find_async(k, block)) return kInvalidArg;  // block already in use
  const uint64_t queue = m.read<uint64_t>(block);
  auto op = std::make_shared<AsyncOp>();
  op->queue = queue ? find_queue(k, queue) : process_queue(k);
  if (!op->queue) return queue ? kGdkInvalidHandle : kNoTaskQueue;
  if (op->queue->terminating) return kAbort;
  ++op->queue->async_ops;

  op->id = gdk(k).next_id++;
  op->block = block;
  op->provider = provider;
  op->work = work;
  op->identity = identity;
  op->callback = m.read<uint64_t>(block + kBlockCallback);
  m.write<uint64_t>(block + kBlockId, op->id);
  m.write<uint32_t>(block + kBlockStatus, static_cast<uint32_t>(kPending));
  m.write<uint32_t>(block + kBlockState, kBlockActive);

  op->data = k.heap().alloc(kDataSize + kBlockSize, true);
  uint8_t copy[kBlockSize];
  m.read(block, copy, sizeof copy);
  m.write(op->data + kDataSize, copy, sizeof copy);
  m.write<uint64_t>(op->data + kDataSize, op->queue->handle);
  m.write<uint64_t>(op->data, op->data + kDataSize);
  m.write<uint64_t>(op->data + kDataContext, context);
  gdk(k).async_ops[op->id] = op;

  return call_provider(k, c, op, kBegin, [&k, &c, op](uint64_t hr) -> uint64_t {
    if (!failed(hr)) return kOk;
    return async_complete(k, c, op, hr, 0, [](uint64_t) { return kOk; });  // reported through the block
  });
}

// (block, context, identity, identityName, provider)
uint64_t hle_XAsyncBegin(Kernel& k, X64Interpreter& c) {
  return async_begin(k, c, arg(c, 1), arg(c, 2), arg(c, 3), arg(c, 5), 0);
}
uint64_t hle_XAsyncRun(Kernel& k, X64Interpreter& c) { return async_begin(k, c, arg(c, 1), 0, 0, 0, arg(c, 2)); }

uint64_t hle_XAsyncSchedule(Kernel& k, X64Interpreter& c) {
  const AsyncPtr op = find_async(k, arg(c, 1));
  if (!op) {
    const uint64_t status = k.memory().read<uint32_t>(arg(c, 1) + kBlockStatus);
    return failed(status) && status != kPending ? status : kInvalidArg;
  }
  return async_schedule(k, c, op, arg32(c, 2), [](uint64_t hr) { return hr; });
}

uint64_t hle_XAsyncComplete(Kernel& k, X64Interpreter& c) {
  const AsyncPtr op = find_async(k, arg(c, 1));
  return op ? async_complete(k, c, op, arg32(c, 2), arg(c, 3), [](uint64_t) { return 0; }) : 0;
}

uint64_t hle_XAsyncGetStatus(Kernel& k, X64Interpreter& c) {
  const uint64_t block = arg(c, 1);
  const AsyncPtr op = find_async(k, block);
  if (!op) return k.memory().read<uint32_t>(block + kBlockStatus);
  if (!arg_bool(c, 2) || op->signaled) return op->status;
  Wait w;  // until the completion callback has run, not just until the status is known
  w.kind = WaitKind::Poll;
  w.api = "XAsyncGetStatus";
  w.poll = [op](Wait&) { return op->signaled; };
  return k.block_then(c, std::move(w), [op](uint64_t) { return op->status; });
}

uint64_t hle_XAsyncGetResultSize(Kernel& k, X64Interpreter& c) {
  const uint64_t block = arg(c, 1);
  const AsyncPtr op = find_async(k, block);
  k.memory().write<uint64_t>(arg(c, 2), op ? k.memory().read<uint64_t>(op->data + kDataBufferSize) : 0);
  return op ? op->status : k.memory().read<uint32_t>(block + kBlockStatus);
}

uint64_t hle_XAsyncCancel(Kernel& k, X64Interpreter& c) {
  const AsyncPtr op = find_async(k, arg(c, 1));
  return op ? call_provider(k, c, op, kCancel, [](uint64_t) { return 0; }) : 0;
}

// (block, identity, bufferSize, buffer, bufferUsed*)
uint64_t hle_XAsyncGetResult(Kernel& k, X64Interpreter& c) {
  auto& m = k.memory();
  const uint64_t block = arg(c, 1), capacity = arg(c, 3), buffer = arg(c, 4), used = arg(c, 5);
  const AsyncPtr op = find_async(k, block);
  if (!op) {
    const uint64_t status = m.read<uint32_t>(block + kBlockStatus);
    if (failed(status)) return status;
    if (m.read<uint32_t>(block + kBlockState) == kBlockResultTaken) return kIllegalMethodCall;
    if (used) m.write<uint64_t>(used, 0);
    return status;
  }
  if (failed(op->status)) return op->status;  // still pending; real failures are detached already

  // Whatever the outcome, results can be asked for once.
  Then finish = [&k, &c, op](uint64_t hr) {
    detach(k, *op, kBlockResultTaken);
    return async_cleanup(k, c, op, [hr](uint64_t) { return hr; });
  };
  const uint64_t size = m.read<uint64_t>(op->data + kDataBufferSize);
  if (arg(c, 2) != op->identity || !buffer) return finish(kInvalidArg);
  if (capacity < size) return finish(kInsufficientBuffer);
  if (used) m.write<uint64_t>(used, size);
  m.write<uint64_t>(op->data + kDataBufferSize, capacity);
  m.write<uint64_t>(op->data + kDataBuffer, buffer);
  return call_provider(k, c, op, kGetResult, [finish](uint64_t hr) { return finish(hr & 0xFFFFFFFF); });
}

// ---------------------------------------------------------------- XSystem, XGame, XGameRuntimeFeature

// (size, char* buffer, size_t* used). The IDs are fixed: nothing identifies the user's machine.
uint64_t return_string(Kernel& k, X64Interpreter& c, const char* value) {
  const std::string s = value;
  if (!arg(c, 2)) return kInvalidArg;
  if (arg32(c, 1) < s.size() + 1) return kInsufficientBuffer;
  k.memory().write(arg(c, 2), s.c_str(), s.size() + 1);
  if (arg(c, 3)) k.memory().write<uint64_t>(arg(c, 3), s.size() + 1);
  return kOk;
}
uint64_t hle_XSystemGetConsoleId(Kernel& k, X64Interpreter& c) {
  return return_string(k, c, "00000000.00000000.00000000.00000000.00");
}
uint64_t hle_XSystemGetXboxLiveSandboxId(Kernel& k, X64Interpreter& c) { return return_string(k, c, "RETAIL"); }
uint64_t hle_XSystemGetAppSpecificDeviceId(Kernel& k, X64Interpreter& c) {
  return return_string(k, c, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");  // 32 zero bytes in base64
}
uint64_t hle_XSystemIsHandleValid(Kernel& k, X64Interpreter& c) { return gdk(k).queues.count(arg(c, 1)); }

uint64_t hle_XGameGetXboxTitleId(Kernel& k, X64Interpreter& c) {
  if (!k.host.title_id) return kFail;  // no MicrosoftGame.config
  k.memory().write<uint32_t>(arg(c, 1), k.host.title_id);
  return kOk;
}
uint64_t hle_XLaunchNewGame(Kernel& k, X64Interpreter& c) {
  std::cerr << "[gdk] the title asked to launch " << k.memory().read_cstring(arg(c, 1)) << ", which isn't supported\n";
  return 0;
}

uint64_t hle_XGameRuntimeIsFeatureAvailable(Kernel&, X64Interpreter& c) {
  switch (arg32(c, 1)) {
    case 2:   // XAsync
    case 3:   // XAsyncProvider
    case 5:   // XGame
    case 15:  // XSystem
    case 16:  // XTaskQueue
    case 17:  // XThread
    case 19:  // XError
      return 1;
    default: return 0;
  }
}

uint64_t hle_ok(Kernel&, X64Interpreter&) { return 0; }
uint64_t hle_not_implemented(Kernel&, X64Interpreter&) { return kNotImpl; }

// ---------------------------------------------------------------- interfaces

struct Method {
  const char* name;
  HleFn fn;
};
struct Interface {
  const char* name;
  std::vector<const char*> guids;  // [0] is also the provider; later versions extend the same vtable
  std::vector<Method> methods;     // after QueryInterface, AddRef, Release
};

const std::vector<Interface>& interfaces() {
  static const std::vector<Interface> list = {
      {"XThreading",
       {"{073B7DCB-1FCF-4030-94BE-E3C9EB623428}"},
       {{"XAsyncGetStatus", hle_XAsyncGetStatus},
        {"XAsyncGetResultSize", hle_XAsyncGetResultSize},
        {"XAsyncCancel", hle_XAsyncCancel},
        {"XAsyncRun", hle_XAsyncRun},
        {"XAsyncBegin", hle_XAsyncBegin},
        {"<unknown slot 8>", hle_not_implemented},
        {"XAsyncSchedule", hle_XAsyncSchedule},
        {"XAsyncComplete", hle_XAsyncComplete},
        {"XAsyncGetResult", hle_XAsyncGetResult},
        {"XTaskQueueCreate", hle_XTaskQueueCreate},
        {"XTaskQueueCreateComposite", hle_XTaskQueueCreateComposite},
        {"XTaskQueueGetPort", hle_XTaskQueueGetPort},
        {"XTaskQueueDuplicateHandle", hle_XTaskQueueDuplicateHandle},
        {"XTaskQueueDispatch", hle_XTaskQueueDispatch},
        {"XTaskQueueCloseHandle", hle_XTaskQueueCloseHandle},
        {"XTaskQueueSubmitCallback", hle_XTaskQueueSubmitCallback},
        {"XTaskQueueSubmitDelayedCallback", hle_XTaskQueueSubmitDelayedCallback},
        {"XTaskQueueRegisterWaiter", hle_XTaskQueueRegisterWaiter},
        {"XTaskQueueUnregisterWaiter", hle_XTaskQueueUnregisterWaiter},
        {"XTaskQueueTerminate", hle_XTaskQueueTerminate},
        {"XTaskQueueRegisterMonitor", hle_XTaskQueueRegisterMonitor},
        {"XTaskQueueUnregisterMonitor", hle_XTaskQueueUnregisterMonitor},
        {"XTaskQueueGetCurrentProcessTaskQueue", hle_XTaskQueueGetCurrentProcessTaskQueue},
        {"XTaskQueueSetCurrentProcessTaskQueue", hle_XTaskQueueSetCurrentProcessTaskQueue},
        {"XThreadSetTimeSensitive", hle_XThreadSetTimeSensitive},
        {"XTaskQueueIsEmpty", hle_XTaskQueueIsEmpty},
        {"XThreadAssertNotTimeSensitive", hle_ok},
        {"XThreadIsTimeSensitive", hle_XThreadIsTimeSensitive}}},
      {"XSystem",
       {"{E349BD1A-FC20-4E40-B99C-4178CC6B409F}", "{6FD71F09-7513-49F0-89BC-BFAF5DF6F852}",
        "{67CE4BFC-B1D1-4AC7-BC3A-CB9219A97A85}", "{DADC2895-34B0-4EF5-A83E-45114D629B80}",
        "{1861CF2E-E18B-4834-A9F5-B4A4E6EFB4CF}"},
       {{"XSystemGetConsoleId", hle_XSystemGetConsoleId},
        {"XSystemGetXboxLiveSandboxId", hle_XSystemGetXboxLiveSandboxId},
        {"XSystemGetAppSpecificDeviceId", hle_XSystemGetAppSpecificDeviceId},
        {"XSystemHandleTrack", hle_ok},
        {"XSystemIsHandleValid", hle_XSystemIsHandleValid},
        {"XSystemAllowFullDownloadBandwidth", hle_ok}}},
      {"XGame",
       {"{973A344E-24BF-4D0F-8457-56C534892B29}", "{50849859-0AD8-4F81-80E4-5BC78626F852}",
        "{2549F142-6419-4A06-97B5-931AAB7C2F34}"},
       {{"XGameGetXboxTitleId", hle_XGameGetXboxTitleId},
        {"XLaunchNewGame", hle_XLaunchNewGame},
        {"XLaunchRestartOnCrash", hle_ok}}},
      {"XGameRuntimeFeature",
       {"{8836FE87-EDB9-4FE3-8DAD-05F0D2CD5B40}"},
       {{"XGameRuntimeIsFeatureAvailable", hle_XGameRuntimeIsFeatureAvailable}}},
  };
  return list;
}

std::string read_guid(Memory& m, uint64_t p) {
  if (!p) return "{null}";
  uint8_t b[16];
  m.read(p, b, 16);
  char s[48];
  std::snprintf(s, sizeof s, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
                b[0] | b[1] << 8 | b[2] << 16 | static_cast<uint32_t>(b[3]) << 24, b[4] | b[5] << 8, b[6] | b[7] << 8,
                b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
  return s;
}

// The one object behind an interface, created on first use: { vtable* }, vtable of thunks.
uint64_t interface_object(Kernel& k, const Interface& i) {
  uint64_t& object = gdk(k).objects[i.name];
  if (object) return object;
  std::vector<std::string> names = {"QueryInterface", "AddRef", "Release"};
  for (const Method& m : i.methods) names.push_back(std::string(i.name) + "::" + m.name);
  object = k.heap().alloc(8, true);
  const uint64_t vtable = k.heap().alloc(8 * names.size(), true);
  for (size_t n = 0; n < names.size(); ++n)
    k.memory().write<uint64_t>(vtable + 8 * n, k.bind_import("xgameruntime.dll", "GDK " + names[n]));
  k.memory().write<uint64_t>(object, vtable);
  return object;
}

bool has_guid(const Interface& i, const std::string& guid) {
  return guid == "{00000000-0000-0000-C000-000000000046}" ||  // IUnknown
         std::find(i.guids.begin(), i.guids.end(), guid) != i.guids.end();
}

// QueryInterface(this, iid, void** out)
uint64_t hle_QueryInterface(Kernel& k, X64Interpreter& c) {
  const std::string iid = read_guid(k.memory(), arg(c, 1));
  for (const Interface& i : interfaces())
    if (gdk(k).objects[i.name] == arg(c, 0) && has_guid(i, iid)) {
      k.memory().write<uint64_t>(arg(c, 2), arg(c, 0));
      return kOk;
    }
  k.memory().write<uint64_t>(arg(c, 2), 0);
  return kNoInterface;
}
uint64_t hle_ref_count(Kernel&, X64Interpreter&) { return 1; }  // AddRef/Release: the objects live forever

// ---------------------------------------------------------------- xgameruntime.dll exports

// Versions are packed as (build << 32) | 10000+minor-ish values; log them raw.
uint64_t initialize(Kernel& k, X64Interpreter& c, const char* which) {
  if (!k.gdk_initialized) {
    char line[160];
    std::snprintf(line, sizeof line, "[gdk] %s(sdk=0x%llx, os=0x%llx, flags=0x%llx): S_OK\n", which,
                  static_cast<unsigned long long>(arg(c, 0)), static_cast<unsigned long long>(arg(c, 1)),
                  static_cast<unsigned long long>(arg(c, 2)));
    std::cerr << line;
  }
  k.gdk_initialized = true;
  return 0;  // S_OK
}
uint64_t hle_InitializeApiImpl(Kernel& k, X64Interpreter& c) { return initialize(k, c, "InitializeApiImpl"); }
uint64_t hle_InitializeApiImplEx(Kernel& k, X64Interpreter& c) { return initialize(k, c, "InitializeApiImplEx"); }
uint64_t hle_InitializeApiImplEx2(Kernel& k, X64Interpreter& c) { return initialize(k, c, "InitializeApiImplEx2"); }
uint64_t hle_UninitializeApiImpl(Kernel& k, X64Interpreter&) {
  k.gdk_initialized = false;
  return 0;
}

// QueryApiImpl(const GUID* provider, const GUID* interface, void** object)
uint64_t hle_QueryApiImpl(Kernel& k, X64Interpreter& c) {
  const std::string provider = read_guid(k.memory(), arg(c, 0)), iid = read_guid(k.memory(), arg(c, 1));
  uint64_t result = kClassNotRegistered;
  for (const Interface& i : interfaces()) {
    if (provider != i.guids[0]) continue;
    if (has_guid(i, iid)) {
      if (arg(c, 2)) k.memory().write<uint64_t>(arg(c, 2), interface_object(k, i));
      return kOk;
    }
    result = kNoInterface;
  }
  const std::string ids = provider + " " + iid;
  if (k.gdk_requests[ids]++ == 0) std::cerr << "[gdk] QueryApiImpl " << ids << ": not implemented yet\n";
  if (arg(c, 2)) k.memory().write<uint64_t>(arg(c, 2), 0);
  return result;
}

// XErrorReport(HRESULT, const char* message)
uint64_t hle_XErrorReport(Kernel& k, X64Interpreter& c) {
  char hr[16];
  std::snprintf(hr, sizeof hr, "0x%08X", static_cast<uint32_t>(arg(c, 0)));
  std::cerr << "[gdk] XErrorReport " << hr;
  if (arg(c, 1)) std::cerr << ": " << k.memory().read_cstring(arg(c, 1), 512);
  std::cerr << "\n";
  return 0;
}

}  // namespace

void register_gdk_hle(std::unordered_map<std::string, HleFn>& t) {
  t["InitializeApiImpl"] = hle_InitializeApiImpl;
  t["InitializeApiImplEx"] = hle_InitializeApiImplEx;
  t["InitializeApiImplEx2"] = hle_InitializeApiImplEx2;
  t["UninitializeApiImpl"] = hle_UninitializeApiImpl;
  t["QueryApiImpl"] = hle_QueryApiImpl;
  t["XErrorReport"] = hle_XErrorReport;

  // Names no DLL exports: interface slots and service threads, bound by the code above.
  t["GDK pool thread"] = hle_pool_thread;
  t["GDK timer thread"] = hle_timer_thread;
  t["GDK QueryInterface"] = hle_QueryInterface;
  t["GDK AddRef"] = hle_ref_count;
  t["GDK Release"] = hle_ref_count;
  for (const Interface& i : interfaces())
    for (const Method& m : i.methods) t["GDK " + std::string(i.name) + "::" + m.name] = m.fn;
}

}  // namespace sable
