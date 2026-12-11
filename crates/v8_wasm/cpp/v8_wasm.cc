// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "crates/v8_wasm/cpp/v8_wasm.h"

#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include "libplatform/libplatform.h"
#include "v8-wasm.h"
#include "v8.h"

namespace {

std::once_flag g_v8_init_once;
v8::Platform* g_platform = nullptr;

void WriteErr(char* err_buf, size_t err_cap, const char* msg, size_t len) {
  if (!err_buf || err_cap == 0) return;
  size_t n = len < (err_cap - 1) ? len : (err_cap - 1);
  if (n > 0 && msg) {
    std::memcpy(err_buf, msg, n);
  }
  err_buf[n] = '\0';
}

void WriteErrStr(char* err_buf, size_t err_cap, const std::string& s) {
  WriteErr(err_buf, err_cap, s.data(), s.size());
}

std::string FormatException(v8::Isolate* isolate, v8::Local<v8::Context> ctx,
                            const v8::TryCatch& tc) {
  if (!tc.HasCaught()) return "unknown V8 error";
  v8::Local<v8::Value> ex = tc.Exception();
  if (!ex.IsEmpty()) {
    v8::Local<v8::String> str;
    if (ex->ToString(ctx).ToLocal(&str)) {
      v8::String::Utf8Value utf8(isolate, str);
      if (*utf8) return std::string(*utf8, utf8.length());
    }
  }
  v8::Local<v8::Message> msg = tc.Message();
  if (!msg.IsEmpty()) {
    v8::String::Utf8Value utf8(isolate, msg->Get());
    if (*utf8) return std::string(*utf8, utf8.length());
  }
  return "V8 exception (unprintable)";
}

v8::Local<v8::String> StrFromUtf8(v8::Isolate* isolate, const char* s,
                                  size_t len) {
  return v8::String::NewFromUtf8(isolate, s ? s : "",
                                 v8::NewStringType::kNormal,
                                 static_cast<int>(len))
      .ToLocalChecked();
}

v8::Local<v8::Value> ValToV8(v8::Isolate* isolate, const V8wVal& v) {
  switch (v.tag) {
    case V8W_I32:
      return v8::Integer::New(isolate, v.i32_val);
    case V8W_I64:
      return v8::BigInt::New(isolate, v.i64_val);
    case V8W_F32:
      return v8::Number::New(isolate, static_cast<double>(v.f32_val));
    case V8W_F64:
      return v8::Number::New(isolate, v.f64_val);
    case V8W_VOID:
    default:
      return v8::Undefined(isolate);
  }
}

V8wVal V8ToVal(v8::Isolate* isolate, v8::Local<v8::Context> ctx,
               v8::Local<v8::Value> v) {
  V8wVal out{};
  if (v.IsEmpty() || v->IsUndefined() || v->IsNull()) {
    out.tag = V8W_VOID;
    return out;
  }
  if (v->IsBigInt()) {
    out.tag = V8W_I64;
    out.i64_val = v.As<v8::BigInt>()->Int64Value();
    return out;
  }
  if (v->IsInt32()) {
    out.tag = V8W_I32;
    out.i32_val = v->Int32Value(ctx).FromMaybe(0);
    out.i64_val = static_cast<int64_t>(out.i32_val);
    out.f64_val = static_cast<double>(out.i32_val);
    return out;
  }
  if (v->IsUint32()) {
    uint32_t u = v->Uint32Value(ctx).FromMaybe(0);
    out.tag = V8W_I32;
    out.i32_val = static_cast<int32_t>(u);
    out.i64_val = static_cast<int64_t>(u);
    out.f64_val = static_cast<double>(u);
    return out;
  }
  if (v->IsNumber()) {
    double d = v->NumberValue(ctx).FromMaybe(0.0);
    out.tag = V8W_F64;
    out.f64_val = d;
    out.f32_val = static_cast<float>(d);
    if (std::isfinite(d)) {
      out.i64_val = static_cast<int64_t>(d);
      out.i32_val = static_cast<int32_t>(out.i64_val);
    }
    return out;
  }
  if (v->IsBoolean()) {
    int32_t b = v->BooleanValue(isolate) ? 1 : 0;
    out.tag = V8W_I32;
    out.i32_val = b;
    out.i64_val = b;
    return out;
  }
  out.tag = V8W_VOID;
  return out;
}

bool GetWebAssemblyNamespace(v8::Isolate* isolate, v8::Local<v8::Context> ctx,
                             v8::Local<v8::Object>* out_ns) {
  v8::Local<v8::Value> val;
  if (!ctx->Global()
           ->Get(ctx, StrFromUtf8(isolate, "WebAssembly", 11))
           .ToLocal(&val) ||
      !val->IsObject()) {
    return false;
  }
  *out_ns = val.As<v8::Object>();
  return true;
}

struct SyncFnClosure {
  V8wSyncHostFn cb = nullptr;
  void* ctx = nullptr;
  V8wDropCtxFn drop_ctx = nullptr;

  ~SyncFnClosure() {
    if (drop_ctx && ctx) drop_ctx(ctx);
  }
};

struct SuspendingFnClosure {
  V8wIsolate* iso = nullptr;
  V8wSuspendingHostFn cb = nullptr;
  void* ctx = nullptr;
  V8wDropCtxFn drop_ctx = nullptr;

  ~SuspendingFnClosure() {
    if (drop_ctx && ctx) drop_ctx(ctx);
  }
};

struct PromiseDoneClosure {
  V8wIsolate* iso = nullptr;
  V8wPromiseDoneCb cb = nullptr;
  void* ctx = nullptr;
  V8wDropCtxFn drop_ctx = nullptr;
  bool invoked = false;

  ~PromiseDoneClosure() {
    if (drop_ctx && ctx) drop_ctx(ctx);
  }
};

}  // namespace

struct V8wIsolate {
  std::unique_ptr<v8::ArrayBuffer::Allocator> allocator;
  v8::Isolate* isolate = nullptr;
  v8::Global<v8::Context> context;
  v8::Global<v8::Object> stack_dropped_sentinel;
  uint64_t next_promise_id = 1;
  std::unordered_map<uint64_t, v8::Global<v8::Promise::Resolver>>
      pending_promises;
  std::vector<std::unique_ptr<SyncFnClosure>> sync_closures;
  std::vector<std::unique_ptr<SuspendingFnClosure>> suspending_closures;
  std::unordered_map<PromiseDoneClosure*, std::unique_ptr<PromiseDoneClosure>>
      done_closures;
};

struct V8wMemory {
  v8::Global<v8::WasmMemoryObject> mem;
};

struct V8wModule {
  v8::Global<v8::WasmModuleObject> mod;
};

struct V8wImports {
  v8::Global<v8::Object> obj;
};

struct V8wInstance {
  v8::Global<v8::Object> inst;
  v8::Global<v8::Object> exports;
  std::unordered_map<std::string, v8::Global<v8::Function>> promising_cache;
};

struct V8wJitPool {
  std::unique_ptr<v8::WasmJitPool> pool;
  v8::Global<v8::WasmMemoryObject> mem;
  v8::Global<v8::Object> table;
};

namespace {

void SyncHostTrampoline(const v8::FunctionCallbackInfo<v8::Value>& info) {
  v8::Isolate* isolate = info.GetIsolate();
  v8::Local<v8::Context> ctx = isolate->GetCurrentContext();
  auto* closure = static_cast<SyncFnClosure*>(
      info.Data().As<v8::External>()->Value(v8::kExternalPointerTypeTagDefault));

  constexpr size_t kInlineArgs = 16;
  V8wVal inline_args[kInlineArgs];
  std::vector<V8wVal> heap_args;
  const size_t argc = static_cast<size_t>(info.Length());
  V8wVal* argv = inline_args;
  if (argc > kInlineArgs) {
    heap_args.resize(argc);
    argv = heap_args.data();
  }
  for (size_t i = 0; i < argc; ++i) {
    argv[i] = V8ToVal(isolate, ctx, info[static_cast<int>(i)]);
  }

  V8wVal ret{};
  ret.tag = V8W_VOID;
  char err_buf[512];
  err_buf[0] = '\0';
  int32_t rc = closure->cb(closure->ctx, argv, argc, &ret, err_buf,
                           sizeof(err_buf));
  if (rc != 0) {
    const char* msg = err_buf[0] ? err_buf : "host function failed";
    isolate->ThrowException(
        v8::Exception::Error(StrFromUtf8(isolate, msg, std::strlen(msg))));
    return;
  }
  info.GetReturnValue().Set(ValToV8(isolate, ret));
}

void SuspendingHostTrampoline(const v8::FunctionCallbackInfo<v8::Value>& info) {
  v8::Isolate* isolate = info.GetIsolate();
  v8::Local<v8::Context> ctx = isolate->GetCurrentContext();
  auto* closure = static_cast<SuspendingFnClosure*>(
      info.Data().As<v8::External>()->Value(v8::kExternalPointerTypeTagDefault));
  V8wIsolate* iso = closure->iso;

  v8::Local<v8::Promise::Resolver> resolver;
  if (!v8::Promise::Resolver::New(ctx).ToLocal(&resolver)) {
    return;
  }
  v8::Local<v8::Promise> promise = resolver->GetPromise();
  const uint64_t promise_id = iso->next_promise_id++;
  iso->pending_promises.emplace(
      promise_id, v8::Global<v8::Promise::Resolver>(isolate, resolver));

  constexpr size_t kInlineArgs = 16;
  V8wVal inline_args[kInlineArgs];
  std::vector<V8wVal> heap_args;
  const size_t argc = static_cast<size_t>(info.Length());
  V8wVal* argv = inline_args;
  if (argc > kInlineArgs) {
    heap_args.resize(argc);
    argv = heap_args.data();
  }
  for (size_t i = 0; i < argc; ++i) {
    argv[i] = V8ToVal(isolate, ctx, info[static_cast<int>(i)]);
  }

  char err_buf[512];
  err_buf[0] = '\0';
  int32_t rc = closure->cb(closure->ctx, promise_id, argv, argc, err_buf,
                           sizeof(err_buf));
  if (rc != 0) {
    // Reject the promise immediately if the callback did not already settle it.
    auto it = iso->pending_promises.find(promise_id);
    if (it != iso->pending_promises.end()) {
      v8::Local<v8::Promise::Resolver> r = it->second.Get(isolate);
      iso->pending_promises.erase(it);
      const char* msg = err_buf[0] ? err_buf : "suspending host function failed";
      (void)r
          ->Reject(ctx, v8::Exception::Error(
                            StrFromUtf8(isolate, msg, std::strlen(msg))))
          .FromMaybe(false);
    }
  }
  info.GetReturnValue().Set(promise);
}

void PromiseFulfilledTrampoline(
    const v8::FunctionCallbackInfo<v8::Value>& info) {
  v8::Isolate* isolate = info.GetIsolate();
  v8::Local<v8::Context> ctx = isolate->GetCurrentContext();
  auto* closure = static_cast<PromiseDoneClosure*>(
      info.Data().As<v8::External>()->Value(v8::kExternalPointerTypeTagDefault));
  if (!closure || closure->invoked) return;
  closure->invoked = true;
  V8wIsolate* iso = closure->iso;

  V8wVal val{};
  val.tag = V8W_VOID;
  if (info.Length() > 0) {
    val = V8ToVal(isolate, ctx, info[0]);
  }
  if (closure->cb) {
    closure->cb(closure->ctx, 0, val, nullptr, 0);
  }
  iso->done_closures.erase(closure);
}

void PromiseRejectedTrampoline(
    const v8::FunctionCallbackInfo<v8::Value>& info) {
  v8::Isolate* isolate = info.GetIsolate();
  v8::Local<v8::Context> ctx = isolate->GetCurrentContext();
  auto* closure = static_cast<PromiseDoneClosure*>(
      info.Data().As<v8::External>()->Value(v8::kExternalPointerTypeTagDefault));
  if (!closure || closure->invoked) return;
  closure->invoked = true;
  V8wIsolate* iso = closure->iso;

  V8wVal empty{};
  empty.tag = V8W_VOID;
  v8::Local<v8::Value> reason =
      info.Length() > 0 ? info[0] : v8::Undefined(isolate).As<v8::Value>();
  v8::Local<v8::Object> sentinel = iso->stack_dropped_sentinel.Get(isolate);

  if (!reason.IsEmpty() && reason->StrictEquals(sentinel)) {
    if (closure->cb) {
      closure->cb(closure->ctx, 1, empty, nullptr, 0);
    }
  } else {
    std::string msg = "Wasm promise rejected";
    if (!reason.IsEmpty()) {
      v8::Local<v8::String> s;
      if (reason->ToString(ctx).ToLocal(&s)) {
        v8::String::Utf8Value utf8(isolate, s);
        if (*utf8) msg.assign(*utf8, utf8.length());
      }
    }
    if (closure->cb) {
      closure->cb(closure->ctx, 2, empty, msg.data(), msg.size());
    }
  }
  iso->done_closures.erase(closure);
}

bool GetOrCreateSubObject(v8::Isolate* isolate, v8::Local<v8::Context> ctx,
                          v8::Local<v8::Object> parent, const char* name,
                          size_t name_len, v8::Local<v8::Object>* out) {
  v8::Local<v8::String> key = StrFromUtf8(isolate, name, name_len);
  v8::Local<v8::Value> existing;
  if (parent->Get(ctx, key).ToLocal(&existing) && existing->IsObject()) {
    *out = existing.As<v8::Object>();
    return true;
  }
  v8::Local<v8::Object> sub = v8::Object::New(isolate);
  if (!parent->Set(ctx, key, sub).FromMaybe(false)) {
    return false;
  }
  *out = sub;
  return true;
}

struct PendingWasmStreamState {
  std::vector<uint8_t> cached;
  std::atomic<bool> used_cache{false};
};

struct PendingWasmStream {
  const uint8_t* wire_bytes = nullptr;
  size_t wire_len = 0;
  std::shared_ptr<PendingWasmStreamState> state;
};

void WasmStreamingHandler(const v8::FunctionCallbackInfo<v8::Value>& info) {
  v8::Isolate* isolate = info.GetIsolate();
  auto streaming = v8::WasmStreaming::Unpack(isolate, info.Data());
  if (!streaming) return;
  if (info.Length() < 1 || !info[0]->IsExternal()) {
    streaming->Abort(v8::Exception::Error(
        StrFromUtf8(isolate, "missing streaming payload", 25)));
    return;
  }
  auto* req = static_cast<PendingWasmStream*>(
      info[0].As<v8::External>()->Value(v8::kExternalPointerTypeTagDefault));
  if (!req || !req->state) {
    streaming->Abort(v8::Exception::Error(
        StrFromUtf8(isolate, "null streaming payload", 22)));
    return;
  }
  if (!req->state->cached.empty()) {
    streaming->SetHasCompiledModuleBytes();
  }
  if (req->wire_bytes && req->wire_len > 0) {
    streaming->OnBytesReceived(req->wire_bytes, req->wire_len);
  }
  if (!req->state->cached.empty()) {
    std::shared_ptr<PendingWasmStreamState> st = req->state;
    streaming->Finish([st](v8::WasmStreaming::ModuleCachingInterface& ci) {
      bool ok = ci.SetCachedCompiledModuleBytes(
          v8::MemorySpan<const uint8_t>(st->cached.data(), st->cached.size()));
      st->used_cache.store(ok, std::memory_order_release);
    });
  } else {
    streaming->Finish(v8::WasmStreaming::ModuleCachingCallback{});
  }
}

}  // namespace

extern "C" {

void v8w_init(const char* flags) {
  std::call_once(g_v8_init_once, [flags]() {
    if (flags && flags[0] != '\0') {
      v8::V8::SetFlagsFromString(flags);
    }
    g_platform = v8::platform::NewDefaultPlatform().release();
    v8::V8::InitializePlatform(g_platform);
    v8::V8::Initialize();
  });
}

const char* v8w_version(void) {
  return v8::V8::GetVersion();
}

V8wIsolate* v8w_isolate_new(void) {
  v8w_init(nullptr);
  auto iso = std::make_unique<V8wIsolate>();
  iso->allocator.reset(v8::ArrayBuffer::Allocator::NewDefaultAllocator());

  v8::Isolate::CreateParams params;
  params.array_buffer_allocator = iso->allocator.get();
  // Cap V8's JS heap (unkernel_host never runs JavaScript; Wasm linear memory
  // and compiled Wasm code live outside the JS heap). Without an explicit cap,
  // V8 scales max old-space with host RAM (up to 4 GiB) on large machines
  // (board 17007).
  constexpr size_t kMaxJsHeapBytes = 64u * 1024u * 1024u;
  params.constraints.ConfigureDefaultsFromHeapSize(0, kMaxJsHeapBytes);
  iso->isolate = v8::Isolate::New(params);
  if (!iso->isolate) return nullptr;

  iso->isolate->SetMicrotasksPolicy(v8::MicrotasksPolicy::kExplicit);
  iso->isolate->SetWasmStreamingCallback(WasmStreamingHandler);
  {
    v8::Isolate::Scope iso_scope(iso->isolate);
    v8::HandleScope handle_scope(iso->isolate);
    v8::Local<v8::Context> ctx = v8::Context::New(iso->isolate);
    iso->context.Reset(iso->isolate, ctx);
    v8::Context::Scope ctx_scope(ctx);
    v8::Local<v8::Object> sentinel = v8::Object::New(iso->isolate);
    iso->stack_dropped_sentinel.Reset(iso->isolate, sentinel);
  }
  return iso.release();
}

void v8w_isolate_drop(V8wIsolate* iso) {
  if (!iso) return;
  // Clear all Global handles before disposing the isolate.
  iso->pending_promises.clear();
  iso->stack_dropped_sentinel.Reset();
  iso->context.Reset();
  if (iso->isolate) {
    iso->isolate->Dispose();
    iso->isolate = nullptr;
  }
  // Free host callback closures after isolate disposal so no callback can run
  // against freed state.
  iso->done_closures.clear();
  iso->suspending_closures.clear();
  iso->sync_closures.clear();
  delete iso;
}

void v8w_isolate_terminate(V8wIsolate* iso) {
  if (!iso || !iso->isolate) return;
  iso->isolate->TerminateExecution();
}

void v8w_isolate_cancel_terminate(V8wIsolate* iso) {
  if (!iso || !iso->isolate) return;
  iso->isolate->CancelTerminateExecution();
}

void v8w_isolate_pump(V8wIsolate* iso) {
  if (!iso || !iso->isolate || !g_platform) return;
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope handle_scope(iso->isolate);
  v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
  v8::Context::Scope ctx_scope(ctx);
  while (v8::platform::PumpMessageLoop(
      g_platform, iso->isolate, v8::platform::MessageLoopBehavior::kDoNotWait)) {
  }
  iso->isolate->PerformMicrotaskCheckpoint();
}

void v8w_isolate_perform_microtask_checkpoint(V8wIsolate* iso) {
  if (!iso || !iso->isolate) return;
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope handle_scope(iso->isolate);
  v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
  v8::Context::Scope ctx_scope(ctx);
  iso->isolate->PerformMicrotaskCheckpoint();
}

void v8w_isolate_gc(V8wIsolate* iso) {
  if (!iso || !iso->isolate) return;
  v8::Isolate::Scope iso_scope(iso->isolate);
  iso->isolate->LowMemoryNotification();
}

size_t v8w_capture_stacktrace(V8wIsolate* iso, char* out_buf, size_t out_cap) {
  if (!iso || !iso->isolate || !out_buf || out_cap == 0) return 0;
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope handle_scope(iso->isolate);
  v8::Local<v8::StackTrace> trace =
      v8::StackTrace::CurrentStackTrace(iso->isolate, 32);
  std::string acc;
  const int count = trace.IsEmpty() ? 0 : trace->GetFrameCount();
  for (int i = 0; i < count; ++i) {
    v8::Local<v8::StackFrame> frame = trace->GetFrame(iso->isolate, i);
    v8::Local<v8::String> fn = frame->GetFunctionName();
    v8::Local<v8::String> script = frame->GetScriptName();
    std::string fn_s = "<anonymous>";
    if (!fn.IsEmpty()) {
      v8::String::Utf8Value u(iso->isolate, fn);
      if (*u && u.length() > 0) fn_s.assign(*u, u.length());
    }
    std::string sc_s = "<wasm>";
    if (!script.IsEmpty()) {
      v8::String::Utf8Value u(iso->isolate, script);
      if (*u && u.length() > 0) sc_s.assign(*u, u.length());
    }
    char line[256];
    int n = std::snprintf(line, sizeof(line), "  at %s (%s:%d:%d)\n",
                          fn_s.c_str(), sc_s.c_str(), frame->GetLineNumber(),
                          frame->GetColumn());
    if (n > 0) acc.append(line, static_cast<size_t>(n));
  }
  WriteErrStr(out_buf, out_cap, acc);
  return acc.size() < (out_cap - 1) ? acc.size() : (out_cap - 1);
}

V8wMemory* v8w_memory_new_external_memory64(V8wIsolate* iso,
                                            void* data,
                                            size_t byte_length,
                                            size_t max_byte_length,
                                            bool shared,
                                            V8wMemoryDeleterCb deleter,
                                            void* deleter_data,
                                            char* err_buf,
                                            size_t err_cap) {
  if (!iso || !iso->isolate) {
    WriteErr(err_buf, err_cap, "null isolate", 12);
    return nullptr;
  }
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope handle_scope(iso->isolate);
  v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
  v8::Context::Scope ctx_scope(ctx);
  v8::TryCatch tc(iso->isolate);

  v8::Local<v8::WasmMemoryObject> mem;
  if (!v8::WasmMemoryObject::NewExternalMemory64(
           iso->isolate, data, byte_length, max_byte_length, shared, deleter,
           deleter_data)
           .ToLocal(&mem)) {
    WriteErrStr(err_buf, err_cap, FormatException(iso->isolate, ctx, tc));
    return nullptr;
  }
  auto out = std::make_unique<V8wMemory>();
  out->mem.Reset(iso->isolate, mem);
  return out.release();
}

V8wMemory* v8w_memory_new(V8wIsolate* iso,
                          uint64_t initial_pages,
                          uint64_t max_pages,
                          bool is_memory64,
                          bool shared,
                          char* err_buf,
                          size_t err_cap) {
  if (!iso || !iso->isolate) {
    WriteErr(err_buf, err_cap, "null isolate", 12);
    return nullptr;
  }
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope handle_scope(iso->isolate);
  v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
  v8::Context::Scope ctx_scope(ctx);
  v8::TryCatch tc(iso->isolate);

  v8::Local<v8::Object> wasm_ns;
  if (!GetWebAssemblyNamespace(iso->isolate, ctx, &wasm_ns)) {
    WriteErr(err_buf, err_cap, "WebAssembly namespace missing", 27);
    return nullptr;
  }
  v8::Local<v8::Value> mem_ctor_val;
  if (!wasm_ns->Get(ctx, StrFromUtf8(iso->isolate, "Memory", 6))
           .ToLocal(&mem_ctor_val) ||
      !mem_ctor_val->IsFunction()) {
    WriteErr(err_buf, err_cap, "WebAssembly.Memory missing", 26);
    return nullptr;
  }

  v8::Local<v8::Object> desc = v8::Object::New(iso->isolate);
  if (is_memory64) {
    desc->Set(ctx, StrFromUtf8(iso->isolate, "initial", 7),
              v8::BigInt::NewFromUnsigned(iso->isolate, initial_pages))
        .FromMaybe(false);
    if (max_pages > 0) {
      desc->Set(ctx, StrFromUtf8(iso->isolate, "maximum", 7),
                v8::BigInt::NewFromUnsigned(iso->isolate, max_pages))
          .FromMaybe(false);
    }
    desc->Set(ctx, StrFromUtf8(iso->isolate, "address", 7),
              StrFromUtf8(iso->isolate, "i64", 3))
        .FromMaybe(false);
  } else {
    desc->Set(ctx, StrFromUtf8(iso->isolate, "initial", 7),
              v8::Number::New(iso->isolate, static_cast<double>(initial_pages)))
        .FromMaybe(false);
    if (max_pages > 0) {
      desc->Set(ctx, StrFromUtf8(iso->isolate, "maximum", 7),
                v8::Number::New(iso->isolate, static_cast<double>(max_pages)))
          .FromMaybe(false);
    }
  }
  if (shared) {
    desc->Set(ctx, StrFromUtf8(iso->isolate, "shared", 6),
              v8::Boolean::New(iso->isolate, true))
        .FromMaybe(false);
  }

  v8::Local<v8::Value> argv[1] = {desc};
  v8::Local<v8::Object> mem_obj;
  if (!mem_ctor_val.As<v8::Function>()
           ->NewInstance(ctx, 1, argv)
           .ToLocal(&mem_obj) ||
      !mem_obj->IsWasmMemoryObject()) {
    WriteErrStr(err_buf, err_cap, FormatException(iso->isolate, ctx, tc));
    return nullptr;
  }

  auto out = std::make_unique<V8wMemory>();
  out->mem.Reset(iso->isolate, mem_obj.As<v8::WasmMemoryObject>());
  return out.release();
}

void v8w_memory_drop(V8wMemory* mem) {
  if (!mem) return;
  mem->mem.Reset();
  delete mem;
}

V8wMemorySpan v8w_memory_span(V8wIsolate* iso, const V8wMemory* mem) {
  V8wMemorySpan out{};
  if (!iso || !iso->isolate || !mem || mem->mem.IsEmpty()) return out;
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  v8::Local<v8::WasmMemoryObject> m = mem->mem.Get(iso->isolate);
  v8::WasmMemorySpan s = m->GetMemorySpan();
  out.data = s.data;
  out.byte_length = s.byte_length;
  out.byte_capacity = s.byte_capacity;
  out.is_memory64 = s.is_memory64;
  out.is_shared = s.is_shared;
  return out;
}

bool v8w_memory_attach_dax(V8wIsolate* iso, V8wMemory* mem,
                           const V8wDaxOptions* opts) {
  if (!iso || !iso->isolate || !mem || mem->mem.IsEmpty() || !opts) {
    return false;
  }
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  v8::Local<v8::WasmMemoryObject> m = mem->mem.Get(iso->isolate);

  v8::WasmDaxOptions v8_opts;
  v8_opts.ram_limit = opts->ram_limit;
  v8_opts.dax_total_size = opts->dax_total_size;
  v8_opts.state_table = opts->state_table;
  v8_opts.state_table_len = opts->state_table_len;
  v8_opts.dirty_list = opts->dirty_list;
  v8_opts.dirty_count =
      reinterpret_cast<std::atomic<uint32_t>*>(opts->dirty_count);
  v8_opts.dirty_cap = opts->dirty_cap;
  v8_opts.fault_cb = opts->fault_cb;
  v8_opts.fault_ctx = opts->fault_ctx;
  v8_opts.fast_wp_dirty_list = opts->fast_wp_dirty_list;
  v8_opts.read_only = opts->read_only;
  return m->AttachDax(iso->isolate, v8_opts);
}

void v8w_memory_detach_dax(V8wIsolate* iso, V8wMemory* mem) {
  if (!iso || !iso->isolate || !mem || mem->mem.IsEmpty()) return;
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  mem->mem.Get(iso->isolate)->DetachDax(iso->isolate);
}

size_t v8w_memory_begin_dax_commit(V8wIsolate* iso,
                                   V8wMemory* mem,
                                   uint32_t* out_pfns,
                                   size_t out_cap) {
  if (!iso || !iso->isolate || !mem || mem->mem.IsEmpty()) return 0;
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  return mem->mem.Get(iso->isolate)->BeginDaxCommit(out_pfns, out_cap);
}

void v8w_memory_end_dax_commit(V8wIsolate* iso, V8wMemory* mem) {
  if (!iso || !iso->isolate || !mem || mem->mem.IsEmpty()) return;
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  mem->mem.Get(iso->isolate)->EndDaxCommit();
}

void v8w_memory_quiesce_dax(V8wIsolate* iso, V8wMemory* mem) {
  if (!iso || !iso->isolate || !mem || mem->mem.IsEmpty()) return;
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  mem->mem.Get(iso->isolate)->QuiesceDax(iso->isolate);
}

size_t v8w_memory_rearm_dax_dirty(V8wIsolate* iso,
                                  V8wMemory* mem,
                                  uint32_t* out_pfns,
                                  size_t out_cap) {
  if (!iso || !iso->isolate || !mem || mem->mem.IsEmpty()) return 0;
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  return mem->mem.Get(iso->isolate)->RearmDaxDirty(out_pfns, out_cap);
}

uint32_t v8w_memory_dax_dirty_count(V8wIsolate* iso, const V8wMemory* mem) {
  if (!iso || !iso->isolate || !mem || mem->mem.IsEmpty()) return 0;
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  return mem->mem.Get(iso->isolate)->GetDaxDirtyCount();
}

V8wModule* v8w_module_compile(V8wIsolate* iso,
                              const uint8_t* bytes,
                              size_t len,
                              char* err_buf,
                              size_t err_cap) {
  if (!iso || !iso->isolate || (!bytes && len > 0)) {
    WriteErr(err_buf, err_cap, "invalid arguments to v8w_module_compile", 38);
    return nullptr;
  }
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
  v8::Context::Scope ctx_scope(ctx);
  v8::TryCatch tc(iso->isolate);

  v8::Local<v8::WasmModuleObject> mod;
  if (!v8::WasmModuleObject::Compile(iso->isolate,
                                     v8::MemorySpan<const uint8_t>(bytes, len))
           .ToLocal(&mod)) {
    WriteErrStr(err_buf, err_cap, FormatException(iso->isolate, ctx, tc));
    return nullptr;
  }
  auto out = std::make_unique<V8wModule>();
  out->mod.Reset(iso->isolate, mod);
  return out.release();
}

V8wModule* v8w_module_deserialize_or_compile(V8wIsolate* iso,
                                             const uint8_t* wire_bytes,
                                             size_t wire_len,
                                             const uint8_t* cached_bytes,
                                             size_t cached_len,
                                             bool* out_used_cache,
                                             char* err_buf,
                                             size_t err_cap) {
  if (out_used_cache) *out_used_cache = false;
  if (!iso || !iso->isolate || (!wire_bytes && wire_len > 0) ||
      (!cached_bytes && cached_len > 0)) {
    WriteErr(err_buf, err_cap,
             "invalid arguments to v8w_module_deserialize_or_compile", 54);
    return nullptr;
  }
  if (!cached_bytes || cached_len == 0) {
    return v8w_module_compile(iso, wire_bytes, wire_len, err_buf, err_cap);
  }
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
  v8::Context::Scope ctx_scope(ctx);
  v8::TryCatch tc(iso->isolate);

  v8::Local<v8::Object> wasm_ns;
  if (!GetWebAssemblyNamespace(iso->isolate, ctx, &wasm_ns)) {
    WriteErr(err_buf, err_cap, "WebAssembly namespace missing", 27);
    return nullptr;
  }
  v8::Local<v8::Value> compile_streaming_val;
  if (!wasm_ns->Get(ctx, StrFromUtf8(iso->isolate, "compileStreaming", 16))
           .ToLocal(&compile_streaming_val) ||
      !compile_streaming_val->IsFunction()) {
    WriteErr(err_buf, err_cap, "WebAssembly.compileStreaming missing", 36);
    return nullptr;
  }

  auto state = std::make_shared<PendingWasmStreamState>();
  state->cached.assign(cached_bytes, cached_bytes + cached_len);

  PendingWasmStream req{};
  req.wire_bytes = wire_bytes;
  req.wire_len = wire_len;
  req.state = state;

  v8::Local<v8::Value> argv[1] = {
      v8::External::New(iso->isolate, &req, v8::kExternalPointerTypeTagDefault)};
  v8::Local<v8::Value> res;
  if (!compile_streaming_val.As<v8::Function>()
           ->Call(ctx, wasm_ns, 1, argv)
           .ToLocal(&res) ||
      !res->IsPromise()) {
    WriteErrStr(err_buf, err_cap, FormatException(iso->isolate, ctx, tc));
    return nullptr;
  }

  v8::Local<v8::Promise> promise = res.As<v8::Promise>();
  while (promise->State() == v8::Promise::kPending) {
    if (iso->isolate->IsExecutionTerminating()) {
      WriteErr(err_buf, err_cap, "execution terminated during compileStreaming",
               44);
      return nullptr;
    }
    while (v8::platform::PumpMessageLoop(
        g_platform, iso->isolate,
        v8::platform::MessageLoopBehavior::kDoNotWait)) {
    }
    iso->isolate->PerformMicrotaskCheckpoint();
    if (promise->State() == v8::Promise::kPending) {
      std::this_thread::yield();
    }
  }

  if (promise->State() == v8::Promise::kRejected) {
    v8::Local<v8::Value> reason = promise->Result();
    std::string msg = "WebAssembly.compileStreaming rejected";
    v8::Local<v8::String> s;
    if (!reason.IsEmpty() && reason->ToString(ctx).ToLocal(&s)) {
      v8::String::Utf8Value u(iso->isolate, s);
      if (*u) msg.assign(*u, u.length());
    }
    WriteErrStr(err_buf, err_cap, msg);
    return nullptr;
  }

  v8::Local<v8::Value> mod_val = promise->Result();
  if (mod_val.IsEmpty() || !mod_val->IsWasmModuleObject()) {
    WriteErr(err_buf, err_cap,
             "WebAssembly.compileStreaming did not return WasmModuleObject",
             60);
    return nullptr;
  }
  if (out_used_cache) {
    *out_used_cache = state->used_cache.load(std::memory_order_acquire);
  }
  auto out = std::make_unique<V8wModule>();
  out->mod.Reset(iso->isolate, mod_val.As<v8::WasmModuleObject>());
  return out.release();
}

bool v8w_module_serialize(V8wIsolate* iso,
                          const V8wModule* mod,
                          uint8_t** out_buf,
                          size_t* out_len) {
  if (!iso || !iso->isolate || !mod || mod->mod.IsEmpty() || !out_buf ||
      !out_len) {
    return false;
  }
  *out_buf = nullptr;
  *out_len = 0;
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  v8::Local<v8::WasmModuleObject> m = mod->mod.Get(iso->isolate);
  v8::CompiledWasmModule compiled = m->GetCompiledModule();
  v8::OwnedBuffer serialized = compiled.Serialize();
  if (serialized.size == 0 || !serialized.buffer) {
    return true;
  }
  uint8_t* copy = static_cast<uint8_t*>(std::malloc(serialized.size));
  if (!copy) return false;
  std::memcpy(copy, serialized.buffer.get(), serialized.size);
  *out_buf = copy;
  *out_len = serialized.size;
  return true;
}

void v8w_free_buffer(uint8_t* buf) {
  std::free(buf);
}

void v8w_module_drop(V8wModule* mod) {
  if (!mod) return;
  mod->mod.Reset();
  delete mod;
}

bool v8w_module_validate(V8wIsolate* iso, const uint8_t* bytes, size_t len) {
  if (!iso || !iso->isolate || (!bytes && len > 0)) return false;
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
  v8::Context::Scope ctx_scope(ctx);
  v8::TryCatch tc(iso->isolate);

  v8::Local<v8::Object> wasm_ns;
  if (!GetWebAssemblyNamespace(iso->isolate, ctx, &wasm_ns)) return false;
  v8::Local<v8::Value> validate_val;
  if (!wasm_ns->Get(ctx, StrFromUtf8(iso->isolate, "validate", 8))
           .ToLocal(&validate_val) ||
      !validate_val->IsFunction()) {
    return false;
  }
  v8::Local<v8::ArrayBuffer> ab = v8::ArrayBuffer::New(iso->isolate, len);
  if (len > 0) {
    std::memcpy(ab->GetBackingStore()->Data(), bytes, len);
  }
  v8::Local<v8::Value> argv[1] = {ab};
  v8::Local<v8::Value> res;
  if (!validate_val.As<v8::Function>()
           ->Call(ctx, wasm_ns, 1, argv)
           .ToLocal(&res)) {
    return false;
  }
  return res->BooleanValue(iso->isolate);
}

bool v8w_module_imports(V8wIsolate* iso,
                        const V8wModule* mod,
                        V8wImportVisitorCb visitor,
                        void* ctx_ptr) {
  if (!iso || !iso->isolate || !mod || mod->mod.IsEmpty() || !visitor) {
    return false;
  }
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
  v8::Context::Scope ctx_scope(ctx);
  v8::TryCatch tc(iso->isolate);

  v8::Local<v8::Object> wasm_ns;
  if (!GetWebAssemblyNamespace(iso->isolate, ctx, &wasm_ns)) return false;
  v8::Local<v8::Value> mod_ctor;
  if (!wasm_ns->Get(ctx, StrFromUtf8(iso->isolate, "Module", 6))
           .ToLocal(&mod_ctor) ||
      !mod_ctor->IsObject()) {
    return false;
  }
  v8::Local<v8::Value> imports_fn;
  if (!mod_ctor.As<v8::Object>()
           ->Get(ctx, StrFromUtf8(iso->isolate, "imports", 7))
           .ToLocal(&imports_fn) ||
      !imports_fn->IsFunction()) {
    return false;
  }

  v8::Local<v8::Value> argv[1] = {mod->mod.Get(iso->isolate)};
  v8::Local<v8::Value> res;
  if (!imports_fn.As<v8::Function>()
           ->Call(ctx, mod_ctor, 1, argv)
           .ToLocal(&res) ||
      !res->IsArray()) {
    return false;
  }

  v8::Local<v8::Array> arr = res.As<v8::Array>();
  v8::Local<v8::String> k_module = StrFromUtf8(iso->isolate, "module", 6);
  v8::Local<v8::String> k_name = StrFromUtf8(iso->isolate, "name", 4);
  v8::Local<v8::String> k_kind = StrFromUtf8(iso->isolate, "kind", 4);

  const uint32_t n = arr->Length();
  for (uint32_t i = 0; i < n; ++i) {
    v8::Local<v8::Value> item;
    if (!arr->Get(ctx, i).ToLocal(&item) || !item->IsObject()) continue;
    v8::Local<v8::Object> obj = item.As<v8::Object>();
    v8::Local<v8::Value> m_val, n_val, k_val;
    if (!obj->Get(ctx, k_module).ToLocal(&m_val) ||
        !obj->Get(ctx, k_name).ToLocal(&n_val) ||
        !obj->Get(ctx, k_kind).ToLocal(&k_val)) {
      continue;
    }
    v8::String::Utf8Value m_u(iso->isolate, m_val);
    v8::String::Utf8Value n_u(iso->isolate, n_val);
    v8::String::Utf8Value k_u(iso->isolate, k_val);
    uint8_t kind = V8W_IMPORT_UNKNOWN;
    if (*k_u) {
      if (std::strcmp(*k_u, "function") == 0) kind = V8W_IMPORT_FUNCTION;
      else if (std::strcmp(*k_u, "table") == 0) kind = V8W_IMPORT_TABLE;
      else if (std::strcmp(*k_u, "memory") == 0) kind = V8W_IMPORT_MEMORY;
      else if (std::strcmp(*k_u, "global") == 0) kind = V8W_IMPORT_GLOBAL;
      else if (std::strcmp(*k_u, "tag") == 0) kind = V8W_IMPORT_TAG;
    }
    visitor(ctx_ptr, *m_u ? *m_u : "", static_cast<size_t>(m_u.length()),
            *n_u ? *n_u : "", static_cast<size_t>(n_u.length()), kind);
  }
  return true;
}

bool v8w_module_custom_sections(V8wIsolate* iso,
                                const V8wModule* mod,
                                const char* name,
                                size_t name_len,
                                V8wSectionVisitorCb visitor,
                                void* ctx_ptr) {
  if (!iso || !iso->isolate || !mod || mod->mod.IsEmpty() || !visitor) {
    return false;
  }
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
  v8::Context::Scope ctx_scope(ctx);
  v8::TryCatch tc(iso->isolate);

  v8::Local<v8::Object> wasm_ns;
  if (!GetWebAssemblyNamespace(iso->isolate, ctx, &wasm_ns)) return false;
  v8::Local<v8::Value> mod_ctor;
  if (!wasm_ns->Get(ctx, StrFromUtf8(iso->isolate, "Module", 6))
           .ToLocal(&mod_ctor) ||
      !mod_ctor->IsObject()) {
    return false;
  }
  v8::Local<v8::Value> cs_fn;
  if (!mod_ctor.As<v8::Object>()
           ->Get(ctx, StrFromUtf8(iso->isolate, "customSections", 14))
           .ToLocal(&cs_fn) ||
      !cs_fn->IsFunction()) {
    return false;
  }

  v8::Local<v8::Value> argv[2] = {
      mod->mod.Get(iso->isolate),
      StrFromUtf8(iso->isolate, name, name_len),
  };
  v8::Local<v8::Value> res;
  if (!cs_fn.As<v8::Function>()
           ->Call(ctx, mod_ctor, 2, argv)
           .ToLocal(&res) ||
      !res->IsArray()) {
    return false;
  }
  v8::Local<v8::Array> arr = res.As<v8::Array>();
  const uint32_t n = arr->Length();
  for (uint32_t i = 0; i < n; ++i) {
    v8::Local<v8::Value> item;
    if (!arr->Get(ctx, i).ToLocal(&item) || !item->IsArrayBuffer()) continue;
    std::shared_ptr<v8::BackingStore> bs =
        item.As<v8::ArrayBuffer>()->GetBackingStore();
    visitor(ctx_ptr, static_cast<const uint8_t*>(bs->Data()), bs->ByteLength());
  }
  return true;
}

V8wImports* v8w_imports_new(V8wIsolate* iso) {
  if (!iso || !iso->isolate) return nullptr;
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
  v8::Context::Scope ctx_scope(ctx);
  auto out = std::make_unique<V8wImports>();
  out->obj.Reset(iso->isolate, v8::Object::New(iso->isolate));
  return out.release();
}

void v8w_imports_drop(V8wImports* imports) {
  if (!imports) return;
  imports->obj.Reset();
  delete imports;
}

bool v8w_imports_add_memory(V8wIsolate* iso,
                            V8wImports* imports,
                            const char* mod_name,
                            size_t mod_name_len,
                            const char* field_name,
                            size_t field_name_len,
                            const V8wMemory* mem) {
  if (!iso || !iso->isolate || !imports || !mem || mem->mem.IsEmpty()) {
    return false;
  }
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
  v8::Context::Scope ctx_scope(ctx);

  v8::Local<v8::Object> sub;
  if (!GetOrCreateSubObject(iso->isolate, ctx, imports->obj.Get(iso->isolate),
                            mod_name, mod_name_len, &sub)) {
    return false;
  }
  return sub
      ->Set(ctx, StrFromUtf8(iso->isolate, field_name, field_name_len),
            mem->mem.Get(iso->isolate))
      .FromMaybe(false);
}

bool v8w_imports_add_sync_fn(V8wIsolate* iso,
                             V8wImports* imports,
                             const char* mod_name,
                             size_t mod_name_len,
                             const char* field_name,
                             size_t field_name_len,
                             V8wSyncHostFn cb,
                             void* ctx_ptr,
                             V8wDropCtxFn drop_ctx) {
  auto closure = std::make_unique<SyncFnClosure>();
  closure->cb = cb;
  closure->ctx = ctx_ptr;
  closure->drop_ctx = drop_ctx;
  if (!iso || !iso->isolate || !imports || !cb) return false;
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
  v8::Context::Scope ctx_scope(ctx);

  SyncFnClosure* raw = closure.get();
  v8::Local<v8::Function> fn;
  if (!v8::Function::New(
           ctx, SyncHostTrampoline,
           v8::External::New(iso->isolate, raw,
                             v8::kExternalPointerTypeTagDefault))
           .ToLocal(&fn)) {
    return false;
  }
  v8::Local<v8::Object> sub;
  if (!GetOrCreateSubObject(iso->isolate, ctx, imports->obj.Get(iso->isolate),
                            mod_name, mod_name_len, &sub)) {
    return false;
  }
  if (!sub->Set(ctx, StrFromUtf8(iso->isolate, field_name, field_name_len), fn)
           .FromMaybe(false)) {
    return false;
  }
  iso->sync_closures.push_back(std::move(closure));
  return true;
}

bool v8w_imports_add_suspending_fn(V8wIsolate* iso,
                                   V8wImports* imports,
                                   const char* mod_name,
                                   size_t mod_name_len,
                                   const char* field_name,
                                   size_t field_name_len,
                                   V8wSuspendingHostFn cb,
                                   void* ctx_ptr,
                                   V8wDropCtxFn drop_ctx,
                                   char* err_buf,
                                   size_t err_cap) {
  auto closure = std::make_unique<SuspendingFnClosure>();
  closure->iso = iso;
  closure->cb = cb;
  closure->ctx = ctx_ptr;
  closure->drop_ctx = drop_ctx;
  if (!iso || !iso->isolate || !imports || !cb) {
    WriteErr(err_buf, err_cap, "invalid arguments to add_suspending_fn", 38);
    return false;
  }
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
  v8::Context::Scope ctx_scope(ctx);
  v8::TryCatch tc(iso->isolate);

  v8::Local<v8::Object> wasm_ns;
  if (!GetWebAssemblyNamespace(iso->isolate, ctx, &wasm_ns)) {
    WriteErr(err_buf, err_cap, "WebAssembly namespace missing", 27);
    return false;
  }
  v8::Local<v8::Value> susp_ctor;
  if (!wasm_ns->Get(ctx, StrFromUtf8(iso->isolate, "Suspending", 10))
           .ToLocal(&susp_ctor) ||
      !susp_ctor->IsFunction()) {
    WriteErr(err_buf, err_cap, "WebAssembly.Suspending missing (JSPI disabled)",
             46);
    return false;
  }

  SuspendingFnClosure* raw = closure.get();
  v8::Local<v8::Function> fn;
  if (!v8::Function::New(
           ctx, SuspendingHostTrampoline,
           v8::External::New(iso->isolate, raw,
                             v8::kExternalPointerTypeTagDefault))
           .ToLocal(&fn)) {
    WriteErrStr(err_buf, err_cap, FormatException(iso->isolate, ctx, tc));
    return false;
  }

  v8::Local<v8::Value> argv[1] = {fn};
  v8::Local<v8::Object> wrapped;
  if (!susp_ctor.As<v8::Function>()
           ->NewInstance(ctx, 1, argv)
           .ToLocal(&wrapped)) {
    WriteErrStr(err_buf, err_cap, FormatException(iso->isolate, ctx, tc));
    return false;
  }

  v8::Local<v8::Object> sub;
  if (!GetOrCreateSubObject(iso->isolate, ctx, imports->obj.Get(iso->isolate),
                            mod_name, mod_name_len, &sub)) {
    WriteErr(err_buf, err_cap, "failed to create import namespace", 33);
    return false;
  }
  if (!sub->Set(ctx, StrFromUtf8(iso->isolate, field_name, field_name_len),
                wrapped)
           .FromMaybe(false)) {
    WriteErrStr(err_buf, err_cap, FormatException(iso->isolate, ctx, tc));
    return false;
  }
  iso->suspending_closures.push_back(std::move(closure));
  return true;
}

bool v8w_promise_resolve(V8wIsolate* iso, uint64_t promise_id, V8wVal val) {
  if (!iso || !iso->isolate) return false;
  auto it = iso->pending_promises.find(promise_id);
  if (it == iso->pending_promises.end()) return false;

  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
  v8::Context::Scope ctx_scope(ctx);

  v8::Local<v8::Promise::Resolver> resolver = it->second.Get(iso->isolate);
  iso->pending_promises.erase(it);
  return resolver->Resolve(ctx, ValToV8(iso->isolate, val)).FromMaybe(false);
}

bool v8w_promise_reject_stack_dropped(V8wIsolate* iso, uint64_t promise_id) {
  if (!iso || !iso->isolate) return false;
  auto it = iso->pending_promises.find(promise_id);
  if (it == iso->pending_promises.end()) return false;

  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
  v8::Context::Scope ctx_scope(ctx);

  v8::Local<v8::Promise::Resolver> resolver = it->second.Get(iso->isolate);
  iso->pending_promises.erase(it);
  return resolver->Reject(ctx, iso->stack_dropped_sentinel.Get(iso->isolate))
      .FromMaybe(false);
}

bool v8w_promise_reject_error(V8wIsolate* iso,
                              uint64_t promise_id,
                              const char* msg,
                              size_t msg_len) {
  if (!iso || !iso->isolate) return false;
  auto it = iso->pending_promises.find(promise_id);
  if (it == iso->pending_promises.end()) return false;

  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
  v8::Context::Scope ctx_scope(ctx);

  v8::Local<v8::Promise::Resolver> resolver = it->second.Get(iso->isolate);
  iso->pending_promises.erase(it);
  v8::Local<v8::Value> err =
      v8::Exception::Error(StrFromUtf8(iso->isolate, msg, msg_len));
  return resolver->Reject(ctx, err).FromMaybe(false);
}

V8wInstance* v8w_instance_instantiate(V8wIsolate* iso,
                                      const V8wModule* mod,
                                      const V8wImports* imports,
                                      char* err_buf,
                                      size_t err_cap) {
  if (!iso || !iso->isolate || !mod || mod->mod.IsEmpty()) {
    WriteErr(err_buf, err_cap, "invalid arguments to v8w_instance_instantiate",
             42);
    return nullptr;
  }
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
  v8::Context::Scope ctx_scope(ctx);
  v8::TryCatch tc(iso->isolate);

  v8::Local<v8::Object> wasm_ns;
  if (!GetWebAssemblyNamespace(iso->isolate, ctx, &wasm_ns)) {
    WriteErr(err_buf, err_cap, "WebAssembly namespace missing", 27);
    return nullptr;
  }
  v8::Local<v8::Value> inst_fn;
  if (!wasm_ns->Get(ctx, StrFromUtf8(iso->isolate, "instantiate", 11))
           .ToLocal(&inst_fn) ||
      !inst_fn->IsFunction()) {
    WriteErr(err_buf, err_cap, "WebAssembly.instantiate missing", 31);
    return nullptr;
  }

  v8::Local<v8::Value> imp_arg =
      imports ? imports->obj.Get(iso->isolate).As<v8::Value>()
              : v8::Object::New(iso->isolate).As<v8::Value>();
  v8::Local<v8::Value> argv[2] = {mod->mod.Get(iso->isolate), imp_arg};
  v8::Local<v8::Value> res;
  if (!inst_fn.As<v8::Function>()
           ->Call(ctx, wasm_ns, 2, argv)
           .ToLocal(&res) ||
      !res->IsPromise()) {
    WriteErrStr(err_buf, err_cap, FormatException(iso->isolate, ctx, tc));
    return nullptr;
  }

  v8::Local<v8::Promise> promise = res.As<v8::Promise>();
  while (promise->State() == v8::Promise::kPending) {
    if (iso->isolate->IsExecutionTerminating()) {
      WriteErr(err_buf, err_cap, "execution terminated during instantiate", 39);
      return nullptr;
    }
    while (v8::platform::PumpMessageLoop(
        g_platform, iso->isolate,
        v8::platform::MessageLoopBehavior::kDoNotWait)) {
    }
    iso->isolate->PerformMicrotaskCheckpoint();
    if (promise->State() == v8::Promise::kPending) {
      std::this_thread::yield();
    }
  }

  if (promise->State() == v8::Promise::kRejected) {
    v8::Local<v8::Value> reason = promise->Result();
    std::string msg = "WebAssembly.instantiate rejected";
    v8::Local<v8::String> s;
    if (!reason.IsEmpty() && reason->ToString(ctx).ToLocal(&s)) {
      v8::String::Utf8Value u(iso->isolate, s);
      if (*u) msg.assign(*u, u.length());
    }
    WriteErrStr(err_buf, err_cap, msg);
    return nullptr;
  }

  v8::Local<v8::Value> inst_val = promise->Result();
  if (inst_val.IsEmpty() || !inst_val->IsObject()) {
    WriteErr(err_buf, err_cap, "WebAssembly.instantiate did not return object",
             45);
    return nullptr;
  }
  v8::Local<v8::Object> inst_obj = inst_val.As<v8::Object>();
  v8::Local<v8::Value> exports_val;
  if (!inst_obj->Get(ctx, StrFromUtf8(iso->isolate, "exports", 7))
           .ToLocal(&exports_val) ||
      !exports_val->IsObject()) {
    WriteErr(err_buf, err_cap, "Wasm instance exports missing", 29);
    return nullptr;
  }

  auto out = std::make_unique<V8wInstance>();
  out->inst.Reset(iso->isolate, inst_obj);
  out->exports.Reset(iso->isolate, exports_val.As<v8::Object>());
  return out.release();
}

void v8w_instance_drop(V8wInstance* inst) {
  if (!inst) return;
  inst->promising_cache.clear();
  inst->exports.Reset();
  inst->inst.Reset();
  delete inst;
}

bool v8w_instance_has_export(V8wIsolate* iso,
                             const V8wInstance* inst,
                             const char* name,
                             size_t name_len) {
  if (!iso || !iso->isolate || !inst || inst->exports.IsEmpty()) return false;
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
  v8::Context::Scope ctx_scope(ctx);

  v8::Local<v8::Value> val;
  if (!inst->exports.Get(iso->isolate)
           ->Get(ctx, StrFromUtf8(iso->isolate, name, name_len))
           .ToLocal(&val)) {
    return false;
  }
  return !val.IsEmpty() && !val->IsUndefined();
}

bool v8w_instance_global_u64(V8wIsolate* iso,
                             const V8wInstance* inst,
                             const char* name,
                             size_t name_len,
                             uint64_t* out_val) {
  if (!iso || !iso->isolate || !inst || inst->exports.IsEmpty() || !out_val) {
    return false;
  }
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
  v8::Context::Scope ctx_scope(ctx);

  v8::Local<v8::Value> g;
  if (!inst->exports.Get(iso->isolate)
           ->Get(ctx, StrFromUtf8(iso->isolate, name, name_len))
           .ToLocal(&g) ||
      !g->IsObject()) {
    return false;
  }
  v8::Local<v8::Value> v;
  if (!g.As<v8::Object>()
           ->Get(ctx, StrFromUtf8(iso->isolate, "value", 5))
           .ToLocal(&v)) {
    return false;
  }
  if (v->IsBigInt()) {
    *out_val = v.As<v8::BigInt>()->Uint64Value();
    return true;
  }
  if (v->IsNumber()) {
    double d = v->NumberValue(ctx).FromMaybe(0.0);
    if (!std::isfinite(d) || d < 0.0) return false;
    *out_val = static_cast<uint64_t>(d);
    return true;
  }
  return false;
}

bool v8w_instance_call_sync(V8wIsolate* iso,
                            const V8wInstance* inst,
                            const char* name,
                            size_t name_len,
                            const V8wVal* args,
                            size_t argc,
                            V8wVal* out_ret,
                            char* err_buf,
                            size_t err_cap) {
  if (!iso || !iso->isolate || !inst || inst->exports.IsEmpty()) {
    WriteErr(err_buf, err_cap, "invalid arguments to call_sync", 30);
    return false;
  }
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
  v8::Context::Scope ctx_scope(ctx);
  v8::TryCatch tc(iso->isolate);

  v8::Local<v8::Value> fn_val;
  if (!inst->exports.Get(iso->isolate)
           ->Get(ctx, StrFromUtf8(iso->isolate, name, name_len))
           .ToLocal(&fn_val) ||
      !fn_val->IsFunction()) {
    WriteErr(err_buf, err_cap, "Wasm export function not found", 30);
    return false;
  }

  std::vector<v8::Local<v8::Value>> argv(argc);
  for (size_t i = 0; i < argc; ++i) {
    argv[i] = ValToV8(iso->isolate, args[i]);
  }
  v8::Local<v8::Value> res;
  if (!fn_val.As<v8::Function>()
           ->Call(ctx, v8::Undefined(iso->isolate), static_cast<int>(argc),
                  argv.empty() ? nullptr : argv.data())
           .ToLocal(&res)) {
    WriteErrStr(err_buf, err_cap, FormatException(iso->isolate, ctx, tc));
    return false;
  }
  if (out_ret) {
    *out_ret = V8ToVal(iso->isolate, ctx, res);
  }
  return true;
}

bool v8w_instance_call_promising(V8wIsolate* iso,
                                 const V8wInstance* inst,
                                 const char* name,
                                 size_t name_len,
                                 const V8wVal* args,
                                 size_t argc,
                                 V8wPromiseDoneCb done_cb,
                                 void* done_ctx,
                                 V8wDropCtxFn drop_ctx,
                                 char* err_buf,
                                 size_t err_cap) {
  std::unique_ptr<PromiseDoneClosure> done_closure;
  if (done_cb || drop_ctx) {
    done_closure = std::make_unique<PromiseDoneClosure>();
    done_closure->iso = iso;
    done_closure->cb = done_cb;
    done_closure->ctx = done_ctx;
    done_closure->drop_ctx = drop_ctx;
  }
  if (!iso || !iso->isolate || !inst || inst->exports.IsEmpty()) {
    WriteErr(err_buf, err_cap, "invalid arguments to call_promising", 35);
    return false;
  }
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
  v8::Context::Scope ctx_scope(ctx);
  v8::TryCatch tc(iso->isolate);

  std::string key(name ? name : "", name_len);
  v8::Local<v8::Function> wrapped_fn;
  auto* mut_inst = const_cast<V8wInstance*>(inst);
  auto it = mut_inst->promising_cache.find(key);
  if (it != mut_inst->promising_cache.end()) {
    wrapped_fn = it->second.Get(iso->isolate);
  } else {
    v8::Local<v8::Object> wasm_ns;
    if (!GetWebAssemblyNamespace(iso->isolate, ctx, &wasm_ns)) {
      WriteErr(err_buf, err_cap, "WebAssembly namespace missing", 27);
      return false;
    }
    v8::Local<v8::Value> promising_val;
    if (!wasm_ns->Get(ctx, StrFromUtf8(iso->isolate, "promising", 9))
             .ToLocal(&promising_val) ||
        !promising_val->IsFunction()) {
      WriteErr(err_buf, err_cap, "WebAssembly.promising missing (JSPI disabled)",
               45);
      return false;
    }

    v8::Local<v8::Value> fn_val;
    if (!inst->exports.Get(iso->isolate)
             ->Get(ctx, StrFromUtf8(iso->isolate, name, name_len))
             .ToLocal(&fn_val) ||
        !fn_val->IsFunction()) {
      WriteErr(err_buf, err_cap, "Wasm export function not found", 30);
      return false;
    }

    v8::Local<v8::Value> wrap_argv[1] = {fn_val};
    v8::Local<v8::Value> wrapped_val;
    if (!promising_val.As<v8::Function>()
             ->Call(ctx, wasm_ns, 1, wrap_argv)
             .ToLocal(&wrapped_val) ||
        !wrapped_val->IsFunction()) {
      WriteErrStr(err_buf, err_cap, FormatException(iso->isolate, ctx, tc));
      return false;
    }
    wrapped_fn = wrapped_val.As<v8::Function>();
    mut_inst->promising_cache.emplace(
        std::move(key), v8::Global<v8::Function>(iso->isolate, wrapped_fn));
  }

  std::vector<v8::Local<v8::Value>> argv(argc);
  for (size_t i = 0; i < argc; ++i) {
    argv[i] = ValToV8(iso->isolate, args[i]);
  }
  v8::Local<v8::Value> res;
  if (!wrapped_fn
           ->Call(ctx, v8::Undefined(iso->isolate), static_cast<int>(argc),
                  argv.empty() ? nullptr : argv.data())
           .ToLocal(&res) ||
      !res->IsPromise()) {
    WriteErrStr(err_buf, err_cap, FormatException(iso->isolate, ctx, tc));
    return false;
  }

  if (done_closure) {
    PromiseDoneClosure* raw = done_closure.get();
    v8::Local<v8::External> ext = v8::External::New(
        iso->isolate, raw, v8::kExternalPointerTypeTagDefault);
    v8::Local<v8::Function> on_ok, on_err;
    if (!v8::Function::New(ctx, PromiseFulfilledTrampoline, ext)
             .ToLocal(&on_ok) ||
        !v8::Function::New(ctx, PromiseRejectedTrampoline, ext)
             .ToLocal(&on_err)) {
      WriteErrStr(err_buf, err_cap, FormatException(iso->isolate, ctx, tc));
      return false;
    }
    if (res.As<v8::Promise>()->Then(ctx, on_ok, on_err).IsEmpty()) {
      WriteErrStr(err_buf, err_cap, FormatException(iso->isolate, ctx, tc));
      return false;
    }
    iso->done_closures.emplace(raw, std::move(done_closure));
  }
  return true;
}

V8wJitPool* v8w_jit_pool_new(V8wIsolate* iso,
                             const V8wInstance* inst,
                             const V8wMemory* mem,
                             const char* table_name,
                             size_t table_name_len,
                             uint32_t max_slots,
                             uint32_t cache_slots,
                             char* err_buf,
                             size_t err_cap) {
  if (!iso || !iso->isolate || !inst || inst->exports.IsEmpty() || !mem ||
      mem->mem.IsEmpty()) {
    WriteErr(err_buf, err_cap, "invalid arguments to v8w_jit_pool_new", 37);
    return nullptr;
  }
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
  v8::Context::Scope ctx_scope(ctx);
  v8::TryCatch tc(iso->isolate);

  v8::Local<v8::Value> table_val;
  if (!inst->exports.Get(iso->isolate)
           ->Get(ctx, StrFromUtf8(iso->isolate, table_name, table_name_len))
           .ToLocal(&table_val) ||
      !table_val->IsObject()) {
    WriteErr(err_buf, err_cap, "Wasm export table not found", 27);
    return nullptr;
  }

  v8::Local<v8::WasmMemoryObject> mem_local = mem->mem.Get(iso->isolate);
  std::unique_ptr<v8::WasmJitPool> pool = v8::WasmJitPool::New(
      iso->isolate, mem_local, table_val, max_slots, cache_slots);
  if (!pool) {
    WriteErrStr(err_buf, err_cap, FormatException(iso->isolate, ctx, tc));
    return nullptr;
  }

  auto out = std::make_unique<V8wJitPool>();
  out->pool = std::move(pool);
  out->mem.Reset(iso->isolate, mem_local);
  out->table.Reset(iso->isolate, table_val.As<v8::Object>());
  return out.release();
}

int32_t v8w_jit_pool_compile_into_slot(V8wIsolate* iso,
                                       V8wJitPool* pool,
                                       uint32_t slot,
                                       const uint8_t* bytes,
                                       size_t len,
                                       char* err_buf,
                                       size_t err_cap) {
  if (!iso || !iso->isolate || !pool || !pool->pool || (!bytes && len > 0)) {
    WriteErr(err_buf, err_cap, "invalid arguments to compile_into_slot", 38);
    return -1;
  }
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
  v8::Context::Scope ctx_scope(ctx);
  v8::TryCatch tc(iso->isolate);

  v8::WasmJitPool::CompileResult res = pool->pool->CompileIntoSlot(
      iso->isolate, slot, v8::MemorySpan<const uint8_t>(bytes, len));
  if (res == v8::WasmJitPool::CompileResult::kError) {
    WriteErrStr(err_buf, err_cap, FormatException(iso->isolate, ctx, tc));
    return -1;
  }
  return res == v8::WasmJitPool::CompileResult::kInstalled ? 1 : 0;
}

bool v8w_jit_pool_compile_fallback(V8wIsolate* iso,
                                   const V8wJitPool* pool,
                                   uint32_t slot,
                                   const uint8_t* bytes,
                                   size_t len,
                                   char* err_buf,
                                   size_t err_cap) {
  if (!iso || !iso->isolate || !pool || pool->mem.IsEmpty() ||
      pool->table.IsEmpty() || (!bytes && len > 0)) {
    WriteErr(err_buf, err_cap, "invalid arguments to compile_fallback", 37);
    return false;
  }
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
  v8::Context::Scope ctx_scope(ctx);
  v8::TryCatch tc(iso->isolate);

  v8::Local<v8::WasmModuleObject> mod;
  if (!v8::WasmModuleObject::Compile(iso->isolate,
                                     v8::MemorySpan<const uint8_t>(bytes, len))
           .ToLocal(&mod)) {
    WriteErrStr(err_buf, err_cap, FormatException(iso->isolate, ctx, tc));
    return false;
  }

  v8::Local<v8::Object> wasm_ns;
  if (!GetWebAssemblyNamespace(iso->isolate, ctx, &wasm_ns)) {
    WriteErr(err_buf, err_cap, "WebAssembly namespace missing", 27);
    return false;
  }
  v8::Local<v8::Value> inst_ctor;
  if (!wasm_ns->Get(ctx, StrFromUtf8(iso->isolate, "Instance", 8))
           .ToLocal(&inst_ctor) ||
      !inst_ctor->IsFunction()) {
    WriteErr(err_buf, err_cap, "WebAssembly.Instance missing", 28);
    return false;
  }

  v8::Local<v8::Object> env = v8::Object::New(iso->isolate);
  env->Set(ctx, StrFromUtf8(iso->isolate, "memory", 6),
           pool->mem.Get(iso->isolate))
      .FromMaybe(false);
  env->Set(ctx, StrFromUtf8(iso->isolate, "table", 5),
           pool->table.Get(iso->isolate))
      .FromMaybe(false);
  v8::Local<v8::Object> imports = v8::Object::New(iso->isolate);
  imports->Set(ctx, StrFromUtf8(iso->isolate, "env", 3), env).FromMaybe(false);

  v8::Local<v8::Value> argv[2] = {mod, imports};
  v8::Local<v8::Object> inst;
  if (!inst_ctor.As<v8::Function>()
           ->NewInstance(ctx, 2, argv)
           .ToLocal(&inst)) {
    WriteErrStr(err_buf, err_cap, FormatException(iso->isolate, ctx, tc));
    return false;
  }
  v8::Local<v8::Value> exports_val;
  if (!inst->Get(ctx, StrFromUtf8(iso->isolate, "exports", 7))
           .ToLocal(&exports_val) ||
      !exports_val->IsObject()) {
    WriteErr(err_buf, err_cap, "fallback JIT exports missing", 28);
    return false;
  }
  v8::Local<v8::Value> f_val;
  if (!exports_val.As<v8::Object>()
           ->Get(ctx, StrFromUtf8(iso->isolate, "f", 1))
           .ToLocal(&f_val)) {
    WriteErr(err_buf, err_cap, "fallback JIT export 'f' missing", 31);
    return false;
  }

  v8::Local<v8::Object> table = pool->table.Get(iso->isolate);
  v8::Local<v8::Value> set_fn;
  if (!table->Get(ctx, StrFromUtf8(iso->isolate, "set", 3)).ToLocal(&set_fn) ||
      !set_fn->IsFunction()) {
    WriteErr(err_buf, err_cap, "WebAssembly.Table.set missing", 29);
    return false;
  }
  v8::Local<v8::Value> set_argv[2] = {
      v8::Integer::NewFromUnsigned(iso->isolate, slot),
      f_val,
  };
  if (set_fn.As<v8::Function>()->Call(ctx, table, 2, set_argv).IsEmpty()) {
    WriteErrStr(err_buf, err_cap, FormatException(iso->isolate, ctx, tc));
    return false;
  }
  return true;
}

bool v8w_jit_pool_free_slot(V8wIsolate* iso, V8wJitPool* pool, uint32_t slot) {
  if (!iso || !iso->isolate || !pool || !pool->pool) return false;
  v8::Isolate::Scope iso_scope(iso->isolate);
  v8::HandleScope hs(iso->isolate);
  v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
  v8::Context::Scope ctx_scope(ctx);
  if (pool->pool->FreeSlot(iso->isolate, slot)) return true;
  if (!pool->table.IsEmpty()) {
    v8::TryCatch tc(iso->isolate);
    v8::Local<v8::Object> table = pool->table.Get(iso->isolate);
    v8::Local<v8::Value> set_fn;
    if (table->Get(ctx, StrFromUtf8(iso->isolate, "set", 3)).ToLocal(&set_fn) &&
        set_fn->IsFunction()) {
      v8::Local<v8::Value> argv[2] = {
          v8::Integer::NewFromUnsigned(iso->isolate, slot),
          v8::Null(iso->isolate),
      };
      (void)set_fn.As<v8::Function>()->Call(ctx, table, 2, argv).IsEmpty();
    }
  }
  return false;
}

void v8w_jit_pool_stats(const V8wJitPool* pool, V8wJitPoolStats* out_stats) {
  if (!out_stats) return;
  std::memset(out_stats, 0, sizeof(*out_stats));
  if (!pool || !pool->pool) return;
  v8::WasmJitPoolStats s = pool->pool->GetStats();
  out_stats->compiled = s.compiled;
  out_stats->live = s.live;
  out_stats->freed = s.freed;
  out_stats->tier_ups = s.tier_ups;
  out_stats->cache_hits = s.cache_hits;
  out_stats->cached = s.cached;
  out_stats->max_slots = s.max_slots;
  out_stats->cache_slots = s.cache_slots;
  out_stats->code_bytes = s.code_bytes;
}

void v8w_jit_pool_drop(V8wIsolate* iso, V8wJitPool* pool) {
  if (!pool) return;
  if (iso && iso->isolate && pool->pool) {
    v8::Isolate::Scope iso_scope(iso->isolate);
    v8::HandleScope hs(iso->isolate);
    v8::Local<v8::Context> ctx = iso->context.Get(iso->isolate);
    v8::Context::Scope ctx_scope(ctx);
    pool->pool->Destroy(iso->isolate);
  }
  pool->pool.reset();
  pool->table.Reset();
  pool->mem.Reset();
  delete pool;
}

}  // extern "C"
