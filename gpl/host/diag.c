// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors. All rights reserved.
//
// In-process diagnostics for fused guests:
//   - Symbolized host+wasm2c backtraces for Linux show_stack() / dump_stack() / WARN / BUG / panic.
//   - Immediate symbolized backtrace on any wasm_rt_trap() before unwinding (WASM_RT_TRAP_HANDLER).
//   - Per-vCPU live state and stack dump on watchdog timeout (--watchdog / CLADEFS_UK_WATCHDOG_SECS)
//     or SIGUSR1, using bounds-checked frame-pointer capture in SIGUSR2 so the signal handler does
//     no allocation, no locking, and no syscalls.

#include "host.h"

#include <dlfcn.h>
#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <sys/ucontext.h>
#else
#include <ucontext.h>
#endif

#if defined(__clang__) || defined(__GNUC__)
#define UK_NO_SANITIZE __attribute__((no_sanitize("address", "thread", "undefined")))
#else
#define UK_NO_SANITIZE
#endif

#if defined(__SANITIZE_THREAD__)
#define UK_TSAN 1
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define UK_TSAN 1
#endif
#endif

#ifdef UK_TSAN
/*
 * uk*.c is intentionally uninstrumented under --config=unkernel-tsan (Linux's READ_ONCE/WRITE_ONCE
 * compile to non-atomic Wasm loads/stores), so TSan does not see Linux's internal spinlock edges
 * when guest pages are freed on one CPU and reused on another via memory.fill/memory.copy. Keep
 * TSan fully active on gpl/host and wasm-rt-* while suppressing those intercepted bulk-memory ops.
 */
const char *__tsan_default_suppressions(void);
const char *__tsan_default_suppressions(void) {
	return "race:memory_fill_shared\n"
	       "race:memory_copy_shared\n"
	       /* arch/wasm/kernel/wasi.c::wasi_clock passes &t on the guest task's Wasm shadow
	        * stack; when uninstrumented uk*.c frees and reuses that stack on another CPU, TSan
	        * does not see the kernel allocator's spinlock edge. wasi_time itself is per-CPU. */
	       "race:^w2c_wasi__snapshot__preview1_clock_time_get$\n"
	       /* Uninstrumented uk*.c XFS btree/buffer ops synchronize via Linux spinlocks/AGF
	        * locks invisible to TSan, while clang-emitted memmove/memset and host fd_disk
	        * pread/pwrite on guest folios hit TSan's libc interceptors. */
	       "race:^w2c_uk_xfs_\n"
	       "race:^fd_disk_read$\n"
	       "race:^fd_disk_write$\n";
}
#endif

static _Atomic bool diag_sigusr2_installed = false;

static void stderr_write_all(const char *buf, size_t len) {
	while (len > 0) {
		ssize_t n = write(STDERR_FILENO, buf, len);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return;
		buf += (size_t)n;
		len -= (size_t)n;
	}
}

/* ---- Stack bounds & frame-pointer walk ---- */

void uk_diag_record_thread_stack(struct uk_cpu *cpu) {
	if (!cpu)
		return;
	pthread_t self = pthread_self();
	if (cpu->host_thread_valid && pthread_equal(cpu->host_thread, self) &&
	    cpu->thread_stack_lo < cpu->thread_stack_hi)
		return;
	cpu->host_thread = self;
	cpu->host_thread_valid = true;
	cpu->thread_stack_lo = 0;
	cpu->thread_stack_hi = 0;
#if defined(__linux__)
	pthread_attr_t attr;
	if (pthread_getattr_np(self, &attr) == 0) {
		void *addr = NULL;
		size_t size = 0;
		if (pthread_attr_getstack(&attr, &addr, &size) == 0 && addr && size > 0) {
			cpu->thread_stack_lo = (uintptr_t)addr;
			cpu->thread_stack_hi = (uintptr_t)addr + size;
		}
		pthread_attr_destroy(&attr);
	}
#elif defined(__APPLE__)
	void *hi = pthread_get_stackaddr_np(self);
	size_t size = pthread_get_stacksize_np(self);
	if (hi && size > 0 && (uintptr_t)hi >= size) {
		cpu->thread_stack_hi = (uintptr_t)hi;
		cpu->thread_stack_lo = (uintptr_t)hi - size;
	}
#endif
	if (cpu->thread_stack_lo >= cpu->thread_stack_hi) {
		/* Fallback when seccomp blocks /proc/self/maps on the main thread. */
		uintptr_t hi = (uintptr_t)__builtin_frame_address(0);
		cpu->thread_stack_hi = hi;
		cpu->thread_stack_lo = hi > (1u << 20) ? hi - (1u << 20) : 0;
	}
}

static bool active_stack_bounds(const struct uk_cpu *cpu, uintptr_t fp, uintptr_t *lo_out,
                                uintptr_t *hi_out) {
	if (!cpu)
		return false;
	int cur = cpu->cur_fiber;
	if (cur >= 0 && cur < UK_MAX_FIBERS && cpu->fibers[cur].used && cpu->fibers[cur].stack) {
		uintptr_t lo = (uintptr_t)cpu->fibers[cur].stack + cpu->vm->page_size;
		uintptr_t hi = (uintptr_t)cpu->fibers[cur].stack + cpu->fibers[cur].stack_len;
		if (fp >= lo && fp + 16u <= hi) {
			*lo_out = lo;
			*hi_out = hi;
			return true;
		}
	}
	if (cpu->thread_stack_lo < cpu->thread_stack_hi && fp >= cpu->thread_stack_lo &&
	    fp + 16u <= cpu->thread_stack_hi) {
		*lo_out = cpu->thread_stack_lo;
		*hi_out = cpu->thread_stack_hi;
		return true;
	}
	return false;
}

UK_NO_SANITIZE
static size_t capture_frames_in_range(uintptr_t lo, uintptr_t hi, uintptr_t fp, uintptr_t pc0,
                                      uintptr_t *out, size_t max_frames) {
	size_t n = 0;
	if (pc0 != 0 && n < max_frames)
		out[n++] = pc0;
	if (lo >= hi)
		return n;
	while (n < max_frames) {
		if (fp == 0 || (fp & (sizeof(uintptr_t) - 1u)) != 0)
			break;
		if (fp < lo || fp + 2u * sizeof(uintptr_t) > hi)
			break;
		const uintptr_t *frame = (const uintptr_t *)fp;
		uintptr_t next_fp = frame[0];
		uintptr_t ret_pc = frame[1];
		if (ret_pc == 0)
			break;
		out[n++] = ret_pc;
		if (next_fp <= fp || (next_fp - fp) > (2u << 20))
			break;
		fp = next_fp;
	}
	return n;
}

UK_NO_SANITIZE
static size_t capture_frames(const struct uk_cpu *cpu, uintptr_t fp, uintptr_t pc0, uintptr_t *out,
                             size_t max_frames) {
	uintptr_t lo = 0, hi = 0;
	if (!active_stack_bounds(cpu, fp, &lo, &hi))
		return capture_frames_in_range(0, 0, fp, pc0, out, max_frames);
	return capture_frames_in_range(lo, hi, fp, pc0, out, max_frames);
}

/* ---- Symbol formatting (wasm2c 0xHH escape decoding) ---- */

static int hex_val(char c) {
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	return -1;
}

static void decode_wasm_sym(const char *sym, char *out, size_t cap) {
	if (cap == 0)
		return;
	if (strncmp(sym, "w2c_uk_", 7) == 0)
		sym += 7;
	size_t j = 0;
	for (size_t i = 0; sym[i] != '\0' && j + 1 < cap;) {
		if (sym[i] == '0' && sym[i + 1] == 'x') {
			int hi = hex_val(sym[i + 2]);
			int lo = hi >= 0 ? hex_val(sym[i + 3]) : -1;
			if (hi >= 0 && lo >= 0) {
				unsigned ch = (unsigned)((hi << 4) | lo);
				if (ch >= 0x20u && ch <= 0x7eu) {
					out[j++] = (char)ch;
					i += 4;
					continue;
				}
			}
		}
		out[j++] = sym[i++];
	}
	out[j] = '\0';
}

static size_t append_fmt(char *buf, size_t cap, size_t off, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));

static size_t append_fmt(char *buf, size_t cap, size_t off, const char *fmt, ...) {
	if (off >= cap)
		return cap ? cap - 1 : 0;
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(buf + off, cap - off, fmt, ap);
	va_end(ap);
	if (n < 0)
		return off;
	size_t next = off + (size_t)n;
	return next >= cap ? cap - 1 : next;
}

static size_t format_frames(char *buf, size_t cap, size_t off, const uintptr_t *pcs, size_t n) {
	for (size_t i = 0; i < n && off + 1 < cap; i++) {
		uintptr_t pc = pcs[i];
		Dl_info info;
		memset(&info, 0, sizeof(info));
		if (dladdr((const void *)pc, &info) != 0 && info.dli_sname) {
			char clean[256];
			decode_wasm_sym(info.dli_sname, clean, sizeof(clean));
			uintptr_t delta = pc >= (uintptr_t)info.dli_saddr ? pc - (uintptr_t)info.dli_saddr : 0;
			off = append_fmt(buf, cap, off, "  #%02zu  0x%016lx  %s + 0x%lx\n", i,
			                 (unsigned long)pc, clean, (unsigned long)delta);
		} else if (info.dli_fname && info.dli_fbase) {
			const char *base = strrchr(info.dli_fname, '/');
			base = base ? base + 1 : info.dli_fname;
			uintptr_t delta = pc >= (uintptr_t)info.dli_fbase ? pc - (uintptr_t)info.dli_fbase : 0;
			off = append_fmt(buf, cap, off, "  #%02zu  0x%016lx  %s (+0x%lx)\n", i,
			                 (unsigned long)pc, base, (unsigned long)delta);
		} else {
			off = append_fmt(buf, cap, off, "  #%02zu  0x%016lx\n", i, (unsigned long)pc);
		}
	}
	return off;
}

/* ---- Kernel show_stack() / dump_stack() hook ---- */

size_t uk_diag_format_self(char *buf, size_t cap) {
	if (!buf || cap == 0)
		return 0;
	buf[0] = '\0';
	uintptr_t pcs[UK_DIAG_MAX_FRAMES];
	uintptr_t fp = (uintptr_t)__builtin_frame_address(0);
	size_t n = capture_frames(uk_this_cpu, fp, 0, pcs, UK_DIAG_MAX_FRAMES);
	if (n == 0)
		return append_fmt(buf, cap, 0, "  (no frames captured)\n");
	return format_frames(buf, cap, 0, pcs, n);
}

/* ---- Wasm trap hook (WASM_RT_TRAP_HANDLER) ---- */

static const char *trap_name(wasm_rt_trap_t code) {
	switch (code) {
	case WASM_RT_TRAP_NONE:
		return "none";
	case WASM_RT_TRAP_OOB:
		return "out of bounds memory access";
	case WASM_RT_TRAP_INT_OVERFLOW:
		return "integer overflow";
	case WASM_RT_TRAP_DIV_BY_ZERO:
		return "integer divide by zero";
	case WASM_RT_TRAP_INVALID_CONVERSION:
		return "invalid conversion to integer";
	case WASM_RT_TRAP_UNREACHABLE:
		return "unreachable";
	case WASM_RT_TRAP_CALL_INDIRECT:
		return "invalid call_indirect";
	case WASM_RT_TRAP_UNCAUGHT_EXCEPTION:
		return "uncaught exception";
	case WASM_RT_TRAP_UNALIGNED:
		return "atomic memory access unaligned";
	case WASM_RT_TRAP_EXHAUSTION:
		return "call stack exhausted";
	default:
		return "unknown";
	}
}

void uk_on_wasm_trap(wasm_rt_trap_t code) {
	struct uk_cpu *cpu = uk_this_cpu;
	char msg[4096];
	size_t off = 0;
	if (cpu) {
		int cur = cpu->cur_fiber;
		uint64_t task = (cur >= 0 && cur < UK_MAX_FIBERS) ? cpu->fibers[cur].task : 0;
		off = append_fmt(msg, sizeof(msg), off,
		                 "\n=== uk wasm trap: %s (code=%d) on CPU %u (fiber=%d task=0x%llx) ===\n",
		                 trap_name(code), (int)code, cpu->id, cur, (unsigned long long)task);
	} else {
		off = append_fmt(msg, sizeof(msg), off,
		                 "\n=== uk wasm trap: %s (code=%d) (no active CPU) ===\n",
		                 trap_name(code), (int)code);
	}
	uintptr_t pcs[UK_DIAG_MAX_FRAMES];
	uintptr_t fp = (uintptr_t)__builtin_frame_address(0);
	size_t n = capture_frames(cpu, fp, 0, pcs, UK_DIAG_MAX_FRAMES);
	off = format_frames(msg, sizeof(msg), off, pcs, n);
	stderr_write_all(msg, off);

	if (cpu && cpu->leave_armed) {
		uk_vm_end(cpu->vm, UK_TRAPPED, (int)code);
		uk_cpu_leave(cpu);
	}
	_exit(254);
}

/* ---- Cross-vCPU live stack dump via SIGUSR2 ---- */

static void sigusr2_handler(int sig, siginfo_t *info, void *uctx) {
	(void)sig;
	(void)info;
	struct uk_cpu *cpu = uk_this_cpu;
	if (!cpu)
		return;
	uint32_t req = atomic_load_explicit(&cpu->diag_req, memory_order_acquire);
	uintptr_t pc0 = 0, fp0 = 0;
#if defined(__linux__) && defined(__x86_64__)
	const ucontext_t *uc = (const ucontext_t *)uctx;
	pc0 = (uintptr_t)uc->uc_mcontext.gregs[REG_RIP];
	fp0 = (uintptr_t)uc->uc_mcontext.gregs[REG_RBP];
#elif defined(__linux__) && defined(__aarch64__)
	const ucontext_t *uc = (const ucontext_t *)uctx;
	pc0 = (uintptr_t)uc->uc_mcontext.pc;
	fp0 = (uintptr_t)uc->uc_mcontext.regs[29];
#elif defined(__APPLE__) && defined(__aarch64__)
	const ucontext_t *uc = (const ucontext_t *)uctx;
	pc0 = (uintptr_t)uc->uc_mcontext->__ss.__pc;
	fp0 = (uintptr_t)uc->uc_mcontext->__ss.__fp;
#elif defined(__APPLE__) && defined(__x86_64__)
	const ucontext_t *uc = (const ucontext_t *)uctx;
	pc0 = (uintptr_t)uc->uc_mcontext->__ss.__rip;
	fp0 = (uintptr_t)uc->uc_mcontext->__ss.__rbp;
#else
	(void)uctx;
#endif
	cpu->diag_snap.nr_pcs =
	    capture_frames(cpu, fp0, pc0, cpu->diag_snap.pcs, UK_DIAG_MAX_FRAMES);
	int cur = cpu->cur_fiber;
	cpu->diag_snap.cur_fiber = cur;
	cpu->diag_snap.task = (cur >= 0 && cur < UK_MAX_FIBERS) ? cpu->fibers[cur].task : 0;
	cpu->diag_snap.park_addr = atomic_load_explicit(&cpu->park_addr, memory_order_relaxed);
	atomic_store_explicit(&cpu->diag_ack, req, memory_order_release);
}

void uk_diag_install(void) {
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = sigusr2_handler;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = SA_SIGINFO | SA_RESTART;
	if (sigaction(SIGUSR2, &sa, NULL) == 0)
		atomic_store_explicit(&diag_sigusr2_installed, true, memory_order_release);
}

static const char *cpu_state_name(uint32_t st) {
	switch (st) {
	case UK_CPU_OFF:
		return "off";
	case UK_CPU_RUNNING:
		return "running";
	case UK_CPU_DEAD:
		return "dead";
	default:
		return "?";
	}
}

void kw_w2c_dump_state(kw_w2c_vm_t *vm, const char *reason) {
	if (!vm)
		return;
	char buf[8192];
	size_t off = append_fmt(buf, sizeof(buf), 0,
	                        "\n=== uk diag (%s): cpus=%u ending=%d ===\n",
	                        reason ? reason : "dump", vm->num_cpus,
	                        atomic_load_explicit(&vm->ending, memory_order_acquire));
	stderr_write_all(buf, off);

	bool have_sig = atomic_load_explicit(&diag_sigusr2_installed, memory_order_acquire);
	for (uint32_t i = 0; i < vm->num_cpus; i++) {
		struct uk_cpu *cpu = vm->cpus[i];
		if (!cpu)
			continue;
		uint32_t st = atomic_load_explicit(&cpu->state, memory_order_acquire);
		uint64_t park = atomic_load_explicit(&cpu->park_addr, memory_order_acquire);
		int cur = cpu->cur_fiber;
		uint64_t task = (cur >= 0 && cur < UK_MAX_FIBERS) ? cpu->fibers[cur].task : 0;

		off = 0;
		if (park == UK_NOT_PARKED) {
			off = append_fmt(buf, sizeof(buf), off,
			                 "CPU %u [%s] fiber=%d task=0x%llx park=none\n", i,
			                 cpu_state_name(st), cur, (unsigned long long)task);
		} else {
			off = append_fmt(buf, sizeof(buf), off,
			                 "CPU %u [%s] fiber=%d task=0x%llx park=0x%llx\n", i,
			                 cpu_state_name(st), cur, (unsigned long long)task,
			                 (unsigned long long)park);
		}

		if (st == UK_CPU_RUNNING && cpu->host_thread_valid && have_sig) {
			uint32_t req = atomic_fetch_add_explicit(&cpu->diag_req, 1u, memory_order_acq_rel) + 1u;
			int krc = pthread_kill(cpu->host_thread, SIGUSR2);
			if (krc != 0) {
				off = append_fmt(buf, sizeof(buf), off,
				                 "  (stack capture unavailable: pthread_kill=%d)\n", krc);
			} else {
				bool got = false;
				for (int wait = 0; wait < 200; wait++) {
					if (atomic_load_explicit(&cpu->diag_ack, memory_order_acquire) == req) {
						got = true;
						break;
					}
					nanosleep(&(struct timespec){0, 1000000}, NULL);
				}
				if (got) {
					off = format_frames(buf, sizeof(buf), off, cpu->diag_snap.pcs,
					                    cpu->diag_snap.nr_pcs);
				} else {
					off = append_fmt(buf, sizeof(buf), off,
					                 "  (stack capture timed out after 200ms)\n");
				}
			}
		}
		stderr_write_all(buf, off);

		/* When the CPU is parked, dump its suspended fibers' saved stacks so deadlocked
		 * guest threads (waiting in futex/nanosleep/mutex/etc.) are immediately visible. */
		if (st == UK_CPU_RUNNING && park != UK_NOT_PARKED) {
			uint32_t shown = 0;
			for (int fidx = 0; fidx < UK_MAX_FIBERS && shown < 64; fidx++) {
				const struct fiber *f = &cpu->fibers[fidx];
				if (fidx == cur || !f->used || f->dead || !f->stack)
					continue;
				uintptr_t lo = (uintptr_t)f->stack + cpu->vm->page_size;
				uintptr_t hi = (uintptr_t)f->stack + f->stack_len;
#if defined(__x86_64__)
				uintptr_t fp = (uintptr_t)f->ctx.rbp;
				uintptr_t pc = (uintptr_t)f->ctx.rip;
#elif defined(__aarch64__)
				uintptr_t fp = (uintptr_t)f->ctx.fp;
				uintptr_t pc = (uintptr_t)f->ctx.lr;
#endif
				uintptr_t fpcs[24];
				size_t fn = capture_frames_in_range(lo, hi, fp, pc, fpcs, 24);
				/* Skip idle kthreads unless needed so user/blocked tasks fit in the dump. */
				bool boring = false;
				for (size_t k = 0; k < fn; k++) {
					Dl_info info;
					if (dladdr((const void *)fpcs[k], &info) != 0 && info.dli_sname) {
						if (strstr(info.dli_sname, "smpboot_thread_fn") ||
						    strstr(info.dli_sname, "worker_thread") ||
						    strstr(info.dli_sname, "rescuer_thread") ||
						    strstr(info.dli_sname, "kthread_worker_fn") ||
						    strstr(info.dli_sname, "devtmpfs_work_loop") ||
						    strstr(info.dli_sname, "rcu_gp_kthread") ||
						    strstr(info.dli_sname, "kswapd") ||
						    strstr(info.dli_sname, "kcompactd") ||
						    strstr(info.dli_sname, "kauditd") ||
						    strstr(info.dli_sname, "khugepaged") ||
						    strstr(info.dli_sname, "kthreadd") ||
						    strstr(info.dli_sname, "watchdog") ||
						    strstr(info.dli_sname, "oom_reaper") ||
						    strstr(info.dli_sname, "irq_thread")) {
							boring = true;
							break;
						}
					}
				}
				if (boring)
					continue;
				shown++;
				off = append_fmt(buf, sizeof(buf), 0, "  [suspended fiber=%d task=0x%llx]\n",
				                 fidx, (unsigned long long)f->task);
				off = format_frames(buf, sizeof(buf), off, fpcs, fn);
				stderr_write_all(buf, off);
			}
		}
	}
}

/* ---- Watchdog & SIGUSR1 on-demand dumper ---- */

static _Atomic bool sigusr1_pending = false;

static void sigusr1_handler(int sig) {
	(void)sig;
	atomic_store_explicit(&sigusr1_pending, true, memory_order_release);
}

void uk_diag_install_sigusr1(void) {
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = sigusr1_handler;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = SA_RESTART;
	(void)sigaction(SIGUSR1, &sa, NULL);
}

static uint64_t monotonic_ms(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static void *watchdog_thread_main(void *arg) {
	struct kw_w2c_vm *vm = arg;
	uint64_t start_ms = monotonic_ms();
	uint64_t limit_ms = vm->watchdog_secs ? (uint64_t)vm->watchdog_secs * 1000u : 0;

	while (!atomic_load_explicit(&vm->watchdog_stop, memory_order_acquire)) {
		if (atomic_exchange_explicit(&sigusr1_pending, false, memory_order_acq_rel))
			kw_w2c_dump_state(vm, "SIGUSR1");

		if (limit_ms > 0 && monotonic_ms() - start_ms >= limit_ms) {
			kw_w2c_dump_state(vm, "watchdog timeout");
			uk_vm_end(vm, UK_STOPPED, 0);
			/* Give CPUs 2s to unwind cleanly; if one is stuck in pure wasm, exit hard. */
			for (int i = 0; i < 20; i++) {
				if (atomic_load_explicit(&vm->watchdog_stop, memory_order_acquire))
					return NULL;
				nanosleep(&(struct timespec){0, 100000000}, NULL);
			}
			_exit(124);
		}
		nanosleep(&(struct timespec){0, 100000000}, NULL);
	}
	return NULL;
}

void kw_w2c_set_watchdog(kw_w2c_vm_t *vm, uint32_t secs) {
	if (vm)
		vm->watchdog_secs = secs;
}

void uk_diag_watchdog_start(struct kw_w2c_vm *vm) {
	if (!vm)
		return;
	if (vm->watchdog_secs == 0) {
		const char *env = getenv("CLADEFS_UK_WATCHDOG_SECS");
		if (env && env[0]) {
			unsigned long v = strtoul(env, NULL, 10);
			if (v > 0 && v <= 86400ul)
				vm->watchdog_secs = (uint32_t)v;
		}
	}
	if (vm->watchdog_secs == 0 && !vm->enable_sigusr1_dump)
		return;
	atomic_store_explicit(&vm->watchdog_stop, false, memory_order_release);
	if (pthread_create(&vm->watchdog_thread, NULL, watchdog_thread_main, vm) == 0)
		vm->watchdog_started = true;
}

void uk_diag_watchdog_stop(struct kw_w2c_vm *vm) {
	if (!vm || !vm->watchdog_started)
		return;
	atomic_store_explicit(&vm->watchdog_stop, true, memory_order_release);
	pthread_join(vm->watchdog_thread, NULL);
	vm->watchdog_started = false;
}
