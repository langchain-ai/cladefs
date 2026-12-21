// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors. All rights reserved.
//
// CPUs' sleeps and wakeups: wasm's memory.atomic.wait and notify, and CPU 0's idle.
//
// A CPU sleeps in its own parking slot, never on the guest's word: it says which guest address
// it waits for (park_addr) and sleeps on its slot's count (park_seq), which a waker bumps. The
// guest's waiters are its CPUs alone (one thread each), so a notify looks at every CPU's slot
// (32 at most) and wakes those parked on its address. That gives what a futex on guest memory
// can't: the VM's end wakes every sleeping CPU (uk_unpark_all) without knowing what each waits
// for, and no wakeup is lost between a CPU's last look at the guest's word and its sleep, as the
// count it sleeps on changes with every wakeup.

#include "host.h"

#include <errno.h>
#include <time.h>

#if defined(__linux__)
#include <linux/futex.h>
#include <sys/syscall.h>
#include <unistd.h>
#elif defined(__APPLE__)
#include <mach/mach_time.h>
#include <os/os_sync_wait_on_address.h>
#endif

/* A wait shorter than this spins first: IPIs and lock handoffs come back in well under it. */
#define UK_SPIN_NS 2000u

static uint64_t now_ns(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

static inline void cpu_relax(void) {
#if defined(__x86_64__)
	__builtin_ia32_pause();
#elif defined(__aarch64__)
	__asm__ volatile("yield");
#endif
}

/* Sleep while *seq == seen, for at most ns (UINT64_MAX: no bound). */
static void seq_sleep(_Atomic uint32_t *seq, uint32_t seen, uint64_t ns) {
#if defined(__linux__)
	struct timespec ts, *tsp = NULL;
	if (ns != UINT64_MAX) {
		ts.tv_sec = (time_t)(ns / 1000000000u);
		ts.tv_nsec = (long)(ns % 1000000000u);
		tsp = &ts;
	}
	/* EINTR, EAGAIN and ETIMEDOUT all send the caller back to look again. */
	(void)syscall(SYS_futex, (uint32_t *)seq, FUTEX_WAIT_PRIVATE, seen, tsp, NULL, 0);
#elif defined(__APPLE__)
	if (ns == UINT64_MAX) {
		(void)os_sync_wait_on_address((void *)seq, seen, sizeof(uint32_t),
		                              OS_SYNC_WAIT_ON_ADDRESS_NONE);
		return;
	}
	/* The timeout is in mach_absolute_time()'s units. */
	mach_timebase_info_data_t tb;
	(void)mach_timebase_info(&tb);
	uint64_t ticks = ns / tb.numer * tb.denom + (ns % tb.numer) * tb.denom / tb.numer;
	(void)os_sync_wait_on_address_with_timeout((void *)seq, seen, sizeof(uint32_t),
	                                           OS_SYNC_WAIT_ON_ADDRESS_NONE,
	                                           OS_CLOCK_MACH_ABSOLUTE_TIME, ticks ? ticks : 1);
#endif
}

static void seq_wake(_Atomic uint32_t *seq) {
	atomic_fetch_add_explicit(seq, 1, memory_order_seq_cst);
#if defined(__linux__)
	(void)syscall(SYS_futex, (uint32_t *)seq, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
#elif defined(__APPLE__)
	(void)os_sync_wake_by_address_any((void *)seq, sizeof(uint32_t),
	                                  OS_SYNC_WAKE_BY_ADDRESS_NONE);
#endif
}

static uint64_t guest_load(struct kw_w2c_vm *vm, uint64_t addr, bool wide) {
	uint8_t *p = (uint8_t *)(uintptr_t)vm->env.mem.data + addr;
	return wide ? atomic_load_explicit((_Atomic uint64_t *)p, memory_order_seq_cst)
	            : atomic_load_explicit((_Atomic uint32_t *)p, memory_order_seq_cst);
}

uint32_t uk_park(struct uk_cpu *cpu, uint64_t addr, uint64_t expected, bool wide,
                 int64_t timeout_ns) {
	struct kw_w2c_vm *vm = cpu->vm;
	uk_cpu_check_end(cpu);
	if (guest_load(vm, addr, wide) != expected)
		return 1;
	if (timeout_ns == 0)
		return 2;
	uint64_t start = now_ns();
	uint64_t deadline = timeout_ns < 0 ? UINT64_MAX : start + (uint64_t)timeout_ns;

	uint32_t seen = atomic_load_explicit(&cpu->park_seq, memory_order_seq_cst);
	atomic_store_explicit(&cpu->park_addr, addr, memory_order_seq_cst);
	/*
	 * From here a notify on addr bumps the count seen above. One that came before this point
	 * changed the word first (the kernel's notifies follow a store to it), which the looks below
	 * see; one after it bumps the count, so that the sleep returns at once.
	 */
	uint32_t result;
	for (;;) {
		if (uk_vm_ending(vm)) {
			atomic_store_explicit(&cpu->park_addr, UK_NOT_PARKED, memory_order_seq_cst);
			uk_cpu_leave(cpu);
		}
		if (atomic_load_explicit(&cpu->park_seq, memory_order_seq_cst) != seen ||
		    guest_load(vm, addr, wide) != expected) {
			result = 0;
			break;
		}
		uint64_t now = now_ns();
		if (now >= deadline) {
			result = 2;
			break;
		}
		/* Spin a little first: most wakeups come within it. */
		if (now - start < UK_SPIN_NS) {
			for (unsigned i = 0; i < 64; i++)
				cpu_relax();
			continue;
		}
		seq_sleep(&cpu->park_seq, seen, deadline == UINT64_MAX ? UINT64_MAX : deadline - now);
	}
	atomic_store_explicit(&cpu->park_addr, UK_NOT_PARKED, memory_order_seq_cst);
	return result;
}

uint32_t uk_unpark(struct kw_w2c_vm *vm, uint64_t addr, uint32_t count) {
	uint32_t woken = 0;
	for (uint32_t i = 0; i < vm->num_cpus && woken < count; i++) {
		struct uk_cpu *cpu = vm->cpus[i];
		if (!cpu)
			continue;
		if (atomic_load_explicit(&cpu->park_addr, memory_order_seq_cst) != addr)
			continue;
		seq_wake(&cpu->park_seq);
		woken++;
	}
	return woken;
}

void uk_unpark_all(struct kw_w2c_vm *vm) {
	for (uint32_t i = 0; i < vm->num_cpus; i++) {
		struct uk_cpu *cpu = vm->cpus[i];
		if (cpu)
			seq_wake(&cpu->park_seq);
	}
}

/*
 * wasm's waits and notifies, which the runtime has checked for bounds and alignment. Only CPUs
 * run guest code, so the caller is one.
 */
static struct uk_cpu *calling_cpu(void) {
	struct uk_cpu *cpu = uk_this_cpu;
	if (!cpu)
		wasm_rt_trap(WASM_RT_TRAP_UNREACHABLE);
	return cpu;
}

static uint32_t wait32(wasm_rt_shared_memory_t *mem, uint64_t addr, uint32_t expected,
                       int64_t timeout_ns) {
	(void)mem;
	return uk_park(calling_cpu(), addr, expected, false, timeout_ns);
}

static uint32_t wait64(wasm_rt_shared_memory_t *mem, uint64_t addr, uint64_t expected,
                       int64_t timeout_ns) {
	(void)mem;
	return uk_park(calling_cpu(), addr, expected, true, timeout_ns);
}

/*
 * A notify needs no CPU: the module's start function (__wasm_init_memory, as CPU 0's instance is
 * made) notifies before any runs. The memory is its VM's: the first field of its environment.
 */
static uint32_t notify(wasm_rt_shared_memory_t *mem, uint64_t addr, uint32_t count) {
	struct w2c_env *env = (struct w2c_env *)(void *)mem;
	return uk_unpark(env->vm, addr, count);
}

void uk_park_install(void) {
	wasm_rt_set_det_atomic_hooks(wait32, wait64, notify);
}
