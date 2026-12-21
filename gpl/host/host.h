// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors. All rights reserved.
// Derived from unkernel's unikernel/tools/wasm2c-host.c, Copyright (C) 2026 unkernel
// contributors, under the MIT license (gpl/unkernel/LICENSE-MIT).
//
// The host's state, shared by its parts: the VM (devices, memory, how it ended) and its CPUs
// (each a thread with an instance of the module, its tasks' fibers, and a slot where it sleeps).
//
// A CPU is a host thread, as arch/wasm's SMP expects: each has its own instance (globals such as
// current, __stack_pointer and kw_irq_word), all over one linear memory, which the threads share
// by being threads of one process (no MAP_SHARED needed). The kernel calls the device imports
// from CPU 0 alone; the rest (clocks, the console, its tasks' fibers, waits) come from any CPU.

#ifndef CLADEFS_UK_HOST_INTERNAL_H
#define CLADEFS_UK_HOST_INTERNAL_H

#if defined(__APPLE__)
#define _XOPEN_SOURCE 700
#define _DARWIN_C_SOURCE 1
#else
#define _GNU_SOURCE
#endif

#include <pthread.h>
#include <setjmp.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "uk.h"
#include "uk_host.h"
#include "wasm-rt-exceptions.h"
#include "wasm-rt-impl.h"

/* Linux errnos the host returns to the guest. */
#define KW_EIO        5
#define KW_EAGAIN     11
#define KW_EACCES     13
#define KW_ENODEV     19
#define KW_EINVAL     22
#define KW_EROFS      30
#define KW_ENOSYS     38
#define KW_EOPNOTSUPP 95

#define UK_MAX_FIBERS    1024
#define UK_FIBER_STACK   (1u << 20)
#define UK_CPU_STACK     (8u << 20)
#define UK_VSOCK_RX_MAX_PACKETS 4096
#define UK_VSOCK_RX_MAX_BYTES   (32u << 20)
#define UK_DIAG_MAX_FRAMES 64

struct uk_diag_snap {
	uintptr_t pcs[UK_DIAG_MAX_FRAMES];
	size_t nr_pcs;
	uint64_t task;
	uint64_t park_addr;
	int cur_fiber;
};

/* ---- Fibers: a task's host stack (arch/wasm switches tasks by switching them) ---- */

#if defined(__x86_64__)
struct fiber_ctx {
	uint64_t rbx, rbp, r12, r13, r14, r15, rsp, rip;
};
#elif defined(__aarch64__)
struct fiber_ctx {
	uint64_t x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, fp, lr, sp;
	uint64_t d8, d9, d10, d11, d12, d13, d14, d15;
};
#else
#error "the host switches fibers on x86-64 and aarch64 alone"
#endif

struct fiber {
	u64 task;
	struct fiber_ctx ctx;
	void *stack;
	size_t stack_len;
	WASM_RT_UNWIND_TARGET *unwind;
	void *asan_fake_stack;
	void *tsan_fiber;
	bool used;
	bool dead;
};

/* ---- wasm2c's import environments: each names its CPU, and through it the VM ---- */

struct kw_w2c_vm;
struct uk_cpu;

/* mem first: park.c's notify finds the VM from the memory alone. */
struct w2c_env {
	wasm_rt_shared_memory_t mem;
	struct kw_w2c_vm *vm;
};

struct w2c_unkernel {
	struct uk_cpu *cpu;
};

struct w2c_wasi__snapshot__preview1 {
	struct uk_cpu *cpu;
};

/* A CPU's life: started by wasm_cpu_start(), ended by the VM's end or its own offlining. */
enum uk_cpu_state {
	UK_CPU_OFF = 0,
	UK_CPU_RUNNING,
	UK_CPU_DEAD, /* offlined (wasm_uk_cpu_dead); its thread has ended or is ending */
};

/* The guest address a CPU sleeps on in its parking slot, when it sleeps on none. */
#define UK_NOT_PARKED UINT64_MAX

struct uk_cpu {
	struct kw_w2c_vm *vm;
	uint32_t id;

	struct w2c_unkernel uk_env;
	struct w2c_wasi__snapshot__preview1 wasi_env;
	w2c_uk inst;
	bool instantiated;

	/* A secondary CPU's thread and the idle task it enters with. */
	pthread_t thread;
	bool joinable;
	u64 idle_task;
	_Atomic uint32_t state; /* enum uk_cpu_state */

	/*
	 * Its parking slot (park.c): the guest address it sleeps on, and a count that a waker bumps
	 * (and futex-wakes) to end the sleep. A CPU sleeps on its own count, never on guest memory,
	 * so that the VM's end reaches every sleeping CPU without knowing what it waits for.
	 */
	_Atomic uint64_t park_addr;
	_Atomic uint32_t park_seq;

	/* Its tasks' fibers (cpu.c). */
	struct fiber fibers[UK_MAX_FIBERS];
	int cur_fiber;
	u64 switch_prev_result;
	u64 boot_prev;
	u64 boot_next;

	/* Where an exit, a stop or an offlining leaves the CPU's guest code. */
	sigjmp_buf leave;
	bool leave_armed;

	/* Live diagnostics (diag.c): host thread, stack bounds, and SIGUSR2 capture slot. */
	pthread_t host_thread;
	bool host_thread_valid;
	uintptr_t thread_stack_lo;
	uintptr_t thread_stack_hi;
	_Atomic uint32_t diag_req;
	_Atomic uint32_t diag_ack;
	struct uk_diag_snap diag_snap;
};

/* How the VM ended: the first CPU to end it says. */
enum uk_end {
	UK_RUNNING = 0,
	UK_EXITED,  /* proc_exit, or _start returned (exit code 0) */
	UK_TRAPPED, /* a CPU's wasm trapped */
	UK_STOPPED, /* kw_w2c_request_stop() */
};

struct vsock_pkt {
	struct vsock_pkt *next;
	uint32_t len;
	uint8_t data[];
};

struct kw_w2c_vm {
	struct w2c_env env;
	void *mem_base;
	uint64_t ram_bytes;
	uint64_t reserved_bytes;
	size_t page_size;

	uint32_t num_cpus;
	struct uk_cpu *cpus[KW_W2C_MAX_CPUS];
	/* Serializes CPU start and teardown (cpu.c). */
	pthread_mutex_t cpus_mu;
	bool ran;

	/* CPU 0's word of pending interrupts (wasm_host_irqs), where the host raises device bits. */
	uint64_t irq_word_addr;
	/* __wasm_init_memory_flag, which the kernel keeps out of its allocator (0: none). */
	uint64_t init_flag_addr;

	char cmdline[16384];

	kw_w2c_blk_ops_t disks[KW_W2C_MAX_DISKS];
	size_t num_disks;

	kw_w2c_dax_ops_t dax_devs[KW_W2C_MAX_DAX_DEVS];
	size_t num_dax_devs;
	_Atomic uint32_t dax_changed_mask;
	pthread_mutex_t dax_mu;
#ifdef WASM_RT_DAX
	wasm_rt_dax_quiesce_t dax_quiesce;
	pthread_mutex_t dax_quiesce_mu;
	pthread_cond_t dax_quiesce_cv;
#endif

	bool vsock_enabled;
	kw_w2c_vsock_ops_t vsock_ops;
	pthread_mutex_t vsock_mu;
	struct vsock_pkt *vsock_rx_head;
	struct vsock_pkt *vsock_rx_tail;
	size_t vsock_rx_count;
	size_t vsock_rx_bytes;

	void (*console_write)(void *ctx, const uint8_t *data, size_t len);
	void *console_ctx;
	pthread_mutex_t console_mu;

	/* How it ended (vm.c: uk_vm_end), set once. */
	_Atomic int ending;
	pthread_mutex_t end_mu;
	enum uk_end end;
	int exit_code;
	int trap_code;

	/* Optional watchdog / SIGUSR1 state dumper (diag.c). */
	uint32_t watchdog_secs;
	bool enable_sigusr1_dump;
	pthread_t watchdog_thread;
	bool watchdog_started;
	_Atomic bool watchdog_stop;
};

/* The CPU whose guest code this thread runs (NULL on any other thread). */
extern _Thread_local struct uk_cpu *uk_this_cpu;

/* ---- memory.c: the guest's linear memory ---- */

uint8_t *uk_mem(struct kw_w2c_vm *vm, uint64_t addr, size_t len, bool is_write);
static inline uint8_t *uk_mem_rw(struct kw_w2c_vm *vm, uint64_t addr, size_t len) {
	return uk_mem(vm, addr, len, true);
}
static inline const uint8_t *uk_mem_ro(struct kw_w2c_vm *vm, uint64_t addr, size_t len) {
	return uk_mem(vm, addr, len, false);
}
static inline uint32_t uk_read_u32(struct kw_w2c_vm *vm, uint64_t addr) {
	uint32_t v;
	memcpy(&v, uk_mem_ro(vm, addr, 4), 4);
	return v;
}
static inline uint64_t uk_read_u64(struct kw_w2c_vm *vm, uint64_t addr) {
	uint64_t v;
	memcpy(&v, uk_mem_ro(vm, addr, 8), 8);
	return v;
}
static inline uint16_t uk_read_u16(struct kw_w2c_vm *vm, uint64_t addr) {
	uint16_t v;
	memcpy(&v, uk_mem_ro(vm, addr, 2), 2);
	return v;
}
static inline void uk_write_u32(struct kw_w2c_vm *vm, uint64_t addr, uint32_t v) {
	memcpy(uk_mem_rw(vm, addr, 4), &v, 4);
}
static inline void uk_write_u64(struct kw_w2c_vm *vm, uint64_t addr, uint64_t v) {
	memcpy(uk_mem_rw(vm, addr, 8), &v, 8);
}
int uk_memory_reserve(struct kw_w2c_vm *vm, uint64_t ram_bytes, uint64_t reserved_bytes);
void uk_memory_release(struct kw_w2c_vm *vm);

/* ---- park.c: CPUs' sleeps and wakeups ---- */

/* Sleep while the u32 (u64 when wide) at addr holds expected, until timeout_ns (-1: none): 0
 * woken, 1 not equal at the start, 2 timed out. Leaves the CPU if the VM ends meanwhile. */
uint32_t uk_park(struct uk_cpu *cpu, uint64_t addr, uint64_t expected, bool wide,
                 int64_t timeout_ns);
/* Wake up to count CPUs sleeping on addr; the number woken. */
uint32_t uk_unpark(struct kw_w2c_vm *vm, uint64_t addr, uint32_t count);
/* Wake every sleeping CPU, to see the VM's end. */
void uk_unpark_all(struct kw_w2c_vm *vm);
/* Route wasm's memory.atomic.wait/notify through the parking slots. */
void uk_park_install(void);

/* ---- vm.c: the VM's end ---- */

/* End the VM (the first call says how), and wake every CPU to leave. */
void uk_vm_end(struct kw_w2c_vm *vm, enum uk_end end, int code);
static inline bool uk_vm_ending(const struct kw_w2c_vm *vm) {
	return atomic_load_explicit(&vm->ending, memory_order_acquire) != 0;
}
/* Leave this CPU's guest code: to kw_w2c_run() on CPU 0, to its thread's end elsewhere. */
_Noreturn void uk_cpu_leave(struct uk_cpu *cpu);
/* Leave if the VM is ending. */
static inline void uk_cpu_check_end(struct uk_cpu *cpu) {
	if (uk_vm_ending(cpu->vm))
		uk_cpu_leave(cpu);
}
/* Raise a host interrupt bit on CPU 0. */
void uk_raise_irq(struct kw_w2c_vm *vm, uint32_t irq_bit);

/* ---- cpu.c: CPUs and their fibers ---- */

struct uk_cpu *uk_cpu_new(struct kw_w2c_vm *vm, uint32_t id);
void uk_cpu_free(struct uk_cpu *cpu);
void uk_cpu_free_fibers(struct uk_cpu *cpu);
void uk_cpu_prepare_leave(struct uk_cpu *cpu);
void uk_cpu_after_leave(struct uk_cpu *cpu);
/* After CPU 0 left: end and join every other CPU's thread. */
void uk_cpus_join(struct kw_w2c_vm *vm);

/* ---- devices.c ---- */

void uk_vsock_drain(struct kw_w2c_vm *vm);
void uk_dax_idle(struct kw_w2c_vm *vm);

/* ---- diag.c: stack traces, trap handler, watchdog ---- */

void uk_diag_install(void);
void uk_diag_install_sigusr1(void);
void uk_diag_record_thread_stack(struct uk_cpu *cpu);
size_t uk_diag_format_self(char *buf, size_t cap);
void uk_diag_watchdog_start(struct kw_w2c_vm *vm);
void uk_diag_watchdog_stop(struct kw_w2c_vm *vm);
void uk_on_wasm_trap(wasm_rt_trap_t code);

#endif /* CLADEFS_UK_HOST_INTERNAL_H */
