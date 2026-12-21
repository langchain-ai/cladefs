// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors. All rights reserved.
// Derived from unkernel's unikernel/tools/wasm2c-host.c, Copyright (C) 2026 unkernel
// contributors, under the MIT license (gpl/unkernel/LICENSE-MIT).
//
// CPUs and their tasks' fibers.
//
// arch/wasm's SMP (its SMP notes, wasm_cpu_start()): CPU 0 boots on the thread that runs the VM;
// __cpu_up() asks the host for each other CPU, which gets a thread and a new instance of the
// module over the same memory, and enters at kw_secondary_entry with its idle task. A task's
// stack is a fiber of the CPU that started it, and stays on that CPU until the kernel moves the
// task where nothing on its stack is needed again; then the CPU holding the old stack drops it
// (wasm_stack_drop()). So each CPU has fibers of its own, and switches only among them.

#include "host.h"

#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#if defined(__SANITIZE_ADDRESS__)
#define UK_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define UK_ASAN 1
#endif
#endif

#if defined(__SANITIZE_THREAD__)
#define UK_TSAN 1
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define UK_TSAN 1
#endif
#endif

#ifdef UK_ASAN
#include <sanitizer/common_interface_defs.h>
#define UK_NO_ASAN __attribute__((no_sanitize("address")))
#else
#define UK_NO_ASAN
#endif

#ifdef UK_TSAN
#include <sanitizer/tsan_interface.h>
#endif

_Thread_local struct uk_cpu *uk_this_cpu;

/* ---- Fiber switches ---- */

#if defined(__x86_64__)
__attribute__((naked, noinline)) static void fiber_swap(struct fiber_ctx *prev,
                                                        struct fiber_ctx *next) {
	__asm__ volatile(
		"movq %rbx,  0(%rdi)\n\t"
		"movq %rbp,  8(%rdi)\n\t"
		"movq %r12, 16(%rdi)\n\t"
		"movq %r13, 24(%rdi)\n\t"
		"movq %r14, 32(%rdi)\n\t"
		"movq %r15, 40(%rdi)\n\t"
		"leaq 8(%rsp), %rax\n\t"
		"movq %rax, 48(%rdi)\n\t"
		"movq (%rsp), %rax\n\t"
		"movq %rax, 56(%rdi)\n\t"
		"movq  0(%rsi), %rbx\n\t"
		"movq  8(%rsi), %rbp\n\t"
		"movq 16(%rsi), %r12\n\t"
		"movq 24(%rsi), %r13\n\t"
		"movq 32(%rsi), %r14\n\t"
		"movq 40(%rsi), %r15\n\t"
		"movq 48(%rsi), %rsp\n\t"
		"jmpq *56(%rsi)\n\t");
}
#elif defined(__aarch64__)
__attribute__((naked, noinline)) static void fiber_swap(struct fiber_ctx *prev,
                                                        struct fiber_ctx *next) {
	__asm__ volatile(
		"stp x19, x20, [x0, #0]\n\t"
		"stp x21, x22, [x0, #16]\n\t"
		"stp x23, x24, [x0, #32]\n\t"
		"stp x25, x26, [x0, #48]\n\t"
		"stp x27, x28, [x0, #64]\n\t"
		"stp x29, x30, [x0, #80]\n\t"
		"mov x9, sp\n\t"
		"str x9, [x0, #96]\n\t"
		"stp d8,  d9,  [x0, #104]\n\t"
		"stp d10, d11, [x0, #120]\n\t"
		"stp d12, d13, [x0, #136]\n\t"
		"stp d14, d15, [x0, #152]\n\t"
		"ldp x19, x20, [x1, #0]\n\t"
		"ldp x21, x22, [x1, #16]\n\t"
		"ldp x23, x24, [x1, #32]\n\t"
		"ldp x25, x26, [x1, #48]\n\t"
		"ldp x27, x28, [x1, #64]\n\t"
		"ldp x29, x30, [x1, #80]\n\t"
		"ldr x9, [x1, #96]\n\t"
		"mov sp, x9\n\t"
		"ldp d8,  d9,  [x1, #104]\n\t"
		"ldp d10, d11, [x1, #120]\n\t"
		"ldp d12, d13, [x1, #136]\n\t"
		"ldp d14, d15, [x1, #152]\n\t"
		"ret\n\t");
}
#endif

static void fiber_release(struct uk_cpu *cpu, int i) {
	struct fiber *f = &cpu->fibers[i];
#ifdef UK_TSAN
	if (f->stack && f->tsan_fiber)
		__tsan_destroy_fiber(f->tsan_fiber);
#endif
	if (f->stack)
		munmap(f->stack, f->stack_len);
	memset(f, 0, sizeof(*f));
}

static int find_fiber(struct uk_cpu *cpu, u64 task) {
	for (int i = 0; i < UK_MAX_FIBERS; i++) {
		const struct fiber *f = &cpu->fibers[i];
		if (f->used && !f->dead && f->task == task)
			return i;
	}
	return -1;
}

static void reap_dead_fibers(struct uk_cpu *cpu) {
	for (int i = 0; i < UK_MAX_FIBERS; i++) {
		if (i != cpu->cur_fiber && cpu->fibers[i].used && cpu->fibers[i].dead)
			fiber_release(cpu, i);
	}
}

void uk_cpu_free_fibers(struct uk_cpu *cpu) {
	for (int i = 0; i < UK_MAX_FIBERS; i++) {
		if (cpu->fibers[i].used)
			fiber_release(cpu, i);
	}
	cpu->cur_fiber = -1;
}

/* A fiber for task; with a stack (a guard page below it) unless it is the thread's own. */
static int alloc_fiber(struct uk_cpu *cpu, u64 task, bool need_stack) {
	reap_dead_fibers(cpu);
	for (int i = 0; i < UK_MAX_FIBERS; i++) {
		struct fiber *f = &cpu->fibers[i];
		if (f->used)
			continue;
		memset(f, 0, sizeof(*f));
		f->used = true;
		f->task = task;
		if (need_stack) {
			size_t len = UK_FIBER_STACK + cpu->vm->page_size;
			void *mem = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
			                 -1, 0);
			if (mem == MAP_FAILED) {
				f->used = false;
				wasm_rt_trap(WASM_RT_TRAP_EXHAUSTION);
			}
			if (mprotect(mem, cpu->vm->page_size, PROT_NONE) != 0) {
				munmap(mem, len);
				f->used = false;
				wasm_rt_trap(WASM_RT_TRAP_EXHAUSTION);
			}
			f->stack = mem;
			f->stack_len = len;
#ifdef UK_TSAN
			f->tsan_fiber = __tsan_create_fiber(0);
#endif
		}
#ifdef UK_TSAN
		else {
			f->tsan_fiber = __tsan_get_current_fiber();
		}
#endif
		return i;
	}
	wasm_rt_trap(WASM_RT_TRAP_EXHAUSTION);
}

#ifdef UK_ASAN
static void fiber_stack_range(const struct uk_cpu *cpu, int idx, const void **bottom,
                              size_t *size) {
	const struct fiber *f = &cpu->fibers[idx];
	if (f->stack) {
		*bottom = (const char *)f->stack + cpu->vm->page_size;
		*size = f->stack_len - cpu->vm->page_size;
	} else {
		*bottom = (const void *)cpu->thread_stack_lo;
		*size = cpu->thread_stack_hi > cpu->thread_stack_lo
		            ? cpu->thread_stack_hi - cpu->thread_stack_lo
		            : 0;
	}
}
#endif

/* A new task's first run: as if it returned from the switch that made it (ret_from_fork). */
static void fiber_trampoline(void) {
#ifdef UK_ASAN
	__sanitizer_finish_switch_fiber(NULL, NULL, NULL);
#endif
	struct uk_cpu *cpu = uk_this_cpu;
	wasm_rt_set_unwind_target(NULL);
	reap_dead_fibers(cpu);
	w2c_uk_ret_from_fork(&cpu->inst, cpu->boot_prev, cpu->boot_next);
	wasm_rt_trap(WASM_RT_TRAP_UNREACHABLE);
}

u64 w2c_unkernel_wasm_switch_to(struct w2c_unkernel *uk, u64 prev, u64 next, u32 is_new,
                                u32 prev_dead) {
	struct uk_cpu *cpu = uk->cpu;
	if (cpu->cur_fiber < 0)
		cpu->cur_fiber = alloc_fiber(cpu, prev, false);
	else
		cpu->fibers[cpu->cur_fiber].task = prev;

	int prev_idx = cpu->cur_fiber;
	cpu->fibers[prev_idx].unwind = wasm_rt_get_unwind_target();
	if (prev_dead)
		cpu->fibers[prev_idx].dead = true;

	int next_idx;
	if (is_new) {
		/* A task that starts again on this CPU (moved off and back) leaves its old fiber. */
		int old = find_fiber(cpu, next);
		if (old >= 0)
			cpu->fibers[old].dead = true;
		next_idx = alloc_fiber(cpu, next, true);
		cpu->boot_prev = prev;
		cpu->boot_next = next;
		struct fiber *f = &cpu->fibers[next_idx];
		uintptr_t top = ((uintptr_t)f->stack + f->stack_len) & ~(uintptr_t)15;
		memset(&f->ctx, 0, sizeof(f->ctx));
#if defined(__x86_64__)
		top -= 8;
		*(uint64_t *)top = 0;
		f->ctx.rsp = (uint64_t)top;
		f->ctx.rip = (uint64_t)(uintptr_t)fiber_trampoline;
#elif defined(__aarch64__)
		f->ctx.sp = (uint64_t)top;
		f->ctx.lr = (uint64_t)(uintptr_t)fiber_trampoline;
#endif
	} else {
		next_idx = find_fiber(cpu, next);
		if (next_idx < 0)
			wasm_rt_trap(WASM_RT_TRAP_UNREACHABLE);
	}

	cpu->switch_prev_result = prev;
	cpu->cur_fiber = next_idx;
#ifdef UK_ASAN
	const void *next_bot = NULL;
	size_t next_sz = 0;
	fiber_stack_range(cpu, next_idx, &next_bot, &next_sz);
	if (prev_dead) {
		__sanitizer_start_switch_fiber(NULL, next_bot, next_sz);
	} else {
		__sanitizer_start_switch_fiber(&cpu->fibers[prev_idx].asan_fake_stack, next_bot, next_sz);
	}
#endif
#ifdef UK_TSAN
	if (cpu->fibers[next_idx].tsan_fiber)
		__tsan_switch_to_fiber(cpu->fibers[next_idx].tsan_fiber, 0);
#endif
	if (prev_dead) {
		struct fiber_ctx discard;
		fiber_swap(&discard, &cpu->fibers[next_idx].ctx);
		wasm_rt_trap(WASM_RT_TRAP_UNREACHABLE);
	}
	fiber_swap(&cpu->fibers[prev_idx].ctx, &cpu->fibers[next_idx].ctx);
#ifdef UK_ASAN
	__sanitizer_finish_switch_fiber(cpu->fibers[cpu->cur_fiber].asan_fake_stack, NULL, NULL);
#endif

	/* Switched back to prev, on this CPU's thread (a fiber never leaves its CPU). */
	wasm_rt_set_unwind_target(cpu->fibers[cpu->cur_fiber].unwind);
	reap_dead_fibers(cpu);
	return cpu->switch_prev_result;
}

void w2c_unkernel_wasm_stack_drop(struct w2c_unkernel *uk, u64 task) {
	struct uk_cpu *cpu = uk->cpu;
	int i = find_fiber(cpu, task);
	if (i >= 0 && i != cpu->cur_fiber)
		fiber_release(cpu, i);
}

/* ---- CPUs ---- */

struct uk_cpu *uk_cpu_new(struct kw_w2c_vm *vm, uint32_t id) {
	struct uk_cpu *cpu = calloc(1, sizeof(*cpu));
	if (!cpu)
		return NULL;
	cpu->vm = vm;
	cpu->id = id;
	cpu->uk_env.cpu = cpu;
	cpu->wasi_env.cpu = cpu;
	cpu->cur_fiber = -1;
	atomic_init(&cpu->state, UK_CPU_OFF);
	atomic_init(&cpu->park_addr, UK_NOT_PARKED);
	atomic_init(&cpu->park_seq, 0);
	atomic_init(&cpu->diag_req, 0);
	atomic_init(&cpu->diag_ack, 0);
	return cpu;
}

void uk_cpu_free(struct uk_cpu *cpu) {
	if (!cpu)
		return;
	uk_cpu_free_fibers(cpu);
	if (cpu->instantiated)
		wasm2c_uk_free(&cpu->inst);
	free(cpu);
}

static void instantiate(struct uk_cpu *cpu) {
	struct kw_w2c_vm *vm = cpu->vm;
	if (cpu->instantiated) {
		wasm2c_uk_free(&cpu->inst);
		cpu->instantiated = false;
	}
	/* A second instance finds the memory's data initialized (__wasm_init_memory's flag). */
	wasm2c_uk_instantiate(&cpu->inst, &vm->env, &cpu->uk_env, &cpu->wasi_env);
	cpu->instantiated = true;
}

UK_NO_ASAN
void uk_cpu_prepare_leave(struct uk_cpu *cpu) {
#ifdef UK_TSAN
	if (cpu && cpu->cur_fiber > 0 && cpu->fibers[0].used && cpu->fibers[0].tsan_fiber)
		__tsan_switch_to_fiber(cpu->fibers[0].tsan_fiber, 0);
#endif
#ifdef UK_ASAN
	if (cpu && cpu->cur_fiber >= 0 && cpu->fibers[cpu->cur_fiber].stack) {
		const void *bot = NULL;
		size_t sz = 0;
		fiber_stack_range(cpu, 0, &bot, &sz);
		__sanitizer_start_switch_fiber(NULL, bot, sz);
	}
#endif
	(void)cpu;
}

UK_NO_ASAN
void uk_cpu_after_leave(struct uk_cpu *cpu) {
#ifdef UK_ASAN
	if (cpu && cpu->cur_fiber >= 0 && cpu->fibers[cpu->cur_fiber].stack)
		__sanitizer_finish_switch_fiber(cpu->fibers[0].asan_fake_stack, NULL, NULL);
#endif
	(void)cpu;
}

/* A secondary CPU's thread: a new instance, entered with its idle task, until it leaves. */
static void *secondary_main(void *arg) {
	struct uk_cpu *cpu = arg;
	uk_this_cpu = cpu;
#ifdef WASM_RT_DAX
	wasm_rt_dax_slot = cpu->id;
#endif
	uk_diag_record_thread_stack(cpu);
	wasm_rt_init_thread();
	wasm_rt_set_unwind_target(NULL);

	cpu->leave_armed = true;
	if (sigsetjmp(cpu->leave, 0) == 0) {
		w2c_uk_kw_secondary_entry(&cpu->inst, cpu->idle_task);
		/* kw_secondary_entry never returns. */
		wasm_rt_trap(WASM_RT_TRAP_UNREACHABLE);
	} else {
		uk_cpu_after_leave(cpu);
	}
	cpu->leave_armed = false;
	cpu->host_thread_valid = false;
	/* Left: the VM ends, or this CPU went offline. */
	uk_cpu_free_fibers(cpu);
	if (atomic_load_explicit(&cpu->state, memory_order_acquire) != UK_CPU_DEAD)
		atomic_store_explicit(&cpu->state, UK_CPU_OFF, memory_order_release);
	wasm_rt_free_thread();
	uk_this_cpu = NULL;
	return NULL;
}

u32 w2c_unkernel_wasm_cpu_count(struct w2c_unkernel *uk) {
	return uk->cpu->vm->num_cpus;
}

u32 w2c_unkernel_wasm_cpu_start(struct w2c_unkernel *uk, u32 id, u64 idle) {
	struct kw_w2c_vm *vm = uk->cpu->vm;
	if (id == 0 || id >= vm->num_cpus)
		return (u32)-KW_EINVAL;
	struct uk_cpu *cpu = vm->cpus[id];
	pthread_mutex_lock(&vm->cpus_mu);
	u32 rc = 0;
	if (uk_vm_ending(vm)) {
		rc = (u32)-KW_EAGAIN;
		goto out;
	}
	if (atomic_load_explicit(&cpu->state, memory_order_acquire) == UK_CPU_RUNNING) {
		rc = (u32)-KW_EINVAL;
		goto out;
	}
	/* A CPU brought up again after going offline: its last thread has ended (cpu_is_dead). */
	if (cpu->joinable) {
		pthread_join(cpu->thread, NULL);
		cpu->joinable = false;
	}
	instantiate(cpu);
	cpu->idle_task = idle;
	atomic_store_explicit(&cpu->state, UK_CPU_RUNNING, memory_order_release);

	pthread_attr_t attr;
	pthread_attr_init(&attr);
	pthread_attr_setstacksize(&attr, UK_CPU_STACK);
	int err = pthread_create(&cpu->thread, &attr, secondary_main, cpu);
	pthread_attr_destroy(&attr);
	if (err != 0) {
		atomic_store_explicit(&cpu->state, UK_CPU_OFF, memory_order_release);
		rc = (u32)-KW_EAGAIN;
		goto out;
	}
	cpu->joinable = true;
out:
	pthread_mutex_unlock(&vm->cpus_mu);
	return rc;
}

u64 w2c_unkernel_wasm_init_flag(struct w2c_unkernel *uk) {
	return uk->cpu->vm->init_flag_addr;
}

/* The CPU going offline (arch_cpu_idle_dead(), on itself): its thread ends. */
void w2c_unkernel_wasm_uk_cpu_dead(struct w2c_unkernel *uk, u32 id) {
	struct uk_cpu *cpu = uk->cpu;
	if (id != cpu->id || id == 0)
		wasm_rt_trap(WASM_RT_TRAP_UNREACHABLE);
	atomic_store_explicit(&cpu->state, UK_CPU_DEAD, memory_order_release);
	siglongjmp(cpu->leave, 1);
}

u32 w2c_unkernel_wasm_uk_cpu_is_dead(struct w2c_unkernel *uk, u32 id) {
	struct kw_w2c_vm *vm = uk->cpu->vm;
	if (id >= vm->num_cpus)
		return 1;
	return atomic_load_explicit(&vm->cpus[id]->state, memory_order_acquire) != UK_CPU_RUNNING;
}

void uk_cpus_join(struct kw_w2c_vm *vm) {
	/*
	 * The VM is ending, so no CPU starts from here (wasm_cpu_start() looks under cpus_mu): take
	 * the threads under it, then join them outside it, as a CPU still running may be waiting
	 * for it.
	 */
	pthread_t threads[KW_W2C_MAX_CPUS];
	uint32_t n = 0;
	pthread_mutex_lock(&vm->cpus_mu);
	for (uint32_t i = 1; i < vm->num_cpus; i++) {
		struct uk_cpu *cpu = vm->cpus[i];
		if (cpu->joinable) {
			threads[n++] = cpu->thread;
			cpu->joinable = false;
		}
	}
	pthread_mutex_unlock(&vm->cpus_mu);
	uk_unpark_all(vm);
	for (uint32_t i = 0; i < n; i++)
		pthread_join(threads[i], NULL);
}

/*
 * A guest program's fork(), which rekernel serves by forking the host process. A cladefs guest
 * is one program with threads, which never forks: refused, with no copy-on-write region set up.
 */
u64 w2c_unkernel_wasm_uk_fork(struct w2c_unkernel *uk, u32 child_cpu, u64 idle_task,
                              u64 child_task, u64 is_child_out) {
	(void)uk;
	(void)child_cpu;
	(void)idle_task;
	(void)child_task;
	(void)is_child_out;
	return (u64)-KW_ENOSYS;
}

u32 w2c_unkernel_wasm_uk_cow_init(struct w2c_unkernel *uk, u64 start, u64 size) {
	(void)uk;
	(void)start;
	(void)size;
	return 0;
}
