// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors. All rights reserved.
// Derived from unkernel's unikernel/tools/wasm2c-host.c, Copyright (C) 2026 unkernel
// contributors, under the MIT license (gpl/unkernel/LICENSE-MIT).
//
// The VM: its making, its run (CPU 0 on the caller's thread), and its end, which the first CPU
// to exit, trap or be stopped decides and every other CPU then follows.

#include "host.h"

#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static pthread_once_t runtime_once = PTHREAD_ONCE_INIT;

/*
 * The address of __wasm_init_memory_flag, which a module over a shared memory has when it has
 * passive data (wasm-ld's __wasm_init_memory sets it as CPU 0's instance starts, so that later
 * instances leave the data as it is): exported when there is one (the fused link's
 * --export-if-defined), and the kernel then keeps its word out of its allocator.
 */
extern u64 *w2c_uk_0x5F0x5Fwasm_init_memory_flag(w2c_uk *) __attribute__((weak));

static void runtime_init(void) {
	wasm_rt_init();
	uk_park_install();
	uk_diag_install();
}

void uk_vm_end(struct kw_w2c_vm *vm, enum uk_end end, int code) {
	pthread_mutex_lock(&vm->end_mu);
	if (vm->end == UK_RUNNING) {
		vm->end = end;
		if (end == UK_EXITED)
			vm->exit_code = code;
		else if (end == UK_TRAPPED)
			vm->trap_code = code;
		atomic_store_explicit(&vm->ending, 1, memory_order_release);
	}
	pthread_mutex_unlock(&vm->end_mu);
	uk_unpark_all(vm);
}

#if defined(__clang__) || defined(__GNUC__)
__attribute__((no_sanitize("address")))
#endif
_Noreturn void uk_cpu_leave(struct uk_cpu *cpu) {
	uk_cpu_prepare_leave(cpu);
	siglongjmp(cpu->leave, 1);
}

void uk_raise_irq(struct kw_w2c_vm *vm, uint32_t irq_bit) {
	uint8_t *word = (uint8_t *)(uintptr_t)vm->env.mem.data + vm->irq_word_addr;
	atomic_fetch_or_explicit((_Atomic uint32_t *)word, 1u << irq_bit, memory_order_seq_cst);
	uk_unpark(vm, vm->irq_word_addr, UINT32_MAX);
}

static void vm_free(struct kw_w2c_vm *vm) {
	for (uint32_t i = 0; i < KW_W2C_MAX_CPUS; i++)
		uk_cpu_free(vm->cpus[i]);
	uk_memory_release(vm);
	uk_vsock_drain(vm);
	pthread_mutex_destroy(&vm->cpus_mu);
	pthread_mutex_destroy(&vm->dax_mu);
#ifdef WASM_RT_DAX
	pthread_cond_destroy(&vm->dax_quiesce_cv);
	pthread_mutex_destroy(&vm->dax_quiesce_mu);
#endif
	pthread_mutex_destroy(&vm->vsock_mu);
	pthread_mutex_destroy(&vm->console_mu);
	pthread_mutex_destroy(&vm->end_mu);
	free(vm);
}

#ifdef WASM_RT_DAX
static void uk_dax_wait_unfrozen(void *ctx) {
	struct kw_w2c_vm *vm = ctx;
	pthread_mutex_lock(&vm->dax_quiesce_mu);
	while (__atomic_load_n(&vm->dax_quiesce.freeze, __ATOMIC_ACQUIRE) != 0u)
		pthread_cond_wait(&vm->dax_quiesce_cv, &vm->dax_quiesce_mu);
	pthread_mutex_unlock(&vm->dax_quiesce_mu);
}
#endif

kw_w2c_vm_t *kw_w2c_create(const kw_w2c_config_t *cfg) {
	if (!cfg)
		return NULL;
	uint32_t cpus = cfg->cpus ? cfg->cpus : 1;
	size_t mem_mib = cfg->mem_mib ? cfg->mem_mib : 128;
	uint64_t ram_bytes = (uint64_t)mem_mib << 20;
	uint64_t reserved = cfg->dax_total_bytes ? cfg->dax_total_bytes : ram_bytes;
	long ps = sysconf(_SC_PAGESIZE);
	size_t page_size = ps > 0 ? (size_t)ps : 4096;
	if (cpus > KW_W2C_MAX_CPUS || cfg->num_disks > KW_W2C_MAX_DISKS ||
	    cfg->num_dax_devs > KW_W2C_MAX_DAX_DEVS || (cfg->num_disks && !cfg->disks) ||
	    (cfg->num_dax_devs && !cfg->dax_devs) || reserved < ram_bytes ||
	    reserved % 65536u != 0 || reserved % page_size != 0)
		return NULL;
	const char *cmdline = cfg->cmdline && cfg->cmdline[0] ? cfg->cmdline : "console=hvc0 quiet";
	if (strlen(cmdline) >= sizeof(((struct kw_w2c_vm *)0)->cmdline))
		return NULL;

	pthread_once(&runtime_once, runtime_init);
	struct kw_w2c_vm *vm = calloc(1, sizeof(*vm));
	if (!vm)
		return NULL;
	pthread_mutex_init(&vm->cpus_mu, NULL);
	pthread_mutex_init(&vm->dax_mu, NULL);
#ifdef WASM_RT_DAX
	pthread_mutex_init(&vm->dax_quiesce_mu, NULL);
	pthread_cond_init(&vm->dax_quiesce_cv, NULL);
	vm->dax_quiesce.num_slots = cpus;
	vm->dax_quiesce.wait_unfrozen = uk_dax_wait_unfrozen;
	vm->dax_quiesce.wait_ctx = vm;
#endif
	pthread_mutex_init(&vm->vsock_mu, NULL);
	pthread_mutex_init(&vm->console_mu, NULL);
	pthread_mutex_init(&vm->end_mu, NULL);
	vm->page_size = page_size;
	vm->num_cpus = cpus;
	vm->env.vm = vm;
	snprintf(vm->cmdline, sizeof(vm->cmdline), "%s", cmdline);
	if (cfg->num_disks)
		memcpy(vm->disks, cfg->disks, cfg->num_disks * sizeof(*cfg->disks));
	vm->num_disks = cfg->num_disks;
	if (cfg->num_dax_devs)
		memcpy(vm->dax_devs, cfg->dax_devs, cfg->num_dax_devs * sizeof(*cfg->dax_devs));
	vm->num_dax_devs = cfg->num_dax_devs;
	if (cfg->vsock) {
		vm->vsock_enabled = true;
		vm->vsock_ops = *cfg->vsock;
	}
	vm->console_write = cfg->console_write;
	vm->console_ctx = cfg->console_ctx;

	/* Every CPU's state up front: wakers look at any CPU's slot without a lock. */
	for (uint32_t i = 0; i < cpus; i++) {
		vm->cpus[i] = uk_cpu_new(vm, i);
		if (!vm->cpus[i]) {
			vm_free(vm);
			return NULL;
		}
	}
	if (uk_memory_reserve(vm, ram_bytes, reserved) != 0) {
		vm_free(vm);
		return NULL;
	}

	/* CPU 0's instance initializes the memory's data (the module's start function). */
	struct uk_cpu *cpu0 = vm->cpus[0];
	uk_diag_record_thread_stack(cpu0);
	wasm2c_uk_instantiate(&cpu0->inst, &vm->env, &cpu0->uk_env, &cpu0->wasi_env);
	cpu0->instantiated = true;
	vm->irq_word_addr = *w2c_uk_wasm_host_irqs(&cpu0->inst);
	vm->init_flag_addr = w2c_uk_0x5F0x5Fwasm_init_memory_flag
	                         ? *w2c_uk_0x5F0x5Fwasm_init_memory_flag(&cpu0->inst)
	                         : 0;
	return vm;
}

uint8_t *kw_w2c_memory_data(kw_w2c_vm_t *vm, uint64_t *ram_bytes_out, uint64_t *total_bytes_out) {
	if (!vm)
		return NULL;
	if (ram_bytes_out)
		*ram_bytes_out = vm->ram_bytes;
	if (total_bytes_out)
		*total_bytes_out = vm->reserved_bytes;
	return vm->mem_base;
}

int kw_w2c_dax_attach(kw_w2c_vm_t *vm, const kw_w2c_dax_mem_cfg_t *cfg) {
#ifdef WASM_RT_DAX
	if (!vm || !cfg || !cfg->state_table || cfg->state_table_len == 0 ||
	    cfg->ram_limit != vm->ram_bytes || cfg->dax_total_size > vm->reserved_bytes ||
	    cfg->dax_total_size < cfg->ram_limit)
		return -1;
	wasm_rt_shared_memory_t *m = &vm->env.mem;
	m->dax_ram_limit = cfg->ram_limit;
	m->dax_total_size = cfg->dax_total_size;
	m->dax_state_table = cfg->state_table;
	m->dax_state_table_len = cfg->state_table_len;
	m->dax_dirty_list = cfg->dirty_list;
	m->dax_dirty_count = cfg->dirty_count;
	m->dax_dirty_cap = cfg->dirty_cap;
	m->dax_fault_cb = cfg->fault_cb;
	m->dax_fault_ctx = cfg->fault_ctx;
	m->dax_quiesce = &vm->dax_quiesce;
	m->dax_fast_wp_dirty_list = cfg->fast_wp_dirty_list;
	m->dax_read_only = cfg->read_only;
	return 0;
#else
	(void)vm;
	(void)cfg;
	return -1;
#endif
}

void kw_w2c_dax_detach(kw_w2c_vm_t *vm) {
#ifdef WASM_RT_DAX
	if (!vm)
		return;
	wasm_rt_shared_memory_t *m = &vm->env.mem;
	m->dax_state_table = NULL;
	m->dax_state_table_len = 0;
	m->dax_dirty_list = NULL;
	m->dax_dirty_count = NULL;
	m->dax_dirty_cap = 0;
	m->dax_fault_cb = NULL;
	m->dax_fault_ctx = NULL;
	m->dax_quiesce = NULL;
	m->dax_ram_limit = 0;
	m->dax_total_size = 0;
#else
	(void)vm;
#endif
}

void kw_w2c_dax_quiesce_begin(kw_w2c_vm_t *vm) {
#ifdef WASM_RT_DAX
	if (!vm)
		return;
	wasm_rt_dax_quiesce_t *q = &vm->dax_quiesce;
	pthread_mutex_lock(&vm->dax_quiesce_mu);
	__atomic_fetch_add(&q->freeze, 1u, __ATOMIC_SEQ_CST);
	uint32_t self = uk_this_cpu ? uk_this_cpu->id : UINT32_MAX;
	for (uint32_t i = 0; i < q->num_slots && i < WASM_RT_DAX_MAX_SLOTS; i++) {
		if (i == self)
			continue;
		while (__atomic_load_n(&q->slots[i].active, __ATOMIC_SEQ_CST) != 0u)
			sched_yield();
	}
	pthread_mutex_unlock(&vm->dax_quiesce_mu);
#else
	(void)vm;
#endif
}

void kw_w2c_dax_quiesce_end(kw_w2c_vm_t *vm) {
#ifdef WASM_RT_DAX
	if (!vm)
		return;
	wasm_rt_dax_quiesce_t *q = &vm->dax_quiesce;
	pthread_mutex_lock(&vm->dax_quiesce_mu);
	if (__atomic_fetch_sub(&q->freeze, 1u, __ATOMIC_SEQ_CST) == 1u)
		pthread_cond_broadcast(&vm->dax_quiesce_cv);
	pthread_mutex_unlock(&vm->dax_quiesce_mu);
#else
	(void)vm;
#endif
}

void kw_w2c_dax_quiesce(kw_w2c_vm_t *vm) {
	kw_w2c_dax_quiesce_begin(vm);
	kw_w2c_dax_quiesce_end(vm);
}

int kw_w2c_dax_set_disk_size(kw_w2c_vm_t *vm, uint32_t idx, uint64_t disk_size) {
	if (!vm)
		return -1;
	pthread_mutex_lock(&vm->dax_mu);
	if (idx >= vm->num_dax_devs || disk_size > vm->dax_devs[idx].info.window_len) {
		pthread_mutex_unlock(&vm->dax_mu);
		return -1;
	}
	vm->dax_devs[idx].info.disk_size = disk_size;
	pthread_mutex_unlock(&vm->dax_mu);
	atomic_fetch_or_explicit(&vm->dax_changed_mask, 1u << idx, memory_order_release);
	uk_raise_irq(vm, KW_W2C_IRQ_DAX);
	return 0;
}

int kw_w2c_run(kw_w2c_vm_t *vm) {
	if (!vm || vm->ran)
		return KW_W2C_ERR_INVALID;
	vm->ran = true;
	struct uk_cpu *cpu0 = vm->cpus[0];
	struct uk_cpu *outer = uk_this_cpu;
	uk_this_cpu = cpu0;
#ifdef WASM_RT_DAX
	uint32_t outer_dax_slot = wasm_rt_dax_slot;
	wasm_rt_dax_slot = cpu0->id;
#endif
	uk_diag_record_thread_stack(cpu0);
	atomic_store_explicit(&cpu0->state, UK_CPU_RUNNING, memory_order_release);
	uk_diag_watchdog_start(vm);
	wasm_rt_set_unwind_target(NULL);

	cpu0->leave_armed = true;
	if (sigsetjmp(cpu0->leave, 0) == 0) {
		w2c_uk_0x5Fstart(&cpu0->inst);
		/* The kernel's _start returned: as an exit with 0. */
		uk_vm_end(vm, UK_EXITED, 0);
	} else {
		uk_cpu_after_leave(cpu0);
	}
	cpu0->leave_armed = false;
	cpu0->host_thread_valid = false;

	/* CPU 0 left (the VM ended, by whichever CPU): every other CPU follows. */
	uk_cpus_join(vm);
	uk_diag_watchdog_stop(vm);
	uk_cpu_free_fibers(cpu0);
	atomic_store_explicit(&cpu0->state, UK_CPU_OFF, memory_order_release);
#ifdef WASM_RT_DAX
	wasm_rt_dax_slot = outer_dax_slot;
#endif
	uk_this_cpu = outer;

	switch (vm->end) {
	case UK_EXITED:
		return vm->exit_code;
	case UK_TRAPPED:
		return KW_W2C_ERR_TRAP;
	case UK_STOPPED:
	case UK_RUNNING:
		break;
	}
	return KW_W2C_ERR_STOPPED;
}

void kw_w2c_raise_irq(kw_w2c_vm_t *vm, uint32_t irq_bit) {
	if (vm && irq_bit < 24)
		uk_raise_irq(vm, irq_bit);
}

void kw_w2c_request_stop(kw_w2c_vm_t *vm) {
	if (vm)
		uk_vm_end(vm, UK_STOPPED, 0);
}

int kw_w2c_last_trap(const kw_w2c_vm_t *vm) {
	return vm && vm->end == UK_TRAPPED ? vm->trap_code : 0;
}

void kw_w2c_destroy(kw_w2c_vm_t *vm) {
	if (vm)
		vm_free(vm);
}
