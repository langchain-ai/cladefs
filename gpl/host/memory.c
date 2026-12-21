// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors. All rights reserved.
// Derived from unkernel's unikernel/tools/wasm2c-host.c, Copyright (C) 2026 unkernel
// contributors, under the MIT license (gpl/unkernel/LICENSE-MIT).
//
// The guest's linear memory: one reservation, the RAM at its start (read-write) and the DAX
// windows above it (inaccessible until the host maps a window's pages in), shared by every
// CPU's instance. The memory says its pages cover the whole reservation, so that the kernel
// (arch/wasm's wasm_linear_end) sees the windows, while its size, which the compiled code checks
// accesses against, is the RAM's: an access past it takes the DAX slow path.

#include "host.h"

#include <sys/mman.h>

int uk_memory_reserve(struct kw_w2c_vm *vm, uint64_t ram_bytes, uint64_t reserved_bytes) {
	int flags = MAP_PRIVATE | MAP_ANONYMOUS;
#ifdef MAP_NORESERVE
	flags |= MAP_NORESERVE;
#endif
	void *base = mmap(NULL, (size_t)reserved_bytes, PROT_NONE, flags, -1, 0);
	if (base == MAP_FAILED)
		return -1;
	if (mprotect(base, (size_t)ram_bytes, PROT_READ | PROT_WRITE) != 0) {
		munmap(base, (size_t)reserved_bytes);
		return -1;
	}
#if defined(__linux__) && defined(MADV_HUGEPAGE)
	/* Advice: the RAM works either way. */
	(void)madvise(base, (size_t)ram_bytes, MADV_HUGEPAGE);
#endif
	wasm_rt_shared_memory_t *m = &vm->env.mem;
	memset(m, 0, sizeof(*m));
	m->data = (_Atomic volatile uint8_t *)base;
	m->page_size = 65536;
	m->pages = reserved_bytes / 65536u;
	m->max_pages = m->pages;
	m->size = ram_bytes;
	m->is64 = true;
	m->mmap_size = reserved_bytes;
	m->ram_size = ram_bytes;
	if (pthread_mutex_init(&m->mem_lock, NULL) != 0) {
		munmap(base, (size_t)reserved_bytes);
		return -1;
	}
	vm->mem_base = base;
	vm->ram_bytes = ram_bytes;
	vm->reserved_bytes = reserved_bytes;
	return 0;
}

void uk_memory_release(struct kw_w2c_vm *vm) {
	if (!vm->mem_base)
		return;
	pthread_mutex_destroy(&vm->env.mem.mem_lock);
	munmap(vm->mem_base, (size_t)vm->reserved_bytes);
	vm->mem_base = NULL;
}

#ifdef WASM_RT_DAX
/* A host access in a DAX window: the compiled code's slow check, for the host's imports. */
static void dax_check(const wasm_rt_shared_memory_t *m, uint64_t addr, size_t len, bool is_write) {
	if (!m->dax_state_table || len > m->dax_total_size || addr > m->dax_total_size - len ||
	    addr < m->dax_ram_limit || (is_write && m->dax_read_only))
		wasm_rt_trap(WASM_RT_TRAP_OOB);
	if (len == 0)
		return;
	uint64_t dax_off = addr - m->dax_ram_limit;
	uint64_t first_pfn = dax_off >> 12;
	uint64_t last_pfn = (dax_off + len - 1) >> 12;
	if (last_pfn >= (uint64_t)m->dax_state_table_len)
		wasm_rt_trap(WASM_RT_TRAP_OOB);
	for (uint64_t pfn = first_pfn; pfn <= last_pfn; pfn++) {
		for (uint32_t tries = 0;; tries++) {
			uint8_t st = __atomic_load_n(&m->dax_state_table[pfn], __ATOMIC_ACQUIRE);
			if (st == 0) {
				if (!m->dax_fault_cb || tries > 64u)
					wasm_rt_trap(WASM_RT_TRAP_OOB);
				uint64_t foff = pfn << 12;
				uint64_t rem = (dax_off + len) - foff;
				m->dax_fault_cb(m->dax_fault_ctx, foff, rem > 65536u ? 65536u : (uint32_t)rem,
				                is_write);
				continue;
			}
			if (!is_write || st != 1)
				break;
			if (m->dax_fast_wp_dirty_list) {
				uint8_t expected = 1;
				if (__atomic_compare_exchange_n(&m->dax_state_table[pfn], &expected, 2, false,
				                                __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
					uint32_t idx = __atomic_fetch_add(m->dax_dirty_count, 1u, __ATOMIC_ACQ_REL);
					if (idx < m->dax_dirty_cap)
						m->dax_dirty_list[idx] = (uint32_t)pfn;
					break;
				}
				if (expected == 2)
					break;
				/* Concurrent reclaim/discard transitioned to 0: loop to re-fault. */
				continue;
			}
			if (!m->dax_fault_cb || tries > 64u)
				wasm_rt_trap(WASM_RT_TRAP_OOB);
			m->dax_fault_cb(m->dax_fault_ctx, pfn << 12, 4096u, true);
		}
	}
}
#endif

uint8_t *uk_mem(struct kw_w2c_vm *vm, uint64_t addr, size_t len, bool is_write) {
	const wasm_rt_shared_memory_t *m = &vm->env.mem;
	uint8_t *base = (uint8_t *)(uintptr_t)m->data;
	if (len <= m->size && addr <= m->size - len)
		return base + addr;
#ifdef WASM_RT_DAX
	dax_check(m, addr, len, is_write);
	return base + addr;
#else
	(void)is_write;
	wasm_rt_trap(WASM_RT_TRAP_OOB);
#endif
}

wasm_rt_shared_memory_t *w2c_env_memory(struct w2c_env *env) {
	return &env->mem;
}
