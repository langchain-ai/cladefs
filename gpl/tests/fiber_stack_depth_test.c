// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors.

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "uk.h"
#include "unkernel_w2c.h"
#include "wasm-rt-impl.h"

#if !WASM_RT_STACK_DEPTH_COUNT
#error "fiber_stack_depth_test requires WASM_RT_STACK_DEPTH_COUNT=1"
#endif

const unsigned char uk_embedded_initrd[1] = {0};
const size_t uk_embedded_initrd_len = 0;
const char uk_embedded_cmdline[] = "";
const size_t uk_embedded_mem_mib = 1;

#define CHECK(expr) do { \
	if (!(expr)) { \
		fprintf(stderr, "line %d: %s failed (depth=%u)\n", \
		        __LINE__, #expr, wasm_rt_call_stack_depth); \
		g_failed = 1; \
		return; \
	} \
} while (0)

#define CHECK_MAIN(expr) do { \
	if (!(expr)) { \
		fprintf(stderr, "line %d: %s failed (depth=%u)\n", \
		        __LINE__, #expr, wasm_rt_call_stack_depth); \
		return 1; \
	} \
} while (0)

enum scenario {
	SCENARIO_DEAD_FIBERS = 1,
	SCENARIO_CONCURRENT_FIBERS = 2,
	SCENARIO_SINGLE_FIBER_OVERFLOW = 3,
	SCENARIO_PROC_EXIT_CLEANUP = 4,
};

static enum scenario g_scenario;
static int g_failed;
static int g_worker_runs;
static int g_round_trips;

static void enter_wasm_frames(uint32_t count) {
	for (uint32_t i = 0; i < count; i++) {
		if (++wasm_rt_call_stack_depth > WASM_RT_MAX_CALL_STACK_DEPTH) {
			wasm_rt_trap(WASM_RT_TRAP_EXHAUSTION);
		}
	}
}

static void leave_wasm_frames(uint32_t count) {
	wasm_rt_call_stack_depth -= count;
}

void wasm2c_uk_instantiate(w2c_uk *inst,
                           struct w2c_env *env,
                           struct w2c_unkernel *uk,
                           struct w2c_wasi__snapshot__preview1 *wasi) {
	inst->env = env;
	inst->uk = uk;
	inst->wasi = wasi;
	inst->irqs = 0;
}

void wasm2c_uk_free(w2c_uk *inst) {
	(void)inst;
}

u32 *w2c_uk_wasm_host_irqs(w2c_uk *inst) {
	return &inst->irqs;
}

void w2c_uk_ret_from_fork(w2c_uk *inst, u64 prev, u64 next) {
	(void)prev;
	CHECK(wasm_rt_call_stack_depth == 0);
	if (g_scenario == SCENARIO_DEAD_FIBERS) {
		enter_wasm_frames(40);
		CHECK(wasm_rt_call_stack_depth == 40);
		g_worker_runs++;
		w2c_unkernel_wasm_switch_to(inst->uk, next, 1, 0, 1);
		g_failed = 1;
		return;
	}
	if (g_scenario == SCENARIO_CONCURRENT_FIBERS) {
		uint32_t depth = 25u + (uint32_t)(next % 20u);
		enter_wasm_frames(depth);
		for (int round = 0; round < 5; round++) {
			CHECK(wasm_rt_call_stack_depth == depth);
			g_round_trips++;
			w2c_unkernel_wasm_switch_to(inst->uk, next, 1, 0, 0);
			CHECK(wasm_rt_call_stack_depth == depth);
		}
		w2c_unkernel_wasm_switch_to(inst->uk, next, 1, 0, 1);
		g_failed = 1;
		return;
	}
	if (g_scenario == SCENARIO_SINGLE_FIBER_OVERFLOW) {
		enter_wasm_frames(WASM_RT_MAX_CALL_STACK_DEPTH + 1);
		g_failed = 1;
		return;
	}
	g_failed = 1;
}

void w2c_uk_0x5Fstart(w2c_uk *inst) {
	CHECK(wasm_rt_call_stack_depth == 0);
	if (g_scenario == SCENARIO_DEAD_FIBERS) {
		enter_wasm_frames(30);
		for (u64 id = 2; id < 42; id++) {
			CHECK(wasm_rt_call_stack_depth == 30);
			w2c_unkernel_wasm_switch_to(inst->uk, 1, id, 1, 0);
			CHECK(wasm_rt_call_stack_depth == 30);
		}
		leave_wasm_frames(30);
		CHECK(wasm_rt_call_stack_depth == 0);
		return;
	}
	if (g_scenario == SCENARIO_CONCURRENT_FIBERS) {
		const u64 num_workers = 20;
		enter_wasm_frames(35);
		for (u64 i = 0; i < num_workers; i++) {
			u64 id = 100 + i;
			CHECK(wasm_rt_call_stack_depth == 35);
			w2c_unkernel_wasm_switch_to(inst->uk, 1, id, 1, 0);
			CHECK(wasm_rt_call_stack_depth == 35);
		}
		for (int round = 1; round < 5; round++) {
			for (u64 i = 0; i < num_workers; i++) {
				u64 id = 100 + i;
				w2c_unkernel_wasm_switch_to(inst->uk, 1, id, 0, 0);
				CHECK(wasm_rt_call_stack_depth == 35);
			}
		}
		for (u64 i = 0; i < num_workers; i++) {
			u64 id = 100 + i;
			w2c_unkernel_wasm_switch_to(inst->uk, 1, id, 0, 0);
			CHECK(wasm_rt_call_stack_depth == 35);
		}
		leave_wasm_frames(35);
		CHECK(wasm_rt_call_stack_depth == 0);
		return;
	}
	if (g_scenario == SCENARIO_SINGLE_FIBER_OVERFLOW) {
		enter_wasm_frames(10);
		w2c_unkernel_wasm_switch_to(inst->uk, 1, 200, 1, 0);
		g_failed = 1;
		return;
	}
	if (g_scenario == SCENARIO_PROC_EXIT_CLEANUP) {
		enter_wasm_frames(45);
		w2c_wasi__snapshot__preview1_proc_exit(inst->wasi, 7);
		g_failed = 1;
		return;
	}
	g_failed = 1;
}

static int run_vm(enum scenario s, int *last_trap) {
	g_scenario = s;
	g_failed = 0;
	kw_w2c_config_t cfg;
	memset(&cfg, 0, sizeof(cfg));
	cfg.mem_mib = 1;
	kw_w2c_vm_t *vm = kw_w2c_create(&cfg);
	if (!vm)
		return -999;
	int rc = kw_w2c_run(vm);
	if (last_trap)
		*last_trap = kw_w2c_last_trap(vm);
	kw_w2c_destroy(vm);
	return rc;
}

int main(void) {
	int trap = 0;

	g_worker_runs = 0;
	CHECK_MAIN(run_vm(SCENARIO_DEAD_FIBERS, &trap) == 0);
	CHECK_MAIN(!g_failed);
	CHECK_MAIN(g_worker_runs == 40);
	CHECK_MAIN(wasm_rt_call_stack_depth == 0);

	g_round_trips = 0;
	CHECK_MAIN(run_vm(SCENARIO_CONCURRENT_FIBERS, &trap) == 0);
	CHECK_MAIN(!g_failed);
	CHECK_MAIN(g_round_trips == 100);
	CHECK_MAIN(wasm_rt_call_stack_depth == 0);

	CHECK_MAIN(run_vm(SCENARIO_SINGLE_FIBER_OVERFLOW, &trap) == KW_W2C_ERR_TRAP);
	CHECK_MAIN(!g_failed);
	CHECK_MAIN(trap == WASM_RT_TRAP_EXHAUSTION);
	CHECK_MAIN(wasm_rt_call_stack_depth == 0);

	wasm_rt_call_stack_depth = 13;
	CHECK_MAIN(run_vm(SCENARIO_PROC_EXIT_CLEANUP, &trap) == 7);
	CHECK_MAIN(!g_failed);
	CHECK_MAIN(wasm_rt_call_stack_depth == 13);
	wasm_rt_call_stack_depth = 0;

	return 0;
}
