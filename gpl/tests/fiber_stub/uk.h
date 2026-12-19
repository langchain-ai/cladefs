// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors.

#ifndef CLADEFS_GPL_TESTS_FIBER_STUB_UK_H_
#define CLADEFS_GPL_TESTS_FIBER_STUB_UK_H_

#include <stdint.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;

struct w2c_env;
struct w2c_unkernel;
struct w2c_wasi__snapshot__preview1;

typedef struct w2c_uk {
	struct w2c_env *env;
	struct w2c_unkernel *uk;
	struct w2c_wasi__snapshot__preview1 *wasi;
	u32 irqs;
} w2c_uk;

void wasm2c_uk_instantiate(w2c_uk *inst,
                           struct w2c_env *env,
                           struct w2c_unkernel *uk,
                           struct w2c_wasi__snapshot__preview1 *wasi);
void wasm2c_uk_free(w2c_uk *inst);
u32 *w2c_uk_wasm_host_irqs(w2c_uk *inst);
void w2c_uk_0x5Fstart(w2c_uk *inst);
void w2c_uk_ret_from_fork(w2c_uk *inst, u64 prev, u64 next);

u64 w2c_unkernel_wasm_switch_to(struct w2c_unkernel *uk,
                                u64 prev,
                                u64 next,
                                u32 is_new,
                                u32 prev_dead);
void w2c_wasi__snapshot__preview1_proc_exit(
	struct w2c_wasi__snapshot__preview1 *w,
	u32 code);

#endif
