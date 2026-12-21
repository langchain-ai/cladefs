// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors. All rights reserved.
// Derived from unkernel's unikernel/tools/wasm2c-host.c, Copyright (C) 2026 unkernel
// contributors, under the MIT license (gpl/unkernel/LICENSE-MIT).
//
// WASI preview 1, as arch/wasm uses it (its wasi.c): the command line, clocks, entropy, the
// console's output, CPU 0's idle (poll_oneoff), yields, and power-off (proc_exit). No console
// input, and no initrd (the file "initrd" in the preopened "/", which arch/wasm reads if it is
// there): a fused guest is its program, and needs neither. Preview 1's pointers are wasm32's,
// below 4 GiB.

#include "host.h"

#include <errno.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/random.h>
#endif

#define WASI_ESUCCESS 0
#define WASI_EBADF    8
#define WASI_EINVAL   28
#define WASI_ENOENT   44

#define WASI_CLOCK_REALTIME  0
#define WASI_EVENTTYPE_CLOCK 0
#define WASI_SUBCLOCKFLAGS_ABSTIME 1

#define WASI_FILETYPE_CHARACTER_DEVICE 2
#define WASI_FILETYPE_DIRECTORY        3

/* The preopened directory. */
#define WASI_ROOT_FD   3

static const char ARGV0[] = "vmlinux";

static uint64_t clock_ns(clockid_t clk) {
	struct timespec ts;
	clock_gettime(clk, &ts);
	return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

/* The command line is argv[1], whole (arch/wasm's wasm_setup_cmdline()). */
u32 w2c_wasi__snapshot__preview1_args_sizes_get(struct w2c_wasi__snapshot__preview1 *w,
                                                u32 argc_out, u32 buf_size_out) {
	struct kw_w2c_vm *vm = w->cpu->vm;
	uk_write_u32(vm, argc_out, 2);
	uk_write_u32(vm, buf_size_out, (u32)(sizeof(ARGV0) + strlen(vm->cmdline) + 1));
	return WASI_ESUCCESS;
}

u32 w2c_wasi__snapshot__preview1_args_get(struct w2c_wasi__snapshot__preview1 *w, u32 argv_ptr,
                                          u32 buf_ptr) {
	struct kw_w2c_vm *vm = w->cpu->vm;
	size_t l1 = strlen(vm->cmdline) + 1;
	uk_write_u32(vm, argv_ptr, buf_ptr);
	memcpy(uk_mem_rw(vm, buf_ptr, sizeof(ARGV0)), ARGV0, sizeof(ARGV0));
	u32 p1 = buf_ptr + (u32)sizeof(ARGV0);
	uk_write_u32(vm, argv_ptr + 4, p1);
	memcpy(uk_mem_rw(vm, p1, l1), vm->cmdline, l1);
	return WASI_ESUCCESS;
}

u32 w2c_wasi__snapshot__preview1_clock_time_get(struct w2c_wasi__snapshot__preview1 *w, u32 id,
                                                u64 precision, u32 out_ptr) {
	struct uk_cpu *cpu = w->cpu;
	(void)precision;
	uk_cpu_check_end(cpu);
	uint64_t ns;
	if (id == WASI_CLOCK_REALTIME)
		ns = clock_ns(CLOCK_REALTIME);
	else if (id <= 3)
		ns = clock_ns(CLOCK_MONOTONIC);
	else
		return WASI_EINVAL;
	uk_write_u64(cpu->vm, out_ptr, ns);
	return WASI_ESUCCESS;
}

u32 w2c_wasi__snapshot__preview1_random_get(struct w2c_wasi__snapshot__preview1 *w, u32 buf_ptr,
                                            u32 buf_len) {
	uint8_t *dst = uk_mem_rw(w->cpu->vm, buf_ptr, buf_len);
#if defined(__linux__)
	size_t off = 0;
	while (off < buf_len) {
		ssize_t n = getrandom(dst + off, buf_len - off, 0);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return WASI_EINVAL;
		}
		off += (size_t)n;
	}
#else
	arc4random_buf(dst, buf_len);
#endif
	return WASI_ESUCCESS;
}

static void console_out(struct kw_w2c_vm *vm, const uint8_t *src, size_t len) {
	if (vm->console_write) {
		vm->console_write(vm->console_ctx, src, len);
		return;
	}
	size_t off = 0;
	while (off < len) {
		ssize_t n = write(STDOUT_FILENO, src + off, len - off);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return;
		off += (size_t)n;
	}
}

u32 w2c_wasi__snapshot__preview1_fd_write(struct w2c_wasi__snapshot__preview1 *w, u32 fd,
                                          u32 iovs_ptr, u32 iovs_len, u32 nwritten_ptr) {
	struct kw_w2c_vm *vm = w->cpu->vm;
	if (fd != 1 && fd != 2)
		return WASI_EBADF;
	uint32_t total = 0;
	pthread_mutex_lock(&vm->console_mu);
	for (u32 i = 0; i < iovs_len; i++) {
		u32 p = uk_read_u32(vm, iovs_ptr + (u64)i * 8);
		u32 len = uk_read_u32(vm, iovs_ptr + (u64)i * 8 + 4);
		if (len) {
			console_out(vm, uk_mem_ro(vm, p, len), len);
			total += len;
		}
	}
	pthread_mutex_unlock(&vm->console_mu);
	uk_write_u32(vm, nwritten_ptr, total);
	return WASI_ESUCCESS;
}

/* No files: no console input (fd 0), and no initrd to open. */
u32 w2c_wasi__snapshot__preview1_fd_read(struct w2c_wasi__snapshot__preview1 *w, u32 fd,
                                         u32 iovs_ptr, u32 iovs_len, u32 nread_ptr) {
	(void)w;
	(void)fd;
	(void)iovs_ptr;
	(void)iovs_len;
	(void)nread_ptr;
	return WASI_EBADF;
}

u32 w2c_wasi__snapshot__preview1_fd_close(struct w2c_wasi__snapshot__preview1 *w, u32 fd) {
	(void)w;
	(void)fd;
	return WASI_EBADF;
}

u32 w2c_wasi__snapshot__preview1_fd_filestat_get(struct w2c_wasi__snapshot__preview1 *w, u32 fd,
                                                 u32 buf_ptr) {
	struct kw_w2c_vm *vm = w->cpu->vm;
	uint8_t type;
	uint64_t size = 0;
	if (fd == 1 || fd == 2) {
		type = WASI_FILETYPE_CHARACTER_DEVICE;
	} else if (fd == WASI_ROOT_FD) {
		type = WASI_FILETYPE_DIRECTORY;
	} else {
		return WASI_EBADF;
	}
	uint8_t *buf = uk_mem_rw(vm, buf_ptr, 64);
	memset(buf, 0, 64);
	buf[16] = type;
	uk_write_u64(vm, buf_ptr + 24, 1);
	uk_write_u64(vm, buf_ptr + 32, size);
	return WASI_ESUCCESS;
}

u32 w2c_wasi__snapshot__preview1_fd_prestat_get(struct w2c_wasi__snapshot__preview1 *w, u32 fd,
                                                u32 buf_ptr) {
	struct kw_w2c_vm *vm = w->cpu->vm;
	if (fd != WASI_ROOT_FD)
		return WASI_EBADF;
	uk_write_u32(vm, buf_ptr, 0);
	uk_write_u32(vm, buf_ptr + 4, 1); /* "/" */
	return WASI_ESUCCESS;
}

u32 w2c_wasi__snapshot__preview1_fd_prestat_dir_name(struct w2c_wasi__snapshot__preview1 *w,
                                                     u32 fd, u32 path_ptr, u32 path_len) {
	if (fd != WASI_ROOT_FD)
		return WASI_EBADF;
	if (path_len >= 1)
		uk_mem_rw(w->cpu->vm, path_ptr, 1)[0] = '/';
	return WASI_ESUCCESS;
}

u32 w2c_wasi__snapshot__preview1_path_open(struct w2c_wasi__snapshot__preview1 *w, u32 dirfd,
                                           u32 dirflags, u32 path_ptr, u32 path_len, u32 oflags,
                                           u64 rights_base, u64 rights_inh, u32 fdflags,
                                           u32 opened_fd_ptr) {
	(void)w;
	(void)dirflags;
	(void)path_ptr;
	(void)path_len;
	(void)oflags;
	(void)rights_base;
	(void)rights_inh;
	(void)fdflags;
	(void)opened_fd_ptr;
	return dirfd == WASI_ROOT_FD ? WASI_ENOENT : WASI_EBADF;
}

/*
 * CPU 0's idle (arch/wasm's wasm_idle()): sleep until its word of pending interrupts is not 0 (a
 * device bit from the host, or an IPI), or the clock subscription's time. The other CPUs idle in
 * memory.atomic.wait32 on their own words.
 */
u32 w2c_wasi__snapshot__preview1_poll_oneoff(struct w2c_wasi__snapshot__preview1 *w, u32 in_ptr,
                                             u32 out_ptr, u32 nsubs, u32 nevents_ptr) {
	struct uk_cpu *cpu = w->cpu;
	struct kw_w2c_vm *vm = cpu->vm;
	if (cpu->id != 0)
		wasm_rt_trap(WASM_RT_TRAP_UNREACHABLE);
	uk_cpu_check_end(cpu);

	bool has_clock = false;
	uint64_t wait_ns = UINT64_MAX;
	uint64_t clock_ud = 0;
	for (u32 i = 0; i < nsubs; i++) {
		u64 b = in_ptr + (u64)i * 48;
		if (uk_mem_ro(vm, b + 8, 1)[0] != WASI_EVENTTYPE_CLOCK)
			continue;
		uint32_t clk = uk_read_u32(vm, b + 16);
		uint64_t timeout = uk_read_u64(vm, b + 24);
		uint64_t rel = timeout;
		if (uk_read_u16(vm, b + 40) & WASI_SUBCLOCKFLAGS_ABSTIME) {
			uint64_t now = clock_ns(clk == WASI_CLOCK_REALTIME ? CLOCK_REALTIME : CLOCK_MONOTONIC);
			rel = timeout <= now ? 0 : timeout - now;
		}
		if (!has_clock || rel < wait_ns) {
			has_clock = true;
			wait_ns = rel;
			clock_ud = uk_read_u64(vm, b);
		}
	}

	if (!has_clock || wait_ns > 0) {
		/* Reclaim clean private DAX pages while there is nothing else to do. */
		uk_dax_idle(vm);
		int64_t timeout = !has_clock ? -1 : wait_ns > INT64_MAX ? INT64_MAX : (int64_t)wait_ns;
		(void)uk_park(cpu, vm->irq_word_addr, 0, false, timeout);
	}

	u32 nev = 0;
	if (has_clock) {
		u64 b = out_ptr;
		memset(uk_mem_rw(vm, b, 32), 0, 32);
		uk_write_u64(vm, b, clock_ud);
		uk_mem_rw(vm, b + 10, 1)[0] = WASI_EVENTTYPE_CLOCK;
		nev = 1;
	}
	uk_write_u32(vm, nevents_ptr, nev);
	return WASI_ESUCCESS;
}

u32 w2c_wasi__snapshot__preview1_sched_yield(struct w2c_wasi__snapshot__preview1 *w) {
	uk_cpu_check_end(w->cpu);
	return WASI_ESUCCESS;
}

/* Power-off, halt, restart or panic, from whichever CPU: the VM ends with code. */
void w2c_wasi__snapshot__preview1_proc_exit(struct w2c_wasi__snapshot__preview1 *w, u32 code) {
	struct uk_cpu *cpu = w->cpu;
	uk_vm_end(cpu->vm, UK_EXITED, (int)code);
	uk_cpu_leave(cpu);
}
