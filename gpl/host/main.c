// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors. All rights reserved.
// Derived from unkernel's unikernel/tools/wasm2c-host.c, Copyright (C) 2026 unkernel
// contributors, under the MIT license (gpl/unkernel/LICENSE-MIT).
//
// The standalone host: a fused guest as an executable.
//
//   HOST [--mem MIB] [--cpus N] [--cmdline LINE] [--disk PATH[:ro]]...
//        [--blk-fd FD[:ro]]... [--vsock-fd FD] [--sandbox] [ARG...]
//
// ARGs go to the guest program, after the command line's "--". --vsock-fd carries kwvsock's
// packets framed as a 4-byte little-endian length and the packet (the 44-byte header and its
// payload). --sandbox confines the process, once its descriptors are open, to what the VM needs
// (Seatbelt on macOS, seccomp on Linux). Exits with the guest's code, 254 on a trap, 255 on an
// error.

#include "host.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif

#include "fd_disk.h"

#define VSOCK_FRAME_MAX (256u << 10)

static int usage(const char *argv0) {
	fprintf(stderr,
	        "usage: %s [--mem MIB] [--cpus N] [--cmdline LINE] [--disk PATH[:ro]]... "
	        "[--blk-fd FD[:ro]]... [--vsock-fd FD] [--watchdog SECS] [--sandbox] [ARG...]\n",
	        argv0);
	return 255;
}

/* ---- --vsock-fd ---- */

struct vsock_bridge {
	int fd;
	kw_w2c_vm_t *vm;
	pthread_mutex_t tx_mu;
	pthread_t rx_thread;
	bool rx_started;
	_Atomic bool done;
};

static int write_all(int fd, const uint8_t *buf, size_t len) {
	while (len > 0) {
		ssize_t n = write(fd, buf, len);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return -1;
		buf += n;
		len -= (size_t)n;
	}
	return 0;
}

static int read_all(int fd, uint8_t *buf, size_t len) {
	while (len > 0) {
		ssize_t n = read(fd, buf, len);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return -1;
		buf += n;
		len -= (size_t)n;
	}
	return 0;
}

static int vsock_on_send(void *ctx, const uint8_t *hdr44, const uint8_t *data, uint32_t len) {
	struct vsock_bridge *b = ctx;
	uint32_t total = 44u + len;
	uint8_t le[4] = {(uint8_t)total, (uint8_t)(total >> 8), (uint8_t)(total >> 16),
	                 (uint8_t)(total >> 24)};
	pthread_mutex_lock(&b->tx_mu);
	int rc = write_all(b->fd, le, 4);
	if (rc == 0)
		rc = write_all(b->fd, hdr44, 44);
	if (rc == 0 && len > 0)
		rc = write_all(b->fd, data, len);
	pthread_mutex_unlock(&b->tx_mu);
	return rc == 0 ? 0 : -KW_EIO;
}

static void *vsock_rx(void *arg) {
	struct vsock_bridge *b = arg;
	uint8_t *pkt = malloc(VSOCK_FRAME_MAX);
	if (!pkt)
		return NULL;
	for (;;) {
		uint8_t le[4];
		if (read_all(b->fd, le, 4) != 0)
			break;
		uint32_t total = (uint32_t)le[0] | (uint32_t)le[1] << 8 | (uint32_t)le[2] << 16 |
		                 (uint32_t)le[3] << 24;
		if (total < 44 || total > VSOCK_FRAME_MAX || read_all(b->fd, pkt, total) != 0)
			break;
		/* The guest's queue is full: wait for it to drain, or the VM to end. */
		while (kw_w2c_vsock_deliver(b->vm, pkt, total) != 0) {
			if (atomic_load(&b->done))
				goto out;
			nanosleep(&(struct timespec){0, 1000000}, NULL);
		}
	}
out:
	free(pkt);
	return NULL;
}

/* ---- --sandbox ---- */

#if defined(__APPLE__)
extern int sandbox_init(const char *profile, uint64_t flags, char **errorbuf);
extern void sandbox_free_error(char *errorbuf);

/* Seatbelt, deny by default: what the process has open, anonymous memory, threads, clocks. */
static int sandbox(bool allow_self_tgkill) {
	(void)allow_self_tgkill;
	static const char profile[] = "(version 1)\n"
	                              "(deny default)\n"
	                              "(allow process-info* (target self))\n"
	                              "(allow sysctl-read)\n";
	char *err = NULL;
	if (sandbox_init(profile, 0, &err) == 0)
		return 0;
	if (err) {
		fprintf(stderr, "sandbox_init: %s\n", err);
		sandbox_free_error(err);
	}
	errno = EPERM;
	return -1;
}
#elif defined(__linux__)
#if defined(__x86_64__)
#define AUDIT_ARCH_HERE AUDIT_ARCH_X86_64
#else
#define AUDIT_ARCH_HERE AUDIT_ARCH_AARCH64
#endif

#define ALLOW(nr)                                    \
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr), 0, 1), \
	BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)

/*
 * seccomp, deny by default: I/O on what the process has open, memory, its CPUs' threads (clone
 * with CLONE_THREAD alone; clone3, whose flags a filter can't read, says ENOSYS so that the C
 * library falls back to clone), futexes, clocks and entropy. No open, socket, exec or fork.
 */
static int sandbox(bool allow_self_tgkill) {
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
		return -1;
	uint32_t self_pid = allow_self_tgkill ? (uint32_t)getpid() : UINT32_MAX;
	struct sock_filter filter[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, arch)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_HERE, 1, 0),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr)),

		/* clone: threads alone. */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone, 0, 4),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, args[0])),
		BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, CLONE_THREAD, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
#ifdef __NR_clone3
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone3, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA)),
#endif
		/* Self-PID tgkill: allowed only when --watchdog is active to sample vCPU stacks. */
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_tgkill, 0, 4),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, args[0])),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, self_pid, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),

		ALLOW(__NR_read),
		ALLOW(__NR_write),
		ALLOW(__NR_pread64),
		ALLOW(__NR_pwrite64),
		ALLOW(__NR_fsync),
		ALLOW(__NR_fdatasync),
		ALLOW(__NR_close),
		ALLOW(__NR_fstat),
		ALLOW(__NR_shutdown),
		ALLOW(__NR_mmap),
		ALLOW(__NR_munmap),
		ALLOW(__NR_mprotect),
		ALLOW(__NR_madvise),
		ALLOW(__NR_brk),
		ALLOW(__NR_clock_gettime),
		ALLOW(__NR_clock_nanosleep),
		ALLOW(__NR_nanosleep),
		ALLOW(__NR_getrandom),
		ALLOW(__NR_futex),
		ALLOW(__NR_set_robust_list),
#ifdef __NR_rseq
		ALLOW(__NR_rseq),
#endif
		ALLOW(__NR_sigaltstack),
		ALLOW(__NR_rt_sigprocmask),
		ALLOW(__NR_rt_sigreturn),
		ALLOW(__NR_sched_yield),
		ALLOW(__NR_getpid),
		ALLOW(__NR_gettid),
		ALLOW(__NR_exit),
		ALLOW(__NR_exit_group),

		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
	};
	struct sock_fprog prog = {
		.len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
		.filter = filter,
	};
	return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}
#undef ALLOW
#endif

/* ---- The command line ---- */

static bool append(char *dst, size_t cap, const char *s, bool quote) {
	size_t cur = strlen(dst);
	size_t need = strlen(s) * 2 + 4;
	if (cur + need >= cap)
		return false;
	if (cur > 0)
		dst[cur++] = ' ';
	if (quote)
		dst[cur++] = '"';
	for (; *s; s++) {
		if (quote && (*s == '"' || *s == '\\'))
			dst[cur++] = '\\';
		dst[cur++] = *s;
	}
	if (quote)
		dst[cur++] = '"';
	dst[cur] = '\0';
	return true;
}

static bool append_arg(char *dst, size_t cap, const char *s) {
	bool quote = *s == '\0' || strpbrk(s, " \t\"\\") != NULL;
	return append(dst, cap, s, quote);
}

/* N[:ro] */
static bool parse_fd(const char *spec, int *fd, bool *read_only) {
	char *end = NULL;
	errno = 0;
	long v = strtol(spec, &end, 10);
	if (errno || end == spec || v < 0 || v > INT32_MAX)
		return false;
	*read_only = strcmp(end, ":ro") == 0;
	if (!*read_only && *end)
		return false;
	*fd = (int)v;
	return true;
}

int main(int argc, char **argv) {
	size_t mem_mib = 128;
	uint32_t cpus = 1;
	/* kw.smp=boot: every CPU up before the program runs, so that its threads spread over them. */
	static char cmdline[16384] = "console=hvc0 quiet kw.smp=boot";
	bool args_started = false;
	struct fd_disk disks[KW_W2C_MAX_DISKS];
	kw_w2c_blk_ops_t blk_ops[KW_W2C_MAX_DISKS];
	size_t num_disks = 0;
	int vsock_fd = -1;
	uint32_t watchdog_secs = 0;
	bool want_sandbox = false;

	for (int i = 1; i < argc; i++) {
		const char *a = argv[i];
		const char *v = i + 1 < argc ? argv[i + 1] : NULL;
		if (args_started) {
			if (!append_arg(cmdline, sizeof(cmdline), a))
				return usage(argv[0]);
		} else if (!strcmp(a, "--mem") && v) {
			mem_mib = strtoul(argv[++i], NULL, 10);
		} else if (!strcmp(a, "--cpus") && v) {
			cpus = (uint32_t)strtoul(argv[++i], NULL, 10);
		} else if (!strcmp(a, "--cmdline") && v) {
			snprintf(cmdline, sizeof(cmdline), "%s", argv[++i]);
		} else if ((!strcmp(a, "--disk") || !strcmp(a, "--blk-fd")) && v) {
			const char *spec = argv[++i];
			bool ro = false;
			int fd;
			bool by_path = !strcmp(a, "--disk");
			if (by_path) {
				size_t n = strlen(spec);
				ro = n > 3 && !strcmp(spec + n - 3, ":ro");
				char path[4096];
				if (n >= sizeof(path))
					return usage(argv[0]);
				snprintf(path, sizeof(path), "%.*s", (int)(ro ? n - 3 : n), spec);
				fd = open(path, (ro ? O_RDONLY : O_RDWR) | O_CLOEXEC);
				if (fd < 0) {
					perror(path);
					return 255;
				}
			} else if (!parse_fd(spec, &fd, &ro)) {
				return usage(argv[0]);
			}
			if (num_disks == KW_W2C_MAX_DISKS ||
			    fd_disk_open(&disks[num_disks], &blk_ops[num_disks], fd, ro, by_path) != 0) {
				fprintf(stderr, "%s %s: no disk\n", a, spec);
				return 255;
			}
			num_disks++;
		} else if (!strcmp(a, "--vsock-fd") && v) {
			bool ro;
			if (!parse_fd(argv[++i], &vsock_fd, &ro) || ro)
				return usage(argv[0]);
		} else if (!strcmp(a, "--watchdog") && v) {
			unsigned long s = strtoul(argv[++i], NULL, 10);
			if (s > 86400ul)
				return usage(argv[0]);
			watchdog_secs = (uint32_t)s;
		} else if (!strcmp(a, "--sandbox")) {
			want_sandbox = true;
		} else if (a[0] == '-' && a[1] == '-' && a[2] != '\0') {
			return usage(argv[0]);
		} else {
			/* The guest program's arguments, from here (past a "--" if this is one). */
			if (!strstr(cmdline, " -- ") && !append(cmdline, sizeof(cmdline), "--", false))
				return usage(argv[0]);
			if (strcmp(a, "--") != 0 && !append_arg(cmdline, sizeof(cmdline), a))
				return usage(argv[0]);
			args_started = true;
		}
	}

	struct vsock_bridge bridge = {.fd = vsock_fd};
	kw_w2c_vsock_ops_t vsock_ops = {.ctx = &bridge, .on_send = vsock_on_send};
	pthread_mutex_init(&bridge.tx_mu, NULL);
	kw_w2c_config_t cfg = {
		.mem_mib = mem_mib,
		.cmdline = cmdline,
		.disks = num_disks ? blk_ops : NULL,
		.num_disks = num_disks,
		.vsock = vsock_fd >= 0 ? &vsock_ops : NULL,
		.cpus = cpus,
	};
	kw_w2c_vm_t *vm = kw_w2c_create(&cfg);
	if (!vm) {
		fprintf(stderr, "%s: no VM (--mem %zu --cpus %u)\n", argv[0], mem_mib, cpus);
		return 255;
	}
	if (vsock_fd >= 0) {
		bridge.vm = vm;
		bridge.rx_started = pthread_create(&bridge.rx_thread, NULL, vsock_rx, &bridge) == 0;
		if (!bridge.rx_started) {
			fprintf(stderr, "%s: no vsock thread\n", argv[0]);
			return 255;
		}
	}
	if (watchdog_secs > 0) {
		uk_diag_install_sigusr1();
		vm->enable_sigusr1_dump = true;
		kw_w2c_set_watchdog(vm, watchdog_secs);
	}
	if (want_sandbox && sandbox(watchdog_secs > 0) != 0) {
		perror("--sandbox");
		return 255;
	}

	int rc = kw_w2c_run(vm);
	int code = rc >= 0 ? rc : rc == KW_W2C_ERR_TRAP ? 254 : (rc == KW_W2C_ERR_STOPPED && watchdog_secs > 0) ? 124 : 255;
	if (rc == KW_W2C_ERR_TRAP)
		fprintf(stderr, "%s: wasm trap %d\n", argv[0], kw_w2c_last_trap(vm));

	if (bridge.rx_started) {
		atomic_store(&bridge.done, true);
		shutdown(vsock_fd, SHUT_RD);
		pthread_join(bridge.rx_thread, NULL);
	}
	kw_w2c_destroy(vm);
	for (size_t i = 0; i < num_disks; i++)
		fd_disk_close(&disks[i]);
	return code;
}
