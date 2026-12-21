// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors. All rights reserved.
//
// Differential Linux ABI & filesystem test guest.
//
// Runs identically as a native Linux binary and fused into the wasm64 SMP unikernel:
//   diff_guest --abi [--dir DIR] [--seed N] [--ops M]
//       Runs deterministic ABI, concurrency, IPC/loopback, errno, and seeded fsx tests on DIR
//       (default /tmp/diff-abi), emitting canonical output that must match native Linux byte for
//       byte across 1, 2, and 4 CPUs.
//   diff_guest --xfs DEV [--seed N] [--ops M]
//       Mounts XFS on DEV, runs the seeded fsx + reflink (FICLONE/FICLONERANGE) + writable
//       MAP_SHARED/MAP_PRIVATE mmap + multi-thread workload against an exact byte model, prints
//       the deterministic digest, and cleanly unmounts.
//   diff_guest --xfs-verify DEV [--seed N] [--ops M]
//       Mounts DEV read-only with norecovery and verifies every file's bytes and sizes match the
//       exact reference model computed for (seed, ops).

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/futex.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#ifndef FALLOC_FL_KEEP_SIZE
#define FALLOC_FL_KEEP_SIZE 0x01
#endif
#ifndef FALLOC_FL_PUNCH_HOLE
#define FALLOC_FL_PUNCH_HOLE 0x02
#endif
#ifndef FALLOC_FL_ZERO_RANGE
#define FALLOC_FL_ZERO_RANGE 0x10
#endif
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1u << 0)
#endif
#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1u << 1)
#endif
#ifndef SEEK_DATA
#define SEEK_DATA 3
#endif
#ifndef SEEK_HOLE
#define SEEK_HOLE 4
#endif

/* Typed syscall wrappers: pass every argument as long for wasm64 variadic ABI safety. */
static long sys_renameat2(int olddfd, const char *oldp, int newdfd, const char *newp,
                          unsigned flags) {
	return syscall(SYS_renameat2, (long)olddfd, (long)(uintptr_t)oldp, (long)newdfd,
	               (long)(uintptr_t)newp, (long)flags);
}

static long sys_statx(int dirfd, const char *path, int flags, unsigned mask, struct statx *stx) {
	return syscall(SYS_statx, (long)dirfd, (long)(uintptr_t)path, (long)flags, (long)mask,
	               (long)(uintptr_t)stx);
}

static long sys_copy_file_range(int fd_in, int64_t *off_in, int fd_out, int64_t *off_out,
                                size_t len, unsigned flags) {
	return syscall(SYS_copy_file_range, (long)fd_in, (long)(uintptr_t)off_in, (long)fd_out,
	               (long)(uintptr_t)off_out, (long)len, (long)flags);
}

static const char *ename(int e) {
	switch (e) {
	case 0: return "OK";
	case EPERM: return "EPERM";
	case ENOENT: return "ENOENT";
	case EIO: return "EIO";
	case EBADF: return "EBADF";
	case EAGAIN: return "EAGAIN";
	case ENOMEM: return "ENOMEM";
	case EACCES: return "EACCES";
	case EFAULT: return "EFAULT";
	case EEXIST: return "EEXIST";
	case EXDEV: return "EXDEV";
	case ENOTDIR: return "ENOTDIR";
	case EISDIR: return "EISDIR";
	case EINVAL: return "EINVAL";
	case ENOSPC: return "ENOSPC";
	case ESPIPE: return "ESPIPE";
	case EROFS: return "EROFS";
	case EPIPE: return "EPIPE";
	case ERANGE: return "ERANGE";
	case ENOSYS: return "ENOSYS";
	case ENOTEMPTY: return "ENOTEMPTY";
	case ELOOP: return "ELOOP";
	case EOPNOTSUPP: return "EOPNOTSUPP";
	case ETIMEDOUT: return "ETIMEDOUT";
	default: return "OTHER";
	}
}

static uint64_t fnv1a(uint64_t h, const void *data, size_t len) {
	const uint8_t *p = (const uint8_t *)data;
	for (size_t i = 0; i < len; i++) {
		h ^= p[i];
		h *= 1099511628211ULL;
	}
	return h;
}

static uint64_t xorshift64(uint64_t *s) {
	uint64_t x = *s;
	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	*s = x;
	return x;
}

static void failf(const char *msg) {
	fprintf(stderr, "DIFF-GUEST-FAIL: %s (errno=%d %s)\n", msg, errno, ename(errno));
	exit(1);
}

static int write_all_fd(int fd, const void *buf, size_t len) {
	const uint8_t *p = (const uint8_t *)buf;
	while (len > 0) {
		ssize_t n = write(fd, p, len);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return -1;
		p += n;
		len -= (size_t)n;
	}
	return 0;
}

static int read_all_fd(int fd, void *buf, size_t len) {
	uint8_t *p = (uint8_t *)buf;
	while (len > 0) {
		ssize_t n = read(fd, p, len);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return -1;
		p += n;
		len -= (size_t)n;
	}
	return 0;
}

/* ---- 1. mmap / munmap / mprotect / ftruncate semantics ---- */

static void test_mmap_semantics(const char *dir) {
	char path[256];
	snprintf(path, sizeof(path), "%s/mmap_file", dir);
	int fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (fd < 0)
		failf("mmap open");

	uint8_t page[8192];
	for (size_t i = 0; i < sizeof(page); i++)
		page[i] = (uint8_t)((i * 31u + 7u) & 0xffu);
	if (write_all_fd(fd, page, sizeof(page)) != 0)
		failf("mmap write");

	/* MAP_PRIVATE must NOT modify the underlying file. */
	uint8_t *priv = mmap(NULL, sizeof(page), PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	if (priv == MAP_FAILED)
		failf("mmap MAP_PRIVATE");
	if (memcmp(priv, page, sizeof(page)) != 0)
		failf("mmap MAP_PRIVATE initial mismatch");
	memset(priv, 0xaa, 4096);
	munmap(priv, sizeof(page));

	uint8_t check[8192];
	if (pread(fd, check, sizeof(check), 0) != (ssize_t)sizeof(check))
		failf("mmap pread after private");
	int priv_clean = (memcmp(check, page, sizeof(page)) == 0);

	/* MAP_SHARED MUST modify the underlying file. */
	uint8_t *sh = mmap(NULL, sizeof(page), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (sh == MAP_FAILED)
		failf("mmap MAP_SHARED");
	for (size_t i = 0; i < 1024; i++)
		sh[4096 + i] = (uint8_t)(0x55 ^ (i & 0xff));
	if (msync(sh, sizeof(page), MS_SYNC) != 0)
		failf("msync");
	munmap(sh, sizeof(page));

	if (pread(fd, check, sizeof(check), 0) != (ssize_t)sizeof(check))
		failf("mmap pread after shared");
	int shared_ok = 1;
	for (size_t i = 0; i < 1024; i++) {
		if (check[4096 + i] != (uint8_t)(0x55 ^ (i & 0xff)))
			shared_ok = 0;
	}
	if (memcmp(check, page, 4096) != 0)
		shared_ok = 0;

	/* MAP_SHARED | MAP_FIXED over an anonymous reservation (the PMD-alignment pattern). */
	uint8_t *res =
	    mmap(NULL, 4 * 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (res == MAP_FAILED)
		failf("mmap MAP_FIXED reserve");
	uint8_t *fixed =
	    mmap(res + 4096, sizeof(page), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, 0);
	if (fixed != res + 4096)
		failf("mmap MAP_FIXED file");
	int fixed_read_ok = (memcmp(fixed, check, sizeof(page)) == 0);
	fixed[128] = 0x99;
	munmap(res, 4096);
	munmap(res + 3 * 4096, 4096);
	munmap(fixed, sizeof(page));
	uint8_t fixed_byte = 0;
	if (pread(fd, &fixed_byte, 1, 128) != 1)
		failf("pread after MAP_FIXED");
	int fixed_write_ok = (fixed_byte == 0x99);

	/* MAP_FIXED over an existing writable MAP_SHARED mapping must flush & detach the old file
	 * before overwriting, so the new mapping's writes never leak into the old file. */
	char path2[256];
	snprintf(path2, sizeof(path2), "%s/mmap_test2", dir);
	int fd2 = open(path2, O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (fd2 < 0)
		failf("mmap open path2");
	uint8_t page2[4096];
	memset(page2, 0x22, sizeof(page2));
	if (pwrite(fd2, page2, sizeof(page2), 0) != (ssize_t)sizeof(page2))
		failf("pwrite path2");
	uint8_t *ov_res =
	    mmap(NULL, 24 * 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (ov_res == MAP_FAILED)
		failf("mmap ov_res");
	uint8_t *m_a =
	    mmap(ov_res, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, 0);
	if (m_a != ov_res)
		failf("mmap MAP_FIXED A");
	m_a[200] = 0x77;
	uint8_t *m_b =
	    mmap(ov_res, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd2, 0);
	if (m_b != ov_res)
		failf("mmap MAP_FIXED B over A");
	m_b[200] = 0x88;
	munmap(m_b, 4096);
	uint8_t ba = 0, bb = 0;
	if (pread(fd, &ba, 1, 200) != 1 || pread(fd2, &bb, 1, 200) != 1)
		failf("pread after MAP_FIXED overwrite");
	int fixed_over_ok = (ba == 0x77 && bb == 0x88);

	/* >16 writable MAP_SHARED mappings in one range: single msync + single munmap must flush all. */
	int batch_fds[20];
	for (int i = 0; i < 20; i++) {
		char bp[256];
		snprintf(bp, sizeof(bp), "%s/mb_%d", dir, i);
		batch_fds[i] = open(bp, O_CREAT | O_RDWR | O_TRUNC, 0600);
		if (batch_fds[i] < 0)
			failf("batch open");
		uint8_t init_b = 0;
		if (pwrite(batch_fds[i], &init_b, 1, 0) != 1)
			failf("batch pwrite");
		uint8_t *bm = mmap(ov_res + (size_t)(i + 1) * 4096, 4096, PROT_READ | PROT_WRITE,
		                   MAP_SHARED | MAP_FIXED, batch_fds[i], 0);
		if (bm != ov_res + (size_t)(i + 1) * 4096)
			failf("batch mmap");
		bm[0] = (uint8_t)(0xa0 + i);
	}
	if (msync(ov_res + 4096, 20 * 4096, MS_SYNC) != 0)
		failf("batch msync");
	int batch_ok = 1;
	for (int i = 0; i < 20; i++) {
		uint8_t got_b = 0;
		if (pread(batch_fds[i], &got_b, 1, 0) != 1 || got_b != (uint8_t)(0xa0 + i))
			batch_ok = 0;
		((uint8_t *)(ov_res + (size_t)(i + 1) * 4096))[0] = (uint8_t)(0xc0 + i);
	}
	munmap(ov_res + 4096, 23 * 4096);
	for (int i = 0; i < 20; i++) {
		uint8_t got_b = 0;
		if (pread(batch_fds[i], &got_b, 1, 0) != 1 || got_b != (uint8_t)(0xc0 + i))
			batch_ok = 0;
		close(batch_fds[i]);
		char bp[256];
		snprintf(bp, sizeof(bp), "%s/mb_%d", dir, i);
		unlink(bp);
	}
	close(fd2);
	unlink(path2);

	/* Anonymous mapping: zeroed, partial munmap, MADV_DONTNEED re-zeroes. */
	uint8_t *anon =
	    mmap(NULL, 3 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (anon == MAP_FAILED)
		failf("mmap anon");
	int anon_zero = 1;
	for (size_t i = 0; i < 3 * 4096; i++)
		if (anon[i] != 0)
			anon_zero = 0;
	memset(anon, 0x3c, 3 * 4096);
	/* Unmap middle page; first and third must keep their bytes. */
	if (munmap(anon + 4096, 4096) != 0)
		failf("partial munmap");
	int edges_ok = (anon[0] == 0x3c && anon[4095] == 0x3c && anon[8192] == 0x3c &&
	                anon[3 * 4096 - 1] == 0x3c);
	if (madvise(anon, 4096, MADV_DONTNEED) != 0)
		failf("madvise DONTNEED");
	int dontneed_zero = 1;
	for (size_t i = 0; i < 4096; i++)
		if (anon[i] != 0)
			dontneed_zero = 0;
	munmap(anon, 4096);
	munmap(anon + 8192, 4096);

	/* MADV_DONTNEED on a writable MAP_SHARED file mapping must NOT zero file contents. */
	char dn_path[256];
	snprintf(dn_path, sizeof(dn_path), "%s/mmap_dn_shared", dir);
	int dn_fd = open(dn_path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
	if (dn_fd < 0)
		failf("mmap dn_shared open");
	if (pwrite(dn_fd, "hello", 5, 0) != 5)
		failf("mmap dn_shared pwrite");
	uint8_t *dn_m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, dn_fd, 0);
	if (dn_m == MAP_FAILED)
		failf("mmap dn_shared");
	if (madvise(dn_m, 4096, MADV_DONTNEED) != 0)
		failf("madvise dn_shared");
	if (munmap(dn_m, 4096) != 0)
		failf("munmap dn_shared");
	char dn_got[6] = {0};
	if (pread(dn_fd, dn_got, 5, 0) != 5)
		failf("pread dn_shared");
	int dontneed_shared_ok = (memcmp(dn_got, "hello", 5) == 0);
	close(dn_fd);
	unlink(dn_path);

	/* Partial MAP_FIXED (middle page of a 3-page writable MAP_SHARED mapping) must preserve
	 * writeback for the surviving prefix (page 0) and suffix (page 2). */
	char sp_path[256];
	snprintf(sp_path, sizeof(sp_path), "%s/mmap_fixed_split", dir);
	int sp_fd = open(sp_path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
	if (sp_fd < 0)
		failf("mmap split open");
	uint8_t sp_init[3 * 4096];
	memset(sp_init, 0x22, sizeof(sp_init));
	if (pwrite(sp_fd, sp_init, sizeof(sp_init), 0) != (ssize_t)sizeof(sp_init))
		failf("mmap split pwrite");
	uint8_t *sp_m = mmap(NULL, 3 * 4096, PROT_READ | PROT_WRITE, MAP_SHARED, sp_fd, 0);
	if (sp_m == MAP_FAILED)
		failf("mmap split");
	sp_m[4096] = 0x77; /* flushed before middle page is overwritten */
	uint8_t *sp_mid = mmap(sp_m + 4096, 4096, PROT_READ | PROT_WRITE,
	                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
	if (sp_mid != sp_m + 4096)
		failf("mmap split MAP_FIXED mid");
	sp_m[0] = 0xaa;           /* surviving prefix */
	sp_m[4096] = 0xee;        /* now anonymous; must NOT overwrite file page 1 */
	sp_m[2 * 4096] = 0xbb;    /* surviving suffix */
	if (munmap(sp_m, 3 * 4096) != 0)
		failf("munmap split");
	uint8_t sp_got[3 * 4096];
	if (pread(sp_fd, sp_got, sizeof(sp_got), 0) != (ssize_t)sizeof(sp_got))
		failf("pread split");
	int fixed_split_ok = (sp_got[0] == 0xaa && sp_got[4096] == 0x77 && sp_got[2 * 4096] == 0xbb);
	close(sp_fd);
	unlink(sp_path);

	/* Finding #6414 repro: partial munmap of a 4-page MAP_FIXED MAP_SHARED record, followed by
	 * MAP_FIXED anon prefix trim and munmap of the remaining middle pages, must detach the whole
	 * record so later writes/msync/MADV_DONTNEED at the previously unmapped page never touch the
	 * file or reload stale file bytes. */
	char pt_path[256];
	snprintf(pt_path, sizeof(pt_path), "%s/mmap_partial_trim", dir);
	int pt_fd = open(pt_path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
	if (pt_fd < 0)
		failf("mmap pt open");
	uint8_t pt_init[4 * 4096];
	memset(pt_init + 0 * 4096, 0x41, 4096);
	memset(pt_init + 1 * 4096, 0x42, 4096);
	memset(pt_init + 2 * 4096, 0x43, 4096);
	memset(pt_init + 3 * 4096, 0x44, 4096);
	if (pwrite(pt_fd, pt_init, sizeof(pt_init), 0) != (ssize_t)sizeof(pt_init))
		failf("mmap pt pwrite");
	uint8_t *pt_a = mmap(NULL, 4 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (pt_a == MAP_FAILED)
		failf("mmap pt arena");
	if (mmap(pt_a, 4 * 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, pt_fd, 0) != pt_a)
		failf("mmap pt shared");
	if (munmap(pt_a + 3 * 4096, 4096) != 0)
		failf("munmap pt page 3");
	if (mmap(pt_a, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) != pt_a)
		failf("mmap pt anon page 0");
	if (munmap(pt_a + 1 * 4096, 2 * 4096) != 0)
		failf("munmap pt middle");
	/* Re-map page 3 as anonymous, write 0xee, msync + munmap: file page 3 must remain 0x44. */
	if (mmap(pt_a + 3 * 4096, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
	         -1, 0) != pt_a + 3 * 4096)
		failf("mmap pt remap page 3");
	pt_a[3 * 4096] = 0xee;
	if (msync(pt_a + 3 * 4096, 4096, MS_SYNC) != 0)
		failf("msync pt page 3");
	if (madvise(pt_a + 3 * 4096, 4096, MADV_DONTNEED) != 0)
		failf("madvise pt page 3");
	int pt_anon_zero = (pt_a[3 * 4096] == 0);
	if (munmap(pt_a, 4096) != 0 || munmap(pt_a + 3 * 4096, 4096) != 0)
		failf("munmap pt cleanup");
	uint8_t pt_got[4 * 4096];
	if (pread(pt_fd, pt_got, sizeof(pt_got), 0) != (ssize_t)sizeof(pt_got))
		failf("pread pt");
	int partial_trim_ok = (pt_anon_zero && pt_got[3 * 4096] == 0x44);
	close(pt_fd);
	unlink(pt_path);

	/* Finding #6414 part 2: double munmap of an already-unmapped half must NOT prematurely free
	 * the surviving half of an owned mapping. */
	uint8_t *dm_a = mmap(NULL, 4 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (dm_a == MAP_FAILED)
		failf("mmap dm");
	memset(dm_a, 0x5a, 2 * 4096);
	if (munmap(dm_a + 2 * 4096, 2 * 4096) != 0)
		failf("munmap dm 1");
	if (munmap(dm_a + 2 * 4096, 2 * 4096) != 0)
		failf("munmap dm 2");
	uint8_t *dm_other = mmap(NULL, 4 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (dm_other == MAP_FAILED)
		failf("mmap dm_other");
	memset(dm_other, 0x99, 4 * 4096);
	int double_unmap_ok = (dm_a[0] == 0x5a && dm_a[4096] == 0x5a && dm_a[2 * 4096 - 1] == 0x5a);
	if (munmap(dm_a, 2 * 4096) != 0 || munmap(dm_other, 4 * 4096) != 0)
		failf("munmap dm cleanup");

	close(fd);
	unlink(path);
	printf("mmap priv_clean=%d shared_ok=%d fixed_ro=%d fixed_rw=%d fixed_over=%d fixed_split=%d partial_trim=%d double_unmap=%d batch20=%d anon_zero=%d edges_ok=%d dontneed_zero=%d dontneed_shared=%d\n",
	       priv_clean, shared_ok, fixed_read_ok, fixed_write_ok, fixed_over_ok, fixed_split_ok,
	       partial_trim_ok, double_unmap_ok, batch_ok, anon_zero, edges_ok, dontneed_zero,
	       dontneed_shared_ok);
}

/* ---- 1b. Seeded differential VMA/mmap/MAP_FIXED/MADV_DONTNEED/msync fuzzer ---- */

#define VMA_ARENA_PAGES 24
#define VMA_NFILES      6
#define VMA_FPAGES      4

static uint64_t run_vma_diff_fuzz(const char *dir, uint64_t seed, int ops) {
	int fds[VMA_NFILES];
	char paths[VMA_NFILES][256];
	for (int f = 0; f < VMA_NFILES; f++) {
		snprintf(paths[f], sizeof(paths[f]), "%s/vma_f%d", dir, f);
		fds[f] = open(paths[f], O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
		if (fds[f] < 0)
			failf("vma fuzz open");
		uint8_t page[4096];
		for (int p = 0; p < VMA_FPAGES; p++) {
			memset(page, (int)(0x30 + f * 7 + p), sizeof(page));
			page[0] = (uint8_t)(0xa0 + f);
			page[4095] = (uint8_t)(0xb0 + p);
			if (pwrite(fds[f], page, sizeof(page), (off_t)p * 4096) != (ssize_t)sizeof(page))
				failf("vma fuzz init pwrite");
		}
	}

	uint8_t *arena = mmap(NULL, VMA_ARENA_PAGES * 4096u, PROT_READ | PROT_WRITE,
	                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (arena == MAP_FAILED)
		failf("vma fuzz arena mmap");

	/* Track which file page (if any) is currently mapped in each arena slot so:
	 * - Two writable MAP_SHARED slots never alias the same file page.
	 * - A file page is never simultaneously mapped writable MAP_SHARED and MAP_PRIVATE (POSIX
	 *   leaves visibility of post-mmap writes through a clean MAP_PRIVATE mapping unspecified). */
	int slot_file[VMA_ARENA_PAGES];
	int slot_fpage[VMA_ARENA_PAGES];
	bool slot_is_shared[VMA_ARENA_PAGES];
	bool slot_mapped[VMA_ARENA_PAGES];
	bool fpage_shared[VMA_NFILES][VMA_FPAGES];
	int fpage_priv_cnt[VMA_NFILES][VMA_FPAGES];
	for (int i = 0; i < VMA_ARENA_PAGES; i++) {
		slot_file[i] = -1;
		slot_fpage[i] = -1;
		slot_is_shared[i] = false;
		slot_mapped[i] = true;
	}
	memset(fpage_shared, 0, sizeof(fpage_shared));
	memset(fpage_priv_cnt, 0, sizeof(fpage_priv_cnt));

	uint64_t rng = seed ? seed : 0x51a7f00dULL;
	uint64_t digest = 14695981039346656037ULL;
	if (ops < 50)
		ops = 50;

	for (int step = 0; step < ops; step++) {
		uint64_t kind = xorshift64(&rng) % 9u;
		if (kind == 0) {
			/* MAP_FIXED | MAP_SHARED overlay (1..4 pages), hitting prefix/suffix/interior splits. */
			int len_p = 1 + (int)(xorshift64(&rng) % VMA_FPAGES);
			int pos = (int)(xorshift64(&rng) % (uint64_t)(VMA_ARENA_PAGES - len_p + 1));
			int fi = (int)(xorshift64(&rng) % VMA_NFILES);
			int foff = (int)(xorshift64(&rng) % (uint64_t)(VMA_FPAGES - len_p + 1));

			/* Skip if any target file page is already mapped MAP_SHARED or MAP_PRIVATE. */
			bool conflict = false;
			for (int k = 0; k < len_p; k++) {
				if (fpage_shared[fi][foff + k] || fpage_priv_cnt[fi][foff + k] > 0) {
					conflict = true;
					break;
				}
			}
			if (conflict)
				continue;

			for (int k = 0; k < len_p; k++) {
				int s = pos + k;
				if (slot_file[s] >= 0) {
					if (slot_is_shared[s])
						fpage_shared[slot_file[s]][slot_fpage[s]] = false;
					else
						fpage_priv_cnt[slot_file[s]][slot_fpage[s]]--;
					slot_file[s] = -1;
					slot_fpage[s] = -1;
					slot_is_shared[s] = false;
				}
			}
			uint8_t *m = mmap(arena + (size_t)pos * 4096u, (size_t)len_p * 4096u,
			                  PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fds[fi],
			                  (off_t)foff * 4096);
			if (m != arena + (size_t)pos * 4096u)
				failf("vma fuzz MAP_FIXED MAP_SHARED");
			for (int k = 0; k < len_p; k++) {
				slot_file[pos + k] = fi;
				slot_fpage[pos + k] = foff + k;
				slot_is_shared[pos + k] = true;
				slot_mapped[pos + k] = true;
				fpage_shared[fi][foff + k] = true;
			}
		} else if (kind == 1) {
			/* MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS overlay (1..3 pages), splitting MAP_SHARED. */
			int len_p = 1 + (int)(xorshift64(&rng) % 3u);
			int pos = (int)(xorshift64(&rng) % (uint64_t)(VMA_ARENA_PAGES - len_p + 1));
			uint8_t *m = mmap(arena + (size_t)pos * 4096u, (size_t)len_p * 4096u,
			                  PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
			if (m != arena + (size_t)pos * 4096u)
				failf("vma fuzz MAP_FIXED ANON");
			for (int k = 0; k < len_p; k++) {
				int s = pos + k;
				if (slot_file[s] >= 0) {
					if (slot_is_shared[s])
						fpage_shared[slot_file[s]][slot_fpage[s]] = false;
					else
						fpage_priv_cnt[slot_file[s]][slot_fpage[s]]--;
					slot_file[s] = -1;
					slot_fpage[s] = -1;
					slot_is_shared[s] = false;
				}
				slot_mapped[s] = true;
			}
		} else if (kind == 2) {
			/* MAP_FIXED | MAP_PRIVATE file overlay (1..3 pages). */
			int len_p = 1 + (int)(xorshift64(&rng) % 3u);
			int pos = (int)(xorshift64(&rng) % (uint64_t)(VMA_ARENA_PAGES - len_p + 1));
			int fi = (int)(xorshift64(&rng) % VMA_NFILES);
			int foff = (int)(xorshift64(&rng) % (uint64_t)(VMA_FPAGES - len_p + 1));
			bool conflict = false;
			for (int k = 0; k < len_p; k++) {
				if (fpage_shared[fi][foff + k]) {
					conflict = true;
					break;
				}
			}
			if (conflict)
				continue;
			uint8_t *m = mmap(arena + (size_t)pos * 4096u, (size_t)len_p * 4096u,
			                  PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fds[fi],
			                  (off_t)foff * 4096);
			if (m != arena + (size_t)pos * 4096u)
				failf("vma fuzz MAP_FIXED MAP_PRIVATE file");
			for (int k = 0; k < len_p; k++) {
				int s = pos + k;
				if (slot_file[s] >= 0) {
					if (slot_is_shared[s])
						fpage_shared[slot_file[s]][slot_fpage[s]] = false;
					else
						fpage_priv_cnt[slot_file[s]][slot_fpage[s]]--;
				}
				slot_file[s] = fi;
				slot_fpage[s] = foff + k;
				slot_is_shared[s] = false;
				slot_mapped[s] = true;
				fpage_priv_cnt[fi][foff + k]++;
			}
		} else if (kind == 3 || kind == 4) {
			/* Write patterned bytes to a random mapped arena page. */
			int pos = (int)(xorshift64(&rng) % VMA_ARENA_PAGES);
			if (!slot_mapped[pos])
				continue;
			uint8_t pat = (uint8_t)((step * 17u + pos * 31u + 1u) & 0xffu);
			uint8_t *pg = arena + (size_t)pos * 4096u;
			pg[0] = pat;
			pg[1] = (uint8_t)(pat ^ 0x5au);
			pg[2048] = (uint8_t)(pat + 3u);
			pg[4095] = (uint8_t)~pat;
		} else if (kind == 5) {
			/* MADV_DONTNEED across a random 1..4 page mapped subrange (anon, shared, private, mixed). */
			int len_p = 1 + (int)(xorshift64(&rng) % 4u);
			int pos = (int)(xorshift64(&rng) % (uint64_t)(VMA_ARENA_PAGES - len_p + 1));
			bool all_mapped = true;
			for (int k = 0; k < len_p; k++) {
				if (!slot_mapped[pos + k]) {
					all_mapped = false;
					break;
				}
			}
			if (!all_mapped)
				continue;
			if (madvise(arena + (size_t)pos * 4096u, (size_t)len_p * 4096u, MADV_DONTNEED) != 0)
				failf("vma fuzz madvise DONTNEED");
		} else if (kind == 6) {
			/* msync contiguous mapped runs (exercising >16 records when arena is full). */
			int p = 0;
			while (p < VMA_ARENA_PAGES) {
				while (p < VMA_ARENA_PAGES && !slot_mapped[p])
					p++;
				int start = p;
				while (p < VMA_ARENA_PAGES && slot_mapped[p])
					p++;
				if (p > start) {
					if (msync(arena + (size_t)start * 4096u,
					          (size_t)(p - start) * 4096u, MS_SYNC) != 0)
						failf("vma fuzz msync");
				}
			}
		} else if (kind == 7) {
			/* Partial munmap (and optional double munmap on already-unmapped holes). Keep at least
			 * 1 page mapped in the arena so arena's backing address range stays owned. */
			int len_p = 1 + (int)(xorshift64(&rng) % 3u);
			int pos = (int)(xorshift64(&rng) % (uint64_t)(VMA_ARENA_PAGES - len_p + 1));
			int mapped_after = 0;
			for (int s = 0; s < VMA_ARENA_PAGES; s++) {
				if (slot_mapped[s] && (s < pos || s >= pos + len_p))
					mapped_after++;
			}
			if (mapped_after == 0)
				continue;
			if (munmap(arena + (size_t)pos * 4096u, (size_t)len_p * 4096u) != 0)
				failf("vma fuzz partial munmap");
			if ((step & 1) == 0) {
				/* Double munmap of the same subrange (legal on Linux; must be idempotent). */
				if (munmap(arena + (size_t)pos * 4096u, (size_t)len_p * 4096u) != 0)
					failf("vma fuzz double munmap");
			}
			for (int k = 0; k < len_p; k++) {
				int s = pos + k;
				if (slot_file[s] >= 0) {
					if (slot_is_shared[s])
						fpage_shared[slot_file[s]][slot_fpage[s]] = false;
					else
						fpage_priv_cnt[slot_file[s]][slot_fpage[s]]--;
					slot_file[s] = -1;
					slot_fpage[s] = -1;
					slot_is_shared[s] = false;
				}
				slot_mapped[s] = false;
			}
		} else {
			/* Non-MAP_FIXED owned file mapping (mmap(NULL, ..., MAP_SHARED/MAP_PRIVATE, fd, 0))
			 * with prefix MAP_FIXED overwrite, partial munmap, double munmap, and MADV_DONTNEED. */
			int fi = (int)(xorshift64(&rng) % VMA_NFILES);
			bool is_shared = (xorshift64(&rng) & 1u) != 0;
			bool conflict = false;
			for (int k = 0; k < 3; k++) {
				if (fpage_shared[fi][k] || (is_shared && fpage_priv_cnt[fi][k] > 0)) {
					conflict = true;
					break;
				}
			}
			if (conflict)
				continue;
			uint8_t *om = mmap(NULL, 3 * 4096u, PROT_READ | PROT_WRITE,
			                   is_shared ? MAP_SHARED : MAP_PRIVATE, fds[fi], 0);
			if (om == MAP_FAILED)
				failf("vma fuzz owned file mmap");
			uint8_t pat = (uint8_t)((step * 29u + fi * 7u + 3u) & 0xffu);
			om[0] = pat;
			om[4096] = (uint8_t)(pat ^ 0x3cu);
			om[2 * 4096] = (uint8_t)(pat + 11u);
			if ((step & 1) == 0) {
				/* Prefix MAP_FIXED anon overwrite on owned file mapping -> splits tail. */
				if (mmap(om, 4096u, PROT_READ | PROT_WRITE,
				         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) != om)
					failf("vma fuzz owned prefix MAP_FIXED");
				om[0] = 0xdd;
				om[2 * 4096] = (uint8_t)(pat + 19u);
				if (madvise(om, 3 * 4096u, MADV_DONTNEED) != 0)
					failf("vma fuzz owned madvise");
				uint8_t sample[3] = {om[0], om[4096], om[2 * 4096]};
				digest = fnv1a(digest, sample, sizeof(sample));
				if (munmap(om, 4096u) != 0 || munmap(om, 4096u) != 0)
					failf("vma fuzz owned prefix double munmap");
				if (munmap(om + 4096u, 2 * 4096u) != 0)
					failf("vma fuzz owned tail munmap");
			} else {
				/* Partial prefix munmap + double munmap + surviving suffix write + munmap. */
				if (munmap(om, 4096u) != 0 || munmap(om, 4096u) != 0)
					failf("vma fuzz owned partial double munmap");
				om[2 * 4096] = (uint8_t)(pat + 23u);
				if (madvise(om + 4096u, 2 * 4096u, MADV_DONTNEED) != 0)
					failf("vma fuzz owned suffix madvise");
				uint8_t sample[2] = {om[4096], om[2 * 4096]};
				digest = fnv1a(digest, sample, sizeof(sample));
				if (munmap(om + 4096u, 2 * 4096u) != 0)
					failf("vma fuzz owned suffix munmap");
			}
		}

		if ((step & 15) == 15) {
			int p = 0;
			while (p < VMA_ARENA_PAGES) {
				while (p < VMA_ARENA_PAGES && !slot_mapped[p])
					p++;
				int start = p;
				while (p < VMA_ARENA_PAGES && slot_mapped[p])
					p++;
				if (p > start) {
					if (msync(arena + (size_t)start * 4096u,
					          (size_t)(p - start) * 4096u, MS_SYNC) != 0)
						failf("vma fuzz checkpoint msync");
				}
			}
			for (int q = 0; q < VMA_ARENA_PAGES; q++) {
				if (!slot_mapped[q]) {
					uint8_t hole[4] = {0xff, 0x00, 0xfe, 0x01};
					digest = fnv1a(digest, hole, sizeof(hole));
					continue;
				}
				uint8_t *pg = arena + (size_t)q * 4096u;
				uint8_t sample[4] = {pg[0], pg[1], pg[2048], pg[4095]};
				digest = fnv1a(digest, sample, sizeof(sample));
			}
			for (int f = 0; f < VMA_NFILES; f++) {
				uint8_t fbuf[VMA_FPAGES * 4096];
				if (pread(fds[f], fbuf, sizeof(fbuf), 0) != (ssize_t)sizeof(fbuf))
					failf("vma fuzz checkpoint pread");
				digest = fnv1a(digest, fbuf, sizeof(fbuf));
			}
		}
	}

	if (munmap(arena, VMA_ARENA_PAGES * 4096u) != 0)
		failf("vma fuzz final munmap");
	for (int f = 0; f < VMA_NFILES; f++) {
		uint8_t fbuf[VMA_FPAGES * 4096];
		if (pread(fds[f], fbuf, sizeof(fbuf), 0) != (ssize_t)sizeof(fbuf))
			failf("vma fuzz final pread");
		digest = fnv1a(digest, fbuf, sizeof(fbuf));
		close(fds[f]);
		unlink(paths[f]);
	}
	return digest;
}

/* ---- 2. fd flags, dup2 task_work release, O_APPEND atomicity ---- */

struct append_arg {
	int fd;
	int id;
};

static void *append_worker(void *arg) {
	struct append_arg *a = (struct append_arg *)arg;
	char rec[32];
	memset(rec, 'A' + a->id, sizeof(rec));
	for (int i = 0; i < 100; i++) {
		if (write(a->fd, rec, sizeof(rec)) != (ssize_t)sizeof(rec))
			failf("O_APPEND write");
	}
	return NULL;
}

static void test_fd_and_task_work(const char *dir) {
	char path[256];
	snprintf(path, sizeof(path), "%s/fd_flags", dir);
	int fd = open(path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
	if (fd < 0)
		failf("fd open");
	int fdflags = fcntl(fd, F_GETFD);
	int dupfd = fcntl(fd, F_DUPFD_CLOEXEC, (long)10);
	if (dupfd < 10)
		failf("F_DUPFD_CLOEXEC");
	int dupflags = fcntl(dupfd, F_GETFD);
	int dup2fd = dup2(fd, dupfd);
	if (dup2fd != dupfd)
		failf("dup2");
	/* POSIX: dup2 clears FD_CLOEXEC on the target descriptor. */
	int after_dup2 = fcntl(dup2fd, F_GETFD);
	close(dup2fd);
	close(fd);
	unlink(path);

	/* O_APPEND atomicity across 4 concurrent threads: every 32-byte record must be uniform. */
	snprintf(path, sizeof(path), "%s/append", dir);
	fd = open(path, O_CREAT | O_RDWR | O_TRUNC | O_APPEND, 0600);
	if (fd < 0)
		failf("append open");
	pthread_t th[4];
	struct append_arg args[4];
	for (int i = 0; i < 4; i++) {
		args[i].fd = fd;
		args[i].id = i;
		if (pthread_create(&th[i], NULL, append_worker, &args[i]) != 0)
			failf("append pthread_create");
	}
	for (int i = 0; i < 4; i++)
		pthread_join(th[i], NULL);
	struct stat st;
	if (fstat(fd, &st) != 0)
		failf("append fstat");
	int counts[4] = {0};
	int torn = 0;
	for (off_t off = 0; off < st.st_size; off += 32) {
		char rec[32];
		if (pread(fd, rec, 32, off) != 32)
			failf("append pread");
		char c = rec[0];
		for (int j = 1; j < 32; j++)
			if (rec[j] != c)
				torn++;
		if (c >= 'A' && c < 'A' + 4)
			counts[c - 'A']++;
		else
			torn++;
	}
	close(fd);
	unlink(path);

	printf("fd cloexec=%d dup_cloexec=%d after_dup2=%d append_sz=%lld torn=%d counts=%d,%d,%d,%d\n",
	       (fdflags & FD_CLOEXEC) != 0, (dupflags & FD_CLOEXEC) != 0,
	       (after_dup2 & FD_CLOEXEC) != 0, (long long)st.st_size, torn, counts[0], counts[1],
	       counts[2], counts[3]);
}

/* ---- 3. Concurrency: mutex, condvar timedwait, rwlock, barrier, TLS destructors ---- */

static pthread_mutex_t c_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t c_cv = PTHREAD_COND_INITIALIZER;
static pthread_rwlock_t c_rw = PTHREAD_RWLOCK_INITIALIZER;
static pthread_barrier_t c_bar;
static pthread_key_t c_key;
static int c_dtor_calls;
static int c_counter;
static int c_go;

static void key_dtor(void *p) {
	if (p)
		__atomic_fetch_add(&c_dtor_calls, 1, __ATOMIC_SEQ_CST);
}

static void *conc_worker(void *arg) {
	uintptr_t id = (uintptr_t)arg;
	if (pthread_setspecific(c_key, (void *)(id + 1u)) != 0)
		failf("pthread_setspecific");
	errno = (int)(100u + id);

	pthread_barrier_wait(&c_bar);
	pthread_mutex_lock(&c_mu);
	while (!c_go)
		pthread_cond_wait(&c_cv, &c_mu);
	pthread_mutex_unlock(&c_mu);

	for (int i = 0; i < 200; i++) {
		pthread_mutex_lock(&c_mu);
		int v = __atomic_load_n(&c_counter, __ATOMIC_RELAXED);
		__atomic_store_n(&c_counter, v + 1, __ATOMIC_RELAXED);
		pthread_mutex_unlock(&c_mu);

		if ((i & 3) == 0) {
			pthread_rwlock_wrlock(&c_rw);
			pthread_rwlock_unlock(&c_rw);
		} else {
			pthread_rwlock_rdlock(&c_rw);
			pthread_rwlock_unlock(&c_rw);
		}
	}
	if (pthread_getspecific(c_key) != (void *)(id + 1u))
		failf("TLS pthread_getspecific clobbered");
	if (errno != (int)(100u + id))
		failf("TLS errno clobbered");
	return NULL;
}

static void test_concurrency_and_tls(void) {
	if (pthread_key_create(&c_key, key_dtor) != 0)
		failf("pthread_key_create");
	/* Test pthread_cond_timedwait ETIMEDOUT exact return value. */
	pthread_mutex_t tmu = PTHREAD_MUTEX_INITIALIZER;
	pthread_cond_t tcv = PTHREAD_COND_INITIALIZER;
	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	ts.tv_nsec += 10000000L; /* +10ms */
	if (ts.tv_nsec >= 1000000000L) {
		ts.tv_sec += 1;
		ts.tv_nsec -= 1000000000L;
	}
	pthread_mutex_lock(&tmu);
	int tw_rc = pthread_cond_timedwait(&tcv, &tmu, &ts);
	pthread_mutex_unlock(&tmu);

	__atomic_store_n(&c_dtor_calls, 0, __ATOMIC_SEQ_CST);
	__atomic_store_n(&c_counter, 0, __ATOMIC_SEQ_CST);
	c_go = 0;

	pthread_barrier_init(&c_bar, NULL, 9);
	pthread_t th[8];
	for (uintptr_t i = 0; i < 8; i++) {
		if (pthread_create(&th[i], NULL, conc_worker, (void *)i) != 0)
			failf("conc pthread_create");
	}
	pthread_barrier_wait(&c_bar);
	pthread_mutex_lock(&c_mu);
	c_go = 1;
	pthread_cond_broadcast(&c_cv);
	pthread_mutex_unlock(&c_mu);
	for (int i = 0; i < 8; i++)
		pthread_join(th[i], NULL);
	pthread_barrier_destroy(&c_bar);
	pthread_key_delete(c_key);

	printf("conc timedwait=%s counter=%d dtors=%d\n", ename(tw_rc),
	       __atomic_load_n(&c_counter, __ATOMIC_SEQ_CST),
	       __atomic_load_n(&c_dtor_calls, __ATOMIC_SEQ_CST));
}

/* ---- 3b. Futex semantics: hash-bucket collision, exact wake count, bitset, CMP_REQUEUE ---- */

static long sys_futex(uint32_t *uaddr, int op, uint32_t val, const struct timespec *timeout,
                      uint32_t *uaddr2, uint32_t val3) {
	return syscall(SYS_futex, (long)uaddr, (long)op, (long)val, (long)timeout, (long)uaddr2,
	               (long)val3);
}

static void sleep_ms(long ms) {
	struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
	nanosleep(&ts, NULL);
}

/* 1024-byte aligned so &ftx_words[0] and &ftx_words[128] (512 bytes apart) share the same
 * ((addr >> 2) ^ (addr >> 10)) & 127 bucket in arch/wasm/kernel/unikernel.c. */
_Alignas(1024) static uint32_t ftx_words[256];

struct ftx_wait_arg {
	uint32_t *addr;
	int op;
	uint32_t val;
	uint32_t bitset;
	long timeout_ms;
	int ready;
	int err;
};

static void *ftx_waiter_fn(void *p) {
	struct ftx_wait_arg *a = (struct ftx_wait_arg *)p;
	struct timespec ts;
	if ((a->op & FUTEX_CMD_MASK) == FUTEX_WAIT_BITSET) {
		clock_gettime(CLOCK_MONOTONIC, &ts);
		ts.tv_sec += a->timeout_ms / 1000;
		ts.tv_nsec += (a->timeout_ms % 1000) * 1000000L;
		if (ts.tv_nsec >= 1000000000L) {
			ts.tv_sec += 1;
			ts.tv_nsec -= 1000000000L;
		}
	} else {
		ts.tv_sec = a->timeout_ms / 1000;
		ts.tv_nsec = (a->timeout_ms % 1000) * 1000000L;
	}
	__atomic_store_n(&a->ready, 1, __ATOMIC_RELEASE);
	errno = 0;
	long rc = sys_futex(a->addr, a->op, a->val, &ts, NULL, a->bitset);
	a->err = (rc == 0) ? 0 : errno;
	return NULL;
}

static void test_futex_semantics(void) {
	/* 1. Hash-bucket collision: waiter A on ftx_words[0] queued before waiter B on
	 *    ftx_words[128] (same bucket). FUTEX_WAKE(&ftx_words[128], 1) must wake B, not A! */
	__atomic_store_n(&ftx_words[0], 0, __ATOMIC_SEQ_CST);
	__atomic_store_n(&ftx_words[128], 0, __ATOMIC_SEQ_CST);
	struct ftx_wait_arg wa = {
	    .addr = &ftx_words[0], .op = FUTEX_WAIT | FUTEX_PRIVATE_FLAG, .val = 0, .timeout_ms = 1000};
	struct ftx_wait_arg wb = {
	    .addr = &ftx_words[128], .op = FUTEX_WAIT | FUTEX_PRIVATE_FLAG, .val = 0, .timeout_ms = 500};
	pthread_t ta, tb;
	if (pthread_create(&ta, NULL, ftx_waiter_fn, &wa) != 0)
		failf("ftx create ta");
	while (!__atomic_load_n(&wa.ready, __ATOMIC_ACQUIRE))
		sleep_ms(1);
	sleep_ms(25);
	if (pthread_create(&tb, NULL, ftx_waiter_fn, &wb) != 0)
		failf("ftx create tb");
	while (!__atomic_load_n(&wb.ready, __ATOMIC_ACQUIRE))
		sleep_ms(1);
	sleep_ms(25);

	__atomic_store_n(&ftx_words[128], 1, __ATOMIC_SEQ_CST);
	long w1 = sys_futex(&ftx_words[128], FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, NULL, NULL, 0);
	pthread_join(tb, NULL);
	__atomic_store_n(&ftx_words[0], 1, __ATOMIC_SEQ_CST);
	long w2 = sys_futex(&ftx_words[0], FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 10, NULL, NULL, 0);
	pthread_join(ta, NULL);

	/* 2. FUTEX_WAIT_BITSET / FUTEX_WAKE_BITSET + val3==0 -> EINVAL. */
	errno = 0;
	long bz_rc = sys_futex(&ftx_words[1], FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, 0);
	int bz_err = (bz_rc < 0) ? errno : 0;

	__atomic_store_n(&ftx_words[1], 0, __ATOMIC_SEQ_CST);
	struct ftx_wait_arg wbit = {.addr = &ftx_words[1],
	                            .op = FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG,
	                            .val = 0,
	                            .bitset = 0x2u,
	                            .timeout_ms = 500};
	pthread_t tbit;
	if (pthread_create(&tbit, NULL, ftx_waiter_fn, &wbit) != 0)
		failf("ftx create tbit");
	while (!__atomic_load_n(&wbit.ready, __ATOMIC_ACQUIRE))
		sleep_ms(1);
	sleep_ms(25);
	long bw0 = sys_futex(&ftx_words[1], FUTEX_WAKE_BITSET | FUTEX_PRIVATE_FLAG, 1, NULL, NULL, 0x1u);
	__atomic_store_n(&ftx_words[1], 1, __ATOMIC_SEQ_CST);
	long bw1 = sys_futex(&ftx_words[1], FUTEX_WAKE_BITSET | FUTEX_PRIVATE_FLAG, 1, NULL, NULL, 0x2u);
	pthread_join(tbit, NULL);

	/* 3. FUTEX_CMP_REQUEUE: mismatch -> EAGAIN; match -> moves waiter to ftx_words[3]. */
	__atomic_store_n(&ftx_words[2], 0, __ATOMIC_SEQ_CST);
	__atomic_store_n(&ftx_words[3], 0, __ATOMIC_SEQ_CST);
	struct ftx_wait_arg wrq = {
	    .addr = &ftx_words[2], .op = FUTEX_WAIT | FUTEX_PRIVATE_FLAG, .val = 0, .timeout_ms = 500};
	pthread_t trq;
	if (pthread_create(&trq, NULL, ftx_waiter_fn, &wrq) != 0)
		failf("ftx create trq");
	while (!__atomic_load_n(&wrq.ready, __ATOMIC_ACQUIRE))
		sleep_ms(1);
	sleep_ms(25);
	errno = 0;
	long rq_bad = sys_futex(&ftx_words[2], FUTEX_CMP_REQUEUE | FUTEX_PRIVATE_FLAG, 0,
	                        (const struct timespec *)(uintptr_t)1, &ftx_words[3], 999);
	int rq_bad_err = (rq_bad < 0) ? errno : 0;
	long rq_ok = sys_futex(&ftx_words[2], FUTEX_CMP_REQUEUE | FUTEX_PRIVATE_FLAG, 0,
	                       (const struct timespec *)(uintptr_t)1, &ftx_words[3], 0);
	long rq_w_old = sys_futex(&ftx_words[2], FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, NULL, NULL, 0);
	__atomic_store_n(&ftx_words[3], 1, __ATOMIC_SEQ_CST);
	long rq_w_new = sys_futex(&ftx_words[3], FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, NULL, NULL, 0);
	pthread_join(trq, NULL);

	printf("futex coll_b=%s coll_a=%s w=%ld,%ld bzero=%s bit=%ld,%ld,%s rq=%s,%ld,%ld,%ld,%s\n",
	       ename(wb.err), ename(wa.err), w1, w2, ename(bz_err), bw0, bw1, ename(wbit.err),
	       ename(rq_bad_err), rq_ok, rq_w_old, rq_w_new, ename(wrq.err));
}

/* ---- 4. IPC: pipe2, epoll, poll, eventfd, AF_UNIX socketpair, loopback TCP ---- */

struct tcp_srv_arg {
	int listen_fd;
};

static void *tcp_echo_server(void *arg) {
	struct tcp_srv_arg *a = (struct tcp_srv_arg *)arg;
	int cfd = accept(a->listen_fd, NULL, NULL);
	if (cfd < 0)
		failf("tcp accept");
	uint8_t buf[256];
	for (;;) {
		ssize_t n = read(cfd, buf, sizeof(buf));
		if (n < 0 && errno == EINTR)
			continue;
		if (n == 0)
			break;
		if (n < 0)
			failf("tcp server read");
		for (ssize_t i = 0; i < n; i++)
			buf[i] ^= 0x5a;
		if (write_all_fd(cfd, buf, (size_t)n) != 0)
			failf("tcp server write");
	}
	shutdown(cfd, SHUT_WR);
	close(cfd);
	return NULL;
}

static void test_ipc_and_loopback(void) {
	signal(SIGPIPE, SIG_IGN);

	/* pipe2 + O_NONBLOCK + epoll + EPIPE */
	int pfd[2];
	if (pipe2(pfd, O_NONBLOCK | O_CLOEXEC) != 0)
		failf("pipe2");
	char b;
	errno = 0;
	ssize_t r0 = read(pfd[0], &b, 1);
	int empty_err = (r0 < 0) ? errno : 0;

	int ep = epoll_create1(EPOLL_CLOEXEC);
	if (ep < 0)
		failf("epoll_create1");
	struct epoll_event ev = {.events = EPOLLIN, .data.fd = pfd[0]};
	if (epoll_ctl(ep, EPOLL_CTL_ADD, pfd[0], &ev) != 0)
		failf("epoll_ctl ADD");
	struct epoll_event out;
	int ep0 = epoll_wait(ep, &out, 1, 0);
	if (write_all_fd(pfd[1], "hi", 2) != 0)
		failf("pipe write");
	int ep1 = epoll_wait(ep, &out, 1, 100);
	char pbuf[4] = {0};
	ssize_t pr = read(pfd[0], pbuf, 2);
	close(pfd[0]);
	errno = 0;
	ssize_t wclosed = write(pfd[1], "x", 1);
	int epipe_err = (wclosed < 0) ? errno : 0;
	close(pfd[1]);
	close(ep);

	/* eventfd */
	int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	if (efd < 0)
		failf("eventfd");
	uint64_t val = 7;
	if (write(efd, &val, 8) != 8)
		failf("eventfd write");
	val = 3;
	if (write(efd, &val, 8) != 8)
		failf("eventfd write 2");
	uint64_t got = 0;
	if (read(efd, &got, 8) != 8)
		failf("eventfd read");
	close(efd);

	/* socketpair(AF_UNIX) */
	int sp[2];
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) != 0)
		failf("socketpair");
	if (write_all_fd(sp[0], "unix", 4) != 0)
		failf("sp write");
	shutdown(sp[0], SHUT_WR);
	char sbuf[8] = {0};
	ssize_t sr1 = read(sp[1], sbuf, sizeof(sbuf));
	ssize_t sr2 = read(sp[1], sbuf, sizeof(sbuf));
	close(sp[0]);
	close(sp[1]);

	/* Loopback TCP (127.0.0.1) */
	int lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (lfd < 0)
		failf("tcp socket");
	int one = 1;
	setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	struct sockaddr_in addr = {0};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = 0;
	if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0)
		failf("tcp bind");
	socklen_t alen = sizeof(addr);
	if (getsockname(lfd, (struct sockaddr *)&addr, &alen) != 0)
		failf("tcp getsockname");
	if (listen(lfd, 4) != 0)
		failf("tcp listen");

	pthread_t sth;
	struct tcp_srv_arg sa = {.listen_fd = lfd};
	if (pthread_create(&sth, NULL, tcp_echo_server, &sa) != 0)
		failf("tcp pthread_create");

	int cfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (cfd < 0)
		failf("tcp client socket");
	if (connect(cfd, (struct sockaddr *)&addr, sizeof(addr)) != 0)
		failf("tcp connect");
	uint8_t msg[128], rep[128];
	for (size_t i = 0; i < sizeof(msg); i++)
		msg[i] = (uint8_t)(i * 13u + 1u);
	if (write_all_fd(cfd, msg, sizeof(msg)) != 0)
		failf("tcp client write");
	shutdown(cfd, SHUT_WR);
	if (read_all_fd(cfd, rep, sizeof(rep)) != 0)
		failf("tcp client read");
	int tcp_ok = 1;
	for (size_t i = 0; i < sizeof(msg); i++)
		if (rep[i] != (uint8_t)(msg[i] ^ 0x5a))
			tcp_ok = 0;
	close(cfd);
	pthread_join(sth, NULL);
	close(lfd);

	printf("ipc empty=%s ep=%d,%d pr=%zd(%s) epipe=%s efd=%llu sp=%zd,%zd tcp=%d\n",
	       ename(empty_err), ep0, ep1, pr, pbuf, ename(epipe_err), (unsigned long long)got, sr1,
	       sr2, tcp_ok);
}

/* ---- 5. FS syscalls & exact errno edge cases ---- */

static int cmp_str(const void *a, const void *b) {
	return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static void test_fs_errnos_and_ops(const char *dir) {
	int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dfd < 0)
		failf("open dir");

	/* Basic errors */
	errno = 0;
	int e_noent = (openat(dfd, "missing", O_RDONLY) < 0) ? errno : 0;

	int f1 = openat(dfd, "a", O_CREAT | O_EXCL | O_RDWR, 0644);
	if (f1 < 0)
		failf("create a");
	errno = 0;
	int e_exist = (openat(dfd, "a", O_CREAT | O_EXCL | O_RDWR, 0644) < 0) ? errno : 0;

	if (mkdirat(dfd, "sub", 0755) != 0)
		failf("mkdir sub");
	errno = 0;
	int e_isdir = (openat(dfd, "sub", O_WRONLY) < 0) ? errno : 0;
	errno = 0;
	int e_notdir = (openat(dfd, "a/child", O_RDONLY) < 0) ? errno : 0;

	/* Non-empty dir rmdir -> ENOTEMPTY */
	int f2 = openat(dfd, "sub/inner", O_CREAT | O_RDWR, 0644);
	if (f2 < 0)
		failf("create sub/inner");
	close(f2);
	errno = 0;
	int e_notempty = (unlinkat(dfd, "sub", AT_REMOVEDIR) < 0) ? errno : 0;

	/* renameat2 RENAME_NOREPLACE and RENAME_EXCHANGE */
	int fb = openat(dfd, "b", O_CREAT | O_RDWR, 0644);
	if (fb < 0)
		failf("create b");
	if (write_all_fd(f1, "ALPHA", 5) != 0 || write_all_fd(fb, "BETA!", 5) != 0)
		failf("write a/b");
	errno = 0;
	int e_norepl = (sys_renameat2(dfd, "a", dfd, "b", RENAME_NOREPLACE) < 0) ? errno : 0;
	if (sys_renameat2(dfd, "a", dfd, "b", RENAME_EXCHANGE) != 0)
		failf("renameat2 RENAME_EXCHANGE");

	/* Verify exchange swapped contents. */
	char ba[6] = {0}, bb[6] = {0};
	int ra = openat(dfd, "a", O_RDONLY);
	int rb = openat(dfd, "b", O_RDONLY);
	if (ra < 0 || rb < 0 || pread(ra, ba, 5, 0) != 5 || pread(rb, bb, 5, 0) != 5)
		failf("read swapped a/b");
	close(ra);
	close(rb);

	/* linkat, symlinkat, readlinkat, ELOOP */
	if (linkat(dfd, "a", dfd, "a_link", 0) != 0)
		failf("linkat");
	if (symlinkat("a", dfd, "a_sym") != 0)
		failf("symlinkat");
	char lbuf[32] = {0};
	ssize_t llen = readlinkat(dfd, "a_sym", lbuf, sizeof(lbuf) - 1);
	if (symlinkat("loop2", dfd, "loop1") != 0 || symlinkat("loop1", dfd, "loop2") != 0)
		failf("symlink loop");
	errno = 0;
	int e_loop = (openat(dfd, "loop1", O_RDONLY) < 0) ? errno : 0;

	/* statx */
	struct statx stx;
	memset(&stx, 0, sizeof(stx));
	if (sys_statx(dfd, "a", 0, STATX_BASIC_STATS, &stx) != 0)
		failf("statx");

	/* copy_file_range + preadv/pwritev */
	int fc = openat(dfd, "c", O_CREAT | O_RDWR | O_TRUNC, 0644);
	if (fc < 0)
		failf("create c");
	int64_t off_in = 1, off_out = 2;
	long cfr = sys_copy_file_range(fb, &off_in, fc, &off_out, 3, 0);
	char cbuf[8] = {0};
	struct iovec iov[2] = {{cbuf, 2}, {cbuf + 2, 3}};
	ssize_t prv = preadv(fc, iov, 2, 0);

	/* Sorted readdir check */
	DIR *d = opendir(dir);
	if (!d)
		failf("opendir");
	char *names[32];
	size_t nnames = 0;
	for (struct dirent *e; (e = readdir(d)) != NULL;) {
		if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
			continue;
		names[nnames++] = strdup(e->d_name);
	}
	closedir(d);
	qsort(names, nnames, sizeof(names[0]), cmp_str);
	uint64_t dir_hash = 14695981039346656037ULL;
	for (size_t i = 0; i < nnames; i++) {
		dir_hash = fnv1a(dir_hash, names[i], strlen(names[i]) + 1);
		free(names[i]);
	}

	close(f1);
	close(fb);
	close(fc);
	unlinkat(dfd, "sub/inner", 0);
	unlinkat(dfd, "sub", AT_REMOVEDIR);
	unlinkat(dfd, "a", 0);
	unlinkat(dfd, "b", 0);
	unlinkat(dfd, "c", 0);
	unlinkat(dfd, "a_link", 0);
	unlinkat(dfd, "a_sym", 0);
	unlinkat(dfd, "loop1", 0);
	unlinkat(dfd, "loop2", 0);
	close(dfd);

	printf("fs err=%s,%s,%s,%s,%s,%s,%s exch=%s/%s sym=%zd(%s) stx=%llu/%u cfr=%ld(%zd:%02x%02x%c%c%c) dir=%016llx\n",
	       ename(e_noent), ename(e_exist), ename(e_isdir), ename(e_notdir), ename(e_notempty),
	       ename(e_norepl), ename(e_loop), ba, bb, llen, lbuf, (unsigned long long)stx.stx_size,
	       (unsigned)stx.stx_nlink, cfr, prv, (unsigned char)cbuf[0], (unsigned char)cbuf[1],
	       cbuf[2], cbuf[3], cbuf[4], (unsigned long long)dir_hash);
}

/* ---- 6. Seeded stateful FS + reflink + DAX mmap model (fsx-style) ---- */

#define MODEL_NFILES 6
#define MODEL_MAX_SZ (512u * 1024u)

struct model_file {
	uint8_t *buf;
	size_t size;
	bool exists;
};

static void model_init(struct model_file mf[MODEL_NFILES]) {
	for (int i = 0; i < MODEL_NFILES; i++) {
		mf[i].buf = (uint8_t *)calloc(1, MODEL_MAX_SZ);
		if (!mf[i].buf)
			failf("model calloc");
		mf[i].size = 0;
		mf[i].exists = false;
	}
}

static void model_free(struct model_file mf[MODEL_NFILES]) {
	for (int i = 0; i < MODEL_NFILES; i++)
		free(mf[i].buf);
}

static void model_path(const char *dir, int idx, char *out, size_t cap) {
	snprintf(out, cap, "%s/f_%d", dir, idx);
}

static void verify_file_against_model(const char *dir, int idx, const struct model_file *m,
                                      int op_num, uint64_t seed) {
	char path[256];
	model_path(dir, idx, path, sizeof(path));
	struct stat st;
	int rc = stat(path, &st);
	if (!m->exists) {
		if (rc == 0 || errno != ENOENT) {
			fprintf(stderr,
			        "DIFF-GUEST-FAIL seed=%llu op=%d file=%d expected ENOENT got rc=%d errno=%s\n",
			        (unsigned long long)seed, op_num, idx, rc, ename(errno));
			exit(1);
		}
		return;
	}
	if (rc != 0) {
		fprintf(stderr,
		        "DIFF-GUEST-FAIL seed=%llu op=%d file=%d stat failed errno=%s\n",
		        (unsigned long long)seed, op_num, idx, ename(errno));
		exit(1);
	}
	if ((size_t)st.st_size != m->size) {
		fprintf(stderr,
		        "DIFF-GUEST-FAIL seed=%llu op=%d file=%d size mismatch: got %lld want %zu\n",
		        (unsigned long long)seed, op_num, idx, (long long)st.st_size, m->size);
		exit(1);
	}
	if (m->size == 0)
		return;
	int fd = open(path, O_RDONLY);
	if (fd < 0)
		failf("verify open");
	static uint8_t got[MODEL_MAX_SZ];
	size_t done = 0;
	while (done < m->size) {
		ssize_t n = pread(fd, got + done, m->size - done, (off_t)done);
		if (n <= 0) {
			fprintf(stderr, "DIFF-GUEST-FAIL seed=%llu op=%d file=%d short pread at %zu\n",
			        (unsigned long long)seed, op_num, idx, done);
			exit(1);
		}
		done += (size_t)n;
	}
	close(fd);
	for (size_t off = 0; off < m->size; off++) {
		if (got[off] != m->buf[off]) {
			fprintf(stderr,
			        "DIFF-GUEST-FAIL seed=%llu op=%d file=%d byte mismatch at off=%zu (size=%zu): "
			        "got 0x%02x want 0x%02x\n",
			        (unsigned long long)seed, op_num, idx, off, m->size, got[off], m->buf[off]);
			exit(1);
		}
	}
}

static uint64_t run_fsx_model(const char *dir, uint64_t seed, int ops, bool allow_ficlone,
                              bool verify_only) {
	struct model_file mf[MODEL_NFILES];
	model_init(mf);
	uint64_t rng = seed ? seed : 0x9e3779b97f4a7c15ULL;

	int fds[MODEL_NFILES];
	for (int i = 0; i < MODEL_NFILES; i++)
		fds[i] = -1;

	/* Seed initial files. */
	for (int i = 0; i < MODEL_NFILES; i++) {
		mf[i].exists = true;
		mf[i].size = 0;
		if (!verify_only) {
			char p[256];
			model_path(dir, i, p, sizeof(p));
			fds[i] = open(p, O_CREAT | O_RDWR | O_TRUNC, 0600);
			if (fds[i] < 0)
				failf("fsx init open");
		}
	}

	uint8_t tmp[65536];
	for (int op = 0; op < ops; op++) {
		uint64_t r = xorshift64(&rng);
		int f = (int)(r % MODEL_NFILES);
		int kind = (int)((r >> 8) % 10);

		/* Ensure file exists before mutating ops (except op 9 which unlinks & recreates). */
		if (!mf[f].exists) {
			mf[f].exists = true;
			mf[f].size = 0;
			memset(mf[f].buf, 0, MODEL_MAX_SZ);
			if (!verify_only) {
				char p[256];
				model_path(dir, f, p, sizeof(p));
				fds[f] = open(p, O_CREAT | O_RDWR | O_TRUNC, 0600);
				if (fds[f] < 0)
					failf("fsx reopen");
			}
		}

		if (kind == 0 || kind == 1) {
			/* pwrite at random offset (including past EOF to create holes) */
			size_t len = (size_t)(1 + (xorshift64(&rng) % 16384));
			size_t off = (size_t)(xorshift64(&rng) % (MODEL_MAX_SZ - len));
			uint8_t pat = (uint8_t)((op * 37 + f * 13 + 1) & 0xff);
			for (size_t i = 0; i < len; i++)
				tmp[i] = (uint8_t)(pat ^ ((off + i) & 0xff));
			if (off > mf[f].size)
				memset(mf[f].buf + mf[f].size, 0, off - mf[f].size);
			memcpy(mf[f].buf + off, tmp, len);
			if (off + len > mf[f].size)
				mf[f].size = off + len;
			if (!verify_only) {
				if (pwrite(fds[f], tmp, len, (off_t)off) != (ssize_t)len)
					failf("fsx pwrite");
			}
		} else if (kind == 2) {
			/* ftruncate (grow or shrink) */
			size_t new_sz = (size_t)(xorshift64(&rng) % (MODEL_MAX_SZ / 2));
			if (new_sz > mf[f].size)
				memset(mf[f].buf + mf[f].size, 0, new_sz - mf[f].size);
			mf[f].size = new_sz;
			if (!verify_only) {
				if (ftruncate(fds[f], (off_t)new_sz) != 0)
					failf("fsx ftruncate");
			}
		} else if (kind == 3) {
			/* fallocate PUNCH_HOLE | KEEP_SIZE */
			if (mf[f].size > 0) {
				size_t off = (size_t)(xorshift64(&rng) % mf[f].size);
				size_t len = (size_t)(1 + (xorshift64(&rng) % 12288));
				size_t end = off + len > mf[f].size ? mf[f].size : off + len;
				memset(mf[f].buf + off, 0, end - off);
				if (!verify_only) {
					if (fallocate(fds[f], FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, (off_t)off,
					              (off_t)len) != 0)
						failf("fsx punch_hole");
				}
			}
		} else if (kind == 4) {
			/* fallocate ZERO_RANGE (XFS only; Linux tmpfs returns EOPNOTSUPP) */
			if (allow_ficlone) {
				size_t len = (size_t)(1 + (xorshift64(&rng) % 12288));
				size_t off = (size_t)(xorshift64(&rng) % (MODEL_MAX_SZ - len));
				if (off > mf[f].size)
					memset(mf[f].buf + mf[f].size, 0, off - mf[f].size);
				memset(mf[f].buf + off, 0, len);
				if (off + len > mf[f].size)
					mf[f].size = off + len;
				if (!verify_only) {
					if (fallocate(fds[f], FALLOC_FL_ZERO_RANGE, (off_t)off, (off_t)len) != 0)
						failf("fsx zero_range");
				}
			}
		} else if (kind == 5) {
			/* copy_file_range between two files */
			int src = (int)(xorshift64(&rng) % MODEL_NFILES);
			if (src != f && mf[src].exists && mf[src].size > 0) {
				size_t src_off = (size_t)(xorshift64(&rng) % mf[src].size);
				size_t max_len = mf[src].size - src_off;
				size_t len = (size_t)(1 + (xorshift64(&rng) % (max_len < 16384 ? max_len : 16384)));
				size_t dst_off = (size_t)(xorshift64(&rng) % (MODEL_MAX_SZ - len));
				if (dst_off > mf[f].size)
					memset(mf[f].buf + mf[f].size, 0, dst_off - mf[f].size);
				memcpy(mf[f].buf + dst_off, mf[src].buf + src_off, len);
				if (dst_off + len > mf[f].size)
					mf[f].size = dst_off + len;
				if (!verify_only) {
					int64_t si = (int64_t)src_off, di = (int64_t)dst_off;
					size_t left = len;
					while (left > 0) {
						long n = sys_copy_file_range(fds[src], &si, fds[f], &di, left, 0);
						if (n <= 0)
							failf("fsx copy_file_range");
						left -= (size_t)n;
					}
				}
			}
		} else if (kind == 6) {
			/* MAP_SHARED write (including on reflinked files when allow_ficlone is true!) */
			if (mf[f].size >= 4096) {
				size_t map_len = mf[f].size & ~(size_t)4095;
				if (map_len > 65536)
					map_len = 65536;
				size_t woff = (size_t)(xorshift64(&rng) % map_len);
				size_t wlen = (size_t)(1 + (xorshift64(&rng) % (map_len - woff)));
				if (wlen > 4096)
					wlen = 4096;
				uint8_t pat = (uint8_t)((op * 53 + 9) & 0xff);
				for (size_t i = 0; i < wlen; i++)
					mf[f].buf[woff + i] = (uint8_t)(pat ^ (i & 0xff));
				if (!verify_only) {
					uint8_t *m = mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_SHARED, fds[f], 0);
					if (m == MAP_FAILED)
						failf("fsx MAP_SHARED");
					for (size_t i = 0; i < wlen; i++)
						m[woff + i] = (uint8_t)(pat ^ (i & 0xff));
					if (munmap(m, map_len) != 0)
						failf("fsx munmap");
				}
			}
		} else if (kind == 7) {
			/* MAP_PRIVATE write must leave file untouched */
			if (!verify_only && mf[f].size >= 4096) {
				uint8_t *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fds[f], 0);
				if (m == MAP_FAILED)
					failf("fsx MAP_PRIVATE");
				memset(m, 0xee, 4096);
				munmap(m, 4096);
			}
		} else if (kind == 8) {
			/* FICLONE whole-file reflink (XFS mode) or fsync */
			int src = (int)(xorshift64(&rng) % MODEL_NFILES);
			if (allow_ficlone && src != f && mf[src].exists) {
				memcpy(mf[f].buf, mf[src].buf, mf[src].size);
				mf[f].size = mf[src].size;
				if (!verify_only) {
					/* Whole-file FICLONE requires dst truncated first when src's size isn't
					 * block-aligned and dst is longer (otherwise Linux returns EINVAL). */
					if (ftruncate(fds[f], 0) != 0)
						failf("fsx FICLONE ftruncate");
					if (ioctl(fds[f], FICLONE, (long)fds[src]) != 0)
						failf("fsx FICLONE");
				}
			} else if (!verify_only) {
				if (fdatasync(fds[f]) != 0)
					failf("fsx fdatasync");
			}
		} else {
			/* Periodic fsync + full verification of all files against model */
			if (!verify_only) {
				if (fsync(fds[f]) != 0)
					failf("fsx fsync");
				if ((op % 25) == 0) {
					for (int i = 0; i < MODEL_NFILES; i++)
						verify_file_against_model(dir, i, &mf[i], op, seed);
				}
			}
		}
	}

	/* Close and verify every file byte-for-byte. */
	for (int i = 0; i < MODEL_NFILES; i++) {
		if (fds[i] >= 0) {
			fsync(fds[i]);
			close(fds[i]);
			fds[i] = -1;
		}
		verify_file_against_model(dir, i, &mf[i], ops, seed);
	}

	uint64_t digest = 14695981039346656037ULL;
	for (int i = 0; i < MODEL_NFILES; i++) {
		uint64_t sz = (uint64_t)mf[i].size;
		digest = fnv1a(digest, &sz, sizeof(sz));
		if (mf[i].size > 0)
			digest = fnv1a(digest, mf[i].buf, mf[i].size);
	}
	model_free(mf);
	return digest;
}

static void cleanup_fsx_dir(const char *dir) {
	for (int i = 0; i < MODEL_NFILES; i++) {
		char p[256];
		model_path(dir, i, p, sizeof(p));
		unlink(p);
	}
}

/* ---- 7. Hostile guest-syscall fuzzer (unikernel.c trust boundary) ---- */

static uint64_t hostile_edge_u64(uint64_t *rng) {
	static const uint64_t edges[] = {
	    0ULL,
	    1ULL,
	    4095ULL,
	    4096ULL,
	    4097ULL,
	    65536ULL,
	    0x7fffffffULL,
	    0x80000000ULL,
	    0xffffffffULL,
	    0x100000000ULL,
	    0x7fffffffffffffffULL,
	    0xffffffffffffffffULL,
	};
	uint64_t r = xorshift64(rng);
	if ((r & 1u) == 0)
		return edges[(r >> 1) % (sizeof(edges) / sizeof(edges[0]))];
	return xorshift64(rng);
}

static void run_hostile_syscalls(uint64_t seed, int ops) {
	uint64_t rng = seed ? seed : 0xbadc0ffeeULL;

	/* Verify host network escape via hnet is refused (EACCES) on non-loopback AF_INET. */
	int sfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (sfd >= 0) {
		struct sockaddr_in sin;
		memset(&sin, 0, sizeof(sin));
		sin.sin_family = AF_INET;
		sin.sin_port = htons(80);
		inet_pton(AF_INET, "198.51.100.1", &sin.sin_addr);
		errno = 0;
		int rc = connect(sfd, (struct sockaddr *)&sin, sizeof(sin));
		if (rc == 0)
			failf("hostile: non-loopback connect unexpectedly succeeded");
		close(sfd);
	}

	uint32_t valid_ftx = 0;
	for (int i = 0; i < ops; i++) {
		uint64_t kind = xorshift64(&rng) % 8u;
		uint64_t a0 = hostile_edge_u64(&rng);
		uint64_t a1 = hostile_edge_u64(&rng);
		uint64_t a2 = hostile_edge_u64(&rng);
		uint64_t a3 = hostile_edge_u64(&rng);

		switch (kind) {
		case 0: {
			/* Hostile mmap: bad lengths, bad fds, unaligned offsets, out-of-RAM MAP_FIXED. */
			int flags = (int)(a2 & (MAP_PRIVATE | MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED));
			if (flags & MAP_FIXED) {
				/* Keep MAP_FIXED addresses outside valid RAM so we never scribble our own stack. */
				a0 = (a0 & 1u) ? (0x1000ULL + (a0 & 0xf000ULL)) : (0xffffffffffff0000ULL);
			}
			void *p = mmap((void *)(uintptr_t)a0, (size_t)a1, PROT_READ | PROT_WRITE, flags,
			               (flags & MAP_ANONYMOUS) ? -1 : (int)(a3 & 0x3ffu) + 100,
			               (off_t)(a3 & 0x1ffffu));
			if (p != MAP_FAILED && !(flags & MAP_FIXED))
				munmap(p, (size_t)a1);
			break;
		}
		case 1:
			/* Hostile munmap on out-of-range / unaligned / zero addresses (never our stack). */
			(void)munmap((void *)(uintptr_t)((a0 & 1u) ? 0ULL : 0xffffffffffff0000ULL),
			             (size_t)a1);
			break;
		case 2:
			/* Hostile mremap with zero/overflow lengths or invalid flags. */
			(void)syscall(SYS_mremap, (long)((a0 & 1u) ? 0ULL : 0xffffffffffff0000ULL),
			              (long)a1, (long)a2, (long)a3, 0L, 0L);
			break;
		case 3:
			/* Hostile msync on unaligned / invalid addresses. */
			(void)msync((void *)(uintptr_t)((a0 & 0xfffu) | 1ULL), (size_t)a1, (int)a2);
			break;
		case 4:
			/* Hostile madvise with invalid advice or out-of-range addr. */
			(void)madvise((void *)(uintptr_t)0xffffffffffff0000ULL, (size_t)(a1 & 0x10000u),
			              (int)(a2 % 200u));
			(void)madvise((void *)(uintptr_t)123ULL, 4096, MADV_DONTNEED);
			break;
		case 5: {
			/* Hostile futex: bad pointers, misaligned, bad commands, invalid timespecs, bitset=0. */
			struct timespec bad_ts = {.tv_sec = -1, .tv_nsec = 2000000000L};
			(void)sys_futex((uint32_t *)(uintptr_t)((a0 & 1u) ? 0ULL : 0xfffffffffffffffeULL),
			                (int)(a1 & 0xffu), (uint32_t)a2, &bad_ts, NULL, (uint32_t)a3);
			(void)sys_futex((uint32_t *)((uintptr_t)&valid_ftx + 1u),
			                FUTEX_WAIT | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, 0);
			(void)sys_futex(&valid_ftx, FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, 0);
			(void)sys_futex(&valid_ftx, FUTEX_WAKE_BITSET | FUTEX_PRIVATE_FLAG, 1, NULL, NULL, 0);
			(void)sys_futex(&valid_ftx, FUTEX_CMP_REQUEUE | FUTEX_PRIVATE_FLAG, (uint32_t)-1,
			                (const struct timespec *)(uintptr_t)1, &valid_ftx, 0);
			(void)sys_futex(&valid_ftx, FUTEX_CMP_REQUEUE | FUTEX_PRIVATE_FLAG, 0,
			                (const struct timespec *)(uintptr_t)1, NULL, 0);
			break;
		}
		case 6: {
			/* Hostile fcntl / ioctl / rt_sigaction / bind / connect on invalid fds & pointers. */
			(void)fcntl((int)(a0 & 0x7fffu) + 500, F_GETFD, 0L);
			(void)ioctl((int)(a0 & 0x7fffu) + 500, (unsigned long)a1, 0L);
			(void)syscall(SYS_rt_sigaction, (long)SIGUSR1, (long)0xffffffffffff0000ULL,
			              (long)0xffffffffffff0000ULL, (long)8, 0L, 0L);
			(void)syscall(SYS_bind, (long)3, (long)0xffffffffffff0000ULL, (long)16, 0L, 0L, 0L);
			(void)syscall(SYS_connect, (long)3, (long)0xffffffffffff0000ULL, (long)16, 0L, 0L, 0L);
			break;
		}
		default:
			/* Hostile epoll_ctl / ppoll on bad fds / huge counts. */
			(void)epoll_ctl(-1, EPOLL_CTL_ADD, -1, NULL);
			(void)poll(NULL, 0, 0);
			break;
		}
	}

	/* Post-fuzz sanity: allocator, futex, and pipe must remain completely functional. */
	void *p = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (p == MAP_FAILED)
		failf("hostile post-fuzz mmap");
	memset(p, 0x5a, 8192);
	if (munmap(p, 8192) != 0)
		failf("hostile post-fuzz munmap");
	if (sys_futex(&valid_ftx, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, NULL, NULL, 0) != 0)
		failf("hostile post-fuzz futex wake");
	int pfd[2];
	if (pipe2(pfd, O_CLOEXEC) != 0)
		failf("hostile post-fuzz pipe2");
	char c = 'Z', out = 0;
	if (write(pfd[1], &c, 1) != 1 || read(pfd[0], &out, 1) != 1 || out != 'Z')
		failf("hostile post-fuzz pipe rw");
	close(pfd[0]);
	close(pfd[1]);
	printf("HOSTILE-SYSCALLS-OK seed=%llu ops=%d\n", (unsigned long long)seed, ops);
	fflush(stdout);
}

/* ---- 8. Multi-CPU concurrent XFS workload + CoW snapshot crash-oracle fuzzer ---- */

#define XFS_FUZZ_MAX_THREADS 8
#define XFS_FUZZ_SEED_LEN (64u * 1024u)
#define XFS_FUZZ_MAX_LEN (128u * 1024u)
#define XFS_FUZZ_SNAP_EVERY 25

struct xfs_fuzz_arg {
	const char *dir;
	uint64_t seed;
	int ops;
	int tid;
	bool verify_only;
	int max_step; /* for verify_only: committed step from t<tid>.commit */
};

static void fill_seed_file_buf(uint8_t *buf, size_t len, uint64_t seed) {
	uint64_t s = seed ^ 0x5eedface12345678ULL;
	for (size_t i = 0; i < len; i++) {
		if ((i & 7u) == 0)
			s = xorshift64(&s);
		buf[i] = (uint8_t)(s >> ((i & 7u) * 8u));
	}
}

static void fsync_dir_path(const char *dir) {
	int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dfd < 0)
		failf("fsync_dir open");
	if (fsync(dfd) != 0)
		failf("fsync_dir fsync");
	close(dfd);
}

static void verify_exact_file(const char *path, const uint8_t *expected, size_t expected_len,
                              const char *ctx) {
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "FAIL %s: open %s: %s\n", ctx, path, strerror(errno));
		exit(1);
	}
	struct stat st;
	if (fstat(fd, &st) != 0)
		failf("verify_exact fstat");
	if ((size_t)st.st_size != expected_len) {
		fprintf(stderr, "FAIL %s: %s size=%lld expected=%zu\n", ctx, path, (long long)st.st_size,
		        expected_len);
		exit(1);
	}
	uint8_t *actual = (uint8_t *)malloc(expected_len ? expected_len : 1);
	if (!actual)
		failf("verify_exact malloc");
	size_t got = 0;
	while (got < expected_len) {
		ssize_t n = pread(fd, actual + got, expected_len - got, (off_t)got);
		if (n <= 0)
			failf("verify_exact pread");
		got += (size_t)n;
	}
	close(fd);
	if (expected_len > 0 && memcmp(actual, expected, expected_len) != 0) {
		for (size_t i = 0; i < expected_len; i++) {
			if (actual[i] != expected[i]) {
				fprintf(stderr, "FAIL %s: DATA CORRUPTION %s at off=%zu got=0x%02x exp=0x%02x\n",
				        ctx, path, i, actual[i], expected[i]);
				exit(1);
			}
		}
	}
	free(actual);
}

static void *xfs_fuzz_worker(void *p) {
	struct xfs_fuzz_arg *a = (struct xfs_fuzz_arg *)p;
	uint8_t *seed_buf = (uint8_t *)malloc(XFS_FUZZ_SEED_LEN);
	uint8_t *model = (uint8_t *)calloc(1, XFS_FUZZ_MAX_LEN);
	if (!seed_buf || !model)
		failf("xfs_fuzz malloc");
	fill_seed_file_buf(seed_buf, XFS_FUZZ_SEED_LEN, a->seed);
	size_t model_len = 0;

	char seed_path[256], live_path[256];
	snprintf(seed_path, sizeof(seed_path), "%s/seed.bin", a->dir);
	snprintf(live_path, sizeof(live_path), "%s/t%d_live.bin", a->dir, a->tid);

	int seed_fd = -1;
	int live_fd = -1;
	if (!a->verify_only) {
		seed_fd = open(seed_path, O_RDONLY | O_CLOEXEC);
		if (seed_fd < 0)
			failf("xfs_fuzz open seed");
		live_fd = open(live_path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
		if (live_fd < 0)
			failf("xfs_fuzz open live");
	}

	uint64_t rng = a->seed ^ ((uint64_t)(a->tid + 1) * 0x9e3779b97f4a7c15ULL);
	int limit = a->verify_only ? a->max_step : a->ops;

	for (int step = 1; step <= limit; step++) {
		uint64_t kind = xorshift64(&rng) % 7u;
		if (kind == 0 || kind == 1) {
			/* pwrite random span */
			size_t off = (size_t)(xorshift64(&rng) % (XFS_FUZZ_MAX_LEN - 4096u));
			size_t len = (size_t)(1u + (xorshift64(&rng) % 8192u));
			if (off + len > XFS_FUZZ_MAX_LEN)
				len = XFS_FUZZ_MAX_LEN - off;
			uint8_t tmp[8192];
			for (size_t i = 0; i < len; i++)
				tmp[i] = (uint8_t)(xorshift64(&rng) & 0xffu);
			if (off > model_len)
				memset(model + model_len, 0, off - model_len);
			memcpy(model + off, tmp, len);
			if (off + len > model_len)
				model_len = off + len;
			if (!a->verify_only) {
				if (pwrite(live_fd, tmp, len, (off_t)off) != (ssize_t)len)
					failf("xfs_fuzz pwrite");
			}
		} else if (kind == 2) {
			/* ftruncate */
			size_t new_len = (size_t)(xorshift64(&rng) % (XFS_FUZZ_MAX_LEN + 1u));
			if (new_len > model_len)
				memset(model + model_len, 0, new_len - model_len);
			model_len = new_len;
			if (!a->verify_only) {
				if (ftruncate(live_fd, (off_t)new_len) != 0)
					failf("xfs_fuzz ftruncate");
			}
		} else if (kind == 3 && model_len >= 4096u) {
			/* fallocate PUNCH_HOLE | KEEP_SIZE */
			size_t off = (size_t)(xorshift64(&rng) % model_len);
			size_t len = (size_t)(1u + (xorshift64(&rng) % 8192u));
			if (off + len > model_len)
				len = model_len - off;
			memset(model + off, 0, len);
			if (!a->verify_only) {
				if (fallocate(live_fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, (off_t)off,
				              (off_t)len) != 0)
					failf("xfs_fuzz punch_hole");
			}
		} else if (kind == 4 && model_len >= 4096u) {
			/* fallocate ZERO_RANGE | KEEP_SIZE */
			size_t off = (size_t)(xorshift64(&rng) % model_len);
			size_t len = (size_t)(1u + (xorshift64(&rng) % 8192u));
			if (off + len > model_len)
				len = model_len - off;
			memset(model + off, 0, len);
			if (!a->verify_only) {
				if (fallocate(live_fd, FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE, (off_t)off,
				              (off_t)len) != 0)
					failf("xfs_fuzz zero_range");
			}
		} else if (kind == 5) {
			/* FICLONE from shared seed.bin (forces CoW on subsequent writes/mmaps!) */
			memcpy(model, seed_buf, XFS_FUZZ_SEED_LEN);
			model_len = XFS_FUZZ_SEED_LEN;
			if (!a->verify_only) {
				if (ftruncate(live_fd, 0) != 0)
					failf("xfs_fuzz pre-clone truncate");
				if (ioctl(live_fd, FICLONE, (long)seed_fd) != 0)
					failf("xfs_fuzz FICLONE");
			}
		} else if (model_len >= 4096u) {
			/* Writable MAP_SHARED over a page-aligned span + msync + munmap */
			size_t max_pg = model_len / 4096u;
			size_t pg = (size_t)(xorshift64(&rng) % max_pg);
			size_t moff = pg * 4096u;
			size_t woff = (size_t)(xorshift64(&rng) % 3072u);
			size_t wlen = (size_t)(1u + (xorshift64(&rng) % 1024u));
			uint8_t tmp[1024];
			for (size_t i = 0; i < wlen; i++)
				tmp[i] = (uint8_t)(xorshift64(&rng) & 0xffu);
			memcpy(model + moff + woff, tmp, wlen);
			if (!a->verify_only) {
				uint8_t *m = (uint8_t *)mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED,
				                             live_fd, (off_t)moff);
				if (m == MAP_FAILED)
					failf("xfs_fuzz mmap MAP_SHARED");
				memcpy(m + woff, tmp, wlen);
				if (msync(m, 4096, MS_SYNC) != 0)
					failf("xfs_fuzz msync");
				if (munmap(m, 4096) != 0)
					failf("xfs_fuzz munmap");
			}
		}

		/* Checkpoint: immutable CoW snapshot + fsync + atomic commit marker! */
		if ((step % XFS_FUZZ_SNAP_EVERY) == 0 || step == limit) {
			char snap_path[256];
			snprintf(snap_path, sizeof(snap_path), "%s/t%d_s%d.bin", a->dir, a->tid, step);
			if (a->verify_only) {
				verify_exact_file(snap_path, model, model_len, "xfs-fuzz-verify");
			} else {
				if (fsync(live_fd) != 0)
					failf("xfs_fuzz fsync live");
				int sfd = open(snap_path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
				if (sfd < 0)
					failf("xfs_fuzz open snap");
				if (model_len > 0) {
					if (ioctl(sfd, FICLONE, (long)live_fd) != 0)
						failf("xfs_fuzz snap FICLONE");
				}
				if (fsync(sfd) != 0)
					failf("xfs_fuzz fsync snap");
				close(sfd);
				fsync_dir_path(a->dir);

				char tmp_m[256], dst_m[256], line[32];
				snprintf(tmp_m, sizeof(tmp_m), "%s/t%d.commit.tmp", a->dir, a->tid);
				snprintf(dst_m, sizeof(dst_m), "%s/t%d.commit", a->dir, a->tid);
				int mfd = open(tmp_m, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
				if (mfd < 0)
					failf("xfs_fuzz open commit tmp");
				int n = snprintf(line, sizeof(line), "%d\n", step);
				if (write(mfd, line, (size_t)n) != n || fsync(mfd) != 0)
					failf("xfs_fuzz write commit tmp");
				close(mfd);
				if (rename(tmp_m, dst_m) != 0)
					failf("xfs_fuzz rename commit");
				fsync_dir_path(a->dir);
			}
		}
	}

	if (!a->verify_only) {
		close(live_fd);
		close(seed_fd);
	}
	free(model);
	free(seed_buf);
	return NULL;
}

static void run_xfs_fuzz(const char *dir, uint64_t seed, int ops, int threads, bool verify_only) {
	if (threads < 1)
		threads = 1;
	if (threads > XFS_FUZZ_MAX_THREADS)
		threads = XFS_FUZZ_MAX_THREADS;

	uint8_t *seed_buf = (uint8_t *)malloc(XFS_FUZZ_SEED_LEN);
	if (!seed_buf)
		failf("xfs_fuzz seed malloc");
	fill_seed_file_buf(seed_buf, XFS_FUZZ_SEED_LEN, seed);

	char seed_path[256];
	snprintf(seed_path, sizeof(seed_path), "%s/seed.bin", dir);
	if (!verify_only) {
		int fd = open(seed_path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
		if (fd < 0)
			failf("xfs_fuzz create seed.bin");
		if (pwrite(fd, seed_buf, XFS_FUZZ_SEED_LEN, 0) != (ssize_t)XFS_FUZZ_SEED_LEN ||
		    fsync(fd) != 0)
			failf("xfs_fuzz write seed.bin");
		close(fd);
		fsync_dir_path(dir);
	} else {
		/* Seed file must survive all CoW clones & crash replays untouched. */
		int fd = open(seed_path, O_RDONLY | O_CLOEXEC);
		if (fd >= 0) {
			close(fd);
			verify_exact_file(seed_path, seed_buf, XFS_FUZZ_SEED_LEN, "xfs-fuzz-seed");
		}
	}
	free(seed_buf);

	pthread_t th[XFS_FUZZ_MAX_THREADS];
	struct xfs_fuzz_arg args[XFS_FUZZ_MAX_THREADS];
	int verified_commits = 0;

	for (int t = 0; t < threads; t++) {
		args[t].dir = dir;
		args[t].seed = seed;
		args[t].ops = ops;
		args[t].tid = t;
		args[t].verify_only = verify_only;
		args[t].max_step = ops;
		if (verify_only) {
			char mp[256];
			snprintf(mp, sizeof(mp), "%s/t%d.commit", dir, t);
			FILE *fp = fopen(mp, "r");
			if (!fp) {
				args[t].max_step = 0;
			} else {
				int committed = 0;
				if (fscanf(fp, "%d", &committed) != 1 || committed < 0 || committed > ops)
					failf("xfs_fuzz corrupt commit marker");
				fclose(fp);
				args[t].max_step = committed;
				if (committed > 0)
					verified_commits++;
			}
		}
		if (pthread_create(&th[t], NULL, xfs_fuzz_worker, &args[t]) != 0)
			failf("xfs_fuzz pthread_create");
	}
	for (int t = 0; t < threads; t++)
		pthread_join(th[t], NULL);

	if (verify_only)
		printf("XFS-FUZZ-VERIFY-OK seed=%llu ops=%d threads=%d committed_threads=%d\n",
		       (unsigned long long)seed, ops, threads, verified_commits);
	else
		printf("XFS-FUZZ-OK seed=%llu ops=%d threads=%d\n", (unsigned long long)seed, ops,
		       threads);
	fflush(stdout);
}

/* ---- 9. Corrupted / hostile XFS image probe (host safety & bounded failure) ---- */

static void walk_corrupt_dir(const char *path, int depth, int *budget) {
	if (depth > 6 || *budget <= 0)
		return;
	DIR *d = opendir(path);
	if (!d)
		return;
	struct dirent *de;
	while ((de = readdir(d)) != NULL && *budget > 0) {
		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
			continue;
		(*budget)--;
		char child[512];
		int n = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
		if (n <= 0 || (size_t)n >= sizeof(child))
			continue;
		struct stat st;
		if (lstat(child, &st) != 0)
			continue;
		if (S_ISDIR(st.st_mode)) {
			walk_corrupt_dir(child, depth + 1, budget);
		} else if (S_ISREG(st.st_mode)) {
			int fd = open(child, O_RDONLY | O_CLOEXEC);
			if (fd < 0)
				continue;
			uint8_t buf[4096];
			(void)pread(fd, buf, sizeof(buf), 0);
			if (st.st_size > 4096)
				(void)pread(fd, buf, sizeof(buf), st.st_size - 4096);
			void *m = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);
			if (m != MAP_FAILED) {
				volatile uint8_t b = ((const uint8_t *)m)[0];
				(void)b;
				munmap(m, 4096);
			}
			close(fd);
		}
	}
	closedir(d);
}

static void run_xfs_corrupt(const char *dev) {
	int mounted = 0;
	if (mount(dev, "/mnt", "xfs", MS_RDONLY, NULL) == 0)
		mounted = 1;
	else if (mount(dev, "/mnt", "xfs", MS_RDONLY, "norecovery") == 0)
		mounted = 1;
	if (!mounted) {
		printf("XFS-CORRUPT-REJECTED errno=%d\n", errno);
		fflush(stdout);
		return;
	}
	int budget = 128;
	walk_corrupt_dir("/mnt", 0, &budget);
	(void)umount("/mnt");
	printf("XFS-CORRUPT-SURVIVED budget_left=%d\n", budget);
	fflush(stdout);
}

/* ---- 10. Multi-CPU ABI/futex/mmap/pthread/signal torture soak ---- */

#define ABI_TORTURE_FUTEXES 256
static uint32_t g_torture_futex[ABI_TORTURE_FUTEXES];
static volatile int g_torture_started = 0;
static volatile int g_torture_stop = 0;
static volatile sig_atomic_t g_torture_sigusr1 = 0;
static pthread_key_t g_torture_tls_key;
static pthread_barrier_t g_torture_end_barrier;

static void torture_sigusr1_handler(int sig) {
	(void)sig;
	g_torture_sigusr1++;
}

static void *torture_ephemeral_child(void *arg) {
	uint64_t tag = (uint64_t)(uintptr_t)arg;
	if (pthread_setspecific(g_torture_tls_key, (const void *)(uintptr_t)tag) != 0)
		failf("torture child setspecific");
	void *p = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (p == MAP_FAILED)
		failf("torture child mmap");
	memset(p, (int)(tag & 0xffu), 8192);
	if ((uint64_t)(uintptr_t)pthread_getspecific(g_torture_tls_key) != tag)
		failf("torture child TLS corrupted");
	if (munmap(p, 8192) != 0)
		failf("torture child munmap");
	return (void *)(uintptr_t)(tag ^ 0x55aa55aaULL);
}

struct abi_torture_arg {
	int tid;
	uint64_t seed;
	const char *dir;
	pthread_t *siblings;
	int nthreads;
	volatile uint64_t iters;
	volatile int cur_op;
	volatile int stage; /* 0=init, 1=loop, 2=barrier, 3=done */
};

static void *abi_torture_worker(void *p) {
	struct abi_torture_arg *a = (struct abi_torture_arg *)p;
	uint64_t rng = a->seed ^ ((uint64_t)(a->tid + 1) * 0x9e3779b97f4a7c15ULL);
	uint64_t my_tls = 0x100000ULL + (uint64_t)a->tid * 0x10001ULL;
	if (pthread_setspecific(g_torture_tls_key, (const void *)(uintptr_t)my_tls) != 0)
		failf("torture worker setspecific");

	char fpath[256];
	snprintf(fpath, sizeof(fpath), "%s/torture_%d", a->dir, a->tid);

	__atomic_store_n(&a->stage, 1, __ATOMIC_RELEASE);
	uint64_t iters = 0;
	while (!__atomic_load_n(&g_torture_stop, __ATOMIC_ACQUIRE)) {
		uint64_t kind = xorshift64(&rng) % 6u;
		__atomic_store_n(&a->cur_op, (int)kind, __ATOMIC_RELEASE);
		switch (kind) {
		case 0: {
			/* Anon mmap + pattern + mremap grow + MADV_DONTNEED + partial munmap. */
			size_t pages = 2u + (size_t)(xorshift64(&rng) % 4u);
			size_t sz = pages * 4096u;
			uint8_t *m = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
			if (m == MAP_FAILED)
				failf("torture mmap anon");
			uint8_t pat = (uint8_t)((iters + (uint64_t)a->tid) | 1u);
			memset(m, pat, sz);
			uint8_t *m2 = (uint8_t *)(uintptr_t)syscall(SYS_mremap, (long)(uintptr_t)m, (long)sz,
			                                            (long)(sz + 4096u), (long)MREMAP_MAYMOVE,
			                                            0L, 0L);
			if ((long)(uintptr_t)m2 < 0)
				failf("torture mremap");
			if (m2[0] != pat || m2[sz - 1] != pat)
				failf("torture mremap data corrupted");
			if (madvise(m2, 4096u, MADV_DONTNEED) != 0)
				failf("torture madvise");
			if (m2[0] != 0 || m2[4095] != 0 || m2[4096] != pat)
				failf("torture madvise zeroing");
			if (munmap(m2, 4096u) != 0)
				failf("torture partial munmap head");
			if (m2[4096] != pat)
				failf("torture post-partial-munmap corrupted");
			if (munmap(m2 + 4096u, sz) != 0)
				failf("torture partial munmap tail");
			break;
		}
		case 1: {
			/* Writable MAP_SHARED file mmap + MADV_DONTNEED + partial MAP_FIXED split + verify. */
			int fd = open(fpath, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
			if (fd < 0)
				failf("torture shared open");
			uint8_t init[2 * 4096];
			memset(init, 0x11, sizeof(init));
			if (pwrite(fd, init, sizeof(init), 0) != (ssize_t)sizeof(init))
				failf("torture shared pwrite");
			uint8_t *m = mmap(NULL, 2 * 4096u, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
			if (m == MAP_FAILED)
				failf("torture shared mmap");
			uint8_t pat = (uint8_t)((iters * 7u + (uint64_t)a->tid) ^ 0xa5u);
			m[0] = pat;
			m[4096] = (uint8_t)~pat;
			/* MADV_DONTNEED on MAP_SHARED must never wipe file bytes. */
			if (madvise(m, 4096u, MADV_DONTNEED) != 0)
				failf("torture shared madvise");
			/* Partial MAP_FIXED over page 1 must flush page 1 and keep page 0 file-backed. */
			uint8_t *ov = mmap(m + 4096u, 4096u, PROT_READ | PROT_WRITE,
			                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
			if (ov != m + 4096u)
				failf("torture shared MAP_FIXED split");
			m[4095] = (uint8_t)(pat ^ 0x3cu); /* surviving page 0 write */
			m[4096] = 0xee;                   /* anon page 1; must NOT overwrite file */
			if (msync(m, 4096u, MS_SYNC) != 0)
				failf("torture shared msync");
			if (munmap(m, 2 * 4096u) != 0)
				failf("torture shared munmap");
			uint8_t got[2 * 4096];
			if (pread(fd, got, sizeof(got), 0) != (ssize_t)sizeof(got))
				failf("torture shared pread");
			if (got[0] != pat || got[4095] != (uint8_t)(pat ^ 0x3cu) || got[4096] != (uint8_t)~pat)
				failf("torture shared writeback/split/dontneed corrupted");
			close(fd);
			unlink(fpath);
			break;
		}
		case 2: {
			/* Colliding-bucket futex wait/wake/bitset/requeue storm. */
			uint32_t idx = (uint32_t)(xorshift64(&rng) % ABI_TORTURE_FUTEXES);
			uint32_t idx2 = (idx + 128u) % ABI_TORTURE_FUTEXES; /* same 128-bucket hash */
			uint32_t op = (uint32_t)(xorshift64(&rng) % 4u);
			uint32_t mask = (uint32_t)(1u << (xorshift64(&rng) % 16u));
			if (op == 0) {
				uint32_t cur = __atomic_load_n(&g_torture_futex[idx], __ATOMIC_ACQUIRE);
				struct timespec ts = {.tv_sec = 0, .tv_nsec = 500000L}; /* 0.5 ms */
				(void)sys_futex(&g_torture_futex[idx], FUTEX_WAIT | FUTEX_PRIVATE_FLAG, cur, &ts,
				                NULL, 0);
			} else if (op == 1) {
				__atomic_fetch_add(&g_torture_futex[idx], 1u, __ATOMIC_RELEASE);
				(void)sys_futex(&g_torture_futex[idx], FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 2, NULL,
				                NULL, 0);
			} else if (op == 2) {
				__atomic_fetch_add(&g_torture_futex[idx], 1u, __ATOMIC_RELEASE);
				(void)sys_futex(&g_torture_futex[idx], FUTEX_WAKE_BITSET | FUTEX_PRIVATE_FLAG, 2,
				                NULL, NULL, mask | 1u);
			} else {
				uint32_t cur = __atomic_load_n(&g_torture_futex[idx], __ATOMIC_ACQUIRE);
				(void)sys_futex(&g_torture_futex[idx], FUTEX_CMP_REQUEUE | FUTEX_PRIVATE_FLAG, 1,
				                (const struct timespec *)(uintptr_t)2, &g_torture_futex[idx2], cur);
			}
			break;
		}
		case 3: {
			/* FD + dup2 deferred-fput + pipe2 churn. */
			int pfd[2];
			if (pipe2(pfd, O_CLOEXEC) != 0)
				failf("torture pipe2");
			uint32_t v = (uint32_t)iters ^ (uint32_t)a->tid;
			if (write(pfd[1], &v, sizeof(v)) != (ssize_t)sizeof(v))
				failf("torture pipe write");
			int dup_r = dup(pfd[0]);
			if (dup_r < 0)
				failf("torture dup");
			if (dup2(dup_r, pfd[0]) != pfd[0])
				failf("torture dup2");
			close(dup_r);
			uint32_t got = 0;
			if (read(pfd[0], &got, sizeof(got)) != (ssize_t)sizeof(got) || got != v)
				failf("torture pipe read mismatch");
			close(pfd[0]);
			close(pfd[1]);
			break;
		}
		case 4: {
			/* Rapid ephemeral pthread spawn/join + TLS integrity check. */
			if ((iters & 7u) == 0) {
				pthread_t ch;
				uint64_t tag = ((uint64_t)a->tid << 32) | (iters + 1u);
				if (pthread_create(&ch, NULL, torture_ephemeral_child, (void *)(uintptr_t)tag) != 0)
					failf("torture pthread_create");
				void *rv = NULL;
				if (pthread_join(ch, &rv) != 0)
					failf("torture pthread_join");
				if ((uint64_t)(uintptr_t)rv != (tag ^ 0x55aa55aaULL))
					failf("torture child rv mismatch");
			}
			break;
		}
		default: {
			/* Cross-thread SIGUSR1 delivery while siblings are in syscalls. */
			if (__atomic_load_n(&g_torture_started, __ATOMIC_ACQUIRE) && a->nthreads > 1 &&
			    (iters & 15u) == 0) {
				int peer = (a->tid + 1) % a->nthreads;
				(void)pthread_kill(a->siblings[peer], SIGUSR1);
			}
			break;
		}
		}

		if ((uint64_t)(uintptr_t)pthread_getspecific(g_torture_tls_key) != my_tls)
			failf("torture worker TLS corrupted");
		iters++;
		__atomic_store_n(&a->iters, iters, __ATOMIC_RELEASE);
	}
	/* All workers stop sending pthread_kill before any worker exits and gets joined. */
	__atomic_store_n(&a->stage, 2, __ATOMIC_RELEASE);
	pthread_barrier_wait(&g_torture_end_barrier);
	__atomic_store_n(&a->stage, 3, __ATOMIC_RELEASE);
	return NULL;
}

static void run_abi_torture(const char *dir, uint64_t seed, int secs, int nthreads) {
	if (nthreads < 1)
		nthreads = 1;
	if (nthreads > 8)
		nthreads = 8;
	if (secs < 1)
		secs = 1;
	if (mkdir(dir, 0755) != 0 && errno != EEXIST)
		failf("abi_torture mkdir");
	if (pthread_key_create(&g_torture_tls_key, NULL) != 0)
		failf("abi_torture pthread_key_create");
	if (pthread_barrier_init(&g_torture_end_barrier, NULL, (unsigned)nthreads) != 0)
		failf("abi_torture barrier_init");

	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = torture_sigusr1_handler;
	sa.sa_flags = SA_RESTART;
	if (sigaction(SIGUSR1, &sa, NULL) != 0)
		failf("abi_torture sigaction");

	memset(g_torture_futex, 0, sizeof(g_torture_futex));
	__atomic_store_n(&g_torture_started, 0, __ATOMIC_RELEASE);
	__atomic_store_n(&g_torture_stop, 0, __ATOMIC_RELEASE);
	g_torture_sigusr1 = 0;

	pthread_t th[8];
	struct abi_torture_arg args[8];
	memset(th, 0, sizeof(th));
	for (int i = 0; i < nthreads; i++) {
		args[i].tid = i;
		args[i].seed = seed;
		args[i].dir = dir;
		args[i].siblings = th;
		args[i].nthreads = nthreads;
		args[i].iters = 0;
	}
	for (int i = 0; i < nthreads; i++) {
		if (pthread_create(&th[i], NULL, abi_torture_worker, &args[i]) != 0)
			failf("abi_torture pthread_create");
	}
	__atomic_store_n(&g_torture_started, 1, __ATOMIC_RELEASE);

	struct timespec end_ts, now_ts;
	clock_gettime(CLOCK_MONOTONIC, &end_ts);
	end_ts.tv_sec += secs;
	uint64_t prev_iters[8] = {0};
	int stall_ticks[8] = {0};
	for (;;) {
		clock_gettime(CLOCK_MONOTONIC, &now_ts);
		if (now_ts.tv_sec > end_ts.tv_sec ||
		    (now_ts.tv_sec == end_ts.tv_sec && now_ts.tv_nsec >= end_ts.tv_nsec))
			break;
		struct timespec nap = {.tv_sec = 0, .tv_nsec = 50000000L}; /* 50 ms */
		nanosleep(&nap, NULL);
		for (int i = 0; i < nthreads; i++) {
			uint64_t cur = __atomic_load_n(&args[i].iters, __ATOMIC_ACQUIRE);
			if (cur == prev_iters[i]) {
				stall_ticks[i]++;
				if (stall_ticks[i] == 60) { /* 3 seconds stalled */
					fprintf(stderr,
					        "ABI-TORTURE-STALL worker=%d stage=%d cur_op=%d iters=%llu sigs=%d\n",
					        i, __atomic_load_n(&args[i].stage, __ATOMIC_ACQUIRE),
					        __atomic_load_n(&args[i].cur_op, __ATOMIC_ACQUIRE),
					        (unsigned long long)cur, (int)g_torture_sigusr1);
					fflush(stderr);
				}
			} else {
				prev_iters[i] = cur;
				stall_ticks[i] = 0;
			}
		}
	}

	__atomic_store_n(&g_torture_stop, 1, __ATOMIC_RELEASE);
	for (int i = 0; i < ABI_TORTURE_FUTEXES; i++)
		(void)sys_futex(&g_torture_futex[i], FUTEX_WAKE | FUTEX_PRIVATE_FLAG, INT32_MAX, NULL, NULL,
		                0);

	/* Give workers up to 5s to reach stage=3 before printing exact state if any is stuck. */
	for (int t = 0; t < 100; t++) {
		int all_done = 1;
		for (int i = 0; i < nthreads; i++) {
			if (__atomic_load_n(&args[i].stage, __ATOMIC_ACQUIRE) < 3) {
				all_done = 0;
				break;
			}
		}
		if (all_done)
			break;
		struct timespec nap = {.tv_sec = 0, .tv_nsec = 50000000L};
		nanosleep(&nap, NULL);
		if (t == 99) {
			fprintf(stderr, "ABI-TORTURE-TEARDOWN-STUCK sigs=%d:", (int)g_torture_sigusr1);
			for (int i = 0; i < nthreads; i++) {
				fprintf(stderr, " w%d(st=%d,op=%d,it=%llu)", i,
				        __atomic_load_n(&args[i].stage, __ATOMIC_ACQUIRE),
				        __atomic_load_n(&args[i].cur_op, __ATOMIC_ACQUIRE),
				        (unsigned long long)__atomic_load_n(&args[i].iters, __ATOMIC_ACQUIRE));
			}
			fprintf(stderr, "\n");
			fflush(stderr);
		}
	}

	uint64_t total_iters = 0;
	for (int i = 0; i < nthreads; i++) {
		if (pthread_join(th[i], NULL) != 0)
			failf("abi_torture pthread_join");
		total_iters += args[i].iters;
	}
	pthread_barrier_destroy(&g_torture_end_barrier);
	printf("ABI-TORTURE-OK seed=%llu secs=%d threads=%d iters=%llu sigs=%d\n",
	       (unsigned long long)seed, secs, nthreads, (unsigned long long)total_iters,
	       (int)g_torture_sigusr1);
	fflush(stdout);
}

static void run_xfs_exit_flush(const char *dev, bool verify_only) {
	static const uint8_t want_hdr[8] = {0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe};
	if (mount(dev, "/mnt", "xfs", 0, NULL) != 0)
		failf("mount xfs exit-flush");
	if (!verify_only) {
		int fd = open("/mnt/exit_flush.bin", O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
		if (fd < 0)
			failf("exit_flush open");
		uint8_t zeros[4096];
		memset(zeros, 0, sizeof(zeros));
		if (pwrite(fd, zeros, sizeof(zeros), 0) != (ssize_t)sizeof(zeros))
			failf("exit_flush pwrite");
		uint8_t *res = mmap(NULL, 4096u, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (res == MAP_FAILED)
			failf("exit_flush reserve");
		uint8_t *m = mmap(res, 4096u, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, 0);
		if (m != res)
			failf("exit_flush MAP_FIXED");
		memcpy(m, want_hdr, sizeof(want_hdr));
		m[4095] = 0x5c;
		printf("XFS-EXIT-FLUSH-WRITTEN\n");
		fflush(stdout);
		/* Intentionally exit WITHOUT msync, munmap, close, or umount: PID 1 exit must flush
		 * uk_alloc_list before ksys_sync() + wasm_halt(). */
		_exit(0);
	}
	int fd = open("/mnt/exit_flush.bin", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		failf("exit_flush verify open");
	uint8_t got[4096];
	if (pread(fd, got, sizeof(got), 0) != (ssize_t)sizeof(got))
		failf("exit_flush verify pread");
	close(fd);
	if (memcmp(got, want_hdr, sizeof(want_hdr)) != 0 || got[4095] != 0x5c) {
		fprintf(stderr, "FAIL exit-flush data lost: got %02x%02x%02x%02x..%02x\n", got[0], got[1],
		        got[2], got[3], got[4095]);
		exit(1);
	}
	if (umount("/mnt") != 0)
		failf("exit_flush verify umount");
	printf("XFS-EXIT-FLUSH-OK\n");
	fflush(stdout);
}

int main(int argc, char **argv) {
	const char *mode = NULL;
	const char *dir = "/tmp/diff-abi";
	const char *dev = NULL;
	uint64_t seed = 1;
	int ops = 400;
	int threads = 4;
	int secs = 3;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--abi") == 0) {
			mode = "abi";
		} else if (strcmp(argv[i], "--abi-torture") == 0) {
			mode = "abi-torture";
		} else if (strcmp(argv[i], "--hostile-syscalls") == 0) {
			mode = "hostile-syscalls";
		} else if (strcmp(argv[i], "--xfs") == 0 && i + 1 < argc) {
			mode = "xfs";
			dev = argv[++i];
		} else if (strcmp(argv[i], "--xfs-verify") == 0 && i + 1 < argc) {
			mode = "xfs-verify";
			dev = argv[++i];
		} else if (strcmp(argv[i], "--xfs-fuzz") == 0 && i + 1 < argc) {
			mode = "xfs-fuzz";
			dev = argv[++i];
		} else if (strcmp(argv[i], "--xfs-replay") == 0 && i + 1 < argc) {
			mode = "xfs-replay";
			dev = argv[++i];
		} else if (strcmp(argv[i], "--xfs-fuzz-verify") == 0 && i + 1 < argc) {
			mode = "xfs-fuzz-verify";
			dev = argv[++i];
		} else if (strcmp(argv[i], "--xfs-exit-flush") == 0 && i + 1 < argc) {
			mode = "xfs-exit-flush";
			dev = argv[++i];
		} else if (strcmp(argv[i], "--xfs-exit-flush-verify") == 0 && i + 1 < argc) {
			mode = "xfs-exit-flush-verify";
			dev = argv[++i];
		} else if (strcmp(argv[i], "--xfs-corrupt") == 0 && i + 1 < argc) {
			mode = "xfs-corrupt";
			dev = argv[++i];
		} else if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) {
			dir = argv[++i];
		} else if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc) {
			seed = strtoull(argv[++i], NULL, 10);
		} else if (strcmp(argv[i], "--ops") == 0 && i + 1 < argc) {
			ops = atoi(argv[++i]);
		} else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
			threads = atoi(argv[++i]);
		} else if (strcmp(argv[i], "--secs") == 0 && i + 1 < argc) {
			secs = atoi(argv[++i]);
		} else {
			fprintf(stderr, "unknown arg: %s\n", argv[i]);
			return 2;
		}
	}

	if (!mode) {
		fprintf(stderr,
		        "usage: diff_guest (--abi | --abi-torture | --hostile-syscalls | --xfs DEV | "
		        "--xfs-verify DEV | --xfs-fuzz DEV | --xfs-replay DEV | --xfs-fuzz-verify DEV | "
		        "--xfs-exit-flush DEV | --xfs-exit-flush-verify DEV | --xfs-corrupt DEV) "
		        "[--seed N] [--ops M] [--threads T] [--secs S]\n");
		return 2;
	}

	if (strcmp(mode, "hostile-syscalls") == 0) {
		run_hostile_syscalls(seed, ops);
		return 0;
	}

	if (strcmp(mode, "abi-torture") == 0) {
		run_abi_torture(dir, seed, secs, threads);
		return 0;
	}

	if (strcmp(mode, "abi") == 0) {
		if (mkdir(dir, 0755) != 0 && errno != EEXIST)
			failf("mkdir dir");
		test_mmap_semantics(dir);
		uint64_t vma_digest = run_vma_diff_fuzz(dir, seed ^ 0x766d61ULL, ops);
		printf("vma_fuzz seed=%llu ops=%d digest=%016llx\n", (unsigned long long)seed, ops,
		       (unsigned long long)vma_digest);
		test_fd_and_task_work(dir);
		test_concurrency_and_tls();
		test_futex_semantics();
		test_ipc_and_loopback();
		test_fs_errnos_and_ops(dir);
		uint64_t digest = run_fsx_model(dir, seed, ops, false, false);
		cleanup_fsx_dir(dir);
		printf("fsx seed=%llu ops=%d digest=%016llx\n", (unsigned long long)seed, ops,
		       (unsigned long long)digest);
		printf("DIFF-ABI-OK\n");
		fflush(stdout);
		return 0;
	}

	if (mkdir("/mnt", 0755) != 0 && errno != EEXIST)
		failf("mkdir /mnt");

	if (strcmp(mode, "xfs") == 0) {
		if (mount(dev, "/mnt", "xfs", 0, NULL) != 0)
			failf("mount xfs rw");
		uint64_t digest = run_fsx_model("/mnt", seed, ops, true, false);
		if (umount("/mnt") != 0)
			failf("umount xfs rw");
		printf("xfs seed=%llu ops=%d digest=%016llx\n", (unsigned long long)seed, ops,
		       (unsigned long long)digest);
		printf("DIFF-XFS-OK\n");
		fflush(stdout);
		return 0;
	}

	if (strcmp(mode, "xfs-verify") == 0) {
		if (mount(dev, "/mnt", "xfs", MS_RDONLY, "norecovery") != 0)
			failf("mount xfs ro,norecovery");
		uint64_t digest = run_fsx_model("/mnt", seed, ops, true, true);
		if (umount("/mnt") != 0)
			failf("umount xfs ro");
		printf("xfs-verify seed=%llu ops=%d digest=%016llx\n", (unsigned long long)seed, ops,
		       (unsigned long long)digest);
		printf("DIFF-XFS-VERIFY-OK\n");
		fflush(stdout);
		return 0;
	}

	if (strcmp(mode, "xfs-fuzz") == 0) {
		if (mount(dev, "/mnt", "xfs", 0, NULL) != 0)
			failf("mount xfs fuzz rw");
		run_xfs_fuzz("/mnt", seed, ops, threads, false);
		if (umount("/mnt") != 0)
			failf("umount xfs fuzz rw");
		return 0;
	}

	if (strcmp(mode, "xfs-replay") == 0) {
		if (mount(dev, "/mnt", "xfs", 0, NULL) != 0)
			failf("mount xfs replay rw");
		if (umount("/mnt") != 0)
			failf("umount xfs replay rw");
		printf("XFS-REPLAY-OK\n");
		fflush(stdout);
		return 0;
	}

	if (strcmp(mode, "xfs-fuzz-verify") == 0) {
		if (mount(dev, "/mnt", "xfs", MS_RDONLY, "norecovery") != 0)
			failf("mount xfs fuzz ro,norecovery");
		run_xfs_fuzz("/mnt", seed, ops, threads, true);
		if (umount("/mnt") != 0)
			failf("umount xfs fuzz ro");
		return 0;
	}

	if (strcmp(mode, "xfs-exit-flush") == 0) {
		run_xfs_exit_flush(dev, false);
		return 0;
	}

	if (strcmp(mode, "xfs-exit-flush-verify") == 0) {
		run_xfs_exit_flush(dev, true);
		return 0;
	}

	if (strcmp(mode, "xfs-corrupt") == 0) {
		run_xfs_corrupt(dev);
		return 0;
	}

	return 2;
}
