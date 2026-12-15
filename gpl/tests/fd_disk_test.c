// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors.

// Exercise the standalone hosts' --blk-fd callbacks, including the syscall
// selected on the real host. A plain fsync can succeed on APFS too.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "gpl/rekernel/unkernel/unikernel/include/unkernel_w2c.h"

#define KW_EIO 5
#define KW_EROFS 30

static int syncs, full_syncs;

static int interrupt_first(int *calls) {
	if (++*calls != 1)
		return 0;
	errno = EINTR;
	return 1;
}

#ifdef __APPLE__
static int counted_fcntl(int fd, int cmd, ...) {
	if (cmd != F_FULLFSYNC)
		abort();
	return interrupt_first(&full_syncs) ? -1 : fcntl(fd, cmd);
}
#define fcntl counted_fcntl
#endif
#define fsync(fd) (interrupt_first(&syncs) ? -1 : fsync(fd))
#include "gpl/rekernel/unkernel/unikernel/include/unkernel_fd_disk.h"
#undef fsync
#undef fcntl

#define CHECK(expr) do { \
	if (!(expr)) { \
		fprintf(stderr, "line %d: %s failed\n", __LINE__, #expr); \
		return 1; \
	} \
} while (0)

int main(void) {
	FILE *image = tmpfile();
	CHECK(image != NULL);
	int fd = fileno(image);
	CHECK(ftruncate(fd, 512) == 0);
	struct fd_disk disks[KW_W2C_MAX_DISKS];
	kw_w2c_blk_ops_t ops[KW_W2C_MAX_DISKS];
	size_t count = 0;
	CHECK(add_fd_disk(disks, ops, &count, fd, 0, 0) == 0);
	CHECK(add_fd_disk(disks, ops, &count, fd, 1, 0) == 0);
	uint8_t byte = 42;
	CHECK(ops[1].flush(ops[1].ctx) == 0);
	CHECK(ops[1].write(ops[1].ctx, 0, &byte, 1) == -KW_EROFS);
	CHECK(syncs == 0 && full_syncs == 0);
	CHECK(ops[0].write(ops[0].ctx, 0, &byte, 1) == 0);
	// An interrupted barrier must complete before success is reported.
	CHECK(ops[0].flush(ops[0].ctx) == 0);
#ifdef __APPLE__
	CHECK(full_syncs == 2 && syncs == 0);
#else
	CHECK(syncs == 2 && full_syncs == 0);
#endif

	// Fail one real barrier, then restore an otherwise working descriptor.
	// A retry must neither clear the failure nor modify the backing file.
	disks[0].fd = -1;
	CHECK(ops[0].flush(ops[0].ctx) == -KW_EIO);
	disks[0].fd = fd;
	CHECK(ops[0].flush(ops[0].ctx) == -KW_EIO);
	byte = 7;
	CHECK(ops[0].write(ops[0].ctx, 0, &byte, 1) == -KW_EIO);
	CHECK(ops[0].read(ops[0].ctx, 0, &byte, 1) == 0 && byte == 42);
	CHECK(syncs + full_syncs == 3);

	// Failure belongs to this attachment only.
	CHECK(add_fd_disk(disks, ops, &count, fd, 0, 0) == 0);
	CHECK(ops[2].write(ops[2].ctx, 0, &byte, 1) == 0);
	CHECK(ops[2].flush(ops[2].ctx) == 0);
	CHECK(fclose(image) == 0);
	return 0;
}
