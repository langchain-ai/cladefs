// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors. All rights reserved.

#include "fd_disk.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define KW_EIO   5
#define KW_EROFS 30

int fd_disk_read(void *ctx, uint64_t offset, uint8_t *buf, size_t len) {
	struct fd_disk *d = ctx;
	size_t off = 0;
	while (off < len) {
		ssize_t n = pread(d->fd, buf + off, len - off, (off_t)(offset + off));
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0)
			return -KW_EIO;
		if (n == 0) {
			/* Past the file's end (its size rounded down to sectors): zeros. */
			memset(buf + off, 0, len - off);
			break;
		}
		off += (size_t)n;
	}
	return 0;
}

int fd_disk_write(void *ctx, uint64_t offset, const uint8_t *buf, size_t len) {
	struct fd_disk *d = ctx;
	if (d->read_only)
		return -KW_EROFS;
	if (d->flush_failed)
		return -KW_EIO;
	size_t off = 0;
	while (off < len) {
		ssize_t n = pwrite(d->fd, buf + off, len - off, (off_t)(offset + off));
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return -KW_EIO;
		off += (size_t)n;
	}
	return 0;
}

int fd_disk_flush(void *ctx) {
	struct fd_disk *d = ctx;
	if (d->read_only)
		return 0;
	if (d->flush_failed)
		return -KW_EIO;
	int rc;
	do {
#if defined(__APPLE__)
		/* Darwin's fsync leaves the drive's volatile cache as it is. */
		rc = fcntl(d->fd, F_FULLFSYNC);
#else
		rc = fsync(d->fd);
#endif
	} while (rc < 0 && errno == EINTR);
	if (rc == 0)
		return 0;
	d->flush_failed = true;
	return -KW_EIO;
}

int fd_disk_open(struct fd_disk *disk, kw_w2c_blk_ops_t *ops, int fd, bool read_only,
                 bool close_on_exit) {
	struct stat st;
	if (fstat(fd, &st) != 0)
		return -1;
	*disk = (struct fd_disk){
		.fd = fd,
		.read_only = read_only,
		.close_on_exit = close_on_exit,
	};
	*ops = (kw_w2c_blk_ops_t){
		.ctx = disk,
		.info =
			{
				.size = (uint64_t)st.st_size & ~(uint64_t)511,
				.flags = read_only ? KW_W2C_BLK_F_RO : KW_W2C_BLK_F_FLUSH,
				.block_size = 512,
			},
		.read = fd_disk_read,
		.write = fd_disk_write,
		.flush = fd_disk_flush,
	};
	return 0;
}

void fd_disk_close(struct fd_disk *disk) {
	if (disk->close_on_exit && disk->fd >= 0)
		close(disk->fd);
	disk->fd = -1;
}
