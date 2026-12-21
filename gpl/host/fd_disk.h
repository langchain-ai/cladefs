// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors. All rights reserved.
//
// A kwblk disk on a host file descriptor, for the standalone host's --disk and --blk-fd.

#ifndef CLADEFS_UK_FD_DISK_H
#define CLADEFS_UK_FD_DISK_H

#include <stdbool.h>

#include "uk_host.h"

struct fd_disk {
	int fd;
	bool read_only;
	bool close_on_exit;
	/*
	 * A flush failed: writeback may have dropped dirty pages, and no later flush can prove the
	 * lost writes reached the disk, so every write and flush after fails.
	 */
	bool flush_failed;
};

/* Set ops (and disk) up for fd: 0, or -1 when fd can't be stat'd. */
int fd_disk_open(struct fd_disk *disk, kw_w2c_blk_ops_t *ops, int fd, bool read_only,
                 bool close_on_exit);
void fd_disk_close(struct fd_disk *disk);

/* The callbacks, for tests. */
int fd_disk_read(void *ctx, uint64_t offset, uint8_t *buf, size_t len);
int fd_disk_write(void *ctx, uint64_t offset, const uint8_t *buf, size_t len);
int fd_disk_flush(void *ctx);

#endif /* CLADEFS_UK_FD_DISK_H */
