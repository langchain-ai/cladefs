// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors.
/*
 * Known-bug reproducer (board 15091): cladefs_dax_zero_part self-deadlocks against
 * cladefs_dax_reclaim_range on inode->i_mapping->invalidate_lock when the same inode's clean,
 * unused ranges fill dax->pool.
 *
 * Every caller of cladefs_dax_zero_part — truncate shrink/grow (cladefs_dax_resize_begin),
 * fallocate(PUNCH_HOLE | ZERO_RANGE) (cladefs_data_punch), extending pwrite past a non-page-aligned
 * i_size (cladefs_dax_write_iter), and growing FICLONERANGE (cladefs_dax_remap_begin) — holds
 * inode->i_mapping->invalidate_lock exclusively. When the target chunk is unmapped and the inode's
 * own clean ranges occupy dax->pool, cladefs_dax_alloc_window calls cladefs_dax_reclaim_range,
 * which tries down_write_trylock(&inode->i_mapping->invalidate_lock), fails on every attempt,
 * spins for CLADEFS_DAX_NO_ROOM_WAITS (3000 x 10 ms = 30 s), and fails with -ENOSPC — even on a
 * truncate shrink that frees space when 100% of the DAX window is clean and unused.
 */

#include <sim/sim.h>

#define check sim_expect

/* 4 MiB DAX window = 2 chunks (CLADEFS_DAX_SIZE = 2 MiB), so dax->pool holds exactly 2 full ranges. */
#define WINDOW_LEN (4UL << 20)
#define CHUNK_LEN  (2UL << 20)

static void scenario(void *arg)
{
	static char page[PAGE_SIZE];
	struct sim_mount *mount = sim_mount_new();
	struct file *file = sim_file_new(mount);
	u64 before_ns, elapsed_ms;
	ssize_t wrote;
	int err;

	memset(page, 'x', sizeof(page));

	/*
	 * Create a 6 MiB file (3 full 2 MiB chunks) and read it back in as a DAX inode.
	 * Writing at the end of chunk 2 ensures i_size == 6 MiB so every chunk's range takes a full
	 * 2 MiB (512 pages) of dax->pool.
	 */
	wrote = sim_write(file, 0, page, sizeof(page));
	check(wrote == sizeof(page), "init chunk 0: %zd", wrote);
	wrote = sim_write(file, CHUNK_LEN, page, sizeof(page));
	check(wrote == sizeof(page), "init chunk 1: %zd", wrote);
	wrote = sim_write(file, 3 * CHUNK_LEN - sizeof(page), page, sizeof(page));
	check(wrote == sizeof(page), "init chunk 2 end: %zd", wrote);
	check(!sim_fsync(file), "initial fsync");

	/* Evict and reopen so the inode is a DAX inode (IS_DAX(inode) == true). */
	file = sim_file_read_in(mount, file);
	check(IS_DAX(file_inode(file)), "expected DAX inode after read_in");

	/*
	 * Map chunks 1 and 2 as ranges of their own (writes take full 2 MiB ranges from dax->pool,
	 * filling 100% of the 4 MiB pool while chunk 0 remains unmapped).
	 */
	wrote = sim_write(file, CHUNK_LEN, page, sizeof(page));
	check(wrote == sizeof(page), "dax write chunk 1: %zd", wrote);
	wrote = sim_write(file, 2 * CHUNK_LEN, page, sizeof(page));
	check(wrote == sizeof(page), "dax write chunk 2: %zd", wrote);

	/* Make all ranges 100% clean, unused, and unpinned. */
	err = sim_fsync(file);
	check(!err, "fsync: %d", err);
	check(!sim_dax_stat(mount, "dax_dirty_pages"), "expected 0 dirty pages after fsync");

	/*
	 * Truncate shrink to a non-page-aligned offset (100 bytes) in unmapped chunk 0.
	 * cladefs_dax_resize_begin holds invalidate_lock write and calls cladefs_dax_zero_part,
	 * which tries to allocate a 2 MiB range for chunk 0 while chunks 1 and 2 of the same
	 * inode fill dax->pool. Reclaim cannot take invalidate_lock on this inode, so it hangs
	 * 30 s of simulated time and fails with -ENOSPC.
	 */
	before_ns = ktime_get_ns();
	err = sim_truncate(file, 100);
	elapsed_ms = (ktime_get_ns() - before_ns) / 1000000ULL;
	sim_log("zero_part_window_full: sim_truncate(file, 100) returned %d after %llu ms\n",
		err, elapsed_ms);
	check(err == 0, "truncate shrink to 100 failed with %d after %llu ms (expected 0)",
	      err, elapsed_ms);

	sim_file_evict(file);
	sim_mount_free(mount);
}

int main(void)
{
	sim_init(1);
	sim_device_init(WINDOW_LEN);
	sim_spawn("scenario", scenario, NULL);
	sim_run();
	sim_end(SIM_END_READ_FILES);
	sim_log("zero_part_window_full: passed\n");
	return 0;
}
