// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors.
/*
 * A MAP failing -ENOMEM, the host's mappings of a pmem window spent (its VM's share of
 * vm.max_map_count, boards 14703 and 14853), reclaims a range of another file's, whose UNMAP gives
 * some back, and maps again: the read it was for reads what was written. One that fails still,
 * nothing left to reclaim, fails as a full window does. One task, no seals.
 *
 * Three files, a few pages each, in two extents, clones read in, which no range maps. The first is
 * read, its range mapped, and kept by nothing. The second's read, its range's MAP failing -ENOMEM
 * once, reclaims a range, and reads its bytes. The third's, every MAP failing -ENOMEM, reclaims
 * the others' ranges until there are none, and fails. Red with the MAP's error passed on: the
 * second read fails.
 */

#include <sim/sim.h>
#include <linux/virtio_extent.h>

/* What it expects, void once a sweep's call has failed (kernel/sweep.c). */
#define check sim_expect

/* Each file's bytes: a few pages of a chunk. */
#define LEN (16 * PAGE_SIZE)

/*
 * A file of LEN bytes of `byte`, read in, whose range nothing maps yet: a clone of one whose halves
 * were written and synced apart, an extent each, so that no slice of a region maps it
 * (cladefs_dax_new_slice), but a range of its own, whose MAP reclaims. The file written's own range,
 * its writes', it keeps, as `*source`.
 */
static struct file *written(struct sim_mount *mount, char byte, struct file **source)
{
	static char bytes[LEN / 2];
	struct file *file = sim_file_new(mount), *clone = sim_file_new(mount);
	ssize_t done;
	int half, err;

	memset(bytes, byte, sizeof(bytes));
	for (half = 0; half < 2; half++) {
		done = sim_write(file, half * sizeof(bytes), bytes, sizeof(bytes));
		check(done == LEN / 2, "writing %c's half %d: %zd", byte, half, done);
		check(!sim_fsync(file), "the fsync of %c's half %d", byte, half);
	}
	err = sim_clone(file, 0, clone, 0, LEN);
	check(!err, "the clone of %c: %d", byte, err);
	*source = file;
	/* Made here, it is a page-cache inode until read in again (doc-13, TASK-164.3). */
	return sim_file_read_in(mount, clone);
}

/* Whether `file` reads LEN bytes of `byte`. */
static bool reads(struct file *file, char byte)
{
	static char bytes[LEN];
	ssize_t done = sim_read(file, 0, bytes, sizeof(bytes));
	size_t i;

	check(done == LEN, "reading %c: %zd", byte, done);
	for (i = 0; i < sizeof(bytes); i++) {
		if (bytes[i] != byte)
			return false;
	}
	return true;
}

static void scenario(void *arg)
{
	static char bytes[LEN];
	struct sim_mount *mount = sim_mount_new();
	struct file *sources[3];
	struct file *first = written(mount, 'a', &sources[0]);
	struct file *second = written(mount, 'b', &sources[1]);
	struct file *third = written(mount, 'c', &sources[2]);
	u64 reclaims, failed;
	int i;
	ssize_t done;

	check(reads(first, 'a'), "the first file's bytes");
	reclaims = sim_dax_stat(mount, "window_reclaims");
	failed = sim_device_failed();
	sim_device_fail_with(VIRTIO_EXTENT_T_MAP, 0, 1, -ENOMEM);
	check(reads(second, 'b'), "the second file's bytes, its MAP failed -ENOMEM once");
	check(sim_device_failed() - failed == 1, "%llu MAPs failed", sim_device_failed() - failed);
	check(sim_dax_stat(mount, "window_maps_spent") == 1, "%llu MAPs found the mappings spent",
	      sim_dax_stat(mount, "window_maps_spent"));
	check(sim_dax_stat(mount, "window_reclaims") > reclaims, "nothing was reclaimed for room");

	/* Every MAP failing: the others' ranges reclaimed, then the read fails, as for no room. */
	sim_device_fail_with(VIRTIO_EXTENT_T_MAP, 0, ~0ULL, -ENOMEM);
	done = sim_read(third, 0, bytes, sizeof(bytes));
	check(done < 0, "a read whose MAPs found the mappings spent, nothing left to reclaim: %zd", done);
	sim_device_fail_with(VIRTIO_EXTENT_T_MAP, 0, 0, 0);
	check(reads(third, 'c'), "the third file's bytes, its MAPs mapping again");
	check(reads(first, 'a'), "the first file's bytes, its range reclaimed");
	sim_file_evict(third);
	sim_file_evict(second);
	sim_file_evict(first);
	for (i = 0; i < 3; i++)
		sim_file_evict(sources[i]);
	sim_mount_free(mount);
}

int main(void)
{
	sim_init(1);
	sim_device_init(32UL << 20);
	sim_spawn("scenario", scenario, NULL);
	sim_run();
	sim_end(SIM_END_READ_FILES);
	sim_log("map_spent_reclaims: passed\n");
	return 0;
}
