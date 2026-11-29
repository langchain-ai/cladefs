// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors.
/*
 * Known-bug reproducer (board 15092): multi-volume unmount race — cladefs_dax_settle and
 * cladefs_dax_reclaim_range call igrab() on an unmounting volume's inodes after cladefs_dax_stop.
 *
 * cladefs_vfs_kill_sb calls cladefs_dax_stop(dax) before kill_anon_super(sb) ->
 * generic_shutdown_super(sb) -> evict_inodes(sb). cladefs_dax_stop only stops dax->work (the
 * budget worker), leaving two other cross-volume paths running against the unmounting volume:
 *   1. cladefs_dax_settle(dax) (called by another volume's syncfs, cladefs_vfs_make_room, or
 *      freeze) walks all volumes in dax->volumes and calls igrab(file->inode) +
 *      cladefs_dax_write_back(inode).
 *   2. cladefs_dax_reclaim(dax) -> cladefs_dax_reclaim_range (called by another volume's I/O
 *      under DAX window pressure) walks dax->used across all volumes and calls igrab(file->inode)
 *      + cladefs_dax_release(inode, range) + iput(inode).
 *
 * On Linux, igrab() does not check SB_ACTIVE and evict_inodes() skips any inode with i_count > 0,
 * so generic_shutdown_super emits "VFS: Busy inodes after unmount", cladefs_vfs_kill_sb calls
 * cladefs_dax_remove_volume (WARN_ON_ONCE(file->inode)) and frees info->fs and info, and the
 * surviving volume's writeback/iput dereferences freed super_block / cladefs_vfs_info / Fxfs (UAF).
 */

#include "pause.h"
#include "dax_internal.h"

#define WINDOW_LEN      (4UL << 20)
#define CHUNK_LEN       (2UL << 20)
#define PAUSE_WRITEBACK BIT(CLADEFS_DAX_STEP_WRITEBACK)

static void wait_for(struct task_struct *task)
{
	while (!task->done)
		msleep(1);
}

static void unmount_volume(void *arg)
{
	sim_mount_free(arg);
}

struct settle_args {
	struct cladefs_dax *dax;
	bool done;
	int err;
};

static void run_settle(void *arg)
{
	struct settle_args *s = arg;

	s->err = cladefs_dax_settle(s->dax);
	WRITE_ONCE(s->done, true);
}

static void scenario(void *arg)
{
	static char page[PAGE_SIZE];
	struct sim_mount *mount = sim_mount_new();
	struct sim_mount *evicting = sim_mount_volume(mount);
	struct cladefs_dax *dax = mount->info->dax;
	struct file *f_evict;
	struct inode *evict_inode;
	struct task_struct *unmount, *settler;
	struct settle_args settle = { .dax = dax };
	int icount_during_kill = 0;
	bool settled_evicting = false;

	check(evicting != NULL, "second volume mounted");
	memset(page, 'e', sizeof(page));

	/* Create a DAX inode on the volume that will unmount and dirty a page on it. */
	f_evict = sim_file_new(evicting);
	check(sim_write(f_evict, 0, page, sizeof(page)) == sizeof(page), "seed evicting file");
	check(!sim_fsync(f_evict), "seed evicting fsync");
	f_evict = sim_file_read_in(evicting, f_evict);
	evict_inode = file_inode(f_evict);
	check(IS_DAX(evict_inode), "expected DAX inode on evicting volume");

	memset(page, 'd', sizeof(page));
	check(sim_write(f_evict, 0, page, sizeof(page)) == sizeof(page), "dirty DAX page on evicting");
	check(sim_dax_stat(mount, "dax_dirty_pages") == 1, "expected 1 dirty page");

	/*
	 * Start unmounting `evicting` and pause right after cladefs_dax_stop(dax), where Linux's
	 * kill_anon_super -> generic_shutdown_super -> evict_inodes runs.
	 */
	WRITE_ONCE(evicting->hold_kill, true);
	unmount = sim_spawn("unmount", unmount_volume, evicting);
	sim_await(READ_ONCE(evicting->killing), "unmount reached killing");

	/*
	 * Part 1: while `evicting` is in kill_anon_super (post-cladefs_dax_stop), have the
	 * surviving volume call cladefs_dax_settle(dax) (as syncfs / make_room / freeze does).
	 * Pause at CLADEFS_DAX_STEP_WRITEBACK so we directly observe the live igrab() reference
	 * held on `evicting`'s inode.
	 */
	pause_at(PAUSE_WRITEBACK);
	settler = sim_spawn("settle", run_settle, &settle);
	sim_await(READ_ONCE(settle.done) ||
		  (sim_param_read("dax_paused") & PAUSE_WRITEBACK),
		  "settle neither finished nor hit writeback");

	if (sim_param_read("dax_paused") & PAUSE_WRITEBACK) {
		icount_during_kill = atomic_read(&evict_inode->i_count);
		settled_evicting = icount_during_kill > 1;
		sim_log("unmount_igrab_race: cladefs_dax_settle grabbed unmounting volume's inode "
			"(ino=%lu, i_count=%d) and entered writeback during kill_anon_super\n",
			evict_inode->i_ino, icount_during_kill);
		pause_at(0);
	}
	wait_for(settler);
	pause_at(0);

	WRITE_ONCE(evicting->hold_kill, false);
	wait_for(unmount);

	/*
	 * Part 2: verify cladefs_dax_reclaim also calls igrab() on an unmounting volume's inode
	 * during kill_anon_super when another volume needs DAX window space.
	 */
	{
		struct sim_mount *evicting2 = sim_mount_volume(mount);
		struct file *f_evict2, *f_keep;
		struct task_struct *unmount2;
		u64 reclaims_before, reclaims_after;

		check(evicting2 != NULL, "third volume mounted");

		/* Seed f_keep on surviving volume first (no DAX range mapped after read_in). */
		f_keep = sim_file_new(mount);
		check(sim_write(f_keep, 0, page, sizeof(page)) == sizeof(page), "seed f_keep");
		check(!sim_fsync(f_keep), "seed f_keep fsync");
		f_keep = sim_file_read_in(mount, f_keep);
		check(IS_DAX(file_inode(f_keep)), "expected DAX inode on surviving volume");

		/* Now create a 4 MiB DAX file on evicting2 and fill 100% of dax->pool (2 x 2 MiB). */
		f_evict2 = sim_file_new(evicting2);
		check(sim_write(f_evict2, 0, page, sizeof(page)) == sizeof(page), "seed evict2 0");
		check(sim_write(f_evict2, 2 * CHUNK_LEN - sizeof(page), page, sizeof(page)) ==
		      sizeof(page), "seed evict2 end");
		check(!sim_fsync(f_evict2), "seed evict2 fsync");
		f_evict2 = sim_file_read_in(evicting2, f_evict2);
		check(IS_DAX(file_inode(f_evict2)), "expected DAX inode on evicting2");

		check(sim_write(f_evict2, 0, page, sizeof(page)) == sizeof(page), "evict2 chunk 0");
		check(sim_write(f_evict2, CHUNK_LEN, page, sizeof(page)) == sizeof(page),
		      "evict2 chunk 1");
		check(!sim_fsync(f_evict2), "evict2 fsync");

		WRITE_ONCE(evicting2->hold_kill, true);
		unmount2 = sim_spawn("unmount2", unmount_volume, evicting2);
		sim_await(READ_ONCE(evicting2->killing), "unmount2 reached killing");

		reclaims_before = sim_dax_stat(mount, "window_reclaims");
		check(sim_write(f_keep, 0, page, sizeof(page)) == sizeof(page),
		      "surviving volume write under window pressure");
		reclaims_after = sim_dax_stat(mount, "window_reclaims");
		sim_log("unmount_igrab_race: surviving volume reclaim during evicting2 kill_anon_super: "
			"window_reclaims %llu -> %llu\n",
			reclaims_before, reclaims_after);

		WRITE_ONCE(evicting2->hold_kill, false);
		wait_for(unmount2);
		sim_file_evict(f_keep);

		check(!settled_evicting,
		      "cladefs_dax_settle called igrab() (i_count=%d) on unmounting volume's inode during kill_anon_super",
		      icount_during_kill);
		check(reclaims_after == reclaims_before,
		      "cladefs_dax_reclaim called igrab() and reclaimed unmounting volume's range during kill_anon_super (%llu -> %llu)",
		      reclaims_before, reclaims_after);
	}

	sim_mount_free(mount);
}

int main(void)
{
	sim_init(1);
	sim_device_init(WINDOW_LEN);
	sim_spawn("scenario", scenario, NULL);
	sim_run();
	sim_end(SIM_END_READ_FILES);
	sim_log("unmount_igrab_race: passed\n");
	return 0;
}
