// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors.
/*
 * cladefs: an extent device whose DAX window is its cell's block device, byte for byte (doc-4's
 * F_DISK, board 14870), as a disk: a gendisk over the window, which stock filesystems (ext4, XFS)
 * mount, with -o dax too, the window's dax_device its DAX host.
 *
 * Bios and filesystem DAX share the same memory. Bios ask dax_direct_access only for a kernel
 * address, so window.c serves them without making struct pages. The host serves the image as
 * the guest touches it, and copies a page on the guest's first store to it, into a private page.
 *
 * A flush is a COMMIT: the host writes the window's private pages into the cell's image, and
 * commits it. The bios' copies are held off while one is in flight (`copying`), so that none is
 * half in the image: a block written by a bio is in a commit whole or not at all, as a disk's
 * sectors are. DAX's stores are not: they tear as pmem's do, which filesystems and databases on
 * DAX expect. A discard is an UNMAP of the window's whole pages it covers, which reads zeros after,
 * in the window and in the cell.
 */

#include <linux/bio.h>
#include <linux/bitops.h>
#include <linux/blkdev.h>
#include <linux/completion.h>
#include <linux/dax.h>
#include <linux/idr.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/rwsem.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/virtio.h>
#include <linux/virtio_config.h>
#include <linux/virtio_extent.h>
#include <linux/workqueue.h>

#include "disk.h"

#define VEXT_DISK_MAX_FLUSH_RUNS \
	(VIRTIO_EXTENT_MAX_COMMIT_DIRTY / sizeof(struct virtio_extent_dirty_run))

struct vext_disk {
	struct virtio_extent *vext;
	struct device *dev;
	struct gendisk *disk;
	/* The window, the disk's bytes, and their dax_device. */
	struct dax_device *dax;
	/* The window's total bytes (`dax` ceiling) and the disk's current logical size. */
	u64 len;
	u64 size;
	/* The host's page size: what a discard is rounded in to. */
	u32 map_alignment;
	/* Held, read, by the bios' copies, and, written, by a flush: none copies while one runs. */
	struct rw_semaphore copying;
	/*
	 * Coalesces concurrent flushers into shared COMMIT_DIRTY epochs (board 15416).
	 * Lock order: `copying` -> `flush_lock`.
	 */
	spinlock_t flush_lock;
	bool flushing;
	struct list_head next_waiters;
	/*
	 * Two-level lock-free atomic dirty page bitmap covering `[0, len)`: writers set page bits
	 * in `dirty_pages` and summary bits in `dirty_words` (after `smp_wmb()`), and flushes
	 * drain only set summary words into `flush_buf` for `VIRTIO_EXTENT_COMMIT_DIRTY`.
	 */
	unsigned long *dirty_pages;
	unsigned long *dirty_words;
	unsigned long nr_pages;
	unsigned long nr_words;
	struct virtio_extent_dirty_run *flush_buf;
	struct work_struct resize_work;
	int index;
	bool read_only;
	/* Flushes, and the time they took, all told. */
	atomic64_t flushes, flush_ns;
};

static DEFINE_IDA(vext_disk_ida);

/* Tags of F_DISK extent devices exposed read-only (set by VMM via virtio_extent.ro=tag1,tag2). */
#define VEXT_MAX_RO_TAGS 32
static char *vext_ro_tags[VEXT_MAX_RO_TAGS];
static unsigned int vext_nr_ro_tags;
module_param_array_named(ro, vext_ro_tags, charp, &vext_nr_ro_tags, 0444);
MODULE_PARM_DESC(ro, "Tags of F_DISK extent devices to expose read-only");

static bool vext_tag_is_ro(const char *tag)
{
	unsigned int i;

	for (i = 0; i < vext_nr_ro_tags; i++)
		if (vext_ro_tags[i] && !strcmp(vext_ro_tags[i], tag))
			return true;
	return false;
}

/* Marks `[offset, offset + len)` in `vd`'s DAX window dirty for the next COMMIT_DIRTY. */
void vext_disk_mark_dirty(struct vext_disk *vd, u64 offset, u64 len)
{
	u64 first, last, p;
	unsigned long word, last_word;

	if (!len || offset >= vd->len)
		return;
	if (len > vd->len - offset)
		len = vd->len - offset;
	first = offset >> PAGE_SHIFT;
	last = (offset + len - 1) >> PAGE_SHIFT;
	/* Stores to window RAM must become visible before their dirty bits. */
	smp_wmb();
	for (p = first; p <= last; p++)
		set_bit(p, vd->dirty_pages);
	/*
	 * Pairs with clear_bit(word) + smp_mb__after_atomic() + xchg(&dirty_pages[word], 0)
	 * in vext_disk_flush_locked (Dekker): no concurrent write can be missed.
	 */
	smp_mb__after_atomic();
	word = first / BITS_PER_LONG;
	last_word = last / BITS_PER_LONG;
	for (; word <= last_word; word++)
		set_bit(word, vd->dirty_words);
}

/* Sends `req`, a request of no data, and waits for it: 0, or the device's -errno. */
static int vext_disk_call(struct vext_disk *vd, u32 type, u64 window_offset, u64 len)
{
	struct vext_request *req;
	int err;

	/* A bio's: no allocation of it waits on I/O, which would be its own. */
	req = kzalloc(sizeof(*req), GFP_NOIO);
	if (!req)
		return -ENOMEM;
	req->type = type;
	req->window_offset = window_offset;
	req->len = len;
	err = virtio_extent_call(vd->vext, req);
	kfree(req);
	return err;
}

/* Sends one COMMIT | COMMIT_DIRTY request with `n_runs` entries from `vd->flush_buf`. */
static int vext_disk_commit_runs(struct vext_disk *vd, unsigned int n_runs)
{
	struct vext_request *req;
	int err;

	if (virtio_extent_has_commit_vq(vd->vext)) {
		err = virtio_extent_commit_dirty_vq(vd->vext, vd->flush_buf, n_runs);
		if (err != -E2BIG && err != -ENODEV)
			return err;
	}

	req = kzalloc(sizeof(*req), GFP_NOIO);
	if (!req)
		return -ENOMEM;
	req->type = VIRTIO_EXTENT_T_COMMIT;
	req->flags = VIRTIO_EXTENT_COMMIT_DIRTY;
	if (n_runs) {
		req->data = vd->flush_buf;
		req->data_len = n_runs * sizeof(*vd->flush_buf);
	}
	err = virtio_extent_call(vd->vext, req);
	kfree(req);
	return err;
}

/* Re-marks `n_runs` entries from `vd->flush_buf` dirty if a commit RPC fails. */
static void vext_disk_requeue_runs(struct vext_disk *vd, unsigned int n_runs)
{
	unsigned int i;

	for (i = 0; i < n_runs; i++)
		vext_disk_mark_dirty(vd, le64_to_cpu(vd->flush_buf[i].offset),
				     le64_to_cpu(vd->flush_buf[i].len));
}

/* Appends `[start, end)` (aligned to `map_alignment`, clamped to `size`) to `flush_buf`,
 * flushing a full chunk if needed. Caller holds `vd->copying` for writing.
 */
static int vext_disk_push_run(struct vext_disk *vd, unsigned int *n_runs, bool *sent,
			      u64 start, u64 end)
{
	u64 disk_size = READ_ONCE(vd->size);
	u64 astart = round_down(start, vd->map_alignment);
	u64 aend = min(round_up(end, vd->map_alignment), disk_size);
	int err;

	if (astart >= aend)
		return 0;
	if (*n_runs > 0) {
		struct virtio_extent_dirty_run *prev = &vd->flush_buf[*n_runs - 1];
		u64 pstart = le64_to_cpu(prev->offset);
		u64 pend = pstart + le64_to_cpu(prev->len);

		if (astart <= pend && aend >= pstart) {
			u64 mstart = min(pstart, astart);
			u64 mend = max(pend, aend);

			prev->offset = cpu_to_le64(mstart);
			prev->len = cpu_to_le64(mend - mstart);
			return 0;
		}
	}
	if (*n_runs == VEXT_DISK_MAX_FLUSH_RUNS) {
		err = vext_disk_commit_runs(vd, *n_runs);
		if (err) {
			vext_disk_requeue_runs(vd, *n_runs);
			vext_disk_mark_dirty(vd, astart, aend - astart);
			*n_runs = 0;
			return err;
		}
		*sent = true;
		*n_runs = 0;
	}
	vd->flush_buf[*n_runs] = (struct virtio_extent_dirty_run) {
		.offset = cpu_to_le64(astart),
		.len = cpu_to_le64(aend - astart),
	};
	(*n_runs)++;
	return 0;
}

/* Re-marks remaining bits of `bits` at summary word `word` on error. */
static void vext_disk_requeue_word(struct vext_disk *vd, unsigned long word, unsigned long bits)
{
	if (!bits)
		return;
	atomic_long_or(bits, (atomic_long_t *)&vd->dirty_pages[word]);
	smp_mb__after_atomic();
	set_bit(word, vd->dirty_words);
}

/*
 * Drains the dirty bitmap into `vd->flush_buf`, committing intermediate full chunks when more than
 * `VEXT_DISK_MAX_FLUSH_RUNS` runs exist. Caller holds `vd->copying` for writing.
 */
static int vext_disk_drain_locked(struct vext_disk *vd, unsigned int *n_runs, bool *sent)
{
	u64 run_start = 0, run_end = 0;
	unsigned long word;
	int err;

	for_each_set_bit(word, vd->dirty_words, vd->nr_words) {
		unsigned long bits;

		clear_bit(word, vd->dirty_words);
		smp_mb__after_atomic();
		bits = xchg(&vd->dirty_pages[word], 0);
		while (bits) {
			unsigned int b = __ffs(bits);
			unsigned long shifted = bits >> b;
			unsigned int count = (shifted == ~0UL) ? (BITS_PER_LONG - b) : ffz(shifted);
			u64 s = ((u64)word * BITS_PER_LONG + b) << PAGE_SHIFT;
			u64 e = s + ((u64)count << PAGE_SHIFT);

			if (b + count >= BITS_PER_LONG)
				bits = 0;
			else
				bits &= ~(((1UL << count) - 1) << b);

			if (run_end == s) {
				run_end = e;
			} else {
				if (run_end > run_start) {
					err = vext_disk_push_run(vd, n_runs, sent, run_start,
								 run_end);
					if (err) {
						vext_disk_mark_dirty(vd, s, e - s);
						vext_disk_requeue_word(vd, word, bits);
						return err;
					}
				}
				run_start = s;
				run_end = e;
			}
		}
	}
	if (run_end > run_start) {
		err = vext_disk_push_run(vd, n_runs, sent, run_start, run_end);
		if (err)
			return err;
	}
	return 0;
}

/* Drains dirty bitmap and commits all dirty runs. Caller holds `vd->copying` for writing. */
static int vext_disk_flush_locked(struct vext_disk *vd)
{
	unsigned int n_runs = 0;
	bool sent = false;
	int err;

	err = vext_disk_drain_locked(vd, &n_runs, &sent);
	if (err)
		return err;
	if (n_runs > 0 || !sent) {
		err = vext_disk_commit_runs(vd, n_runs);
		if (err) {
			vext_disk_requeue_runs(vd, n_runs);
			return err;
		}
	}
	return 0;
}

struct vext_flush_waiter {
	struct list_head node;
	struct completion done;
	int err;
	bool leader;
};

/* Completes every waiter in `waiters` with `err` as followers (board 15416). */
static void vext_disk_complete_waiters(struct list_head *waiters, int err)
{
	struct vext_flush_waiter *w, *tmp;

	list_for_each_entry_safe(w, tmp, waiters, node) {
		list_del(&w->node);
		w->err = err;
		w->leader = false;
		complete(&w->done);
	}
}

/* Hands flush leadership to the next waiting caller, or clears `vd->flushing` if none wait. */
static void vext_disk_flush_handoff(struct vext_disk *vd)
{
	struct vext_flush_waiter *next = NULL;

	spin_lock(&vd->flush_lock);
	if (!list_empty(&vd->next_waiters)) {
		next = list_first_entry(&vd->next_waiters, struct vext_flush_waiter, node);
		list_del(&next->node);
		next->leader = true;
	} else {
		vd->flushing = false;
	}
	spin_unlock(&vd->flush_lock);
	if (next)
		complete(&next->done);
}

/* Commits the disk: what it was written, by bios or stores, in its cell. */
static int vext_disk_flush(struct vext_disk *vd)
{
	struct vext_flush_waiter waiter;
	LIST_HEAD(batch);
	u64 start;
	int err;

	spin_lock(&vd->flush_lock);
	if (vd->flushing) {
		init_completion(&waiter.done);
		waiter.err = 0;
		waiter.leader = false;
		list_add_tail(&waiter.node, &vd->next_waiters);
		spin_unlock(&vd->flush_lock);
		wait_for_completion(&waiter.done);
		if (!waiter.leader)
			return waiter.err;
	} else {
		vd->flushing = true;
		spin_unlock(&vd->flush_lock);
	}

	start = ktime_get_ns();
	down_write(&vd->copying);
	/*
	 * Claim every waiter queued before we drain the dirty bitmap: every write preceding those
	 * waiters is already published in `dirty_pages`/`dirty_words` before they took `flush_lock`,
	 * so this single COMMIT_DIRTY epoch persists all of them together.
	 */
	spin_lock(&vd->flush_lock);
	list_splice_init(&vd->next_waiters, &batch);
	spin_unlock(&vd->flush_lock);

	err = vext_disk_flush_locked(vd);
	up_write(&vd->copying);

	atomic64_inc(&vd->flushes);
	atomic64_add(ktime_get_ns() - start, &vd->flush_ns);

	vext_disk_complete_waiters(&batch, err);
	vext_disk_flush_handoff(vd);
	return err;
}

/*
 * Discards the window's whole pages within `len` bytes from `offset`: they read zeros after, in the
 * window and in the cell. What of a page it covers only part of keeps its bytes, as a discard may.
 * Do not clear dirty bitmap bits here: a concurrent DAX writer could write to the replacement zero
 * mapping before UNMAP returns, and letting the next commit read zeros turns unchanged pages into
 * cheap holes without risking a lost DAX write.
 */
static int vext_disk_discard(struct vext_disk *vd, u64 offset, u64 len)
{
	u64 start = round_up(offset, vd->map_alignment);
	u64 end = round_down(offset + len, vd->map_alignment);
	int err;

	if (start >= end)
		return 0;
	down_write(&vd->copying);
	err = vext_disk_call(vd, VIRTIO_EXTENT_T_UNMAP, start, end - start);
	up_write(&vd->copying);
	return err;
}

/*
 * Copies `bvec`, at the disk's byte `offset`, into the window (`write`) or out of it: 0, or a
 * -errno. Hold the DAX read lock across the copy so the mapping stays live.
 */
static int vext_disk_copy(struct vext_disk *vd, struct bio_vec *bvec, u64 offset, bool write,
			  bool mark_dirty)
{
	pgoff_t pgoff = offset >> PAGE_SHIFT;
	long pages = DIV_ROUND_UP(offset_in_page(offset) + bvec->bv_len, PAGE_SIZE);
	void *kaddr;
	long got;
	int id;

	id = dax_read_lock();
	got = dax_direct_access(vd->dax, pgoff, pages, DAX_ACCESS, &kaddr, NULL);
	if (got >= pages) {
		kaddr += offset_in_page(offset);
		if (write) {
			memcpy_from_bvec(kaddr, bvec);
			if (mark_dirty)
				vext_disk_mark_dirty(vd, offset, bvec->bv_len);
		} else {
			memcpy_to_bvec(bvec, kaddr);
		}
	}
	dax_read_unlock(id);
	if (got < 0)
		return got;
	return got < pages ? -EIO : 0;
}

/* A read's or write's bytes, copied, as pmem_submit_bio's: caller holds copying. */
static int vext_disk_rw_locked(struct vext_disk *vd, struct bio *bio, bool mark_dirty)
{
	bool write = op_is_write(bio_op(bio));
	struct bvec_iter iter;
	struct bio_vec bvec;
	int err = 0;

	bio_for_each_segment(bvec, bio, iter) {
		err = vext_disk_copy(vd, &bvec, (u64)iter.bi_sector << SECTOR_SHIFT, write,
				     mark_dirty);
		/*
		 * A window fault can wait on the host without scheduling in
		 * the guest. Give even a stream of single-page bios a chance
		 * to yield on PREEMPT_NONE (board 18551). The DAX read lock
		 * is gone, but copying still excludes flush and discard.
		 */
		cond_resched();
		if (err)
			break;
	}
	return err;
}

/* A read's or write's bytes, copied, as pmem_submit_bio's. */
static int vext_disk_rw(struct vext_disk *vd, struct bio *bio)
{
	int err;

	down_read(&vd->copying);
	err = vext_disk_rw_locked(vd, bio, true);
	up_read(&vd->copying);
	return err;
}

static void vext_disk_submit_bio(struct bio *bio)
{
	struct vext_disk *vd = bio->bi_bdev->bd_disk->private_data;
	bool preflush = bio->bi_opf & REQ_PREFLUSH;
	bool fua = bio->bi_opf & REQ_FUA;
	int err = 0;

	if (vd->read_only) {
		if (op_is_write(bio_op(bio)) || bio_op(bio) == REQ_OP_DISCARD) {
			err = -EROFS;
			goto out;
		}
		if (bio_op(bio) == REQ_OP_FLUSH)
			goto out;
		preflush = false;
		fua = false;
	}

	/*
	 * A COMMIT persists all reported runs atomically in one COW root. When a write bio carries
	 * both REQ_PREFLUSH and REQ_FUA (such as ext4/JBD2's or XFS's journal commit block), drain
	 * prior dirty runs first: if they fit alongside this bio in one chunk, copy and commit both
	 * in one atomic RPC; if prior dirty runs overflow a chunk, finish publishing all prior data
	 * before copying the FUA bio so the commit record can never be published ahead of its data.
	 */
	if (preflush && fua && bio_op(bio) == REQ_OP_WRITE) {
		LIST_HEAD(batch);
		u64 start = ktime_get_ns();
		u64 bio_start = (u64)bio->bi_iter.bi_sector << SECTOR_SHIFT;
		u64 bio_len = bio->bi_iter.bi_size;
		unsigned int n_runs = 0;
		bool sent = false;

		down_write(&vd->copying);
		spin_lock(&vd->flush_lock);
		list_splice_init(&vd->next_waiters, &batch);
		spin_unlock(&vd->flush_lock);
		err = vext_disk_drain_locked(vd, &n_runs, &sent);
		if (!err && (sent || n_runs >= VEXT_DISK_MAX_FLUSH_RUNS)) {
			if (n_runs > 0) {
				err = vext_disk_commit_runs(vd, n_runs);
				if (err)
					vext_disk_requeue_runs(vd, n_runs);
				n_runs = 0;
			}
			sent = false;
		}
		if (!err) {
			err = vext_disk_rw_locked(vd, bio, false);
			if (err) {
				vext_disk_requeue_runs(vd, n_runs);
				vext_disk_mark_dirty(vd, bio_start, bio_len);
			}
		}
		if (!err && bio_len > 0) {
			/* n_runs < VEXT_DISK_MAX_FLUSH_RUNS, so this never flushes mid-push. */
			err = vext_disk_push_run(vd, &n_runs, &sent, bio_start,
						 bio_start + bio_len);
			if (err)
				vext_disk_requeue_runs(vd, n_runs);
		}
		if (!err && (n_runs > 0 || !sent)) {
			err = vext_disk_commit_runs(vd, n_runs);
			if (err)
				vext_disk_requeue_runs(vd, n_runs);
		}
		up_write(&vd->copying);
		atomic64_inc(&vd->flushes);
		atomic64_add(ktime_get_ns() - start, &vd->flush_ns);
		vext_disk_complete_waiters(&batch, err);
		goto out;
	}
	if (preflush)
		err = vext_disk_flush(vd);
	if (!err) {
		switch (bio_op(bio)) {
		case REQ_OP_READ:
		case REQ_OP_WRITE:
			err = vext_disk_rw(vd, bio);
			break;
		case REQ_OP_DISCARD:
			err = vext_disk_discard(vd, (u64)bio->bi_iter.bi_sector << SECTOR_SHIFT,
						bio->bi_iter.bi_size);
			break;
		case REQ_OP_FLUSH:
			/* REQ_PREFLUSH's alone: flushed above. */
			break;
		default:
			err = -EOPNOTSUPP;
		}
	}
	if (!err && fua)
		err = vext_disk_flush(vd);
out:
	if (err)
		bio->bi_status = errno_to_blk_status(err);
	bio_endio(bio);
}

static const struct block_device_operations vext_disk_fops = {
	.owner = THIS_MODULE,
	.submit_bio = vext_disk_submit_bio,
};

static ssize_t flushes_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct vext_disk *vd = dev_to_disk(dev)->private_data;

	return sysfs_emit(buf, "%lld %lld\n", atomic64_read(&vd->flushes),
			  atomic64_read(&vd->flush_ns));
}
static DEVICE_ATTR_RO(flushes);

static ssize_t tag_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct vext_disk *vd = dev_to_disk(dev)->private_data;

	return sysfs_emit(buf, "%s\n", virtio_extent_config(vd->vext)->tag);
}
static DEVICE_ATTR_RO(tag);

static struct attribute *vext_disk_attrs[] = {
	&dev_attr_flushes.attr,
	&dev_attr_tag.attr,
	NULL,
};

static const struct attribute_group vext_disk_attr_group = { .attrs = vext_disk_attrs };

static const struct attribute_group *vext_disk_attr_groups[] = {
	&vext_disk_attr_group,
	NULL,
};

/* The disk's bytes, as INFO says, the host's cell's image's: within the window, whole pages. */
static int vext_disk_size(struct vext_disk *vd, struct device *dev, u64 *size)
{
	struct virtio_extent_info *info;
	struct vext_request *req;
	int err;

	req = kzalloc(sizeof(*req), GFP_KERNEL);
	info = kzalloc(sizeof(*info), GFP_KERNEL);
	err = -ENOMEM;
	if (!req || !info)
		goto out;
	req->type = VIRTIO_EXTENT_T_INFO;
	req->data = info;
	req->data_len = sizeof(*info);
	err = virtio_extent_call(vd->vext, req);
	if (err)
		goto out;
	*size = le64_to_cpu(info->capacity);
	if (!*size || *size > vd->len || !IS_ALIGNED(*size, vd->map_alignment)) {
		dev_err(dev, "a disk of %llu bytes, not whole pages of its window's %llu\n", *size,
			vd->len);
		err = -ENODEV;
	}
out:
	kfree(info);
	kfree(req);
	return err;
}

/*
 * Queries the host's authoritative disk size on a configuration change and grows the gendisk
 * online up to the DAX window ceiling. Runs on the system workqueue because both `INFO` and
 * `set_capacity_and_notify` may sleep.
 */
static void vext_disk_resize_work(struct work_struct *work)
{
	struct vext_disk *vd = container_of(work, struct vext_disk, resize_work);
	u64 size;
	int err;

	err = vext_disk_size(vd, vd->dev, &size);
	if (err)
		return;
	if (size > vd->size) {
		WRITE_ONCE(vd->size, size);
		set_capacity_and_notify(vd->disk, size >> SECTOR_SHIFT);
		dev_info(vd->dev, "disk %s resized to %llu bytes\n", vd->disk->disk_name, size);
	}
}

static void vext_disk_config_changed(void *arg)
{
	struct vext_disk *vd = arg;

	schedule_work(&vd->resize_work);
}

struct vext_disk *vext_disk_add(struct virtio_extent *vext, struct device *dev)
{
	const struct vext_config *config = virtio_extent_config(vext);
	struct queue_limits lim = {
		.logical_block_size = SECTOR_SIZE,
		.physical_block_size = PAGE_SIZE,
		.max_hw_sectors = UINT_MAX,
		.max_hw_discard_sectors = UINT_MAX,
		.discard_granularity = config->map_alignment,
		.features = BLK_FEAT_WRITE_CACHE | BLK_FEAT_FUA | BLK_FEAT_DAX,
	};
	struct vext_disk *vd;
	u64 size;
	int err;

	vd = kzalloc(sizeof(*vd), GFP_KERNEL);
	if (!vd)
		return ERR_PTR(-ENOMEM);
	vd->vext = vext;
	vd->dev = dev;
	vd->map_alignment = config->map_alignment;
	init_rwsem(&vd->copying);
	spin_lock_init(&vd->flush_lock);
	INIT_LIST_HEAD(&vd->next_waiters);
	INIT_WORK(&vd->resize_work, vext_disk_resize_work);
	vd->dax = virtio_extent_dax(vext, &vd->len);
	err = -ENODEV;
	if (!vd->dax || vd->map_alignment < PAGE_SIZE) {
		dev_err(dev, "a disk with no DAX window of whole pages\n");
		goto free;
	}
	vd->nr_pages = vd->len >> PAGE_SHIFT;
	vd->nr_words = BITS_TO_LONGS(vd->nr_pages);
	vd->dirty_pages = kvcalloc(vd->nr_words, sizeof(unsigned long), GFP_KERNEL);
	vd->dirty_words = kvcalloc(BITS_TO_LONGS(vd->nr_words), sizeof(unsigned long), GFP_KERNEL);
	vd->flush_buf = kvcalloc(VEXT_DISK_MAX_FLUSH_RUNS, sizeof(*vd->flush_buf), GFP_KERNEL);
	if (!vd->dirty_pages || !vd->dirty_words || !vd->flush_buf) {
		err = -ENOMEM;
		goto free_bitmaps;
	}
	/* Asked first, the host serves the window as the cell's image from then on. */
	err = vext_disk_size(vd, dev, &size);
	if (err)
		goto free_bitmaps;
	vd->size = size;
	vd->read_only = config->read_only || vext_tag_is_ro(config->tag);
	/*
	 * Reserve vext0 for "root" whenever a "root"-tagged disk is bound so secondary disks never
	 * race ahead of rootfs; preserve vext0 for single-disk guests whose tag is not "root".
	 */
	if (!strcmp(config->tag, "root")) {
		vd->index = ida_alloc_range(&vext_disk_ida, 0, 0, GFP_KERNEL);
		if (vd->index < 0)
			vd->index = ida_alloc(&vext_disk_ida, GFP_KERNEL);
	} else if (virtio_extent_has_root_disk()) {
		vd->index = ida_alloc_min(&vext_disk_ida, 1, GFP_KERNEL);
	} else {
		vd->index = ida_alloc(&vext_disk_ida, GFP_KERNEL);
	}
	if (vd->index < 0) {
		err = vd->index;
		goto free_bitmaps;
	}
	vd->disk = blk_alloc_disk(&lim, dev_to_node(dev));
	if (IS_ERR(vd->disk)) {
		err = PTR_ERR(vd->disk);
		goto free_index;
	}
	vd->disk->fops = &vext_disk_fops;
	vd->disk->private_data = vd;
	snprintf(vd->disk->disk_name, DISK_NAME_LEN, "vext%d", vd->index);
	set_capacity(vd->disk, size >> SECTOR_SHIFT);
	if (vd->read_only)
		set_disk_ro(vd->disk, 1);
	virtio_extent_set_disk(vext, vd);
	err = dax_add_host(vd->dax, vd->disk);
	if (err)
		goto clear_disk;
	err = device_add_disk(dev, vd->disk, vext_disk_attr_groups);
	if (err)
		goto remove_host;
	virtio_extent_set_config_changed(vext, vext_disk_config_changed, vd);
	/* Re-check once in case a resize landed between initial INFO and callback registration. */
	schedule_work(&vd->resize_work);
	dev_info(dev, "disk %s (tag \"%s\"%s), of %llu bytes, in %llu-byte DAX window\n",
		 vd->disk->disk_name, config->tag, vd->read_only ? ", read-only" : "",
		 size, vd->len);
	return vd;

remove_host:
	dax_remove_host(vd->disk);
clear_disk:
	virtio_extent_set_disk(vext, NULL);
	put_disk(vd->disk);
free_index:
	ida_free(&vext_disk_ida, vd->index);
free_bitmaps:
	kvfree(vd->flush_buf);
	kvfree(vd->dirty_words);
	kvfree(vd->dirty_pages);
free:
	kfree(vd);
	return ERR_PTR(err);
}

void vext_disk_remove(struct vext_disk *vd)
{
	if (!vd)
		return;
	virtio_extent_set_config_changed(vd->vext, NULL, NULL);
	cancel_work_sync(&vd->resize_work);
	del_gendisk(vd->disk);
	dax_remove_host(vd->disk);
	virtio_extent_set_disk(vd->vext, NULL);
	put_disk(vd->disk);
	ida_free(&vext_disk_ida, vd->index);
	kvfree(vd->flush_buf);
	kvfree(vd->dirty_words);
	kvfree(vd->dirty_pages);
	kfree(vd);
}
