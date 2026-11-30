// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors.
/*
 * cladefs: an extent device whose DAX window is its cell's block device, byte for byte (doc-4's
 * F_DISK, board 14870), as a disk: a gendisk over the window, which stock filesystems (ext4, XFS)
 * mount, with -o dax too, the window's dax_device its DAX host.
 *
 * The window is the disk, so the bios' bytes and DAX's are one memory: a read copies from the
 * window, a write into it, as pmem.c's do, through dax_direct_access, which makes the struct pages
 * of the window's parts as they are first reached (driver.c, TASK-92.8), rather than all of them
 * as the disk is added, which pmem.c's would. The host serves the window from the cell's image as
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
#include <linux/blkdev.h>
#include <linux/dax.h>
#include <linux/idr.h>
#include <linux/module.h>
#include <linux/rwsem.h>
#include <linux/slab.h>
#include <linux/virtio.h>
#include <linux/virtio_config.h>
#include <linux/virtio_extent.h>
#include <linux/workqueue.h>

#include "disk.h"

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
	struct work_struct resize_work;
	int index;
	/* Flushes, and the time they took, all told. */
	atomic64_t flushes, flush_ns;
};

static DEFINE_IDA(vext_disk_ida);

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

/* Commits the disk: what it was written, by bios or stores, in its cell. */
static int vext_disk_flush(struct vext_disk *vd)
{
	u64 start = ktime_get_ns();
	int err;

	down_write(&vd->copying);
	err = vext_disk_call(vd, VIRTIO_EXTENT_T_COMMIT, 0, 0);
	up_write(&vd->copying);
	atomic64_inc(&vd->flushes);
	atomic64_add(ktime_get_ns() - start, &vd->flush_ns);
	return err;
}

/*
 * Discards the window's whole pages within `len` bytes from `offset`: they read zeros after, in the
 * window and in the cell. What of a page it covers only part of keeps its bytes, as a discard may.
 */
static int vext_disk_discard(struct vext_disk *vd, u64 offset, u64 len)
{
	u64 start = round_up(offset, vd->map_alignment);
	u64 end = round_down(offset + len, vd->map_alignment);

	if (start >= end)
		return 0;
	return vext_disk_call(vd, VIRTIO_EXTENT_T_UNMAP, start, end - start);
}

/*
 * Copies `bvec`, at the disk's byte `offset`, into the window (`write`) or out of it: 0, or a
 * -errno. Its struct pages are made first, if its part has none, which may sleep.
 */
static int vext_disk_copy(struct vext_disk *vd, struct bio_vec *bvec, u64 offset, bool write)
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
		if (write)
			memcpy_from_bvec(kaddr, bvec);
		else
			memcpy_to_bvec(bvec, kaddr);
	}
	dax_read_unlock(id);
	if (got < 0)
		return got;
	return got < pages ? -EIO : 0;
}

/* A read's or write's bytes, copied, as pmem_submit_bio's: caller holds copying. */
static int vext_disk_rw_locked(struct vext_disk *vd, struct bio *bio)
{
	bool write = op_is_write(bio_op(bio));
	struct bvec_iter iter;
	struct bio_vec bvec;
	int err = 0;

	bio_for_each_segment(bvec, bio, iter) {
		err = vext_disk_copy(vd, &bvec, (u64)iter.bi_sector << SECTOR_SHIFT, write);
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
	err = vext_disk_rw_locked(vd, bio);
	up_read(&vd->copying);
	return err;
}

static void vext_disk_submit_bio(struct bio *bio)
{
	struct vext_disk *vd = bio->bi_bdev->bd_disk->private_data;
	bool preflush = bio->bi_opf & REQ_PREFLUSH;
	bool fua = bio->bi_opf & REQ_FUA;
	int err = 0;

	/*
	 * A COMMIT persists every written page of the window atomically in one
	 * COW root. When a write bio carries both REQ_PREFLUSH and REQ_FUA
	 * (such as ext4/JBD2's journal commit block), copying it under the
	 * write lock and committing once makes all prior writes and this bio
	 * durable together in one root, avoiding a redundant flush.
	 */
	if (preflush && fua && bio_op(bio) == REQ_OP_WRITE) {
		u64 start = ktime_get_ns();

		down_write(&vd->copying);
		err = vext_disk_rw_locked(vd, bio);
		if (!err)
			err = vext_disk_call(vd, VIRTIO_EXTENT_T_COMMIT, 0, 0);
		up_write(&vd->copying);
		atomic64_inc(&vd->flushes);
		atomic64_add(ktime_get_ns() - start, &vd->flush_ns);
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

static struct attribute *vext_disk_attrs[] = {
	&dev_attr_flushes.attr,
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
		vd->size = size;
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
	INIT_WORK(&vd->resize_work, vext_disk_resize_work);
	vd->dax = virtio_extent_dax(vext, &vd->len);
	err = -ENODEV;
	if (!vd->dax || vd->map_alignment < PAGE_SIZE) {
		dev_err(dev, "a disk with no DAX window of whole pages\n");
		goto free;
	}
	/* Asked first, the host serves the window as the cell's image from then on. */
	err = vext_disk_size(vd, dev, &size);
	if (err)
		goto free;
	vd->size = size;
	vd->index = ida_alloc(&vext_disk_ida, GFP_KERNEL);
	if (vd->index < 0) {
		err = vd->index;
		goto free;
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
	err = dax_add_host(vd->dax, vd->disk);
	if (err)
		goto put_disk;
	err = device_add_disk(dev, vd->disk, vext_disk_attr_groups);
	if (err)
		goto remove_host;
	virtio_extent_set_config_changed(vext, vext_disk_config_changed, vd);
	/* Re-check once in case a resize landed between initial INFO and callback registration. */
	schedule_work(&vd->resize_work);
	dev_info(dev, "disk %s, of %llu bytes, in %llu-byte DAX window\n", vd->disk->disk_name,
		 size, vd->len);
	return vd;

remove_host:
	dax_remove_host(vd->disk);
put_disk:
	put_disk(vd->disk);
free_index:
	ida_free(&vext_disk_ida, vd->index);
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
	put_disk(vd->disk);
	ida_free(&vext_disk_ida, vd->index);
	kfree(vd);
}
