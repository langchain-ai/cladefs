// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors.
/*
 * A disk byte has the same offset in both mappings of its DAX window. Kernel copies use
 * a write-back mapping of the whole disk. Filesystem DAX faults need struct pages, so
 * build those and the direct map one memory section at a time (TASK-92.8). Both mappings
 * stay valid until the DAX device is dead, even if a fault races a copy of the same page.
 */

#include <linux/bitmap.h>
#include <linux/dax.h>
#include <linux/device.h>
#include <linux/io.h>
#include <linux/ktime.h>
#include <linux/memremap.h>
#include <linux/mm.h>
#include <linux/rcupdate.h>
#include <linux/sched/mm.h>
#include <linux/slab.h>
#include <linux/virtio.h>
#include <linux/virtio_config.h>
#include <linux/virtio_extent.h>

#include "disk.h"
#include "window.h"

/* The window's part holding its byte at `offset`. */
static unsigned int vext_window_part(const struct vext_window *window, u64 offset)
{
	return ((window->phys + offset) >> PA_SECTION_SHIFT) - (window->phys >> PA_SECTION_SHIFT);
}

/* Makes the struct pages of the window's part `part`, with its lock held: 0, or a -errno. */
static int vext_window_make_part(struct vext_window *window, unsigned int part)
{
	struct dev_pagemap *pgmap = &window->parts[part];
	u64 start = ktime_get_ns();
	unsigned int nofs;
	void *kaddr;

	/* Its allocations reclaim nothing of a filesystem, whose locks the caller may hold. */
	nofs = memalloc_nofs_save();
	kaddr = memremap_pages(pgmap, window->nid);
	memalloc_nofs_restore(nofs);
	if (IS_ERR(kaddr))
		return PTR_ERR(kaddr);
	WARN_ON_ONCE(kaddr != window->direct_addr + (pgmap->range.start - window->phys));
	atomic64_add(range_len(&pgmap->range), &window->made);
	atomic64_add(ktime_get_ns() - start, &window->made_ns);
	/* Pairs with vext_window_make's test_bit_acquire: a part seen made has its pages. */
	smp_mb__before_atomic();
	set_bit(part, window->made_parts);
	return 0;
}

/*
 * Makes the struct pages of the window's parts holding its `len` bytes from `offset`, if they
 * have none yet: 0, or a -errno. Sleeps, if it makes one.
 */
static int vext_window_make(struct vext_window *window, u64 offset, u64 len)
{
	unsigned int part = vext_window_part(window, offset);
	unsigned int last = vext_window_part(window, offset + len - 1);
	int err = 0;

	for (; part <= last && !err; part++) {
		if (test_bit_acquire(part, window->made_parts))
			continue;
		mutex_lock(&window->lock);
		if (!test_bit(part, window->made_parts))
			err = vext_window_make_part(window, part);
		mutex_unlock(&window->lock);
	}
	return err;
}

/*
 * dax_copy_from_iter flushes its copy address. Writeback of a DAX entry flushes
 * page_address(), in the direct map. Unsigned subtraction rejects addresses
 * below each base too, without comparing pointers into unrelated mappings.
 */
static bool vext_window_offset(const struct vext_window *window, const void *addr, u64 *offset)
{
	if (window->copy_addr) {
		*offset = (unsigned long)addr - (unsigned long)window->copy_addr;
		if (*offset < window->len)
			return true;
	}
	*offset = (unsigned long)addr - (unsigned long)window->direct_addr;
	return *offset < window->len;
}

/* A PFN request must have struct pages ready before fs/dax.c installs its entry. */
static long vext_dax_direct_access(struct dax_device *dax_dev, pgoff_t pgoff, long nr_pages,
				   enum dax_access_mode mode, void **kaddr, unsigned long *pfn)
{
	struct vext_window *window = dax_get_private(dax_dev);
	unsigned long capacity = PHYS_PFN(window->len);
	phys_addr_t offset;
	long pages;
	int err;

	if (pgoff >= capacity)
		return -ERANGE;
	pages = min_t(long, nr_pages, capacity - pgoff);
	if (pages <= 0)
		return pages;
	offset = PFN_PHYS(pgoff);
	if (!pfn && window->copy_addr) {
		if (kaddr)
			*kaddr = window->copy_addr + offset;
		return pages;
	}

	might_sleep();
	err = vext_window_make(window, offset, PFN_PHYS(pages));
	if (err)
		return err;
	if (kaddr)
		*kaddr = window->direct_addr + offset;
	if (pfn)
		*pfn = PHYS_PFN(window->phys + offset);
	return pages;
}

static int vext_dax_zero_page_range(struct dax_device *dax_dev, pgoff_t pgoff, size_t nr_pages)
{
	void *kaddr;
	long rc = dax_direct_access(dax_dev, pgoff, nr_pages, DAX_ACCESS, &kaddr, NULL);

	if (rc < 0)
		return dax_mem2blk_err(rc);
	if (rc != nr_pages)
		return -EIO;
	memset(kaddr, 0, nr_pages << PAGE_SHIFT);
	dax_flush(dax_dev, kaddr, nr_pages << PAGE_SHIFT);
	return 0;
}

static void vext_dax_flush(struct dax_device *dax_dev, void *addr, size_t size)
{
	struct vext_window *window = dax_get_private(dax_dev);
	struct vext_disk *vd;
	u64 off;

	if (!window || !size)
		return;
	rcu_read_lock();
	vd = rcu_dereference(window->disk);
	if (vd && !WARN_ON_ONCE(!vext_window_offset(window, addr, &off)))
		vext_disk_mark_dirty(vd, off, min_t(u64, size, window->len - off));
	rcu_read_unlock();
}

static const struct dax_operations vext_dax_ops = {
	.direct_access = vext_dax_direct_access,
	.zero_page_range = vext_dax_zero_page_range,
	.flush = vext_dax_flush,
};

static void vext_put_dax(void *data)
{
	struct dax_device *dax = data;

	kill_dax(dax);
	put_dax(dax);
}

/* Lets the window's made parts go, after its dax_device: unbinding, nothing uses them. */
static void vext_window_unmake(void *data)
{
	struct vext_window *window = data;
	unsigned int part;

	for_each_set_bit(part, window->made_parts, window->nr_parts)
		memunmap_pages(&window->parts[part]);
	kvfree(window->parts);
}

/*
 * Sets the window up, `region`, as pages a dax_device hands out, which mappings of files can map,
 * their struct pages made as they are reached: 0, or a -errno.
 */
static int vext_map_window_dax(struct device *dev, struct vext_window *window,
			       const struct virtio_shm_region *region)
{
	u64 end = region->addr + region->len;
	struct dax_device *dax;
	unsigned int part;
	int err;

	window->phys = region->addr;
	window->len = region->len;
	/* Where memremap_pages maps each part of a pgmap of FS_DAX's. */
	window->direct_addr = __va(region->addr);
	window->nid = dev_to_node(dev);
	window->nr_parts = vext_window_part(window, region->len - 1) + 1;
	window->made_parts = devm_bitmap_zalloc(dev, window->nr_parts, GFP_KERNEL);
	if (!window->made_parts)
		return -ENOMEM;
	/* A 10 TiB disk needs 81920 descriptors on x86, more than kmalloc can hold.
	 * Each pgmap needs a stable address, but the array may span discontiguous pages.
	 */
	window->parts = kvcalloc(window->nr_parts, sizeof(*window->parts), GFP_KERNEL);
	if (!window->parts)
		return -ENOMEM;
	mutex_init(&window->lock);
	for (part = 0; part < window->nr_parts; part++) {
		u64 section = (region->addr >> PA_SECTION_SHIFT) + part;
		struct dev_pagemap *pgmap = &window->parts[part];

		pgmap->type = MEMORY_DEVICE_FS_DAX;
		pgmap->range = (struct range) {
			.start = max_t(u64, region->addr, section << PA_SECTION_SHIFT),
			.end = min_t(u64, end, (section + 1) << PA_SECTION_SHIFT) - 1,
		};
		pgmap->nr_range = 1;
	}
	/* Released after the dax_device's put, below: no direct access is left then. */
	err = devm_add_action_or_reset(dev, vext_window_unmake, window);
	if (err)
		return err;
	dax = alloc_dax(window, &vext_dax_ops);
	if (IS_ERR(dax))
		return PTR_ERR(dax);
	window->dax = dax;
	return devm_add_action_or_reset(dev, vext_put_dax, dax);
}

/*
 * cladefs: where the window is, a pmem device's (F_PMEM_WINDOW, board 14666): the configuration's
 * window_start and window_len, the pmem device's memory, which pmem.c claimed, its place on the
 * kernel's command line, so that no nvdimm region holds it.
 */
static int vext_pmem_window(struct virtio_device *vdev, struct virtio_shm_region *region)
{
	virtio_cread_le(vdev, struct virtio_extent_config, window_start, &region->addr);
	virtio_cread_le(vdev, struct virtio_extent_config, window_len, &region->len);
	if (!region->len || !IS_ALIGNED(region->addr | region->len, PAGE_SIZE)) {
		dev_err(&vdev->dev, "the pmem window at %#llx, of %#llx bytes, is not of whole pages\n",
			region->addr, region->len);
		return -ENODEV;
	}
	return 0;
}

/* Maps the DAX window, if the device has one: its shared memory region, or a pmem device's. */
int vext_map_window(struct virtio_device *vdev, struct vext_window *window)
{
	struct virtio_shm_region region;
	int err;

	if (virtio_has_feature(vdev, VIRTIO_EXTENT_F_PMEM_WINDOW)) {
		err = vext_pmem_window(vdev, &region);
		if (err)
			return err;
	} else if (!virtio_has_feature(vdev, VIRTIO_EXTENT_F_DAX)) {
		return 0;
	} else if (!virtio_get_shm_region(vdev, &region, 0)) {
		dev_err(&vdev->dev, "the device offers DAX but has no shared memory region\n");
		return -ENODEV;
	}
	if (!devm_request_mem_region(&vdev->dev, region.addr, region.len,
				     dev_name(&vdev->dev))) {
		dev_err(&vdev->dev, "the DAX window's memory is in use%s\n",
			virtio_has_feature(vdev, VIRTIO_EXTENT_F_PMEM_WINDOW) ?
			", as virtio_pmem's: is it on the command line (virtio_extent.windows)?" : "");
		return -EBUSY;
	}
	if (virtio_has_feature(vdev, VIRTIO_EXTENT_F_DISK)) {
		/*
		 * Match the direct map's cache type. Register this first so devres
		 * kills the DAX device and removes its parts before unmapping it.
		 */
		window->copy_addr = devm_memremap(&vdev->dev, region.addr, region.len,
						  MEMREMAP_WB);
		if (IS_ERR(window->copy_addr))
			return dev_err_probe(&vdev->dev, PTR_ERR(window->copy_addr),
					     "cannot map the disk window write-back\n");
	}
	err = vext_map_window_dax(&vdev->dev, window, &region);
	if (!err && window->copy_addr)
		dax_write_cache(window->dax, true);
	return err;
}
