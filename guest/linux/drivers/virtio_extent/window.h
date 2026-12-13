/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
/* Copyright 2026 The cladefs Authors. */
#ifndef VIRTIO_EXTENT_WINDOW_H
#define VIRTIO_EXTENT_WINDOW_H

#include <linux/atomic.h>
#include <linux/mutex.h>
#include <linux/types.h>

struct virtio_device;

struct vext_window {
	phys_addr_t phys;
	u64 len;
	/* Stable write-back mapping for kernel copies on F_DISK only. */
	void *copy_addr;
	/* Direct map, valid only for parts with struct pages. */
	void *direct_addr;
	struct dax_device *dax;
	/* Attached F_DISK instance for dirty tracking from dax_operations->flush, or NULL. */
	struct vext_disk __rcu *disk;
	/* Its parts' pages, the first's section the window's first; their node's. */
	struct dev_pagemap *parts;
	unsigned int nr_parts;
	int nid;
	/* Which parts have struct pages, which `lock` serializes the making of. */
	unsigned long *made_parts;
	struct mutex lock;
	/* How much of it has struct pages, and the time making them took. */
	atomic64_t made, made_ns;
};

/* Claim the device's window, if offered, and register its DAX device. */
int vext_map_window(struct virtio_device *vdev, struct vext_window *window);

#endif
