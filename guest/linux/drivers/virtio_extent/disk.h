/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
/* Copyright 2026 The cladefs Authors. */
#ifndef VIRTIO_EXTENT_DISK_H
#define VIRTIO_EXTENT_DISK_H

struct device;
struct virtio_extent;
struct vext_disk;

/*
 * cladefs: the disk of a device whose window is its cell's block device (F_DISK, disk.c), added
 * under `dev`, the device bound: it asks the device's INFO first, which has the host serve the
 * window as the cell's image. An ERR_PTR if it can't be.
 */
struct vext_disk *vext_disk_add(struct virtio_extent *vext, struct device *dev);
/* Removes it, as its device unbinds, or nothing if NULL. */
void vext_disk_remove(struct vext_disk *vd);

#endif
