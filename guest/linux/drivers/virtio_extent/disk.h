/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
/* Copyright 2026 The cladefs Authors. */
#ifndef VIRTIO_EXTENT_DISK_H
#define VIRTIO_EXTENT_DISK_H

struct device;
struct virtio_extent;
struct virtio_extent_dirty_run;
struct vext_disk;

/*
 * cladefs: the disk of a device whose window is its cell's block device (F_DISK, disk.c), added
 * under `dev`, the device bound: it asks the device's INFO first, which has the host serve the
 * window as the cell's image. An ERR_PTR if it can't be.
 */
struct vext_disk *vext_disk_add(struct virtio_extent *vext, struct device *dev);
/* Removes it, as its device unbinds, or nothing if NULL. */
void vext_disk_remove(struct vext_disk *vd);
/* Marks `[offset, offset + len)` in `vd`'s DAX window dirty for the next COMMIT_DIRTY. */
void vext_disk_mark_dirty(struct vext_disk *vd, u64 offset, u64 len);
/* Attaches or detaches `vd` on `vext`'s DAX window so `dax_operations->flush` reaches it. */
void virtio_extent_set_disk(struct virtio_extent *vext, struct vext_disk *vd);
/* Whether `vext` has a direct COMMIT_DIRTY virtqueue (F_COMMIT_VQ). */
bool virtio_extent_has_commit_vq(struct virtio_extent *vext);
/* Sends one COMMIT_DIRTY over `vext`'s direct commit virtqueue and waits for completion. */
int virtio_extent_commit_dirty_vq(struct virtio_extent *vext,
				  const struct virtio_extent_dirty_run *runs,
				  unsigned int n_runs);

/* Whether any bound F_DISK device carries the tag "root" (reserves vext0 when present). */
bool virtio_extent_has_root_disk(void);

#endif
