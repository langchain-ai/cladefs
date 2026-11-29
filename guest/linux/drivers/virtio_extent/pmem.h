/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
/* Copyright 2026 The cladefs Authors. */
#ifndef VIRTIO_EXTENT_PMEM_H
#define VIRTIO_EXTENT_PMEM_H

/* cladefs: the driver of the virtio-pmem devices that are extent devices' windows (pmem.c). */
int vext_pmem_register(void);
void vext_pmem_unregister(void);

#endif
