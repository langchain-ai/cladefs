# SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
# Copyright 2026 The cladefs Authors.
obj-$(CONFIG_VIRTIO_EXTENT) += virtio_extent.o
virtio_extent-y := disk.o driver.o pmem.o selftest.o
virtio_extent-$(CONFIG_FS_DAX) += window.o
