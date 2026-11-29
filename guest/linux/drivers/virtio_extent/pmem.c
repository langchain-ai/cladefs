// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors.
/*
 * cladefs: the virtio-pmem devices that are extent devices' DAX windows (doc-4's F_PMEM_WINDOW,
 * board 14666), which this driver binds, so that virtio_pmem, which binds every other, makes no
 * nvdimm region of them: their memory is the extent device's window, which its driver maps as
 * pages of a dax_device (driver.c), and which the extent daemon maps extents into through the VM's
 * memory backend.
 *
 * The guest can't tell such a device from another by itself: a pmem device's configuration says
 * only where its memory is. Its VMM lists where each window starts on the kernel's command line
 * (virtio_extent.windows=START,...), and the device whose memory starts there is one. Nothing may
 * refuse a device as its probe begins, once matched: the virtio core has negotiated its features
 * by then, and marks it FAILED, which the device keeps until a reset no driver after makes. So this
 * driver matches no device (its ID table is empty), and binds the windows' itself, as it registers:
 * the virtio-PCI devices are made by then (drivers/virtio links before drivers/virtio_extent), and
 * unbound, as virtio_pmem registers after (drivers/nvdimm links after it). Built in, as a module
 * loaded later would find virtio_pmem bound to every pmem device already, the extent driver then
 * refusing its device (its window's memory in use).
 *
 * It does nothing with a window's device but set up its queue, as virtio_pmem would, so that the
 * device activates as any pmem device does: its flushes are virtio_pmem's, for a file's pages, and
 * a window's memory is the daemon's, which nothing flushes.
 */

#include <linux/device.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/virtio.h>
#include <linux/virtio_config.h>
#include <linux/virtio_ids.h>
#include <linux/virtio_pmem.h>

#include "pmem.h"

/* The most windows a VM's devices have. */
#define VEXT_MAX_WINDOWS 32

static unsigned long vext_windows[VEXT_MAX_WINDOWS];
static unsigned int vext_nr_windows;
module_param_array_named(windows, vext_windows, ulong, &vext_nr_windows, 0444);
MODULE_PARM_DESC(windows, "Where in guest physical memory each extent device's pmem window starts");

/* Whether `vdev` is a window's pmem device: its memory starts where the list says one does. */
static bool vext_pmem_is_window(struct virtio_device *vdev)
{
	unsigned int i;
	u64 start;

	if (vdev->id.device != VIRTIO_ID_PMEM)
		return false;
	virtio_cread_le(vdev, struct virtio_pmem_config, start, &start);
	for (i = 0; i < vext_nr_windows; i++)
		if (vext_windows[i] == start)
			return true;
	return false;
}

static int vext_pmem_probe(struct virtio_device *vdev)
{
	struct virtqueue *vq;

	if (WARN_ON(!vext_pmem_is_window(vdev)))
		return -ENODEV;
	vq = virtio_find_single_vq(vdev, NULL, "flush_queue");
	if (IS_ERR(vq))
		return PTR_ERR(vq);
	dev_info(&vdev->dev, "an extent device's DAX window\n");
	return 0;
}

static void vext_pmem_remove(struct virtio_device *vdev)
{
	virtio_reset_device(vdev);
	vdev->config->del_vqs(vdev);
}

/* None: it binds the windows' devices itself (vext_pmem_bind). */
static const struct virtio_device_id vext_pmem_ids[] = {
	{ 0 },
};

static struct virtio_driver vext_pmem_driver = {
	.driver.name = "virtio_extent_window",
	.id_table = vext_pmem_ids,
	.probe = vext_pmem_probe,
	.remove = vext_pmem_remove,
};

/* Binds `dev`, if a window's pmem device no driver has, failing loudly where another has it. */
static int vext_pmem_bind(struct device *dev, void *data)
{
	struct virtio_device *vdev = dev_to_virtio(dev);
	int err;

	if (!vext_pmem_is_window(vdev))
		return 0;
	if (dev->driver) {
		dev_err(dev, "an extent device's DAX window, bound to %s already\n", dev->driver->name);
		return 0;
	}
	err = device_driver_attach(&vext_pmem_driver.driver, dev);
	if (err)
		dev_err(dev, "binding an extent device's DAX window: %d\n", err);
	return 0;
}

int vext_pmem_register(void)
{
	int err;

	err = register_virtio_driver(&vext_pmem_driver);
	if (err || !vext_nr_windows)
		return err;
	/* The driver's bus is the virtio bus, which the virtio core keeps to itself. */
	return bus_for_each_dev(vext_pmem_driver.driver.bus, NULL, NULL, vext_pmem_bind);
}

void vext_pmem_unregister(void)
{
	unregister_virtio_driver(&vext_pmem_driver);
}
