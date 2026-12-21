// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors. All rights reserved.
// Derived from unkernel's unikernel/tools/wasm2c-host.c, Copyright (C) 2026 unkernel
// contributors, under the MIT license (gpl/unkernel/LICENSE-MIT).
//
// The kernel's device imports (module "unkernel"): kwblk's disks, kwvsock, kwdax's windows, the
// console's size, and the host networking a cladefs guest doesn't get. The kernel calls them from
// CPU 0 alone, and raises their interrupts there.

#include "host.h"

#include <stdlib.h>

/* kwblk_req's operations (drivers/block/kwblk.c) */
#define KWBLK_OP_READ         0u
#define KWBLK_OP_WRITE        1u
#define KWBLK_OP_FLUSH        2u
#define KWBLK_OP_DISCARD      3u
#define KWBLK_OP_WRITE_ZEROES 4u
#define KWBLK_MAX_SEGS        64u

/* ---- The console ---- */

u32 w2c_unkernel_wasm_driver_console_size(struct w2c_unkernel *uk) {
	(void)uk;
	return (24u << 16) | 80u;
}

void w2c_unkernel_wasm_dump_stacktrace(struct w2c_unkernel *uk, u64 buf, u64 max_size) {
	if (!uk || !uk->cpu || buf == 0 || max_size == 0)
		return;
	size_t cap = max_size > 65536u ? 65536u : (size_t)max_size;
	char *dst = (char *)uk_mem_rw(uk->cpu->vm, buf, cap);
	(void)uk_diag_format_self(dst, cap);
}

/* Snapshots (KW_PARK): a cladefs guest is never saved. */
u32 w2c_unkernel_wasm_snapshot_point(struct w2c_unkernel *uk, u32 res, u64 blocker,
                                     u64 free_map, u64 free_bits) {
	(void)uk;
	(void)res;
	(void)blocker;
	(void)free_map;
	(void)free_bits;
	return 0;
}

/* Browser JS sync() notifications: a cladefs host drives durability directly via kwdax/kwblk. */
void w2c_unkernel_wasm_sync_begin(struct w2c_unkernel *uk) {
	(void)uk;
}

void w2c_unkernel_wasm_sync_end(struct w2c_unkernel *uk) {
	(void)uk;
}

/* ---- kwblk: host disks, /dev/wda on ---- */

u32 w2c_unkernel_wasm_driver_block_info(struct w2c_unkernel *uk, u32 dev, u64 info_ptr) {
	struct kw_w2c_vm *vm = uk->cpu->vm;
	if (dev >= vm->num_disks)
		return (u32)-KW_ENODEV;
	const kw_w2c_blk_info_t *info = &vm->disks[dev].info;
	uk_write_u64(vm, info_ptr + 0, info->size);
	uk_write_u32(vm, info_ptr + 8, info->flags);
	uk_write_u32(vm, info_ptr + 12, info->block_size ? info->block_size : 512u);
	return 0;
}

static int block_request(struct kw_w2c_vm *vm, u64 req_ptr) {
	u32 dev = uk_read_u32(vm, req_ptr + 0);
	u32 op = uk_read_u32(vm, req_ptr + 4);
	u64 sector = uk_read_u64(vm, req_ptr + 8);
	u64 bytes = uk_read_u64(vm, req_ptr + 16);
	u32 nr_segs = uk_read_u32(vm, req_ptr + 24);
	if (dev >= vm->num_disks)
		return -KW_ENODEV;
	const kw_w2c_blk_ops_t *d = &vm->disks[dev];

	/* Read-only is the host's, whatever the guest thinks. */
	if ((d->info.flags & KW_W2C_BLK_F_RO) &&
	    (op == KWBLK_OP_WRITE || op == KWBLK_OP_DISCARD || op == KWBLK_OP_WRITE_ZEROES))
		return -KW_EROFS;
	if (op == KWBLK_OP_FLUSH)
		return d->flush ? d->flush(d->ctx) : 0;
	if (sector > UINT64_MAX / 512u)
		return -KW_EIO;
	uint64_t off = sector * 512u;
	if (off > d->info.size || bytes > d->info.size - off)
		return -KW_EIO;
	if (op == KWBLK_OP_DISCARD)
		return d->discard ? d->discard(d->ctx, off, (size_t)bytes) : -KW_EOPNOTSUPP;
	if (op == KWBLK_OP_WRITE_ZEROES)
		return d->write_zeroes ? d->write_zeroes(d->ctx, off, (size_t)bytes) : -KW_EOPNOTSUPP;
	if (op != KWBLK_OP_READ && op != KWBLK_OP_WRITE)
		return -KW_EOPNOTSUPP;
	if (nr_segs > KWBLK_MAX_SEGS)
		return -KW_EINVAL;

	uint64_t done = 0;
	for (u32 i = 0; i < nr_segs; i++) {
		u64 seg_addr = uk_read_u64(vm, req_ptr + 32 + (u64)i * 16);
		u64 seg_len = uk_read_u64(vm, req_ptr + 32 + (u64)i * 16 + 8);
		if (seg_len == 0)
			continue;
		if (seg_len > bytes - done)
			return -KW_EINVAL;
		int rc;
		if (op == KWBLK_OP_READ)
			rc = d->read ? d->read(d->ctx, off + done, uk_mem_rw(vm, seg_addr, (size_t)seg_len),
			                       (size_t)seg_len)
			             : -KW_EIO;
		else
			rc = d->write ? d->write(d->ctx, off + done, uk_mem_ro(vm, seg_addr, (size_t)seg_len),
			                         (size_t)seg_len)
			              : -KW_EROFS;
		if (rc < 0)
			return rc;
		done += seg_len;
	}
	return 0;
}

u32 w2c_unkernel_wasm_driver_block_submit(struct w2c_unkernel *uk, u64 req_ptr) {
	struct kw_w2c_vm *vm = uk->cpu->vm;
	int rc = block_request(vm, req_ptr);
	uk_write_u32(vm, req_ptr + 28, (u32)rc);
	return (u32)rc;
}

/* Every request completes in its submit. */
u64 w2c_unkernel_wasm_driver_block_reap(struct w2c_unkernel *uk) {
	(void)uk;
	return 0;
}

/* ---- kwvsock: AF_VSOCK to the host ---- */

u32 w2c_unkernel_wasm_driver_vsock_init(struct w2c_unkernel *uk, u32 guest_cid, u32 rx_max) {
	struct kw_w2c_vm *vm = uk->cpu->vm;
	if (!vm->vsock_enabled)
		return (u32)-KW_ENODEV;
	if (vm->vsock_ops.on_init)
		vm->vsock_ops.on_init(vm->vsock_ops.ctx, guest_cid, rx_max);
	return 0;
}

u32 w2c_unkernel_wasm_driver_vsock_send(struct w2c_unkernel *uk, u64 hdr_ptr, u64 data_ptr,
                                        u32 len) {
	struct kw_w2c_vm *vm = uk->cpu->vm;
	if (!vm->vsock_enabled || !vm->vsock_ops.on_send)
		return (u32)-KW_ENODEV;
	const uint8_t *hdr = uk_mem_ro(vm, hdr_ptr, 44);
	const uint8_t *data = len ? uk_mem_ro(vm, data_ptr, len) : NULL;
	return (u32)vm->vsock_ops.on_send(vm->vsock_ops.ctx, hdr, data, len);
}

u32 w2c_unkernel_wasm_driver_vsock_keep(struct w2c_unkernel *uk, u32 guest_port, u32 host_port) {
	(void)uk;
	(void)guest_port;
	(void)host_port;
	return 0;
}

u32 w2c_unkernel_wasm_driver_vsock_rx_len(struct w2c_unkernel *uk) {
	struct kw_w2c_vm *vm = uk->cpu->vm;
	if (!vm->vsock_enabled)
		return 0;
	pthread_mutex_lock(&vm->vsock_mu);
	u32 len = vm->vsock_rx_head ? vm->vsock_rx_head->len : 0;
	pthread_mutex_unlock(&vm->vsock_mu);
	return len;
}

u32 w2c_unkernel_wasm_driver_vsock_recv(struct w2c_unkernel *uk, u64 buf_ptr, u32 max) {
	struct kw_w2c_vm *vm = uk->cpu->vm;
	if (!vm->vsock_enabled)
		return 0;
	pthread_mutex_lock(&vm->vsock_mu);
	struct vsock_pkt *pkt = vm->vsock_rx_head;
	if (pkt) {
		vm->vsock_rx_head = pkt->next;
		if (!vm->vsock_rx_head)
			vm->vsock_rx_tail = NULL;
		vm->vsock_rx_count--;
		vm->vsock_rx_bytes -= pkt->len;
	}
	pthread_mutex_unlock(&vm->vsock_mu);
	if (!pkt)
		return 0;
	u32 n = 0;
	if (buf_ptr != 0 && max > 0) {
		n = pkt->len < max ? pkt->len : max;
		memcpy(uk_mem_rw(vm, buf_ptr, n), pkt->data, n);
	}
	free(pkt);
	return n;
}

int kw_w2c_vsock_deliver(kw_w2c_vm_t *vm, const uint8_t *pkt, uint32_t len) {
	if (!vm || !vm->vsock_enabled || !pkt || len < 44)
		return -1;
	struct vsock_pkt *node = malloc(sizeof(*node) + len);
	if (!node)
		return -1;
	node->next = NULL;
	node->len = len;
	memcpy(node->data, pkt, len);
	pthread_mutex_lock(&vm->vsock_mu);
	if (vm->vsock_rx_count >= UK_VSOCK_RX_MAX_PACKETS ||
	    vm->vsock_rx_bytes + len > UK_VSOCK_RX_MAX_BYTES) {
		pthread_mutex_unlock(&vm->vsock_mu);
		free(node);
		return -1;
	}
	if (vm->vsock_rx_tail)
		vm->vsock_rx_tail->next = node;
	else
		vm->vsock_rx_head = node;
	vm->vsock_rx_tail = node;
	vm->vsock_rx_count++;
	vm->vsock_rx_bytes += len;
	pthread_mutex_unlock(&vm->vsock_mu);
	uk_raise_irq(vm, KW_W2C_IRQ_VSOCK);
	return 0;
}

void kw_w2c_vsock_notify(kw_w2c_vm_t *vm) {
	if (vm && vm->vsock_enabled)
		uk_raise_irq(vm, KW_W2C_IRQ_VSOCK);
}

void uk_vsock_drain(struct kw_w2c_vm *vm) {
	pthread_mutex_lock(&vm->vsock_mu);
	struct vsock_pkt *p = vm->vsock_rx_head;
	while (p) {
		struct vsock_pkt *next = p->next;
		free(p);
		p = next;
	}
	vm->vsock_rx_head = vm->vsock_rx_tail = NULL;
	vm->vsock_rx_count = 0;
	vm->vsock_rx_bytes = 0;
	pthread_mutex_unlock(&vm->vsock_mu);
}

/* ---- kwdax: disks mapped into the linear memory above the RAM ---- */

u32 w2c_unkernel_wasm_driver_dax_info(struct w2c_unkernel *uk, u32 idx, u64 info_ptr) {
	struct kw_w2c_vm *vm = uk->cpu->vm;
	pthread_mutex_lock(&vm->dax_mu);
	if (idx >= vm->num_dax_devs) {
		pthread_mutex_unlock(&vm->dax_mu);
		return (u32)-KW_ENODEV;
	}
	kw_w2c_dax_info_t info = vm->dax_devs[idx].info;
	pthread_mutex_unlock(&vm->dax_mu);
	if (info.page_size == 0)
		info.page_size = (uint32_t)vm->page_size;
	uint8_t *dst = uk_mem_rw(vm, info_ptr, 32);
	memcpy(dst + 0, &info.phys_base, 8);
	memcpy(dst + 8, &info.window_len, 8);
	memcpy(dst + 16, &info.disk_size, 8);
	memcpy(dst + 24, &info.page_size, 4);
	memcpy(dst + 28, &info.flags, 4);
	return 0;
}

u32 w2c_unkernel_wasm_driver_dax_commit(struct w2c_unkernel *uk, u32 idx, u64 tag) {
	struct kw_w2c_vm *vm = uk->cpu->vm;
	(void)tag;
	if (idx >= vm->num_dax_devs)
		return (u32)-KW_ENODEV;
	const kw_w2c_dax_ops_t *d = &vm->dax_devs[idx];
	if (d->info.flags & KW_W2C_DAX_F_RO)
		return (u32)-KW_EROFS;
	return d->commit ? (u32)d->commit(d->ctx, idx) : 0;
}

u32 w2c_unkernel_wasm_driver_dax_unmap(struct w2c_unkernel *uk, u32 idx, u64 off, u64 len,
                                       u64 tag) {
	struct kw_w2c_vm *vm = uk->cpu->vm;
	(void)tag;
	if (idx >= vm->num_dax_devs)
		return (u32)-KW_ENODEV;
	const kw_w2c_dax_ops_t *d = &vm->dax_devs[idx];
	if (d->info.flags & KW_W2C_DAX_F_RO)
		return (u32)-KW_EROFS;
	return d->unmap ? (u32)d->unmap(d->ctx, idx, off, len) : 0;
}

/* Every commit and unmap completes in its call. */
u32 w2c_unkernel_wasm_driver_dax_reap(struct w2c_unkernel *uk, u64 done_ptr) {
	(void)uk;
	(void)done_ptr;
	return 0;
}

u32 w2c_unkernel_wasm_driver_dax_changed(struct w2c_unkernel *uk) {
	return atomic_exchange_explicit(&uk->cpu->vm->dax_changed_mask, 0u, memory_order_acq_rel);
}

void uk_dax_idle(struct kw_w2c_vm *vm) {
	for (size_t i = 0; i < vm->num_dax_devs; i++) {
		const kw_w2c_dax_ops_t *d = &vm->dax_devs[i];
		if (d->maybe_reclaim)
			d->maybe_reclaim(d->ctx, (uint32_t)i);
	}
}

/*
 * ---- hnet: refused ----
 *
 * hnet is the unikernel's path from a guest program's AF_INET/AF_INET6 sockets to the host's.
 * A cladefs guest talks to its host over vsock alone: every call is refused, so that a tenant's
 * guest has no way onto the host's network.
 */

u32 w2c_unkernel_wasm_hnet_claim_port(struct w2c_unkernel *uk, u32 port) {
	(void)uk;
	(void)port;
	return (u32)-KW_EACCES;
}

u32 w2c_unkernel_wasm_hnet_accept(struct w2c_unkernel *uk, u32 hfd, u64 peer, u32 nonblock) {
	(void)uk;
	(void)hfd;
	(void)peer;
	(void)nonblock;
	return (u32)-KW_EACCES;
}

u32 w2c_unkernel_wasm_hnet_connect(struct w2c_unkernel *uk, u32 af, u32 type, u64 addr,
                                   u32 port_be, u32 nonblock) {
	(void)uk;
	(void)af;
	(void)type;
	(void)addr;
	(void)port_be;
	(void)nonblock;
	return (u32)-KW_EACCES;
}

u64 w2c_unkernel_wasm_hnet_recv(struct w2c_unkernel *uk, u32 hfd, u64 buf, u64 len, u32 flags) {
	(void)uk;
	(void)hfd;
	(void)buf;
	(void)len;
	(void)flags;
	return (u64)-KW_EACCES;
}

u64 w2c_unkernel_wasm_hnet_send(struct w2c_unkernel *uk, u32 hfd, u64 buf, u64 len, u32 flags) {
	(void)uk;
	(void)hfd;
	(void)buf;
	(void)len;
	(void)flags;
	return (u64)-KW_EACCES;
}

u32 w2c_unkernel_wasm_hnet_poll(struct w2c_unkernel *uk, u64 hfds, u64 events, u64 revents,
                                u32 nfds, u32 timeout_ms) {
	(void)uk;
	(void)hfds;
	(void)events;
	(void)revents;
	(void)nfds;
	(void)timeout_ms;
	return (u32)-KW_EACCES;
}

u32 w2c_unkernel_wasm_hnet_shutdown(struct w2c_unkernel *uk, u32 hfd, u32 how) {
	(void)uk;
	(void)hfd;
	(void)how;
	return (u32)-KW_EACCES;
}

u32 w2c_unkernel_wasm_hnet_close(struct w2c_unkernel *uk, u32 hfd) {
	(void)uk;
	(void)hfd;
	return (u32)-KW_EACCES;
}

u32 w2c_unkernel_wasm_hnet_so_error(struct w2c_unkernel *uk, u32 hfd) {
	(void)uk;
	(void)hfd;
	return (u32)-KW_EACCES;
}

void w2c_unkernel_wasm_hnet_wake(struct w2c_unkernel *uk, u32 cpu) {
	(void)uk;
	(void)cpu;
}
