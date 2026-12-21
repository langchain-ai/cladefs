// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors. All rights reserved.
// Derived from unkernel's unikernel/include/unkernel_w2c.h, Copyright (C) 2026 unkernel
// contributors, under the MIT license (gpl/unkernel/LICENSE-MIT).
//
// The C API of the host of a fused guest: an SMP unikernel kernel, with the guest program linked
// into it, compiled by wasm2c, and run here with one host thread per CPU (each CPU an instance of
// the module over one shared memory). cladefs-unkernel-dax links it as a static library;
// unkernel_host's w2c_lib mirrors these types.

#ifndef CLADEFS_UK_HOST_H
#define CLADEFS_UK_HOST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 3: the CPU count (kw_w2c_config_t.cpus); no initrd and no console input. */
#define KW_W2C_ABI_VERSION  3u
#define KW_W2C_MAX_DISKS    16u
#define KW_W2C_MAX_DAX_DEVS 16u
/* The kernel's NR_CPUS (kw_unikernel_smp_defconfig). */
#define KW_W2C_MAX_CPUS     32u

/* kwblk_info.flags (drivers/block/kwblk.c) */
#define KW_W2C_BLK_F_RO           (1u << 0)
#define KW_W2C_BLK_F_FLUSH        (1u << 1)
#define KW_W2C_BLK_F_DISCARD      (1u << 2)
#define KW_W2C_BLK_F_WRITE_ZEROES (1u << 3)

/* kwdax_info.flags (drivers/block/kwdax.c) */
#define KW_W2C_DAX_F_RO            (1u << 0)
#define KW_W2C_DAX_F_ATOMIC_COMMIT (1u << 1)

/* Host interrupt bits (arch/wasm/include/asm/irq.h) */
#define KW_W2C_IRQ_CONSOLE     1u
#define KW_W2C_IRQ_NET         2u
#define KW_W2C_IRQ_BLOCK       3u
#define KW_W2C_IRQ_SYNC        4u
#define KW_W2C_IRQ_VSOCK       6u
#define KW_W2C_IRQ_DROP_CACHES 11u
#define KW_W2C_IRQ_DAX         15u

/* kw_w2c_run()'s negative returns (>= 0 is the guest's exit code) */
#define KW_W2C_ERR_INVALID (-1)
#define KW_W2C_ERR_TRAP    (-2)
#define KW_W2C_ERR_STOPPED (-3)

typedef struct kw_w2c_vm kw_w2c_vm_t;

typedef struct kw_w2c_blk_info {
	uint64_t size;       /* capacity in bytes, a multiple of 512 */
	uint32_t flags;      /* KW_W2C_BLK_F_* */
	uint32_t block_size; /* logical block size (0: 512) */
} kw_w2c_blk_info_t;

typedef struct kw_w2c_blk_ops {
	void *ctx;
	kw_w2c_blk_info_t info;
	/* Synchronous; 0 or a negative Linux errno. */
	int (*read)(void *ctx, uint64_t offset, uint8_t *buf, size_t len);
	int (*write)(void *ctx, uint64_t offset, const uint8_t *buf, size_t len);
	int (*flush)(void *ctx);
	int (*discard)(void *ctx, uint64_t offset, size_t len);
	int (*write_zeroes)(void *ctx, uint64_t offset, size_t len);
} kw_w2c_blk_ops_t;

typedef struct kw_w2c_vsock_ops {
	void *ctx;
	/* When the guest probes kwvsock (its CID, 3). Optional. */
	void (*on_init)(void *ctx, uint32_t guest_cid, uint32_t rx_max);
	/* A packet from the guest: the 44-byte virtio_vsock_hdr and len bytes. 0, or -11 (-EAGAIN)
	 * to hold the guest back until kw_w2c_vsock_notify(). */
	int (*on_send)(void *ctx, const uint8_t *hdr44, const uint8_t *data, uint32_t len);
} kw_w2c_vsock_ops_t;

typedef void (*kw_w2c_dax_fault_cb_t)(void *ctx,
                                      uint64_t dax_offset,
                                      uint32_t access_size,
                                      bool is_write);

typedef struct kw_w2c_dax_info {
	uint64_t phys_base;  /* linear (= physical) base, >= 4 GiB, 128 MiB aligned */
	uint64_t window_len; /* the window's ceiling, 128 MiB aligned */
	uint64_t disk_size;  /* the disk's size now, page aligned */
	uint32_t page_size;  /* host page size, the discard alignment */
	uint32_t flags;      /* KW_W2C_DAX_F_* */
} kw_w2c_dax_info_t;

typedef struct kw_w2c_dax_ops {
	void *ctx;
	kw_w2c_dax_info_t info;
	/* Synchronous; 0 or a negative errno. */
	int (*commit)(void *ctx, uint32_t idx);
	int (*unmap)(void *ctx, uint32_t idx, uint64_t off, uint64_t len);
	/* Between idle turns of CPU 0: reclaim clean private pages. Optional. */
	void (*maybe_reclaim)(void *ctx, uint32_t idx);
} kw_w2c_dax_ops_t;

typedef struct kw_w2c_dax_mem_cfg {
	uint64_t ram_limit;
	uint64_t dax_total_size;
	uint8_t *state_table;
	size_t state_table_len;
	uint32_t *dirty_list;
	uint32_t *dirty_count;
	uint32_t dirty_cap;
	kw_w2c_dax_fault_cb_t fault_cb;
	void *fault_ctx;
	bool fast_wp_dirty_list;
	bool read_only;
} kw_w2c_dax_mem_cfg_t;

typedef struct kw_w2c_config {
	/* The RAM in MiB (0: 128). */
	size_t mem_mib;
	/* The kernel command line; the guest program's arguments follow its "--". */
	const char *cmdline;
	/* Host block devices, /dev/wda on. */
	const kw_w2c_blk_ops_t *disks;
	size_t num_disks;
	/* The kwvsock transport (NULL: none). */
	const kw_w2c_vsock_ops_t *vsock;
	/* The console's output (NULL: stdout). Called from any CPU's thread, one call at a time. */
	void (*console_write)(void *ctx, const uint8_t *data, size_t len);
	void *console_ctx;
	/* kwdax devices, /dev/kwdax0 on, and the linear memory's whole reservation in bytes, RAM
	 * and windows (0: RAM alone). */
	const kw_w2c_dax_ops_t *dax_devs;
	size_t num_dax_devs;
	uint64_t dax_total_bytes;
	/* The CPUs the guest may bring up, 1 to KW_W2C_MAX_CPUS (0: 1): CPU 0 runs on the thread
	 * that calls kw_w2c_run(), each other on a thread of its own. */
	uint32_t cpus;
} kw_w2c_config_t;

/* Create and instantiate a VM: NULL on an invalid configuration or no memory. */
kw_w2c_vm_t *kw_w2c_create(const kw_w2c_config_t *cfg);

/* The linear memory's base, its RAM's bytes and the whole reservation's (RAM and DAX windows). */
uint8_t *kw_w2c_memory_data(kw_w2c_vm_t *vm, uint64_t *ram_bytes_out, uint64_t *total_bytes_out);

/* Attach the DAX windows' state table and fault callback, before kw_w2c_run(): 0, or -1 when
 * the library has no DAX or the configuration doesn't fit the memory. */
int kw_w2c_dax_attach(kw_w2c_vm_t *vm, const kw_w2c_dax_mem_cfg_t *cfg);

/* Detach them, after kw_w2c_run() returns and before their memory is freed. */
void kw_w2c_dax_detach(kw_w2c_vm_t *vm);

/*
 * SMP DAX quiescence barriers for commit, private-page reclaim, and discard:
 * - begin/end bracket a commit pause: block new guest DAX accesses on other vCPUs and wait for
 *   every in-flight guest DAX access (including dirty-list publishes and stores) to finish.
 * - quiesce is a one-shot drain (begin + end) after clearing state_table entries to 0.
 */
void kw_w2c_dax_quiesce_begin(kw_w2c_vm_t *vm);
void kw_w2c_dax_quiesce_end(kw_w2c_vm_t *vm);
void kw_w2c_dax_quiesce(kw_w2c_vm_t *vm);

/* Thread-safe: set a kwdax device's disk size and raise KW_W2C_IRQ_DAX. */
int kw_w2c_dax_set_disk_size(kw_w2c_vm_t *vm, uint32_t idx, uint64_t disk_size);

/* Free a VM that is not running. */
void kw_w2c_destroy(kw_w2c_vm_t *vm);

/* Run the VM, CPU 0 on the calling thread, until the guest powers off, any CPU traps, or
 * kw_w2c_request_stop(); every other CPU's thread has ended when it returns. The guest's exit
 * code, or KW_W2C_ERR_*. A VM runs once. */
int kw_w2c_run(kw_w2c_vm_t *vm);

/* Thread-safe: queue a packet for the guest (the 44-byte header and payload) and raise
 * KW_W2C_IRQ_VSOCK: 0, or -1 when the queue is full or kwvsock is off. */
int kw_w2c_vsock_deliver(kw_w2c_vm_t *vm, const uint8_t *pkt, uint32_t len);

/* Thread-safe: raise KW_W2C_IRQ_VSOCK, after an on_send returned -EAGAIN. */
void kw_w2c_vsock_notify(kw_w2c_vm_t *vm);

/* Thread-safe: raise a host interrupt bit (0..23) on CPU 0. */
void kw_w2c_raise_irq(kw_w2c_vm_t *vm, uint32_t irq_bit);

/* Thread-safe: end kw_w2c_run() with KW_W2C_ERR_STOPPED. */
void kw_w2c_request_stop(kw_w2c_vm_t *vm);

/* The trap (wasm_rt_trap_t) that ended kw_w2c_run() with KW_W2C_ERR_TRAP, or 0. */
int kw_w2c_last_trap(const kw_w2c_vm_t *vm);

/* Before kw_w2c_run(): abort with a per-vCPU stack dump if the VM runs past secs (0: off). */
void kw_w2c_set_watchdog(kw_w2c_vm_t *vm, uint32_t secs);

/* Thread-safe: dump every vCPU's live state and symbolized stack trace to stderr. */
void kw_w2c_dump_state(kw_w2c_vm_t *vm, const char *reason);

#ifdef __cplusplus
}
#endif

#endif /* CLADEFS_UK_HOST_H */
