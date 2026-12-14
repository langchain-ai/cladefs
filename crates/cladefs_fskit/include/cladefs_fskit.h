// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef CLADEFS_FSKIT_H
#define CLADEFS_FSKIT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct CladefsVolume CladefsVolume;

// FSKit item type tags returned in `CladefsStat.item_type`.
enum {
    CLADEFS_ITEM_UNKNOWN = 0,
    CLADEFS_ITEM_FILE = 1,
    CLADEFS_ITEM_DIR = 2,
    CLADEFS_ITEM_SYMLINK = 3,
};

// Bitmask for `CladefsSetAttr.mask` (matches LISAFS / Linux STATX bits).
enum {
    CLADEFS_SETATTR_MODE = 0x0002,
    CLADEFS_SETATTR_UID = 0x0008,
    CLADEFS_SETATTR_GID = 0x0010,
    CLADEFS_SETATTR_ATIME = 0x0020,
    CLADEFS_SETATTR_MTIME = 0x0040,
    CLADEFS_SETATTR_SIZE = 0x0200,
};

typedef struct CladefsMountConfig {
    const char *kernel_path;
    const char *lisafsd_path; // PID 1 executable or private guest tree (init, tools, lib, etc)
    const char *wasm_cache_path; // nullable
    uint64_t memory_mib;         // 0 => default (256 MiB)
    bool read_only;
} CladefsMountConfig;

typedef struct CladefsBlockCallbacks {
    void *ctx;
    uint64_t disk_size;
    bool read_only;
    int32_t (*read_fn)(void *ctx, uint64_t offset, uint8_t *buf, size_t len);
    int32_t (*write_fn)(void *ctx, uint64_t offset, const uint8_t *buf, size_t len); // nullable
    int32_t (*flush_fn)(void *ctx);                                                  // nullable
    void (*drop_fn)(void *ctx);                                                      // nullable
} CladefsBlockCallbacks;

typedef struct CladefsStat {
    uint64_t item_id;
    uint32_t item_type;
    uint32_t mode;
    uint32_t nlink;
    uint32_t uid;
    uint32_t gid;
    uint64_t size;
    uint64_t alloc_size;
    int64_t atime_sec;
    uint32_t atime_nsec;
    int64_t mtime_sec;
    uint32_t mtime_nsec;
    int64_t ctime_sec;
    uint32_t ctime_nsec;
    int64_t btime_sec;
    uint32_t btime_nsec;
} CladefsStat;

typedef struct CladefsSetAttr {
    uint32_t mask;
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    uint64_t size;
    int64_t atime_sec;
    int64_t atime_nsec;
    int64_t mtime_sec;
    int64_t mtime_nsec;
} CladefsSetAttr;

typedef struct CladefsStatFs {
    uint64_t block_size;
    uint64_t total_blocks;
    uint64_t free_blocks;
    uint64_t avail_blocks;
    uint64_t total_files;
    uint64_t free_files;
    uint64_t name_max;
} CladefsStatFs;

typedef struct CladefsDirent {
    uint64_t item_id;
    uint64_t cookie;
    uint32_t item_type;
    const uint8_t *name_ptr;
    size_t name_len;
} CladefsDirent;

typedef struct CladefsDirentList {
    CladefsDirent *entries;
    size_t count;
    void *opaque;
} CladefsDirentList;

typedef struct CladefsByteBuf {
    uint8_t *ptr;
    size_t len;
    size_t cap;
} CladefsByteBuf;

// Mount a file path or `file://` / `cladefs://` URL in-process using V8 unkernel.
CladefsVolume *cladefs_fskit_mount_target(
    const char *target,
    const CladefsMountConfig *config,
    char *err_buf,
    size_t err_cap);

// Mount a callback-backed block device (FSBlockDeviceResource) in-process using V8 unkernel.
CladefsVolume *cladefs_fskit_mount_block(
    const CladefsBlockCallbacks *callbacks,
    const CladefsMountConfig *config,
    char *err_buf,
    size_t err_cap);

// Mount via a split-process LISAFS Unix socket proxy (fallback if sandbox blocks MAP_JIT).
CladefsVolume *cladefs_fskit_mount_unix_proxy(
    const char *socket_path,
    bool read_only,
    char *err_buf,
    size_t err_cap);

// Cleanly unmount and destroy a volume handle. Returns 0 or a host POSIX errno.
int32_t cladefs_fskit_unmount(CladefsVolume *vol);

bool cladefs_fskit_is_read_only(const CladefsVolume *vol);
int32_t cladefs_fskit_statfs(const CladefsVolume *vol, CladefsStatFs *out);
int32_t cladefs_fskit_getattr(const CladefsVolume *vol, uint64_t item_id, CladefsStat *out);
int32_t cladefs_fskit_cached_stat(const CladefsVolume *vol, uint64_t item_id, CladefsStat *out);
int32_t cladefs_fskit_setattr(
    const CladefsVolume *vol,
    uint64_t item_id,
    const CladefsSetAttr *req,
    CladefsStat *out);
int32_t cladefs_fskit_lookup(
    const CladefsVolume *vol,
    uint64_t dir_id,
    const uint8_t *name,
    size_t name_len,
    CladefsStat *out);
// Stat a child entry without allocating a guest control FD (for enumerateDirectory attributes).
int32_t cladefs_fskit_stat_child(
    const CladefsVolume *vol,
    uint64_t dir_id,
    const uint8_t *name,
    size_t name_len,
    CladefsStat *out);
int32_t cladefs_fskit_create(
    const CladefsVolume *vol,
    uint64_t dir_id,
    const uint8_t *name,
    size_t name_len,
    uint32_t mode,
    uint32_t uid,
    uint32_t gid,
    CladefsStat *out);
int32_t cladefs_fskit_mkdir(
    const CladefsVolume *vol,
    uint64_t dir_id,
    const uint8_t *name,
    size_t name_len,
    uint32_t mode,
    uint32_t uid,
    uint32_t gid,
    CladefsStat *out);
int32_t cladefs_fskit_symlink(
    const CladefsVolume *vol,
    uint64_t dir_id,
    const uint8_t *name,
    size_t name_len,
    const uint8_t *target,
    size_t target_len,
    uint32_t uid,
    uint32_t gid,
    CladefsStat *out);
int32_t cladefs_fskit_readlink(
    const CladefsVolume *vol,
    uint64_t item_id,
    CladefsByteBuf *out);
int32_t cladefs_fskit_link(
    const CladefsVolume *vol,
    uint64_t dir_id,
    uint64_t target_id,
    const uint8_t *name,
    size_t name_len,
    CladefsStat *out);
int32_t cladefs_fskit_unlink(
    const CladefsVolume *vol,
    uint64_t dir_id,
    const uint8_t *name,
    size_t name_len,
    bool is_dir,
    uint64_t target_id);
int32_t cladefs_fskit_rename(
    const CladefsVolume *vol,
    uint64_t old_dir_id,
    const uint8_t *old_name,
    size_t old_name_len,
    uint64_t new_dir_id,
    const uint8_t *new_name,
    size_t new_name_len,
    uint64_t moved_id,
    uint64_t over_id);
int32_t cladefs_fskit_read(
    const CladefsVolume *vol,
    uint64_t item_id,
    uint64_t offset,
    uint8_t *dst,
    size_t len,
    size_t *out_read);
int32_t cladefs_fskit_write(
    const CladefsVolume *vol,
    uint64_t item_id,
    uint64_t offset,
    const uint8_t *src,
    size_t len,
    size_t *out_written);
int32_t cladefs_fskit_read_stat(
    const CladefsVolume *vol,
    uint64_t item_id,
    uint64_t offset,
    uint8_t *dst,
    size_t len,
    size_t *out_read,
    CladefsStat *out_stat);
int32_t cladefs_fskit_write_stat(
    const CladefsVolume *vol,
    uint64_t item_id,
    uint64_t offset,
    const uint8_t *src,
    size_t len,
    size_t *out_written,
    CladefsStat *out_stat);
int32_t cladefs_fskit_readdir(
    const CladefsVolume *vol,
    uint64_t dir_id,
    CladefsDirentList *out);
void cladefs_fskit_free_dirents(CladefsDirentList *list);
void cladefs_fskit_reclaim(const CladefsVolume *vol, uint64_t item_id);
int32_t cladefs_fskit_sync(const CladefsVolume *vol);

int32_t cladefs_fskit_getxattr(
    const CladefsVolume *vol,
    uint64_t item_id,
    const uint8_t *name,
    size_t name_len,
    CladefsByteBuf *out);
int32_t cladefs_fskit_setxattr(
    const CladefsVolume *vol,
    uint64_t item_id,
    const uint8_t *name,
    size_t name_len,
    const uint8_t *value,
    size_t value_len,
    uint32_t policy_flags);
int32_t cladefs_fskit_removexattr(
    const CladefsVolume *vol,
    uint64_t item_id,
    const uint8_t *name,
    size_t name_len);
int32_t cladefs_fskit_listxattr(
    const CladefsVolume *vol,
    uint64_t item_id,
    CladefsByteBuf *out_nul_separated);
void cladefs_fskit_free_buf(CladefsByteBuf *buf);

// --- In-process CladeFS service (hosted by CladeFS.app) ---

typedef struct CladefsDaemon CladefsDaemon;

typedef struct CladefsDaemonSaveConfig {
    const char *bucket_url;        // required (e.g. "s3://my-bucket")
    const char *endpoint_url;      // nullable (AWS_ENDPOINT_URL)
    const char *region;            // nullable (AWS_REGION)
    const char *access_key_id;     // nullable (AWS_ACCESS_KEY_ID)
    const char *secret_access_key; // nullable (AWS_SECRET_ACCESS_KEY)
    const char *kms_url;           // nullable ([kms].url)
    const char *master_key_file;   // nullable (copied to secrets/master-key)
} CladefsDaemonSaveConfig;

typedef struct CladefsDaemonStatus {
    bool serving;
    uint64_t part_cache_bytes;
} CladefsDaemonStatus;

// Save bucket + credential settings into `<config_dir>/cladefsd.toml` and
// `<config_dir>/secrets/cladefsd.env` (mode 0600), binding sockets in `<socket_dir>`.
// Returns 0 on success or a host POSIX errno (with message written into `err_buf`).
int32_t cladefs_daemon_save_config(
    const char *config_dir,
    const char *socket_dir,
    const CladefsDaemonSaveConfig *params,
    char *err_buf,
    size_t err_cap);

// Import an existing `cladefsd.toml` + `secrets/` folder into `<dst_dir>`, placing Unix sockets
// in `<socket_dir>` and preserving monotonic fencing tokens.
int32_t cladefs_daemon_import_config(
    const char *src_dir,
    const char *dst_dir,
    const char *socket_dir,
    char *err_buf,
    size_t err_cap);

// Boot the per-Mac `cladefsd` service in-process inside `CladeFS.app`.
// `log_path` may be NULL; when set, rotates at 10 MiB and writes daemon logs there.
CladefsDaemon *cladefs_daemon_start(
    const char *config_dir,
    const char *socket_dir,
    const char *log_path,
    char *err_buf,
    size_t err_cap);

// Query live in-process status of the running daemon (`bucket_buf` is optional).
int32_t cladefs_daemon_status(
    const CladefsDaemon *daemon,
    CladefsDaemonStatus *out,
    char *bucket_buf,
    size_t bucket_cap);

// Create and format a new persistent XFS `Kind::Disk` cell on the running daemon.
// `tenant == 0` selects the default macOS FSKit tenant; `capacity_bytes` must be >= 300 MiB and
// 4 KiB aligned. Writes the formatted cell ID (`<tenant>/<cell>`) into `cell_id_buf`.
int32_t cladefs_daemon_create_xfs_cell(
    const CladefsDaemon *daemon,
    uint64_t tenant,
    uint64_t capacity_bytes,
    const char *kernel_path,
    const char *lisafsd_path,
    const char *wasm_cache_path,
    char *cell_id_buf,
    size_t cell_id_cap,
    char *err_buf,
    size_t err_cap);

// Create and format a new persistent ext4 `Kind::Disk` cell on the running daemon.
// `tenant == 0` selects the default macOS FSKit tenant; `capacity_bytes` must be >= 32 MiB and
// 4 KiB aligned. Writes the formatted cell ID (`<tenant>/<cell>`) into `cell_id_buf`.
int32_t cladefs_daemon_create_ext4_cell(
    const CladefsDaemon *daemon,
    uint64_t tenant,
    uint64_t capacity_bytes,
    const char *kernel_path,
    const char *lisafsd_path,
    const char *wasm_cache_path,
    char *cell_id_buf,
    size_t cell_id_cap,
    char *err_buf,
    size_t err_cap);

// Drain every open cell, flush WAL, unlink the CLI symlink, and free the daemon handle.
int32_t cladefs_daemon_stop(
    CladefsDaemon *daemon,
    uint64_t timeout_secs,
    char *err_buf,
    size_t err_cap);

#ifdef __cplusplus
}
#endif

#endif // CLADEFS_FSKIT_H
