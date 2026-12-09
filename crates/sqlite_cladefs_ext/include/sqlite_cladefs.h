/* Copyright 2026 The cladefs Authors. All rights reserved.
 * Use of this source code is governed by a BSD-style license that can be
 * found in the LICENSE file.
 *
 * libsqlite_cladefs_ext.so: SQLite cells of the host's cladefsd as a SQLite VFS, `cladefs`
 * (board 16879). Load the library into the program's SQLite (sqlite3_load_extension) to register
 * the VFS; link it, or find these functions in it, to grant it cells. A database opens by the name
 * a grant gives, alone:
 *
 *     file:NAME?vfs=cladefs
 *
 * Names are capabilities (board 16904): SQL reaches no cell but those whose names it is given,
 * whatever it ATTACHes. Give a name to no SQL but the connections that are to reach its cell.
 */
#ifndef SQLITE_CLADEFS_H
#define SQLITE_CLADEFS_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The bytes a name takes: 26 digits of base 32 (Crockford's, lower case) and a NUL. */
#define SQLITE_CLADEFS_NAME_BYTES 27

/* Grants the SQLite cell `cell` ("TENANT/CELL", base 32, as the daemon writes it), served by the
 * daemon listening at the VM socket `socket` (its tenant's), writing the name its database opens by
 * in `name` (`len` >= SQLITE_CLADEFS_NAME_BYTES): the name it was granted by, if it was.
 * 0, or an errno: EINVAL (an argument no C string, `cell` no cell), ERANGE (room too small), EIO. */
int sqlite_cladefs_grant(const char *socket, const char *cell, char *name, size_t len);

/* Grants the SQLite cell `cell` ("TENANT/CELL", base 32) on `socket` for strictly read-only opens
 * at its latest uploaded bucket state, writing a capability name distinct from
 * `sqlite_cladefs_grant` into `name` (`len` >= SQLITE_CLADEFS_NAME_BYTES).
 *
 * Semantics (board 16957):
 * - Requires no CreateCell / PlaceCell and no fencing token, writes nothing to the cell's head,
 *   and does not fence or signal an active writer on this host or another.
 * - Opens a consistent point-in-time snapshot of the cell's latest uploaded state in the bucket
 *   (may lag commits the writer has not uploaded yet; call SyncCell on the writer to bound lag).
 * - Holds an expiring per-reader GC pin (10 min bucket-clock TTL, refreshed in the background
 *   while open, deleted on close) so GC keeps the snapshot's segments alive; if a prolonged outage
 *   causes the pin to be reaped, reads fail and the caller should close and reopen.
 * - Within one process, concurrent connections on the same read-only name share that snapshot
 *   until the last connection closes; reopening opens a fresh snapshot of the latest uploaded
 *   state. Multiple hosts and processes may hold read-only opens concurrently.
 * - Open with `file:NAME?vfs=cladefs&mode=ro`. Writes fail with SQLITE_READONLY even if `mode=ro`
 *   is omitted.
 * 0, or an errno: EINVAL, ERANGE, EIO. */
int sqlite_cladefs_grant_readonly(const char *socket, const char *cell, char *name, size_t len);

/* Takes back `name` (from `sqlite_cladefs_grant` or `sqlite_cladefs_grant_readonly`): no database
 * opens by it from then on; those open keep it. 0, or ENOENT (no such name), EINVAL. */
int sqlite_cladefs_revoke(const char *name);

#ifdef __cplusplus
}
#endif

#endif /* SQLITE_CLADEFS_H */
