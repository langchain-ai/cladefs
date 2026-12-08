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

/* Takes back `name`: no database opens by it from then on; those open keep it.
 * 0, or ENOENT (no such name), EINVAL. */
int sqlite_cladefs_revoke(const char *name);

#ifdef __cplusplus
}
#endif

#endif /* SQLITE_CLADEFS_H */
