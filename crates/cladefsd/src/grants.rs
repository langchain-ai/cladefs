// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The tenants granted VM sockets (TASK-43.4), which the control API's Grant and Revoke make and
//! take away: a socket of the tenant's own, in the daemon's directory of them, for the host's VM
//! manager to bind-mount into the tenant's jails. A connection's tenant is the socket it came in
//! on. Grants live as long as the daemon: after a restart, the VM manager grants again.

use crate::Daemon;
#[cfg(test)]
use crate::server::key_in_dir;
use crate::server::{StopAccepting, Tenant, serve_tenant_guarded, stop_listener};
use cladefs_core::Errno;
use std::collections::HashMap;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// The tenants granted, by ID, and the directory their sockets are in.
pub(super) struct Grants {
    daemon: Arc<Daemon>,
    sockets: PathBuf,
    granted: Mutex<HashMap<u64, Granted>>,
}

/// A tenant granted its socket.
struct Granted {
    tenant: Arc<Tenant>,
    socket: PathBuf,
    /// Stops the accept thread on revoke without retaining a duplicate `UnixListener` descriptor
    /// that would keep the socket connectable after `drain_daemon` on macOS (review 362 #2129).
    stop: Arc<StopAccepting>,
}

impl Grants {
    /// No tenants yet, whose sockets go in the directory `sockets`.
    pub fn new(daemon: Arc<Daemon>, sockets: PathBuf) -> Self {
        Self { daemon, sockets, granted: Mutex::new(HashMap::new()) }
    }

    /// Grants the tenant of the ID `id` in the bucket (TASK-364), not the default tenant's
    /// (`EINVAL`), whose cells are in `dir`, its socket, given to the uid and gid `given` names,
    /// the daemon's own for each it does not ([`owner`]), and returns its path: a new tenant's,
    /// which a thread of its own serves; or, granted already, its socket, given again, to them
    /// alone (`EEXIST` with another directory).
    #[cfg(test)]
    pub fn grant(
        &self,
        id: u64,
        dir: &Path,
        given: (Option<u32>, Option<u32>),
    ) -> Result<PathBuf, Errno> {
        self.grant_many(id, &[dir.to_path_buf()], given)
    }

    /// Grants the tenant of the ID `id` in the bucket across one or more JBOD directories `dirs`.
    /// A tenant revoked whose VM processes live on is the one granted again, its socket new: those
    /// it connects then share its arena with them, and the cells they have open (TASK-79.36),
    /// which, another tenant's, they could not.
    pub fn grant_many(
        &self,
        id: u64,
        dirs: &[PathBuf],
        given: (Option<u32>, Option<u32>),
    ) -> Result<PathBuf, Errno> {
        check_tenant(id)?;
        if dirs.is_empty() {
            return Err(Errno::EINVAL);
        }
        let (uid, gid) = owner(given);
        let mut canon = Vec::with_capacity(dirs.len());
        for dir in dirs {
            canon.push(dir.canonicalize().map_err(errno)?);
        }
        canon.sort();
        canon.dedup();
        let Some(accepting_work) = self.daemon.accepting_work.begin(&self.daemon) else {
            return Err(Errno::ECONNABORTED);
        };
        let mut granted = self.granted.lock().unwrap();
        if let Some(grant) = granted.get(&id) {
            if grant.tenant.dirs() != Some(canon.as_slice()) {
                return Err(Errno::EEXIST);
            }
            give(&grant.socket, uid, gid)?;
            return Ok(grant.socket.clone());
        }
        let tenant = match crate::memory::alive_on(&self.daemon, id, &canon) {
            Some(tenant) => tenant,
            None => Tenant::new_many_on(&self.daemon, id, &canon).map_err(errno)?,
        };
        let stop = StopAccepting::new().map_err(errno)?;
        let socket = self.sockets.join(socket_name(id));
        remove_stale(&socket)?;
        // Its mode and owner from the moment it is there, not the umask's until given (TASK-159).
        let listener = crate::bind_given(&socket, MODE, Some(uid), Some(gid)).map_err(errno)?;
        let daemon = Arc::clone(&self.daemon);
        let (serving, stopping) = (tenant.clone(), Arc::clone(&stop));
        // cladefs: outside the simulation: a tenant's VM socket (doc-24).
        let served = crate::run::thread("cladefsd tenant", move || {
            serve_tenant_guarded(&daemon, listener, serving, stopping, accepting_work)
        })
        .map_err(errno);
        if let Err(errno) = served {
            // Failing already: what is left of the socket, gone if it can go; the error is the
            // caller's.
            let _ = std::fs::remove_file(&socket);
            return Err(errno);
        }
        let grant = Granted { tenant, socket: socket.clone(), stop };
        granted.insert(id, grant);
        Ok(socket)
    }

    /// The ID in the bucket of the granted tenant whose directory the cell at `path` is in, if
    /// any (TASK-364).
    #[cfg(test)]
    pub fn tenant_at(&self, path: &Path) -> Option<u64> {
        let key = crate::cells::cell_dir_key(path);
        let granted = self.granted.lock().unwrap();
        let mut grants = granted.values().map(|grant| &grant.tenant);
        grants
            .find(|tenant| {
                tenant.dirs().is_some_and(|dirs| dirs.iter().any(|dir| key_in_dir(&key, dir)))
            })
            .map(|t| t.id())
    }

    /// Whether the cells at `one` and `other` are of one tenant, or of none: their paths in one
    /// tenant's directory (or JBOD directories), as VM processes name them.
    #[cfg(test)]
    pub fn same_tenant(&self, one: &Path, other: &Path) -> bool {
        let one = crate::cells::cell_dir_key(one);
        let other = crate::cells::cell_dir_key(other);
        let granted = self.granted.lock().unwrap();
        let tenant_of = |path: &Path| {
            granted
                .values()
                .find(|grant| {
                    grant
                        .tenant
                        .dirs()
                        .is_some_and(|dirs| dirs.iter().any(|dir| key_in_dir(path, dir)))
                })
                .map(|grant| grant.tenant.id())
        };
        tenant_of(&one) == tenant_of(&other)
    }

    /// Revokes the grant of the tenant of the ID `id` (`ENOENT` if it has none): its socket goes,
    /// and takes no more connections. The tenant goes once its VM processes connected do.
    pub fn revoke(&self, id: u64) -> Result<(), Errno> {
        let mut granted = self.granted.lock().unwrap();
        let grant = granted.remove(&id).ok_or(Errno::ENOENT)?;
        if let Err(err) = std::fs::remove_file(&grant.socket) {
            log::warn!("cladefsd: removing {}: {err}", grant.socket.display());
        }
        drop(granted);
        // Its thread stops accepting, closes the sole listener descriptor, and returns.
        stop_listener(&self.daemon, &grant.stop);
        Ok(())
    }
}

/// `EINVAL` if `tenant` is the default tenant's ID, which no grant has, and so no limit, weight or
/// bytes in flight of its own: the default tenant is every tenant's with them.
pub(super) fn check_tenant(tenant: u64) -> Result<(), Errno> {
    match tenant {
        cladefs_core::host_cell::DEFAULT_TENANT => Err(Errno::EINVAL),
        _ => Ok(()),
    }
}

/// The name of the socket of the tenant `tenant`, in the daemon's directory of them: its ID, in
/// base 32, as cells name it.
pub(super) fn socket_name(tenant: u64) -> String {
    format!("{tenant}.sock", tenant = base32_id::Short(tenant))
}

/// A tenant's socket's mode: its owner and group alone connect, those it is given to.
const MODE: u32 = 0o660;

/// Whom a tenant's socket is given to: the uid and gid `given` names, and the daemon's own,
/// effective, for each it does not, as the API says. One place for a first grant and a grant
/// again: a grant again left what it did not name as the grant before gave it (board 8531), so
/// that the group an earlier grant named connected still, the VM manager having given the socket
/// away from it, another tenant's jails' perhaps.
fn owner((uid, gid): (Option<u32>, Option<u32>)) -> (u32, u32) {
    // SAFETY: Plain system calls, which always succeed.
    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    (uid.unwrap_or(euid), gid.unwrap_or(egid))
}

/// Gives the socket at `socket` to `uid` and `gid`, connectable by them alone.
fn give(socket: &Path, uid: u32, gid: u32) -> Result<(), Errno> {
    std::os::unix::fs::chown(socket, Some(uid), Some(gid)).map_err(errno)?;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(MODE)).map_err(errno)
}

/// Removes the socket at `socket` that a daemon before this one left, whose grants went with it:
/// `EEXIST` if something else is there.
fn remove_stale(socket: &Path) -> Result<(), Errno> {
    match std::fs::symlink_metadata(socket) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            std::fs::remove_file(socket).map_err(errno)
        }
        Ok(_) => Err(Errno::EEXIST),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(errno(err)),
    }
}

/// The errno of `err`, or `EIO`.
fn errno(err: std::io::Error) -> Errno {
    err.raw_os_error().map_or(Errno::EIO, Errno::from_raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jbod_grant_many_tracks_same_tenant_across_directories() {
        let dir = tempfile::tempdir().unwrap();
        let socks = dir.path().join("socks");
        let d0 = dir.path().join("nvme0");
        let d1 = dir.path().join("nvme1");
        let other = dir.path().join("other");
        std::fs::create_dir_all(&socks).unwrap();
        std::fs::create_dir_all(&d0).unwrap();
        std::fs::create_dir_all(&d1).unwrap();
        std::fs::create_dir_all(&other).unwrap();

        let daemon = Daemon::new();
        let grants = Grants::new(daemon, socks);
        let sock = grants.grant_many(7, &[d0.clone(), d1.clone()], (None, None)).unwrap();
        // Re-granting with reordered dirs is idempotent.
        let again = grants.grant_many(7, &[d1.clone(), d0.clone()], (None, None)).unwrap();
        assert_eq!(sock, again);
        // Re-granting with a different directory set fails with EEXIST.
        assert_eq!(grants.grant_many(7, &[d0.clone()], (None, None)), Err(Errno::EEXIST));

        let c0 = d0.join("cell-a");
        let c1 = d1.join("cell-b");
        let c_other = other.join("cell-c");
        assert_eq!(grants.tenant_at(&c0), Some(7));
        assert_eq!(grants.tenant_at(&c1), Some(7));
        assert_eq!(grants.tenant_at(&c_other), None);
        assert!(grants.same_tenant(&c0, &c1), "cells on two JBOD dirs of same tenant must match");
        assert!(!grants.same_tenant(&c0, &c_other));
        grants.revoke(7).unwrap();
    }

    /// Review 362 #2129 & #2132: draining a daemon while `Grants` is still alive closes every
    /// granted tenant socket (no duplicate listener descriptor kept in `Granted`), and starting a
    /// new VM socket or grant on a drained daemon fails instead of returning `Ok`.
    #[cfg(not(madsim))]
    #[tokio::test]
    async fn drain_closes_granted_socket_and_rejects_new_sockets() {
        let dir = tempfile::tempdir().unwrap();
        let socks = dir.path().join("socks");
        let tenant_dir = dir.path().join("t9");
        std::fs::create_dir_all(&socks).unwrap();
        std::fs::create_dir_all(&tenant_dir).unwrap();

        let daemon = Daemon::new();
        let grants = Grants::new(Arc::clone(&daemon), socks);
        let sock = grants.grant_many(9, std::slice::from_ref(&tenant_dir), (None, None)).unwrap();

        // Drain while `grants` stays alive (as held by control routes).
        daemon.drain(std::time::Duration::from_secs(5)).await.unwrap();

        // The granted socket must reject new connections once `drain` returns.
        assert!(
            std::os::unix::net::UnixStream::connect(&sock).is_err(),
            "granted socket remained connectable after drain"
        );
        // Requesting a new VM socket, a repeat grant for an existing tenant, or a new tenant grant
        // on a drained daemon must fail (review 362 #2132, review 363 #2138).
        assert!(
            daemon.serve_vm_socket(&dir.path().join("late.sock")).is_err(),
            "serve_vm_socket on a drained daemon must return Err"
        );
        assert_eq!(
            grants.grant_many(9, std::slice::from_ref(&tenant_dir), (None, None)),
            Err(Errno::ECONNABORTED)
        );
        assert_eq!(grants.grant_many(10, &[tenant_dir], (None, None)), Err(Errno::ECONNABORTED));
        drop(grants);
    }
}
