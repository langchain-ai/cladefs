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
use crate::server::{StopAccepting, Tenant, serve_tenant_owned, stop_listener};
use cladefs_core::Errno;
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex};

const GRANT_SPAWNING: u8 = 0;
const GRANT_LIVE: u8 = 1;
const GRANT_REVOKED: u8 = 2;

/// Exclusive `.{name}.lock` holder for a granted tenant socket (board 15892, review 566 #3642).
///
/// On drop (strictly after `listener` is closed by `serve_tenant_owned`), when spawn failed or
/// the grant was explicitly revoked (NEVER on daemon drain), removes `path`, `pin_path`, AND
/// `lock_dir` while holding `flock(LOCK_EX)` so revocation retains zero inodes, then explicitly
/// closes `lock` and wakes `released` so `revoke()` returns only once an immediate re-grant can
/// safely re-acquire `.lock`.
struct GrantSocketLock {
    path: PathBuf,
    lock_dir: PathBuf,
    pin_path: PathBuf,
    lifecycle: Arc<AtomicU8>,
    lock: Option<std::fs::File>,
    released: Arc<(Mutex<bool>, Condvar)>,
}

impl Drop for GrantSocketLock {
    fn drop(&mut self) {
        if self.lifecycle.load(Ordering::Acquire) != GRANT_LIVE {
            if let Err(err) = std::fs::remove_file(&self.path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                log::warn!("cladefsd: removing {}: {err}", self.path.display());
            }
            if let Err(err) = std::fs::remove_file(&self.pin_path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                log::warn!("cladefsd: removing {}: {err}", self.pin_path.display());
            }
            if let Err(err) = std::fs::remove_dir(&self.lock_dir)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                log::warn!("cladefsd: removing {}: {err}", self.lock_dir.display());
            }
        }
        // Release `flock(LOCK_EX)` BEFORE waking `revoke()` so an immediate re-grant never races.
        drop(self.lock.take());
        let (done, cvar) = &*self.released;
        *done.lock().unwrap() = true;
        cvar.notify_all();
    }
}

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
    /// Coordinates locked socket unlinking on revoke vs preserving pinned sockets on drain
    /// (board 15892).
    lifecycle: Arc<AtomicU8>,
    /// Signaled after the accept thread closes `listener`, unlinks `socket` under `.lock`, and
    /// releases `flock(LOCK_EX)` so `revoke` never races an immediate re-grant.
    released: Arc<(Mutex<bool>, Condvar)>,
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
        // Exclusive `.{name}.lock` + pinned socket inode ownership check prevents a second daemon
        // sharing `self.sockets` from displacing a live tenant socket or unlinking unowned paths,
        // while still cleanly replacing a dead daemon's pinned socket (TASK-159, board 15892).
        let owned =
            crate::bind_daemon_socket_given(&socket, MODE, Some(uid), Some(gid)).map_err(errno)?;
        let lifecycle = Arc::new(AtomicU8::new(GRANT_SPAWNING));
        let released = Arc::new((Mutex::new(false), Condvar::new()));
        let socket_lock = GrantSocketLock {
            path: socket.clone(),
            lock_dir: owned.lock_dir,
            pin_path: owned.pin_path,
            lifecycle: Arc::clone(&lifecycle),
            lock: Some(owned.lock),
            released: Arc::clone(&released),
        };
        let listener = owned.listener;
        let daemon = Arc::clone(&self.daemon);
        let (serving, stopping, thread_lifecycle) =
            (tenant.clone(), Arc::clone(&stop), Arc::clone(&lifecycle));
        // cladefs: outside the simulation: a tenant's VM socket (doc-24).
        crate::run::thread("cladefsd tenant", move || {
            let _ = thread_lifecycle.compare_exchange(
                GRANT_SPAWNING,
                GRANT_LIVE,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            serve_tenant_owned(&daemon, listener, socket_lock, serving, stopping, accepting_work)
        })
        .map_err(errno)?;
        let grant = Granted { tenant, socket: socket.clone(), stop, lifecycle, released };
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

    /// Revokes the grant of the tenant of the ID `id` (`ENOENT` if it has none): its socket goes
    /// (unlinked under its exclusive `.lock` by the accept thread before releasing `flock`), and
    /// takes no more connections. The tenant goes once its VM processes connected do.
    pub fn revoke(&self, id: u64) -> Result<(), Errno> {
        let mut granted = self.granted.lock().unwrap();
        let grant = granted.remove(&id).ok_or(Errno::ENOENT)?;
        grant.lifecycle.store(GRANT_REVOKED, Ordering::Release);
        drop(granted);
        // Its thread stops accepting, closes the sole listener descriptor, unlinks the socket
        // while still holding `.lock`, and releases `flock` before waking `released` (board 15892).
        stop_listener(&self.daemon, &grant.stop);
        let (done, cvar) = &*grant.released;
        let _guard = cvar.wait_while(done.lock().unwrap(), |finished| !*finished).unwrap();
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

/// The errno of `err`, mapping synthetic `io::ErrorKind` values (from `bind_daemon_socket_given`
/// lock/pin rejections) accurately instead of collapsing them to `EIO` (board 15892).
fn errno(err: std::io::Error) -> Errno {
    if let Some(raw) = err.raw_os_error() {
        return Errno::from_raw(raw);
    }
    match err.kind() {
        std::io::ErrorKind::AlreadyExists => Errno::EEXIST,
        std::io::ErrorKind::PermissionDenied => Errno::EACCES,
        std::io::ErrorKind::NotFound => Errno::ENOENT,
        std::io::ErrorKind::InvalidInput => Errno::EINVAL,
        _ => Errno::EIO,
    }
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

    /// Board 15892: a second daemon sharing a tenant-socket directory must NOT displace a live
    /// tenant socket (fails with `EEXIST` while leaving the live listener connectable) and must
    /// refuse unowned foreign sockets, while still replacing a dead daemon's pinned socket and
    /// supporting immediate revoke + re-grant on the same daemon.
    #[cfg(not(madsim))]
    #[tokio::test]
    async fn grant_enforces_exclusive_socket_liveness_and_reclaims_dead_pinned_socket() {
        let dir = tempfile::tempdir().unwrap();
        let socks = dir.path().join("socks");
        let tdir = dir.path().join("t11");
        std::fs::create_dir_all(&socks).unwrap();
        std::fs::create_dir_all(&tdir).unwrap();

        let d1 = Daemon::new();
        let g1 = Grants::new(Arc::clone(&d1), socks.clone());
        let sock = g1.grant_many(11, std::slice::from_ref(&tdir), (None, None)).unwrap();

        // Second daemon sharing `socks` must fail `EEXIST` without displacing `d1`'s live socket.
        let d2 = Daemon::new();
        let g2 = Grants::new(Arc::clone(&d2), socks.clone());
        assert_eq!(
            g2.grant_many(11, std::slice::from_ref(&tdir), (None, None)),
            Err(Errno::EEXIST),
            "second daemon must not displace a live tenant socket"
        );
        assert!(
            std::os::unix::net::UnixStream::connect(&sock).is_ok(),
            "first daemon's live tenant socket must remain connectable after second daemon fails"
        );

        // Unowned foreign socket (no `.lock/pin` ownership) must fail `EEXIST` and stay untouched.
        let foreign_path = socks.join(socket_name(12));
        let _foreign = std::os::unix::net::UnixListener::bind(&foreign_path).unwrap();
        assert_eq!(
            g1.grant_many(12, std::slice::from_ref(&tdir), (None, None)),
            Err(Errno::EEXIST),
            "unowned foreign socket must not be unlinked"
        );
        assert!(
            std::os::unix::net::UnixStream::connect(&foreign_path).is_ok(),
            "unowned foreign socket must remain connectable"
        );

        // Drain `d1` (leaves the pinned socket on disk, simulating a daemon exit/restart without
        // explicit revoke): `d2` now acquires `.lock`, sees matching `.lock/pin`, and reclaims it!
        d1.drain(std::time::Duration::from_secs(5)).await.unwrap();
        let reclaimed = g2.grant_many(11, std::slice::from_ref(&tdir), (None, None)).unwrap();
        assert_eq!(reclaimed, sock);
        assert!(
            std::os::unix::net::UnixStream::connect(&reclaimed).is_ok(),
            "reclaimed tenant socket must accept connections"
        );

        // Explicit revoke followed immediately by re-grant on `d2` succeeds cleanly AND leaves
        // zero leftover `.lock` / `pin` inodes in `socks` once revoked (review 566 #3642).
        g2.revoke(11).unwrap();
        assert!(!reclaimed.exists(), "revoke must unlink the tenant socket");
        let regranted = g2.grant_many(11, std::slice::from_ref(&tdir), (None, None)).unwrap();
        assert!(std::os::unix::net::UnixStream::connect(&regranted).is_ok());
        g2.revoke(11).unwrap();
        drop(_foreign);
        std::fs::remove_file(&foreign_path).unwrap();
        assert_eq!(
            std::fs::read_dir(&socks).unwrap().count(),
            0,
            "revoking grants must reclaim all sidecar .lock directories and pin inodes"
        );

        // Review 566 #3641: upgrading past a dead pre-lock legacy tenant socket (left behind when
        // an older daemon drained/exited without creating `.lock/pin`) must succeed cleanly while
        // still refusing a regular file at the socket path.
        let legacy_path = socks.join(socket_name(13));
        {
            let _legacy_listener = std::os::unix::net::UnixListener::bind(&legacy_path).unwrap();
        } // Listener closed -> ECONNREFUSED, socket file left on disk with no `.lock`.
        assert!(legacy_path.exists());
        let upgraded = g2.grant_many(13, std::slice::from_ref(&tdir), (None, None)).unwrap();
        assert_eq!(upgraded, legacy_path);
        assert!(std::os::unix::net::UnixStream::connect(&upgraded).is_ok());
        g2.revoke(13).unwrap();
        assert_eq!(std::fs::read_dir(&socks).unwrap().count(), 0);

        let reg_path = socks.join(socket_name(14));
        std::fs::write(&reg_path, b"not a socket").unwrap();
        assert_eq!(
            g2.grant_many(14, std::slice::from_ref(&tdir), (None, None)),
            Err(Errno::EEXIST)
        );
        assert_eq!(std::fs::read(&reg_path).unwrap(), b"not a socket");
    }
}
