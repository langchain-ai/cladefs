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
use crate::server::{Listening, StopAccepting, Tenant, stop_listener};
use cladefs_core::Errno;
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};

/// Shared ownership state for a granted tenant socket's `.{name}.lock` file lock and sidecar
/// paths, coordinating accept-thread teardown (on drain or spawn failure) with revoking-thread
/// cleanup (holding `Grants::granted` and `flock(LOCK_EX)` throughout so overlapping same-daemon
/// re-grants serialize cleanly and failed cleanup can be retried; board 15892, review 566 #3642,
/// review 567 #3645/#3648).
struct LockState {
    // Tenant Unix socket lock file lives on the host outside the simulation.
    lock: Option<std::fs::File>,
    lock_dir: PathBuf,
    pin_path: PathBuf,
    spawned: bool,
    taken_by_revoke: bool,
    socket_removed: bool,
    pin_removed: bool,
}

/// Held inside `Listening::serve_tenant` strictly after `listener` is closed and before `accepting`
/// wakes `daemon.drain()`.
struct AcceptThreadLock {
    socket: PathBuf,
    state: Arc<Mutex<LockState>>,
    closed: Arc<(Mutex<bool>, Condvar)>,
}

impl Drop for AcceptThreadLock {
    fn drop(&mut self) {
        {
            let mut state = self.state.lock().unwrap();
            if !state.spawned {
                // Thread spawn failed before `grant_many` recorded the grant: clean up the newly
                // bound socket and sidecar while holding `flock(LOCK_EX)`.
                let _ = remove_file_if_present(&self.socket);
                // Remove the temporary socket binding on teardown. It may already be gone.
                let _ = remove_file_if_present(&state.pin_path);
                // Remove the temporary socket binding on teardown. It may already be gone.
                let _ = remove_dir_if_present(&state.lock_dir);
                drop(state.lock.take());
            } else if !state.taken_by_revoke {
                // Daemon drained without explicit revoke: release `flock(LOCK_EX)` while keeping
                // the pinned socket and `.lock/pin` on disk so a restarted daemon can reclaim it.
                drop(state.lock.take());
            }
            // When `taken_by_revoke` is true, `revoke()` retains `state.lock` on the revoking
            // thread until socket, pin, and `.lock` directory removal all succeed.
        }
        let (done, cvar) = &*self.closed;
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
    /// Shared `.lock` ownership state between the accept thread and `revoke()`.
    lock_state: Arc<Mutex<LockState>>,
    /// Signaled by `AcceptThreadLock::drop` strictly after `listener` is closed.
    listener_closed: Arc<(Mutex<bool>, Condvar)>,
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
            // Tenant socket grant directory canonicalization runs outside the simulation.
            canon.push(dir.canonicalize().map_err(errno)?);
        }
        canon.sort();
        canon.dedup();
        let Some(accepting_work) = self.daemon.accepting_work.begin(&self.daemon) else {
            return Err(Errno::ECONNABORTED);
        };
        let mut granted = self.granted.lock().unwrap();
        if let Some(grant) = granted.get(&id) {
            if grant.lock_state.lock().unwrap().taken_by_revoke {
                bucket_cell::buggify::probe("grant_revoke_busy");
                return Err(Errno::EBUSY);
            }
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
        let lock_state = Arc::new(Mutex::new(LockState {
            lock: Some(owned.lock),
            lock_dir: owned.lock_dir,
            pin_path: owned.pin_path,
            spawned: false,
            taken_by_revoke: false,
            socket_removed: false,
            pin_removed: false,
        }));
        let listener_closed = Arc::new((Mutex::new(false), Condvar::new()));
        let thread_guard = AcceptThreadLock {
            socket: socket.clone(),
            state: Arc::clone(&lock_state),
            closed: Arc::clone(&listener_closed),
        };
        let listener = owned.listener;
        let daemon = Arc::clone(&self.daemon);
        let (serving, stopping) = (tenant.clone(), Arc::clone(&stop));
        let state_for_thread = Arc::clone(&lock_state);
        // cladefs: outside the simulation: a tenant's VM socket (doc-24).
        crate::run::thread("cladefsd tenant", move || {
            state_for_thread.lock().unwrap().spawned = true;
            Listening::new(&daemon, listener, stopping, accepting_work)
                .with_lock(thread_guard)
                .serve_tenant(serving)
        })
        .map_err(errno)?;
        let grant = Granted { tenant, socket: socket.clone(), stop, lock_state, listener_closed };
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

    /// Revokes the grant of the tenant of the ID `id` (`ENOENT` if it has none): stops accepting,
    /// waits for the listener descriptor to close, and removes the socket, its `.lock/pin`, and
    /// `.lock` directory while holding both `self.granted` (serializing overlapping same-daemon
    /// re-grants) and `flock(LOCK_EX)`. If filesystem cleanup fails, returns the error while
    /// retaining ownership and the map entry so a retry of `revoke` can finish cleanup cleanly
    /// (board 15892, review 567 #3645/#3648).
    pub fn revoke(&self, id: u64) -> Result<(), Errno> {
        let mut granted = self.granted.lock().unwrap();
        let Some(grant) = granted.get(&id) else {
            return Err(Errno::ENOENT);
        };
        let cleanup = {
            let mut state = grant.lock_state.lock().unwrap();
            if state.lock.is_none() {
                None
            } else {
                let first_revoke = !state.taken_by_revoke;
                state.taken_by_revoke = true;
                Some((
                    first_revoke,
                    grant.socket.clone(),
                    state.pin_path.clone(),
                    state.lock_dir.clone(),
                    state.socket_removed,
                    state.pin_removed,
                ))
            }
        };
        let Some((first_revoke, socket, pin_path, lock_dir, socket_removed, pin_removed)) = cleanup
        else {
            // The daemon already drained and released `flock(LOCK_EX)`; do not unlink a socket
            // that a restarted daemon may already have reclaimed.
            granted.remove(&id);
            return Ok(());
        };
        // Signal the accept thread only on the first teardown so repeated cleanup retries never
        // fill the blocking stop pipe while holding `self.granted` (review 568 #3652).
        if first_revoke {
            stop_listener(&self.daemon, &grant.stop);
        }
        {
            let (done, cvar) = &*grant.listener_closed;
            let _guard = cvar.wait_while(done.lock().unwrap(), |closed| !*closed).unwrap();
        }
        // Perform socket and sidecar cleanup ON the revoking thread while holding `self.granted`
        // and `flock(LOCK_EX)`. Record each completed removal so retries only resume remaining
        // steps and never unlink an independent replacement listener that bound the vacated socket
        // path (review 567 #3645/#3648, review 568 #3651).
        if !socket_removed {
            remove_file_if_present(&socket).map_err(errno)?;
            grant.lock_state.lock().unwrap().socket_removed = true;
        }
        if !pin_removed {
            remove_file_if_present(&pin_path).map_err(errno)?;
            grant.lock_state.lock().unwrap().pin_removed = true;
        }
        remove_dir_if_present(&lock_dir).map_err(errno)?;
        drop(grant.lock_state.lock().unwrap().lock.take());
        granted.remove(&id);
        bucket_cell::buggify::probe("grant_revoke_cleaned");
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
    // Tenant Unix sockets live on the host outside the simulation.
    std::os::unix::fs::chown(socket, Some(uid), Some(gid)).map_err(errno)?;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(MODE)).map_err(errno)
}

fn remove_file_if_present(path: &Path) -> std::io::Result<()> {
    // Tenant Unix sockets and sidecars live on the host outside the simulation.
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn remove_dir_if_present(path: &Path) -> std::io::Result<()> {
    // Tenant Unix socket lock directories live on the host outside the simulation.
    match std::fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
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
