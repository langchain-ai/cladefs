// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A Firecracker VM's vsock as `machined` serves it from outside the VM's jail: the host's
//! connections to the guest through a link to the jail's socket, and the guest's connections to
//! the host ports its VM manager declared relayed out of the jail.

use std::ffi::OsString;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tonic::Status;

/// The most of a guest's connections to its VM's host ports that machined relays at once, all the
/// ports' together (board 17535). Each holds two of machined's descriptors, which every VM on the
/// host shares with the others and with the extent daemon machined embeds: Firecracker's own bound,
/// 1023 connections a VM (its muxer's `MAX_CONNECTIONS`), would let a few guests take them all.
/// Past it, a connection is closed as it is accepted, which Firecracker tells its guest as a reset.
pub(super) const MOST_RELAYED: usize = 256;

/// Bridges Firecracker's jailed vsock UDS (`<jail>/r/run/v`) to the host-side `vsock_socket`
/// (`<state>/vsock/<n>`) and enforces `vsock_listen_ports` without exposing `<state>/vsock/`
/// inside the VM's `pivot_root` jail:
/// - `public_vsock` (`<state>/vsock/<n>`) -> relative symlink `../fc/<seq>/r/run/v` (host-to-guest
///   `CONNECT <port>\n` resolved by host callers in `machined`'s mount namespace).
/// - For each declared port in `vsock_listen_ports`, `machined` binds a Unix listener at
///   `<jail>/r/run/v_<port>` (`0600`, owned by `(vm_uid, vm_gid)`), verifies `SO_PEERCRED.uid ==
///   vm_uid` on accept, and relays connections to `<state>/vsock/<n>_<port>` on the host (which
///   the VM manager may bind before or after `StartMachine`), [`MOST_RELAYED`] of them at once
///   at most, all the ports' together. Any undeclared port has no socket inside the jail and
///   fails in Firecracker with `ENOENT` -> vsock RST.
pub(super) struct VsockBridge {
    public_vsock: PathBuf,
    port_sockets: Vec<PathBuf>,
    stop: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

fn symlink_target_from(link_path: &Path, target_path: &Path) -> Result<PathBuf, Status> {
    let link_parent = link_path.parent().ok_or_else(|| {
        Status::internal(format!("vsock path {} has no parent directory", link_path.display()))
    })?;
    let target_parent = target_path.parent().ok_or_else(|| {
        Status::internal(format!("vsock path {} has no parent directory", target_path.display()))
    })?;
    let target_name = target_path.file_name().ok_or_else(|| {
        Status::internal(format!("vsock path {} has no file name", target_path.display()))
    })?;
    if link_parent == target_parent {
        return Ok(PathBuf::from(target_name));
    }
    if let Some(common) = link_parent.parent()
        && let Ok(rel) = target_path.strip_prefix(common)
    {
        return Ok(PathBuf::from("..").join(rel));
    }
    let abs_parent = std::fs::canonicalize(target_parent).map_err(|e| {
        Status::internal(format!("canonicalizing vsock dir {}: {e}", target_parent.display()))
    })?;
    Ok(abs_parent.join(target_name))
}

impl VsockBridge {
    pub(super) fn create(
        public_vsock: PathBuf,
        private_vsock: &Path,
        listen_ports: &[u32],
        vm_uid: u32,
        vm_gid: u32,
    ) -> Result<Self, Status> {
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::PermissionsExt as _;

        // Cleanup only. The path may already be gone.
        let _ = std::fs::remove_file(&public_vsock);
        let public_target = symlink_target_from(&public_vsock, private_vsock)?;
        symlink(&public_target, &public_vsock).map_err(|e| {
            Status::internal(format!(
                "creating vsock symlink {} -> {}: {e}",
                public_vsock.display(),
                public_target.display()
            ))
        })?;

        let (stop, _) = watch::channel(false);
        let mut bridge = Self { public_vsock, port_sockets: Vec::new(), stop, tasks: Vec::new() };
        // One budget for all the VM's ports.
        let relayed = Arc::new(Relayed::new());

        for &port in listen_ports {
            let mut host_os = OsString::from(bridge.public_vsock.as_os_str());
            host_os.push(format!("_{port}"));
            let host_target = PathBuf::from(host_os);

            let mut jail_os = OsString::from(private_vsock.as_os_str());
            jail_os.push(format!("_{port}"));
            let jail_sock = PathBuf::from(jail_os);

            // Cleanup only. The path may already be gone.
            let _ = std::fs::remove_file(&jail_sock);
            let listener = tokio::net::UnixListener::bind(&jail_sock).map_err(|e| {
                Status::internal(format!(
                    "binding jailed vsock port proxy {}: {e}",
                    jail_sock.display()
                ))
            })?;
            let c_sock =
                std::ffi::CString::new(jail_sock.as_os_str().as_bytes()).map_err(|_| {
                    Status::internal(format!(
                        "vsock proxy path contains NUL: {}",
                        jail_sock.display()
                    ))
                })?;
            // SAFETY: valid NUL-terminated path to the socket we just bound in our exclusive dir.
            if unsafe { libc::lchown(c_sock.as_ptr(), vm_uid, vm_gid) } < 0 {
                let err = std::io::Error::last_os_error();
                // Cleanup only. The path may already be gone.
                let _ = std::fs::remove_file(&jail_sock);
                return Err(Status::internal(format!(
                    "chown jailed vsock port proxy {}: {err}",
                    jail_sock.display()
                )));
            }
            if let Err(e) =
                std::fs::set_permissions(&jail_sock, std::fs::Permissions::from_mode(0o600))
            {
                // Cleanup only. The path may already be gone.
                let _ = std::fs::remove_file(&jail_sock);
                return Err(Status::internal(format!(
                    "chmod jailed vsock port proxy {}: {e}",
                    jail_sock.display()
                )));
            }

            let task = tokio::spawn(relay_port(
                listener,
                host_target,
                vm_uid,
                Arc::clone(&relayed),
                bridge.stop.subscribe(),
            ));
            bridge.port_sockets.push(jail_sock);
            bridge.tasks.push(task);
        }

        Ok(bridge)
    }
}

/// A VM's budget of relays ([`MOST_RELAYED`]), its ports' together.
struct Relayed {
    room: Arc<Semaphore>,
    /// Whether a connection was refused since one was last relayed: a refusal is told once so.
    refusing: AtomicBool,
}

impl Relayed {
    fn new() -> Self {
        Self { room: Arc::new(Semaphore::new(MOST_RELAYED)), refusing: AtomicBool::new(false) }
    }

    /// Room for one more relay, if there is any: held until the relay ends.
    fn take(&self, port: &Path) -> Option<OwnedSemaphorePermit> {
        match Arc::clone(&self.room).try_acquire_owned() {
            Ok(room) => {
                self.refusing.store(false, Ordering::Relaxed);
                Some(room)
            }
            Err(_full) => {
                if !self.refusing.swap(true, Ordering::Relaxed) {
                    log::warn!(
                        "machined: a guest holds {MOST_RELAYED} vsock connections to its host \
                         ports, the most relayed; refusing its next, to {}",
                        port.display()
                    );
                }
                None
            }
        }
    }
}

/// Serves the guest's connections to one of its host ports: each accepted from `listener`, in
/// the VM's jail, of the VM's user, `vm_uid`, relayed to `target` on the host while `relayed` has
/// room for it, and closed otherwise; until `stop`.
async fn relay_port(
    listener: UnixListener,
    target: PathBuf,
    vm_uid: u32,
    relayed: Arc<Relayed>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        let accepted = tokio::select! {
            biased;
            res = stop.changed() => {
                if res.is_err() || *stop.borrow() {
                    return;
                }
                continue;
            }
            res = listener.accept() => res,
        };
        let from_guest = match accepted {
            Ok((stream, _)) => stream,
            Err(e) => {
                log::warn!(
                    "machined: accepting a guest's vsock connection to {}: {e}",
                    target.display()
                );
                // As machined's API listener does: no spin while descriptors are short (EMFILE).
                tokio::time::sleep(crate::listen::ACCEPT_PAUSE).await;
                continue;
            }
        };
        // No credentials means the connection is refused.
        if !from_guest.peer_cred().is_ok_and(|cred| cred.uid() == vm_uid) {
            continue;
        }
        // Dropped, the connection is closed.
        let Some(room) = relayed.take(&target) else { continue };
        let (target, mut stop) = (target.clone(), stop.clone());
        tokio::spawn(async move {
            let _room = room;
            let to_host = match UnixStream::connect(&target).await {
                Ok(to_host) => to_host,
                Err(e) => {
                    // Nothing listens there, as the VM manager may not yet: the guest's
                    // connection is closed, as one to an undeclared port is refused.
                    log::debug!(
                        "machined: relaying a guest's vsock connection to {}: {e}",
                        target.display()
                    );
                    return;
                }
            };
            tokio::select! {
                biased;
                _ = stop.wait_for(|&stopped| stopped) => {}
                () = relay(from_guest, to_host) => {}
            }
        });
    }
}

/// Copies what each of `guest` and `host` sends to the other, as long as the guest's connection
/// lasts. Firecracker's stream ends only as the guest's connection does (the guest's shutdown of
/// both ways, a reset, or its own teardown), so the relay ends with it, whatever the host's side
/// holds open: waiting on the host's side, as `copy_bidirectional` does, kept a relay, and its
/// descriptors, after its guest closed the connection, while the guest opened others in its
/// place, past Firecracker's own bound. The host's side ending its writes is passed on, as
/// Firecracker passes it to the guest, and what the guest sends meanwhile still reaches the host:
/// Firecracker drains it (`LocalClosed`) until it ends the connection. The host's side gone both
/// ways ends the relay at once: nothing the guest sends could reach it, and Firecracker, told only
/// of the end of its writes, might wait on an idle guest for as long as it likes.
async fn relay(mut guest: UnixStream, mut host: UnixStream) {
    use tokio::io::AsyncWriteExt as _;
    let (mut from_guest, mut to_guest) = guest.split();
    let (mut from_host, mut to_host) = host.split();
    let upstream = tokio::io::copy(&mut from_guest, &mut to_host);
    tokio::pin!(upstream);
    tokio::select! {
        // The guest's connection is over, at its end or with an error: nothing of it remains to
        // tell.
        _ = &mut upstream => return,
        downstream = tokio::io::copy(&mut from_host, &mut to_guest) => {
            // An error writing to Firecracker's stream ends the connection.
            if downstream.is_err() || hung_up(&from_host) {
                return;
            }
        }
    }
    if to_guest.shutdown().await.is_err() {
        return;
    }
    // Its end, or an error writing to the host's side, ends the connection: nothing of it remains
    // to tell.
    let _ = upstream.await;
}

/// Whether `stream`'s peer has closed it both ways, not only ended its writes.
fn hung_up(stream: &impl AsRef<UnixStream>) -> bool {
    use std::os::fd::AsRawFd as _;
    let fd = stream.as_ref().as_raw_fd();
    let mut polled = libc::pollfd { fd, events: 0, revents: 0 };
    // SAFETY: polls one descriptor that `stream` keeps open, without waiting.
    let ready = unsafe { libc::poll(&mut polled, 1, 0) };
    // Unknown is not gone: the relay goes on, as Firecracker's end of it would end it.
    ready > 0 && polled.revents & (libc::POLLHUP | libc::POLLERR) != 0
}

impl Drop for VsockBridge {
    fn drop(&mut self) {
        // The worker may already have stopped.
        let _ = self.stop.send(true);
        for task in &self.tasks {
            task.abort();
        }
        for sock in &self.port_sockets {
            // Cleanup only. The path may already be gone.
            let _ = std::fs::remove_file(sock);
        }
        // Cleanup only. The path may already be gone.
        let _ = std::fs::remove_file(&self.public_vsock);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};
    use std::os::fd::AsRawFd as _;
    use std::os::unix::net::UnixStream as StdStream;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    /// How long a test waits for what the bridge's tasks do.
    const WAIT: Duration = Duration::from_secs(30);
    const PORT: u32 = 1024;

    /// A VM's bridge, of one port, its jail and its state in `dir`, and the host's side of its
    /// guest's connections: each the VM manager accepted, held open, its reads waiting [`WAIT`] at
    /// most.
    struct Vm {
        _bridge: VsockBridge,
        jail_port: PathBuf,
        accepted: Arc<Mutex<Vec<StdStream>>>,
        accepting: tokio::task::JoinHandle<()>,
    }

    impl Drop for Vm {
        fn drop(&mut self) {
            self.accepting.abort();
        }
    }

    impl Vm {
        fn new(dir: &Path) -> Self {
            let (state, jail) = (dir.join("state"), dir.join("jail"));
            std::fs::create_dir_all(&state).unwrap();
            std::fs::create_dir_all(&jail).unwrap();
            let public = state.join("v");
            let host = UnixListener::bind(state.join(format!("v_{PORT}"))).unwrap();
            let accepted = Arc::new(Mutex::new(Vec::new()));
            let holding = Arc::clone(&accepted);
            let accepting = tokio::spawn(async move {
                loop {
                    let stream = host.accept().await.unwrap().0.into_std().unwrap();
                    holding.lock().unwrap().push(waiting(stream));
                }
            });
            // SAFETY: plain system calls reading the process's IDs.
            let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
            let bridge = VsockBridge::create(public, &jail.join("v"), &[PORT], uid, gid).unwrap();
            Self { _bridge: bridge, jail_port: jail.join(format!("v_{PORT}")), accepted, accepting }
        }

        /// A connection of its guest's to its port, as Firecracker makes it, the VM's user: read
        /// without waiting.
        fn connect(&self) -> StdStream {
            let stream = StdStream::connect(&self.jail_port).unwrap();
            stream.set_nonblocking(true).unwrap();
            stream
        }

        /// The connections its relays hold: those the host accepted whose relay's end is open.
        fn relays(&self) -> usize {
            self.accepted.lock().unwrap().iter().filter(|stream| !hung_up(stream)).count()
        }
    }

    /// Whether `stream`'s peer has closed it, both ways.
    fn hung_up(stream: &StdStream) -> bool {
        let mut polled = libc::pollfd { fd: stream.as_raw_fd(), events: 0, revents: 0 };
        // SAFETY: polls one descriptor `stream` keeps open, without waiting.
        let ready = unsafe { libc::poll(&mut polled, 1, 0) };
        assert!(ready >= 0, "poll: {}", std::io::Error::last_os_error());
        polled.revents & libc::POLLHUP != 0
    }

    /// Whether `stream`'s peer closed it, as it reads: at once, if it reads without waiting.
    fn closed(stream: &mut StdStream) -> bool {
        matches!(stream.read(&mut [0; 1]), Ok(0))
    }

    /// `stream`, its reads waiting for [`WAIT`] at most.
    fn waiting(stream: StdStream) -> StdStream {
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        stream
    }

    /// Waits until `done`, as long as [`WAIT`] at most.
    fn comes_true(mut done: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + WAIT;
        while !done() {
            if Instant::now() > deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        true
    }

    /// Board 17535: a guest's connections to its VM's host ports cost machined two descriptors
    /// each, for as long as its relay lasts. A guest holds no more than [`MOST_RELAYED`] of them,
    /// those past it closed as they come, which leaves another VM's relays working; and a relay
    /// ends as its guest closes its connection, its room then another's, while the host's side
    /// ending its writes is passed on and what the guest sends after still reaches it. Before, every
    /// connection was relayed, as many as Firecracker lets a guest open, 1,023, and a relay
    /// whose guest closed it held on until the host's side closed too, so that a guest could open
    /// others in their place, without end.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_guest_holds_no_more_relays_than_its_budget() {
        // Room in this process for the test's sockets, and the bridges' (machined's embedded
        // daemon raises its limit so: `libcladefs::Daemon::boot`).
        let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: plain system calls on a limit the process owns.
        unsafe {
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
            limit.rlim_cur = limit.rlim_max;
            assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
        }
        let dir = tempfile::tempdir().unwrap();
        let (mallory, other) =
            (Vm::new(&dir.path().join("mallory")), Vm::new(&dir.path().join("other")));
        // Past the budget, as far as Firecracker lets a guest go.
        let past = 1023 - MOST_RELAYED;
        let guest = tokio::task::spawn_blocking(move || {
            let mut opened: Vec<StdStream> =
                (0..MOST_RELAYED + past).map(|_| mallory.connect()).collect();
            assert!(comes_true(|| mallory.relays() == MOST_RELAYED), "{} relays", mallory.relays());
            let mut refused = 0;
            let all_refused = comes_true(|| {
                refused = opened.iter_mut().map(closed).filter(|&closed| closed).count();
                refused == past
            });
            assert!(all_refused, "{refused} connections refused of {past}");
            // Held at the budget, a while on.
            std::thread::sleep(Duration::from_millis(500));
            assert_eq!(mallory.relays(), MOST_RELAYED);
            // Another VM's guest is relayed meanwhile, both ways.
            let mut theirs = waiting(other.connect());
            theirs.write_all(b"ping").unwrap();
            assert!(comes_true(|| other.relays() == 1));
            let mut got = [0; 4];
            other.accepted.lock().unwrap()[0].read_exact(&mut got).unwrap();
            assert_eq!(&got, b"ping");
            other.accepted.lock().unwrap()[0].write_all(b"pong").unwrap();
            theirs.read_exact(&mut got).unwrap();
            assert_eq!(&got, b"pong");
            // The guest closes its connections, the host's side holding them open: their relays
            // end, and their room is another's.
            opened.clear();
            assert!(comes_true(|| mallory.relays() == 0), "{} relays", mallory.relays());
            let again: Vec<StdStream> = (0..MOST_RELAYED).map(|_| mallory.connect()).collect();
            assert!(comes_true(|| mallory.relays() == MOST_RELAYED), "{} relays", mallory.relays());
            // The host's side ending its writes is passed on, and what the guest sends after
            // still reaches it, as Firecracker drains a connection the host shut down.
            let mut again: Vec<StdStream> = again.into_iter().map(waiting).collect();
            let hosts: Vec<StdStream> = mallory.accepted.lock().unwrap().drain(..).collect();
            let hosts: Vec<StdStream> =
                hosts.into_iter().filter(|stream| !hung_up(stream)).collect();
            assert_eq!(hosts.len(), MOST_RELAYED);
            for host in &hosts {
                host.shutdown(std::net::Shutdown::Write).unwrap();
            }
            for guest in &mut again {
                assert!(closed(guest), "the host's end of its writes passed on");
                guest.write_all(b"late").unwrap();
            }
            // And the guest closing its connections then ends their relays.
            drop(again);
            for mut host in hosts {
                let mut late = Vec::new();
                host.read_to_end(&mut late).unwrap();
                assert_eq!(late, b"late", "what the guest sent after the host's end");
                assert!(comes_true(|| hung_up(&host)), "a relay outlived its guest's connection");
            }
            // And the host's side gone both ways ends its relay, its guest idle.
            let guest = mallory.connect();
            assert!(comes_true(|| mallory.relays() == 1), "{} relays", mallory.relays());
            mallory.accepted.lock().unwrap().clear();
            assert!(comes_true(|| hung_up(&guest)), "a relay outlived the host's side");
        });
        guest.await.unwrap();
    }
}
