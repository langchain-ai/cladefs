// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Board 15000: the daemon through a moment of a host's trouble, and after it. A host's descriptors
//! run out for a while, its disk fills and is freed, its bucket's link drops for a minute: the
//! daemon's system calls fail as such a host's do while a fault window lasts
//! (`fault_injection::syscalls`), and its bucket's requests go through a proxy that fails them
//! (`bucket_cell::fault_proxy`), the daemon serving VM processes and their guests meanwhile, as
//! the test plays them. Once a fault window ends, every path, a VM process connecting and opening a cell,
//! a cell open throughout writing and committing, its guest's stream connecting again, works again
//! within [`HEALED_WITHIN`], with no restart, and every commit the daemon acknowledged reads back.
//! What failed meanwhile failed as the trouble says: a disk full's `ENOSPC`, never `EIO`.
//!
//! The test's own threads, which play the VM processes and their guests, are exempt: the fault windows
//! fail the daemon's calls alone.

use super::f_disk::Disk;
use super::stream::{Failure, RESPONSE, TOKEN, ask, bytes, guest_at_within, io};
use super::{BLOCK, Poll, eventually, host, pattern, read, write};
use crate::client::CellClient;
use bucket_cell::fault_proxy::{FaultProxy, Mode};
use cladefs_core::extent_requests::protocol as doc4;
use cladefs_core::{Errno, ExtentId};
use fault_injection::syscalls::{Failed, Injector, Rule, Threads};
use std::collections::BTreeMap;
use std::os::fd::AsFd as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long a path may take to work again once a fault window ends: the daemon tries a failed accept
/// again after 50 ms (`server::ACCEPT_AGAIN`), with room for a loaded host.
const HEALED_WITHIN: Duration = Duration::from_secs(10);

/// How long a call of the test's waits for the daemon before it is taken for hung.
const ANSWERED_WITHIN: Duration = Duration::from_secs(20);

/// The threads a fault window fails the calls of: the daemon's, not the client threads of the VM
/// processes the test plays (`cladefs_wire::client`'s), nor the test's own, exempt.
fn the_daemons() -> Threads {
    Threads::Except(vec!["cladefsd client".into()])
}

/// The paths of the daemon's a run exercises, beside a VM process opening a cell and a cell open
/// throughout committing.
#[derive(Clone, Copy, Debug)]
struct Paths {
    /// A guest's streams, connecting again once lost as its driver does.
    streams: bool,
}

/// A daemon serving VM processes on its socket, one of them with a cell open throughout, whose
/// guest's streams come to the listener it handed the daemon, and another whose guest only
/// connects, its cell committing nothing: as the test plays them.
struct Rig {
    injector: Arc<Injector>,
    dir: tempfile::TempDir,
    /// The daemon's VM socket.
    socket: PathBuf,
    /// The cell open throughout.
    cell: Arc<CellClient>,
    /// Where its guest's streams connect.
    port: PathBuf,
    /// The other VM process's cell, which commits nothing, and where its guest's streams connect:
    /// what a guest connecting meets of the daemon's streams, whatever the cells' commits meet.
    idle: (Arc<CellClient>, PathBuf),
    /// The next sequence the cell's writes, its VM process's or its guest's, take.
    next: u64,
    /// Each extent its VM process and its guest were told committed, and its bytes.
    told: BTreeMap<ExtentId, Vec<u8>>,
    /// How many cells VM processes opened, each in a directory of its own.
    opened: u64,
}

impl Rig {
    /// Filters this test's calls with `rules`' (its injector), before the daemon starts any thread
    /// of its own, then starts it.
    fn new(rules: &[&Rule], seed: u64) -> Self {
        let injector = Injector::install(rules.iter().copied(), seed);
        injector.exempt();
        host();
        Self::start(injector)
    }

    fn start(injector: Arc<Injector>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("cladefsd.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        std::thread::spawn(move || crate::server::serve(listener));
        let (cell, port) = vm(&socket, dir.path(), "cell");
        let idle = vm(&socket, dir.path(), "idle");
        let told = BTreeMap::new();
        let rig = Self { injector, dir, socket, cell, port, idle, next: 1, told, opened: 0 };
        rig.all_filtered();
        rig
    }

    /// Checks that no thread of the daemon's escaped the filter, whose calls no fault window would fail.
    fn all_filtered(&self) {
        let daemons = |name: &String| name.starts_with("cladefs");
        let unfiltered: Vec<String> = Injector::unfiltered().into_iter().filter(daemons).collect();
        assert_eq!(
            unfiltered,
            Vec::<String>::new(),
            "threads of the daemon's no fault window fails"
        );
    }

    /// The next extent of the cell open throughout.
    fn extent(&mut self) -> ExtentId {
        let extent = ExtentId { cell: self.cell.cell(), sequence: self.next };
        self.next += 1;
        extent
    }

    /// The cell open throughout writes an extent of its own and commits it, as its VM process
    /// does: told, if acknowledged.
    fn commit(&mut self) -> Result<(), Failure> {
        let extent = self.extent();
        let data = pattern(extent.sequence as u8, 2 * BLOCK);
        write(&self.cell, extent, 0, &data)?;
        self.cell.commit(None)?;
        self.told.insert(extent, data);
        Ok(())
    }

    /// Its guest writes an extent of its own on a stream connected anew and commits it in one
    /// request, as its driver does: told, if acknowledged.
    fn guest_commit(&mut self) -> Result<(), Failure> {
        self.guest_commit_within(ANSWERED_WITHIN)
    }

    fn guest_commit_within(&mut self, timeout: Duration) -> Result<(), Failure> {
        let extent = self.extent();
        let data = pattern(0x80 | extent.sequence as u8, BLOCK);
        let mut stream = guest_at_within(&self.port, timeout)?;
        let args = io(extent.cell, extent.sequence, 0, data.len());
        let flags = doc4::VIRTIO_EXTENT_WRITE_COMMIT | doc4::VIRTIO_EXTENT_WRITE_UPLOADED;
        let committed = bytes(doc4::VIRTIO_EXTENT_T_WRITE, flags, Some(args), &data);
        ask(&mut stream, &committed, RESPONSE)?;
        self.told.insert(extent, data);
        Ok(())
    }

    /// A stream of the other VM process's guest, connected anew and served.
    fn idle_guest(&mut self) -> Result<(), Failure> {
        guest_at(&self.idle.1).map(drop)
    }

    fn idle_guest_within(&mut self, timeout: Duration) -> Result<(), Failure> {
        guest_at_within(&self.idle.1, timeout).map(drop)
    }

    /// A VM process connects to the daemon, opens a cell of its own anew, writes an extent of it
    /// and commits it, and reads it back as written.
    fn open(&mut self) -> Result<(), Failure> {
        self.opened += 1;
        let dir = self.dir.path().join(format!("opened-{}", self.opened));
        let cell = CellClient::connect(&self.socket, &dir, 16 << 20)?;
        let extent = ExtentId { cell: cell.cell(), sequence: 1 };
        let data = pattern(0x40, BLOCK);
        write(&cell, extent, 0, &data)?;
        cell.commit(None)?;
        let back = read(&cell, extent, 0, data.len())?;
        assert!(back == data, "a VM process's own cell read back otherwise");
        Ok(())
    }

    /// Every extent the cell's VM process and its guest were told committed reads back as written.
    fn told_reads_back(&self) {
        for (extent, data) in &self.told {
            let back = read(&self.cell, *extent, 0, data.len());
            let len = back.as_ref().map(Vec::len);
            assert!(back.as_ref() == Ok(data), "{extent:?}, told committed, read back {len:?}");
        }
    }

    /// Each path works again within [`HEALED_WITHIN`] of its first try after the fault window's end,
    /// which failed `failed`: panics naming every path that doesn't, and how it failed.
    fn healed(&mut self, paths: Paths, failed: &Failed) {
        type Tried<'a> = (&'a str, fn(&mut Rig) -> Result<(), Failure>);
        let mut tried: Vec<Tried> = vec![
            ("a VM process opening a cell", Rig::open),
            ("the cell open throughout committing", Rig::commit),
        ];
        if paths.streams {
            tried.push(("a guest's stream connecting again", Rig::idle_guest));
            tried.push(("its guest committing on its stream", Rig::guest_commit));
        }
        let mut broken = Vec::new();
        for (what, path) in tried {
            let deadline = Instant::now() + HEALED_WITHIN;
            let mut last = path(self);
            while last.is_err() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
                last = path(self);
            }
            if let Err(failure) = last {
                broken.push(format!("{what}: {failure:?}"));
            }
        }
        assert!(
            broken.is_empty(),
            "works not again within {HEALED_WITHIN:?} once the window, which failed {failed:?}, \
             ended:\n{}",
            broken.join("\n")
        );
        self.told_reads_back();
    }
}

/// A VM process connected to the daemon at `socket`, its cell `name` made below `dir`, and where
/// its guest's streams connect, the listener it handed the daemon.
fn vm(socket: &std::path::Path, dir: &std::path::Path, name: &str) -> (Arc<CellClient>, PathBuf) {
    let cell = Arc::new(CellClient::connect(socket, dir.join(name), 64 << 20).unwrap());
    let port = dir.join(format!("{name}.vsock_5000"));
    let bound = UnixListener::bind(&port).unwrap();
    cell.guest_stream(false, false, TOKEN, None, false, false, bound.as_fd()).unwrap();
    // The daemon holds its own: the VM process's closes, as a VMM's does once handed over.
    drop(bound);
    (cell, port)
}

/// A guest's stream, connected to `port` anew as its driver connects once its stream is lost,
/// its token sent, and served: its `INFO` answered.
fn guest_at(port: &std::path::Path) -> Result<UnixStream, Failure> {
    guest_at_within(port, ANSWERED_WITHIN)
}

/// Waits for `done`, failing after [`HEALED_WITHIN`] with what `window` failed and what
/// `injector` was asked about.
fn until(
    what: &str,
    window: &fault_injection::syscalls::FaultWindow,
    injector: &Injector,
    done: impl Fn() -> bool,
) {
    assert!(
        eventually(HEALED_WITHIN, Poll::Sleep(10), done),
        "{what}: not within {HEALED_WITHIN:?} (failed {:?}, asked {:?})",
        window.failed(),
        injector.asked()
    );
}

/// Runs `work` on a thread of the test's, exempt, as a VM process's or a guest's: what it
/// returned, or, if it took longer than `timeout`, that it hung.
fn exempt_within<T: Send + 'static>(
    injector: &Arc<Injector>,
    timeout: Duration,
    work: impl FnOnce() -> Result<T, Failure> + Send + 'static,
) -> Result<T, Failure> {
    let injector = injector.clone();
    let worked = super::within(timeout, move || {
        injector.exempt();
        work()
    });
    worked.unwrap_or_else(|_| Err(Failure::Other(format!("no answer within {timeout:?}"))))
}

/// Board 15000, board 14983: fault windows of descriptors run out, `EMFILE`, `ENFILE`, `ENOBUFS` and
/// `ENOMEM` on every call that makes one, each fault window a random part of those calls, failing each
/// as often as the seed says, while the daemon's VM processes open cells, a cell open throughout
/// writes and commits, and, as `paths` says, its guest's streams connect again: after each, every
/// path works again.
fn descriptors_run_out_and_free_again(paths: Paths) {
    let seed = fault_injection::seed();
    let mut rng = fault_injection::Rng::new(seed);
    let all = Rule::descriptors().threads(the_daemons());
    let mut rig = Rig::new(&[&all], seed);
    rig.commit().unwrap();
    rig.open().unwrap();
    if paths.streams {
        rig.guest_commit().unwrap();
    }
    let mut fired = 0;
    for round in 0..8 {
        let odds = *rng.pick(&[0.3, 0.7, 1.0]);
        let mut keep = fault_injection::Rng::new(rng.next());
        let rule = all.clone().odds(odds).only(|_| keep.chance(0.75));
        let lasts = Duration::from_millis(rng.below(50..400));
        let calls: Vec<libc::c_long> = rule.calls.iter().map(|(call, _)| call.nr).collect();
        eprintln!("round {round}: calls {calls:?} failing at odds {odds} for {lasts:?}");
        let window = rig.injector.fault(rule);
        let began = Instant::now();
        // Bound each probe during the fault window so `accept4` retries at `odds = 1.0` do not
        // stall the thread that owns `window.end()` for 3 * ANSWERED_WITHIN (60s) per round
        // (board 15394). `rig.healed` still enforces full `HEALED_WITHIN` / `ANSWERED_WITHIN`.
        let probe_wait = lasts.max(Duration::from_millis(250));
        // Meanwhile, each path tried, as a host's VM processes and guests go on.
        let mut meanwhile = Vec::new();
        while began.elapsed() < lasts {
            rig.opened += 1;
            let (socket, dir) =
                (rig.socket.clone(), rig.dir.path().join(format!("m-{}", rig.opened)));
            let opening = exempt_within(&rig.injector, probe_wait, move || {
                Ok(CellClient::connect(&socket, &dir, 16 << 20).map(drop)?)
            });
            meanwhile.push(("opening", opening));
            meanwhile.push(("committing", rig.commit()));
            if paths.streams {
                meanwhile.push(("a guest connecting", rig.idle_guest_within(probe_wait)));
                meanwhile.push(("its guest", rig.guest_commit_within(probe_wait)));
            }
        }
        let failed = window.end();
        let failures: Vec<_> = meanwhile.iter().filter(|(_, result)| result.is_err()).collect();
        eprintln!(
            "round {round}: the fault window failed {failed:?}; meanwhile, failing: {failures:?}"
        );
        fired += failed.total();
        rig.healed(paths, &failed);
    }
    assert!(
        fired > 0,
        "no fault window failed a call of the daemon's; asked {:?}",
        rig.injector.asked()
    );
}

/// Board 15000, board 15015: descriptors run out for a while, and free: a VM process opens a cell
/// again, and a cell open throughout commits again, at once.
#[test]
fn cells_work_again_once_descriptors_free() {
    descriptors_run_out_and_free_again(Paths { streams: false });
}

/// Board 15000, boards 14983, 15015: descriptors run out for a while, and free: every path works
/// again at once, its guest's streams connecting again among them.
#[test]
fn every_path_works_again_once_descriptors_free() {
    descriptors_run_out_and_free_again(Paths { streams: true });
}

/// Board 15000, board 14868: a disk failing for a while as `failing` says, its writes under the
/// daemon's directories failing as often as the seed says, while the cell open throughout writes
/// and commits, its guest commits on its stream, and VM processes open cells: what fails, fails
/// with one of `errors` alone. Then every path works again.
fn disk_fails_for_a_while(failing: Rule, errors: &[Errno]) {
    let seed = fault_injection::seed();
    let mut rng = fault_injection::Rng::new(seed);
    let rule = failing.threads(the_daemons());
    let mut rig = Rig::new(&[&rule], seed);
    // The daemon's directories, its cells' and its caches', are all below the test's.
    let under = rig.dir.path().to_owned();
    rig.commit().unwrap();
    rig.guest_commit().unwrap();
    let writes: Vec<libc::c_long> =
        fault_injection::syscalls::write_calls().into_iter().map(|call| call.nr).collect();
    let mut fired = 0;
    let mut write_fired = 0;
    for round in 0..6 {
        let odds = *rng.pick(&[0.3, 1.0]);
        let lasts = Duration::from_millis(rng.below(100..600));
        eprintln!("round {round}: {errors:?} at odds {odds} for {lasts:?}");
        let window = rig.injector.fault(rule.clone().odds(odds).under(&under));
        let began = Instant::now();
        let mut meanwhile: Vec<(&str, Result<(), Failure>)> = Vec::new();
        while began.elapsed() < lasts {
            meanwhile.push(("committing", rig.commit()));
            meanwhile.push(("its guest", rig.guest_commit()));
            meanwhile.push(("opening", rig.open()));
        }
        let failed = window.end();
        let failures: Vec<_> = meanwhile.iter().filter(|(_, result)| result.is_err()).collect();
        eprintln!(
            "round {round}: the fault window failed {failed:?}; meanwhile, failing: {failures:?}"
        );
        for (what, result) in &meanwhile {
            if let Err(failure) = result {
                let as_the_disk =
                    matches!(failure, Failure::Errno(errno) if errors.contains(errno));
                assert!(
                    as_the_disk,
                    "{what} failed otherwise than the disk did, {errors:?}: {failure:?}"
                );
            }
        }
        fired += failed.total();
        write_fired += writes.iter().map(|&nr| failed.of(nr)).sum::<u64>();
        rig.healed(Paths { streams: true }, &failed);
    }
    assert!(
        fired > 0 && write_fired > 0,
        "no fault window failed a write of the daemon's under {} (fired {fired}, writes \
         {write_fired}); asked {:?}",
        under.display(),
        rig.injector.asked()
    );
}

/// Board 15000, board 14868, boards 15015, 15016: a disk full for a while fails what it fails
/// with `ENOSPC`, never `EIO`, and every path works again once it has room.
#[test]
fn a_disk_full_for_a_while_fails_enospc_and_works_again() {
    disk_fails_for_a_while(Rule::no_space(), &[Errno::ENOSPC]);
}

/// Board 15000, board 15015 (hotbed question 666): a disk failing for a while (`EIO`) fails what
/// it fails with `EIO`, and every path works again once it answers.
#[test]
fn a_disk_failing_for_a_while_fails_eio_and_works_again() {
    disk_fails_for_a_while(Rule::failing_disk(), &[Errno::EIO]);
}

impl Rig {
    fn disk(&self) -> (tempfile::TempDir, Disk) {
        Self::disk_in(super::isolated_test_dir())
    }

    /// A disk whose directory's allotment is registered before its cell opens, so that the
    /// cell's `HostDir` charges it (board 17452). Bind all three: the allotment outlives the cell.
    fn allotted_disk(&self) -> (tempfile::TempDir, Arc<local_cell::footprint::Allotment>, Disk) {
        let dir = super::isolated_test_dir();
        let allotment = local_cell::footprint::allotment(dir.path()).unwrap();
        let (dir, disk) = Self::disk_in(dir);
        (dir, allotment, disk)
    }

    fn disk_in(dir: tempfile::TempDir) -> (tempfile::TempDir, Disk) {
        let mut disk = Disk::new(dir.path(), 64 << 20);
        disk.write(0, 1);
        disk.uploaded().unwrap();
        (dir, disk)
    }

    /// Board 17396. Keep the VM and its attachment alive across the fault. Distinct
    /// slots ensure a later successful write cannot repair an earlier lost one.
    fn disk_window(rule: Rule, error: Option<Errno>) {
        let rig = Self::new(&[&rule], fault_injection::seed());
        let (_dir, mut disk) = rig.disk();
        // Five slots exceed the 32 MiB queue. The worker has to stage a prefix
        // before it can take the last chunk, even when it coalesces aggressively.
        for slot in 1..7 {
            disk.write(slot, slot as u64 + 1);
        }
        disk.ordered(1).unwrap();
        let window = rig.injector.fault(rule.threads(the_daemons()).under(&disk.path));
        let injector = rig.injector.clone();
        let committing = std::thread::spawn(move || {
            injector.exempt();
            let ordered = disk.ordered_slots(2..7);
            let barrier = disk.uploaded();
            (disk, ordered, barrier)
        });
        until("F_DISK write", &window, &rig.injector, || window.failed().total() > 0);
        std::thread::sleep(Duration::from_millis(200));
        let answered = committing.is_finished();
        let failed = window.end();
        let (mut disk, ordered, barrier) =
            super::within(ANSWERED_WITHIN, move || committing.join().unwrap())
                .expect("F_DISK did not resume");
        eprintln!("F_DISK {failed:?}, ordered {ordered:?}, barrier {barrier:?}");
        // An implementation may hold the request until space returns. If it
        // answered during the window it must have reported the original errno.
        if answered {
            assert_eq!(barrier, Err(Failure::Errno(error.expect("barrier passed a stalled disk"))));
        }
        for result in [&ordered, &barrier] {
            if let Err(failure) = result {
                assert_eq!(Some(failure), error.map(Failure::Errno).as_ref());
            }
        }
        exempt_within(&rig.injector, HEALED_WITHIN, move || {
            disk.write(7, 8);
            disk.ordered(7)?;
            disk.check(0, 1);
            disk.check(1, 2);
            // Detach only after proving recovery on the original attachment.
            let mut disk = disk.cold();
            disk.check(0, 1);
            disk.check(1, 2);
            if ordered.is_ok() || barrier.is_ok() {
                for slot in 2..7 {
                    disk.check(slot, slot as u64 + 1);
                }
            }
            disk.check(7, 8);
            disk.uploaded()?;
            disk.finish();
            Ok(())
        })
        .unwrap();
    }
}

#[test]
fn f_disk_recovers_after_enospc() {
    Rig::disk_window(Rule::no_space(), Some(Errno::ENOSPC));
}

#[test]
fn f_disk_recovers_after_eio() {
    Rig::disk_window(Rule::failing_disk(), Some(Errno::EIO));
}

#[test]
fn f_disk_waits_for_a_stalled_disk() {
    Rig::disk_window(Rule::stalled_disk(), None);
}

/// Board 17396: an F_DISK's bucket out of reach for a while, each of [`BUCKET_WINDOWS`]' ways,
/// as its guest commits a slot `Ordered` and then waits for it to be uploaded: the `Ordered` commit
/// is acknowledged at once, as it waits for no upload; the upload never is while the bucket fails,
/// though it may fail; once it is reached again, the upload is answered within
/// [`UPLOADED_WITHIN`], and one asked for then succeeds. Every slot acknowledged reads back, on the
/// same attachment and cold, from its committed image, once the disk is attached anew.
#[test]
fn f_disk_uploads_again_once_its_bucket_is_reached_again() {
    let bucket = Bucket::host();
    // No system call fails here: the rig wants an injector, and the bucket is what fails.
    let injector = Injector::install([&Rule::no_space()], fault_injection::seed());
    injector.exempt();
    let rig = Rig::start(injector);
    let (_dir, mut disk) = rig.disk();
    for (round, (mode, lasts)) in BUCKET_WINDOWS.into_iter().enumerate() {
        let slot = round + 1;
        eprintln!("round {round}: the F_DISK's bucket {mode:?} for {lasts:?}");
        bucket.proxy.set_mode(mode);
        disk.write(slot, slot as u64 + 1);
        disk.ordered(slot).unwrap();
        let uploading = std::thread::spawn(move || {
            let uploaded = disk.uploaded();
            (disk, uploaded)
        });
        std::thread::sleep(lasts);
        let answered_meanwhile = uploading.is_finished();
        bucket.proxy.set_mode(Mode::Serve);
        let uploaded;
        (disk, uploaded) = super::within(UPLOADED_WITHIN, move || uploading.join().unwrap())
            .unwrap_or_else(|_| panic!("an F_DISK upload unanswered after the bucket {mode:?}"));
        // It may fail while the bucket fails, saying so; never succeed.
        if answered_meanwhile {
            assert!(uploaded.is_err(), "an F_DISK upload acknowledged while the bucket {mode:?}");
        }
        if let Err(failure) = uploaded {
            // Failed, it said so: the next upload asked for takes the slot.
            eprintln!("round {round}: the upload asked for meanwhile failed {failure:?}");
        }
        disk = super::within(UPLOADED_WITHIN, move || {
            let uploaded = disk.uploaded();
            (disk, uploaded)
        })
        .map(|(disk, uploaded)| {
            assert_eq!(uploaded, Ok(()), "an F_DISK upload once the bucket mended, after {mode:?}");
            disk
        })
        .unwrap_or_else(|_| panic!("an F_DISK upload hung once the bucket mended, after {mode:?}"));
        for saved in 0..=slot {
            disk.check(saved, saved as u64 + 1);
        }
    }
    let disk = disk.cold();
    for slot in 0..=BUCKET_WINDOWS.len() {
        disk.check(slot, slot as u64 + 1);
    }
    let proxy = Arc::new(bucket.proxy);
    let _keep_proxy = proxy.clone();
    let disk = super::within(UPLOADED_WITHIN, move || {
        disk.into_version(|| {
            proxy.set_mode(Mode::Reset);
            let recovery = proxy.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(3));
                recovery.set_mode(Mode::Serve);
            })
        })
    })
    .expect("version disk open hung after the bucket recovered");
    for slot in 0..=BUCKET_WINDOWS.len() {
        disk.check(slot, slot as u64 + 1);
    }
    disk.finish();
}

/// Waits until `cell`'s uploader reports `pred(status)` or panics after `within`.
fn wait_upload_status(
    cell: u64,
    within: Duration,
    pred: impl Fn(&local_cell::upload::UploadStatus) -> bool,
) -> local_cell::upload::UploadStatus {
    let deadline = Instant::now() + within;
    loop {
        if let Some((_, status)) = crate::cells::upload_statuses(crate::Daemon::process())
            .into_iter()
            .find(|(id, _)| id.id == cell)
            && pred(&status)
        {
            return status;
        }
        assert!(Instant::now() < deadline, "cell {cell}: upload status predicate timed out");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Board 17452 / 17396 / 17329: when the host disk is under pressure while the bucket is failing
/// and un-uploaded local segments exist, an F_DISK `Ordered` commit must stall at the lag bound
/// until uploads free local disk space rather than acknowledging immediately or smashing into
/// `ENOSPC` and silently rolling back.
#[test]
fn f_disk_ordered_waits_under_disk_pressure_while_bucket_fails() {
    let bucket = Bucket::host();
    let injector = Injector::install([&Rule::no_space()], fault_injection::seed());
    injector.exempt();
    let rig = Rig::start(injector);
    let (_dir, allotment, mut disk) = rig.allotted_disk();
    let host_disk = allotment.disk().clone();
    let cell = disk.cell();

    bucket.proxy.set_mode(Mode::BlackHole);
    // Commit 4 slots (32 MiB) so un-uploaded local segments take enough space that freeing them
    // via upload creates headroom for the next 8 MiB slot commit under a tight pressure share.
    for slot in 1..5 {
        disk.write(slot, slot as u64 + 1);
    }
    disk.ordered_slots(1..5).unwrap();
    wait_upload_status(cell, ANSWERED_WITHIN, |s| s.pending_bytes > 0);

    let tight_share = allotment.charged().saturating_add(4 << 20);
    allotment.set_share(Some(tight_share));
    host_disk.govern(host_disk.allowance(), host_disk.headroom(), true);

    disk.write(5, 6);
    let committing = std::thread::spawn(move || {
        let res = disk.ordered(5);
        (disk, res)
    });
    // Must stall while bucket is black-holed and local disk is under pressure.
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        !committing.is_finished(),
        "F_DISK Ordered commit did not stall under host disk pressure while bucket failed"
    );
    let stalled = wait_upload_status(cell, Duration::from_secs(5), |s| s.stalls > 0);
    assert!(stalled.stalls > 0, "expected upload lag stall counter to increment");

    // Once the bucket recovers, uploads free slots 1..5 and slot 5 commits cleanly without ENOSPC.
    bucket.proxy.set_mode(Mode::Serve);
    let (mut disk, ordered) = super::within(UPLOADED_WITHIN, move || committing.join().unwrap())
        .expect("F_DISK Ordered commit hung after bucket recovered");
    allotment.set_share(None);
    host_disk.govern(u64::MAX, 0, false);
    assert_eq!(ordered, Ok(()), "F_DISK Ordered commit should succeed once uploads free space");

    disk.uploaded().unwrap();
    for slot in 0..=5 {
        disk.check(slot, slot as u64 + 1);
    }
    let disk = disk.cold();
    for slot in 0..=5 {
        disk.check(slot, slot as u64 + 1);
    }
    disk.finish();
}

/// Board 17452: with a finite `max_lag_bytes` bound and a failing bucket, an F_DISK `Ordered`
/// commit past the lag bound must stall until the bucket recovers rather than acknowledging in
/// milliseconds through the per-VM async commit queue.
#[test]
fn f_disk_ordered_waits_at_max_lag_bytes() {
    let bucket = Bucket::host();
    crate::Daemon::process().max_lag_bytes.set(4 << 20).unwrap();
    let injector = Injector::install([&Rule::no_space()], fault_injection::seed());
    injector.exempt();
    let rig = Rig::start(injector);
    let (_dir, mut disk) = rig.disk();
    let cell = disk.cell();

    bucket.proxy.set_mode(Mode::BlackHole);
    disk.write(1, 2);
    disk.ordered(1).unwrap();
    wait_upload_status(cell, ANSWERED_WITHIN, |s| s.pending_bytes >= (4 << 20));

    disk.write(2, 3);
    let committing = std::thread::spawn(move || {
        let res = disk.ordered(2);
        (disk, res)
    });
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        !committing.is_finished(),
        "F_DISK Ordered commit bypassed max_lag_bytes while bucket was black-holed"
    );
    let stalled = wait_upload_status(cell, Duration::from_secs(5), |s| s.stalls > 0);
    assert!(stalled.stalls > 0, "expected upload lag stall counter to increment");

    bucket.proxy.set_mode(Mode::Serve);
    let (mut disk, ordered) = super::within(UPLOADED_WITHIN, move || committing.join().unwrap())
        .expect("F_DISK Ordered commit hung after bucket recovered");
    assert_eq!(ordered, Ok(()), "F_DISK Ordered commit should succeed once bucket recovers");

    disk.uploaded().unwrap();
    for slot in 0..=2 {
        disk.check(slot, slot as u64 + 1);
    }
    let disk = disk.cold();
    for slot in 0..=2 {
        disk.check(slot, slot as u64 + 1);
    }
    disk.finish();
}

/// Board 17396: when local disk allotment genuinely has no room (even with zero pending upload),
/// an F_DISK `Ordered` commit must fail synchronously with `ENOSPC` rather than acknowledging and
/// silently rolling back, and must keep the disk healthy once space returns.
#[test]
fn f_disk_enospc_fails_synchronously_without_silent_rollback() {
    let rule = Rule::no_space();
    let rig = Rig::new(&[&rule], fault_injection::seed());
    let (_dir, allotment, mut disk) = rig.allotted_disk();
    disk.write(1, 2);
    disk.ordered(1).unwrap();
    disk.uploaded().unwrap();

    let charged = allotment.charged();
    assert!(charged > 0, "expected disk cell to charge its allotment");
    // Cap strictly below a single 8 MiB slot so background trimming of already-uploaded segments
    // cannot open enough room for slot 2.
    allotment.set_limit(Some(1 << 20));

    disk.write(2, 3);
    let ordered = disk.ordered(2);
    allotment.set_limit(None);
    assert_eq!(
        ordered,
        Err(Failure::Errno(Errno::ENOSPC)),
        "tight-allotment F_DISK Ordered commit must fail synchronously with ENOSPC"
    );

    // The same attachment stays alive and commits cleanly once space returns; prior commits stay
    // intact both live and cold.
    disk.ordered(2).expect("F_DISK attachment must recover after synchronous ENOSPC");
    disk.uploaded().unwrap();
    for slot in 0..=2 {
        disk.check(slot, slot as u64 + 1);
    }
    let disk = disk.cold();
    for slot in 0..=2 {
        disk.check(slot, slot as u64 + 1);
    }
    disk.finish();
}

/// Board 15000, board 15015: a cell's disk full for a moment, as its commit appends its records:
/// the commit fails `ENOSPC`, and once the disk has room, the cell commits again.
#[test]
fn a_cell_commits_again_once_its_disk_has_room() {
    let rule = Rule::no_space().threads(the_daemons());
    let mut rig = Rig::new(&[&rule], fault_injection::seed());
    let window = rig.injector.fault(rule.under(rig.dir.path()));
    assert_eq!(rig.commit(), Err(Failure::Errno(Errno::ENOSPC)));
    let failed = window.end();
    assert_eq!(rig.commit(), Ok(()), "once the disk has room again; it failed {failed:?}");
    rig.told_reads_back();
}

/// Board 15000, board 15015: the daemon out of descriptors for a moment, as a cell commits (its
/// logs' opening and syncing failing `EMFILE`, `ENFILE`, `ENOMEM`): once it has them again, the cell
/// commits again.
#[test]
fn a_cell_commits_again_once_descriptors_free() {
    let rule = Rule::descriptors().threads(the_daemons());
    let mut rig = Rig::new(&[&rule], fault_injection::seed());
    let window = rig.injector.fault(rule);
    let meanwhile = rig.commit();
    let failed = window.end();
    eprintln!("the commit made meanwhile: {meanwhile:?}, the fault window failing {failed:?}");
    assert_eq!(rig.commit(), Ok(()), "once descriptors free; the fault window failed {failed:?}");
    rig.told_reads_back();
}

/// Board 15000, board 15016: a VM process opening a cell while the host's disk is full is told
/// so, `ENOSPC`, not `EIO`; and opens one once it has room.
#[test]
fn vm_processes_are_told_enospc_while_the_disk_is_full() {
    let rule = Rule::no_space().threads(the_daemons());
    let mut rig = Rig::new(&[&rule], fault_injection::seed());
    let window = rig.injector.fault(rule.under(rig.dir.path()));
    assert_eq!(rig.open(), Err(Failure::Errno(Errno::ENOSPC)));
    let failed = window.end();
    assert_eq!(rig.open(), Ok(()), "once the disk has room again; it failed {failed:?}");
}

/// Board 14983: a VM's guest stream listener backs off and retries when `accept4` fails with
/// `EMFILE`/`ENFILE`/`ENOBUFS`/`ENOMEM`, counts the retries in `cladefsd_stream_accept_retries_total`,
/// serves the guest once the fault window ends, and still stops cleanly when the connection ends.
#[test]
fn streams_are_accepted_again_once_accept4_succeeds() {
    let accepts = Rule::descriptors()
        .threads(the_daemons())
        .only(|(call, _)| [libc::SYS_accept, libc::SYS_accept4].contains(&call.nr));
    let mut rig = Rig::new(&[&accepts], fault_injection::seed());
    let before =
        crate::Daemon::process().stream_accept_retries.load(std::sync::atomic::Ordering::Relaxed);
    let window = rig.injector.fault(accepts);
    let port = rig.port.clone();
    let injector = rig.injector.clone();
    let connecting = std::thread::spawn(move || {
        injector.exempt();
        guest_at(&port)
    });
    until("three stream accepts failed", &window, &rig.injector, || window.failed().total() >= 3);
    assert!(!connecting.is_finished(), "a guest stream served while accept4 failed");
    let failed = window.end();
    let served = super::within(HEALED_WITHIN, move || connecting.join().unwrap());
    assert!(matches!(served, Ok(Ok(_))), "{served:?}, the fault window failing {failed:?}");
    let after =
        crate::Daemon::process().stream_accept_retries.load(std::sync::atomic::Ordering::Relaxed);
    assert!(after >= before + 3, "expected stream_accept_retries >= {}, got {after}", before + 3);
    rig.healed(Paths { streams: true }, &failed);
}

/// Board 15000: the daemon's accepts of VM processes failing for a while as descriptors run out
/// (`accept4`, `EMFILE`...): a VM process connecting meanwhile waits, and is served once they free,
/// as the daemon tries an accept again (TASK-79.35).
#[test]
fn vm_processes_are_served_once_descriptors_free() {
    let accepts = Rule::descriptors()
        .threads(the_daemons())
        .only(|(call, _)| [libc::SYS_accept, libc::SYS_accept4].contains(&call.nr));
    let mut rig = Rig::new(&[&accepts], fault_injection::seed());
    let window = rig.injector.fault(accepts);
    let (socket, dir) = (rig.socket.clone(), rig.dir.path().join("connecting"));
    let injector = rig.injector.clone();
    let connecting = std::thread::spawn(move || {
        injector.exempt();
        CellClient::connect(&socket, &dir, 16 << 20).map(|cell| cell.cell()).map_err(Failure::from)
    });
    // Its connection waits in the listener's queue, its accepts failing, until the fault window ends.
    until("three accepts failed", &window, &rig.injector, || window.failed().total() >= 3);
    assert!(!connecting.is_finished(), "a VM process served while its accepts failed");
    let failed = window.end();
    let served = super::within(HEALED_WITHIN, move || connecting.join().unwrap());
    assert!(matches!(served, Ok(Ok(_))), "{served:?}, the fault window failing {failed:?}");
    rig.healed(Paths { streams: true }, &failed);
}

/// Board 15000: a disk that stops answering for a while, its writes and syncs under the daemon's
/// directories held unanswered: a commit made meanwhile waits, and is acknowledged once the disk
/// answers again; every path works again, and every commit acknowledged reads back.
#[test]
fn commits_wait_for_a_stalled_disk_and_are_acknowledged_once_it_answers() {
    let rule = Rule::stalled_disk().threads(the_daemons());
    let mut rig = Rig::new(&[&rule], fault_injection::seed());
    rig.commit().unwrap();
    let window = rig.injector.fault(rule.under(rig.dir.path()));
    let extent = rig.extent();
    let data = pattern(extent.sequence as u8, 2 * BLOCK);
    write(&rig.cell, extent, 0, &data).unwrap();
    let (committing, injector) = (rig.cell.clone(), rig.injector.clone());
    let meanwhile = std::thread::spawn(move || {
        injector.exempt();
        committing.commit(None)
    });
    until("a write or sync held", &window, &rig.injector, || window.failed().total() > 0);
    std::thread::sleep(Duration::from_millis(500));
    assert!(!meanwhile.is_finished(), "a commit acknowledged while its disk held its writes");
    let failed = window.end();
    let acknowledged = super::within(HEALED_WITHIN, move || meanwhile.join().unwrap());
    assert_eq!(acknowledged, Ok(Ok(())), "the commit made while the disk stalled {failed:?}");
    rig.told.insert(extent, data);
    rig.healed(Paths { streams: true }, &failed);
}

/// The test's S3 server and the proxy its daemon reaches it through, served by a runtime of their
/// own, as long as they live.
struct Bucket {
    proxy: FaultProxy,
    _server: bucket_cell::s3_server::S3Server,
    _runtime: tokio::runtime::Runtime,
}

impl Bucket {
    /// Makes this process a host whose daemon keeps its cells in an S3 server's bucket, through
    /// a proxy at its address: as [`host`], but for its bucket.
    fn host() -> Self {
        Self::host_at(FaultProxy::endpoint)
    }

    /// As [`Bucket::host`], the proxy named `localhost`, which the daemon's client resolves as it
    /// connects, as it resolves a cloud's name.
    fn host_by_name() -> Self {
        Self::host_at(|proxy| format!("http://localhost:{}", proxy.address().port()))
    }

    /// As [`Bucket::host`], the proxy at the endpoint `endpoint` makes of it.
    fn host_at(endpoint: impl FnOnce(&FaultProxy) -> String) -> Self {
        use bucket_cell::s3_server::{BUCKET, S3Server};
        // Its log on standard error, as `host`'s, set once.
        let _ = crate::logging::to_stderr();
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let server = runtime.block_on(async { S3Server::start(None) });
        let proxy = FaultProxy::start(server.address()).unwrap();
        // SAFETY: nextest runs each test in a process of its own, whose other threads don't read
        // the environment yet.
        unsafe {
            std::env::set_var("CLADEFSD_BUCKET", format!("s3://{BUCKET}/cells"));
            std::env::set_var("CLADEFSD_TOKEN", "1");
            for (name, value) in server.options() {
                std::env::set_var(name.to_ascii_uppercase(), value);
            }
            std::env::set_var("AWS_ENDPOINT", endpoint(&proxy));
        }
        Self { proxy, _server: server, _runtime: runtime }
    }
}

/// How long a commit waits for its upload once the bucket is reached again: a connect's timeout
/// (`bucket_cell::client::Client::DEFAULT`, 5 s), the bucket's longest backoff (5 s) and
/// `object_store`'s (15 s), with room.
const UPLOADED_WITHIN: Duration = Duration::from_secs(60);

/// Each way a link or a server fails a bucket, and for how long: connects black-holed and
/// connections carrying nothing past the client's connect timeout, connections reset, requests
/// answered 503, 500 or 429, or read and never answered past the client's stall timeout.
const BUCKET_WINDOWS: [(Mode, Duration); 6] = [
    (Mode::BlackHole, Duration::from_secs(20)),
    (Mode::Reset, Duration::from_secs(3)),
    (Mode::Failing(bucket_cell::faults::Failing::Unavailable), Duration::from_secs(5)),
    (Mode::INTERNAL, Duration::from_secs(5)),
    (Mode::TOO_MANY, Duration::from_secs(5)),
    (Mode::Stall, Duration::from_secs(35)),
];

/// `extent`'s bytes, as a test writes them.
fn written(extent: ExtentId) -> Vec<u8> {
    pattern(extent.sequence as u8, 2 * BLOCK)
}

/// Board 15000, board 14869: a cell's bucket out of reach for a while, each of [`BUCKET_WINDOWS`]'
/// ways, a commit made meanwhile: once the bucket is reached again, the
/// commit made meanwhile is answered within [`UPLOADED_WITHIN`], a commit made then is
/// acknowledged within it too, and a VM process opens a cell anew; every commit acknowledged reads
/// back.
#[test]
fn cells_upload_again_once_their_bucket_is_reached_again() {
    let bucket = Bucket::host();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || crate::server::serve(listener));
    let cell = Arc::new(CellClient::connect(&socket, dir.path().join("cell"), 64 << 20).unwrap());
    let mut told = BTreeMap::new();
    let mut sequences = 1..;
    let mut next = || ExtentId { cell: cell.cell(), sequence: sequences.next().unwrap() };
    let extent = next();
    write(&cell, extent, 0, &written(extent)).unwrap();
    cell.commit(None).unwrap();
    told.insert(extent, written(extent));
    for (round, (mode, lasts)) in BUCKET_WINDOWS.into_iter().enumerate() {
        eprintln!("round {round}: the bucket {mode:?} for {lasts:?}");
        let extent = next();
        write(&cell, extent, 0, &written(extent)).unwrap();
        bucket.proxy.set_mode(mode);
        let committing = cell.clone();
        let meanwhile = std::thread::spawn(move || committing.commit(None));
        std::thread::sleep(lasts);
        bucket.proxy.set_mode(Mode::Serve);
        let mended = Instant::now();
        while !meanwhile.is_finished() {
            assert!(
                mended.elapsed() < UPLOADED_WITHIN,
                "the commit made while the bucket was {mode:?} unanswered {UPLOADED_WITHIN:?} \
                 after it mended: {:?}",
                bucket.proxy.counts()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        let answered = mended.elapsed();
        match meanwhile.join().unwrap() {
            Ok(()) => drop(told.insert(extent, written(extent))),
            // Failed, it said so: the next commit makes its write durable.
            Err(errno) => eprintln!("round {round}: the commit made meanwhile failed {errno:?}"),
        }
        let extent = next();
        write(&cell, extent, 0, &written(extent)).unwrap();
        let committing = cell.clone();
        let then = super::within(UPLOADED_WITHIN, move || committing.commit(None));
        assert_eq!(then, Ok(Ok(())), "a commit once the bucket mended, after it was {mode:?}");
        told.insert(extent, written(extent));
        eprintln!(
            "round {round}: the commit made meanwhile answered {answered:?} after the bucket \
             mended, the next acknowledged {:?} after; the proxy counted {:?}",
            mended.elapsed(),
            bucket.proxy.counts()
        );
        let (socket, opened) = (socket.clone(), dir.path().join(format!("opened-{round}")));
        let opening = super::within(UPLOADED_WITHIN, move || {
            CellClient::connect(&socket, &opened, 16 << 20).map(drop).map_err(Failure::from)
        });
        assert_eq!(opening, Ok(Ok(())), "a cell opened once the bucket mended, after {mode:?}");
    }
    for (extent, data) in &told {
        assert_eq!(read(&cell, *extent, 0, data.len()).as_ref(), Ok(data), "{extent:?}, told");
    }
}

/// Board 18874: a bucket refusing listings (`Mode::RefuseLists`) or deletes (`Mode::RefuseDeletes`)
/// delays a writer's inline cleanup and counts the failures in the host's metrics, fails no commit,
/// and resumes inline cleanup with no daemon restart once the bucket serves again.
#[test]
fn inline_cleanup_survives_refused_deletes_and_listings() {
    let bucket = Bucket::host();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cladefsd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || crate::server::serve(listener));
    let daemon = crate::Daemon::process();
    assert!(daemon.inline_cleanup(), "inline cleanup must default on in tests");

    let cell = Arc::new(CellClient::connect(&socket, dir.path().join("cell"), 64 << 20).unwrap());
    let mut told = BTreeMap::new();
    let mut sequences = 1u64..;
    let mut next = || ExtentId { cell: cell.cell(), sequence: sequences.next().unwrap() };

    // Anchor one live extent that stays allocated across all fault windows.
    let anchor = next();
    let anchor_data = written(anchor);
    write(&cell, anchor, 0, &anchor_data).unwrap();
    cell.commit(None).unwrap();
    told.insert(anchor, anchor_data);

    let mut scratch: Option<ExtentId> = None;
    let mut churn_once = |keep: bool| {
        if let Some(old) = scratch.take() {
            cell.free(old).unwrap();
        }
        let extent = next();
        let data = written(extent);
        write(&cell, extent, 0, &data).unwrap();
        cell.commit(None).expect("refused lists/deletes must never fail a commit");
        if keep {
            told.insert(extent, data);
        } else {
            scratch = Some(extent);
        }
    };

    // Phase 1: bucket refuses listings -> commits succeed, cleanup is delayed, list errors counted.
    bucket.proxy.set_mode(Mode::RefuseLists);
    let mut saw_list_error = false;
    for i in 0..140 {
        churn_once(i == 0);
        if daemon.host.local().upload_metrics().cleanup_list_errors > 0 {
            saw_list_error = true;
            break;
        }
    }
    if !saw_list_error {
        saw_list_error = eventually(HEALED_WITHIN, Poll::Sleep(20), || {
            daemon.host.local().upload_metrics().cleanup_list_errors > 0
        });
    }
    assert!(
        saw_list_error,
        "expected cleanup_list_errors > 0 under Mode::RefuseLists, got {:?}",
        daemon.host.local().upload_metrics()
    );
    assert_eq!(
        daemon.host.local().upload_metrics().cleanup_deleted_objects,
        0,
        "no objects should be deleted while listings are refused"
    );

    // Phase 2: bucket refuses deletes -> commits still succeed, cleanup is delayed, delete errors counted.
    bucket.proxy.set_mode(Mode::RefuseDeletes);
    let mut saw_delete_error = false;
    for i in 0..140 {
        churn_once(i == 0);
        if daemon.host.local().upload_metrics().cleanup_delete_errors > 0 {
            saw_delete_error = true;
            break;
        }
    }
    if !saw_delete_error {
        saw_delete_error = eventually(HEALED_WITHIN, Poll::Sleep(20), || {
            daemon.host.local().upload_metrics().cleanup_delete_errors > 0
        });
    }
    assert!(
        saw_delete_error,
        "expected cleanup_delete_errors > 0 under Mode::RefuseDeletes, got {:?}",
        daemon.host.local().upload_metrics()
    );
    assert_eq!(
        daemon.host.local().upload_metrics().cleanup_deleted_objects,
        0,
        "no objects should be deleted while deletes are refused"
    );

    // Phase 3: bucket serves again with NO restart -> inline cleanup resumes and deletes dead data.
    bucket.proxy.set_mode(Mode::Serve);
    let mut saw_deleted = false;
    for i in 0..140 {
        churn_once(i == 0);
        if daemon.host.local().upload_metrics().cleanup_deleted_objects > 0 {
            saw_deleted = true;
            break;
        }
    }
    if !saw_deleted {
        saw_deleted = eventually(HEALED_WITHIN, Poll::Sleep(20), || {
            daemon.host.local().upload_metrics().cleanup_deleted_objects > 0
        });
    }
    let stats = daemon.host.local().upload_metrics();
    assert!(
        saw_deleted && stats.cleanup_deleted_objects > 0,
        "expected inline cleanup to resume after Mode::Serve, got {stats:?}"
    );
    assert!(stats.cleanup_rounds > 0);

    // Every live extent committed before, during, and after the fault windows reads back intact.
    for (extent, data) in &told {
        assert_eq!(read(&cell, *extent, 0, data.len()).as_ref(), Ok(data), "{extent:?}, told");
    }
}

/// Board 15000, board 14869: the daemon's bucket, at the endpoint `bucket` makes, reached while
/// its blocking threads are all held. A disk that stops answering holds the cells' I/O of 40 calls in
/// `cells::blocking`, which every control call's cell work runs in, `control::BLOCKING_THREADS` at
/// once at most: as calls that hang hold them (board 14867). The network is whole, and the bucket
/// answers: a request of the daemon's to its bucket on its runtime, on a connection of its own (its
/// pool's reset), answers within two connects' timeouts.
fn bucket_reached_while_the_daemons_blocking_threads_are_held(bucket: fn() -> Bucket) {
    use bucket_cell::Bucket as _;
    let rule = Rule::stall(fault_injection::syscalls::sync_calls())
        .threads(Threads::Named(vec!["cladefsd".into()]));
    let injector = Injector::install([&rule], fault_injection::seed());
    injector.exempt();
    let bucket = bucket();
    let dir = tempfile::tempdir().unwrap();
    let daemon = crate::Daemon::process();
    let objects = crate::cells::daemon_bucket().unwrap();
    let get = |objects: &Arc<bucket_cell::object_bucket::ObjectBucket>| {
        let objects = objects.clone();
        daemon.spawn(async move { objects.get("nothing-there").await.map(|object| object.bytes) })
    };
    let missing = Err(bucket_cell::bucket::Error::NotFound);
    assert_eq!(daemon.block_on(get(&objects)).unwrap(), missing, "the bucket reached at first");
    let window = injector.fault(rule.under(dir.path()));
    let holding: Vec<_> = (0..40)
        .map(|n| {
            let path = dir.path().join(n.to_string());
            daemon.spawn(crate::cells::blocking(move || {
                let file = std::fs::File::create(&path).map_err(|_| Errno::EIO)?;
                file.sync_all().map_err(|_| Errno::EIO)
            }))
        })
        .collect();
    let every = crate::control::BLOCKING_THREADS as u64;
    until("every blocking thread held", &window, &injector, || window.failed().total() >= every);
    // A request now connects anew: its pool's connections reset.
    bucket.proxy.set_mode(Mode::Reset);
    std::thread::sleep(Duration::from_millis(200));
    bucket.proxy.set_mode(Mode::Serve);
    let asked = get(&objects);
    let within = bucket_cell::client::Client::DEFAULT.connect * 2;
    let answered = daemon.block_on(async { tokio::time::timeout(within, asked).await });
    let failed = window.end();
    for held in holding {
        assert_eq!(daemon.block_on(held).unwrap(), Ok(()), "a held call, once the disk answered");
    }
    let answered = answered.map(|joined| joined.unwrap());
    assert_eq!(
        answered,
        Ok(missing),
        "the bucket asked while the disk held {failed:?}, the proxy counting {:?}",
        bucket.proxy.counts()
    );
}

/// Board 15000: the daemon's bucket at an address, which its client connects to resolving nothing,
/// is reached while its blocking threads are all held.
#[test]
fn a_bucket_at_an_address_is_reached_while_the_daemons_blocking_threads_are_held() {
    bucket_reached_while_the_daemons_blocking_threads_are_held(Bucket::host);
}

/// Board 15000, board 14869, board 15030: the daemon's bucket by name, as a cloud's is, which its
/// client resolves on dedicated DNS worker threads (`bucket_cell::client::Resolver`), is reached
/// even while all 32 of the daemon runtime's blocking threads are held by stalled cell work.
#[test]
fn a_bucket_by_name_is_reached_while_the_daemons_blocking_threads_are_held() {
    bucket_reached_while_the_daemons_blocking_threads_are_held(Bucket::host_by_name);
}

/// Wait for the daemon's control socket without blocking the runtime.
async fn connect_control(
    control_sock: &std::path::Path,
) -> crate::control::proto::cladefsd_client::CladefsdClient<tonic::transport::Channel> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(c) = crate::control::connect(control_sock).await {
            return c;
        }
        assert!(Instant::now() < deadline, "control socket never ready");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Board 14867: when object storage stalls and `TakeCell` (`CreateCell(cell != 0, capacity = 0)`)
/// clients time out and disconnect, the detached server-side control calls cancel at their
/// pre-mutation waits (`caller::until_gone`) instead of piling up in `calls_work` and wedging
/// `drain_daemon`.
#[test]
fn abandoned_take_cell_on_stalled_bucket_cancels_and_drains() {
    use crate::control::proto::{CellKind, CreateCellRequest, DropCellRequest};
    let bucket = Bucket::host();
    let dir = tempfile::tempdir().unwrap();
    let disk_root = dir.path().join("disk0");
    let control_sock = dir.path().join("control.sock");
    let grants_dir = dir.path().join("grants");
    std::fs::create_dir(&grants_dir).unwrap();

    let daemon = crate::Daemon::process();
    daemon.configure_disks(&[disk_root]).unwrap();
    let listener = UnixListener::bind(&control_sock).unwrap();
    let daemon_serve = Arc::clone(daemon);
    let grants_serve = grants_dir.clone();
    std::thread::spawn(move || {
        let _ = crate::control::serve_control_on(&daemon_serve, listener, grants_serve);
    });

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let mut client = runtime.block_on(connect_control(&control_sock));

    // Create a cell, drop it locally, then stall the S3 proxy so TakeCell waits on object storage.
    let created = runtime
        .block_on(client.create_cell(CreateCellRequest {
            capacity: 4 << 20,
            kind: CellKind::Disk as i32,
            ..Default::default()
        }))
        .unwrap()
        .into_inner();
    runtime
        .block_on(client.drop_cell(DropCellRequest { tenant: created.tenant, cell: created.cell }))
        .unwrap();

    bucket.proxy.set_mode(Mode::Stall);

    // Fire several TakeCell(capacity = 0) calls, waiting on every round until the server has
    // entered the handler (`calls_work == 1`) AND the stalled head GET has reached the S3 proxy
    // before aborting the client stream. Verify each call cancels promptly and releases both
    // `calls_work` and its `DiskPool` reservation before the next round.
    for round in 0..5 {
        let before_requests = bucket.proxy.counts().requests;
        let mut rpc_client = client.clone();
        let req = CreateCellRequest {
            capacity: 0,
            tenant: created.tenant,
            cell: created.cell,
            kind: CellKind::Disk as i32,
            ..Default::default()
        };
        let call = runtime.spawn(async move { rpc_client.create_cell(req).await });
        eventually(Duration::from_secs(5), Poll::Sleep(10), || {
            daemon.calls_work.count() == 1 && bucket.proxy.counts().requests > before_requests
        });
        assert_eq!(
            daemon.calls_work.count(),
            1,
            "round {round}: TakeCell must be active on the server before client disconnect"
        );
        assert!(
            bucket.proxy.counts().requests > before_requests,
            "round {round}: TakeCell must reach the stalled head GET before client disconnect"
        );
        call.abort();
        // Aborted JoinHandle returns `Err(JoinError::is_cancelled)`; ignore the expected abort.
        let _ = runtime.block_on(call);
        eventually(Duration::from_secs(5), Poll::Sleep(20), || daemon.calls_work.count() == 0);
        assert_eq!(
            daemon.calls_work.count(),
            0,
            "round {round}: abandoned TakeCell must cancel and release calls_work"
        );
    }

    // Daemon drain must succeed cleanly even while the bucket is still stalled.
    let drained = daemon.block_on(crate::drain::drain_daemon(daemon, Duration::from_secs(5)));
    assert_eq!(drained, Ok(()), "drain must not wedge on abandoned TakeCell calls");
    bucket.proxy.set_mode(Mode::Serve);
}

/// While a `CreateCell(cell != 0)` is in flight (before publishing the canonical directory on disk),
/// a concurrent `CreateCell` for the same cell must receive `FailedPrecondition` (`Errno::EBUSY`),
/// never `AlreadyExists` (`Errno::EEXIST`), because `DropCell` only sees published on-disk cells
/// (`NotFound` / `Errno::ENOENT`). Once the first take publishes the cell, a duplicate `CreateCell`
/// returns `AlreadyExists` and `DropCell` finds and removes it.
#[test]
fn concurrent_take_cell_returns_ebusy_not_already_exists_while_in_flight() {
    use crate::control::proto::{CellKind, CreateCellRequest, DropCellRequest};
    let bucket = Bucket::host();
    let dir = tempfile::tempdir().unwrap();
    let disk_root = dir.path().join("disk0");
    let control_sock = dir.path().join("control.sock");
    let grants_dir = dir.path().join("grants");
    std::fs::create_dir(&grants_dir).unwrap();

    let daemon = crate::Daemon::process();
    daemon.configure_disks(&[disk_root]).unwrap();
    let listener = UnixListener::bind(&control_sock).unwrap();
    let daemon_serve = Arc::clone(daemon);
    let grants_serve = grants_dir.clone();
    std::thread::spawn(move || {
        let _ = crate::control::serve_control_on(&daemon_serve, listener, grants_serve);
    });

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let mut client = runtime.block_on(connect_control(&control_sock));

    let created = runtime
        .block_on(client.create_cell(CreateCellRequest {
            capacity: 4 << 20,
            kind: CellKind::Disk as i32,
            ..Default::default()
        }))
        .unwrap()
        .into_inner();
    runtime
        .block_on(client.drop_cell(DropCellRequest { tenant: created.tenant, cell: created.cell }))
        .unwrap();

    let cell_id = cladefs_core::CellId { tenant: created.tenant, id: created.cell };
    bucket.proxy.set_mode(Mode::Stall);
    let take_req = CreateCellRequest {
        capacity: 4 << 20,
        token: Some(2),
        tenant: created.tenant,
        cell: created.cell,
        kind: CellKind::Disk as i32,
        ..Default::default()
    };
    let mut first_client = client.clone();
    let first_req = take_req.clone();
    let first_take = runtime.spawn(async move { first_client.create_cell(first_req).await });
    eventually(Duration::from_secs(5), Poll::Sleep(10), || {
        daemon.disk_pool().is_some_and(|pool| pool.is_cell_reserved(cell_id))
    });
    assert!(
        daemon.disk_pool().is_some_and(|pool| pool.is_cell_reserved(cell_id)),
        "first TakeCell must hold pool.reserve_cell before the concurrent TakeCell runs"
    );

    // A concurrent TakeCell while the first holds `pool.reserve_cell` must report `EBUSY`
    // (`FailedPrecondition`), never `AlreadyExists`, matching `DropCell`'s `NotFound` (`ENOENT`).
    let second_err = runtime
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(5), client.create_cell(take_req.clone())).await
        })
        .expect("concurrent TakeCell must fail fast with EBUSY rather than stall")
        .unwrap_err();
    assert_eq!(
        second_err.code(),
        tonic::Code::FailedPrecondition,
        "in-flight TakeCell must return FailedPrecondition (EBUSY), got {second_err:?}"
    );
    assert_eq!(
        crate::control::errno(&second_err),
        Some(cladefs_core::Errno::EBUSY),
        "in-flight TakeCell errno must be EBUSY, got {second_err:?}"
    );
    let drop_err = runtime
        .block_on(async {
            tokio::time::timeout(
                Duration::from_secs(5),
                client.drop_cell(DropCellRequest { tenant: created.tenant, cell: created.cell }),
            )
            .await
        })
        .expect("DropCell of unpublished in-flight cell must answer promptly")
        .unwrap_err();
    assert_eq!(
        drop_err.code(),
        tonic::Code::NotFound,
        "DropCell of unpublished in-flight cell must return NotFound, got {drop_err:?}"
    );

    // Unstall the bucket so the first take finishes publishing on disk.
    bucket.proxy.set_mode(Mode::Serve);
    runtime.block_on(first_take).unwrap().expect("first TakeCell must succeed once unstalled");

    // Once published on disk, duplicate TakeCell returns AlreadyExists and DropCell removes it.
    let dup_err = runtime.block_on(client.create_cell(take_req)).unwrap_err();
    assert_eq!(
        dup_err.code(),
        tonic::Code::AlreadyExists,
        "published cell duplicate TakeCell must return AlreadyExists, got {dup_err:?}"
    );
    runtime
        .block_on(client.drop_cell(DropCellRequest { tenant: created.tenant, cell: created.cell }))
        .expect("DropCell must succeed after TakeCell published the cell");
}

/// Board 14867 (hotbed review 266 #1451, review 264 #1447): when a closed-cell `SyncCell` client
/// disconnects while waiting on a path hold, `calls_work` drops to 0 immediately while the
/// drain-tracked background sync (`cleanup_work`) stays alive, acquires the hold once released,
/// opens and syncs the cell, and lets `drain_daemon` complete cleanly.
#[test]
fn abandoned_closed_sync_cell_while_path_held_still_runs_and_drains() {
    use crate::control::proto::{CellKind, CreateCellRequest, SyncCellRequest};
    let rule = Rule::stalled_disk().threads(the_daemons());
    let injector = Injector::install([&rule], fault_injection::seed());
    injector.exempt();
    let _bucket = Bucket::host();
    let dir = tempfile::tempdir().unwrap();
    let disk_root = dir.path().join("disk0");
    let control_sock = dir.path().join("control.sock");
    let grants_dir = dir.path().join("grants");
    std::fs::create_dir(&grants_dir).unwrap();

    let daemon = crate::Daemon::process();
    daemon.configure_disks(&[disk_root]).unwrap();
    let listener = UnixListener::bind(&control_sock).unwrap();
    let daemon_serve = Arc::clone(daemon);
    let grants_serve = grants_dir.clone();
    std::thread::spawn(move || {
        let _ = crate::control::serve_control_on(&daemon_serve, listener, grants_serve);
    });

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let mut client = runtime.block_on(connect_control(&control_sock));

    let created = runtime
        .block_on(client.create_cell(CreateCellRequest {
            capacity: 4 << 20,
            kind: CellKind::Disk as i32,
            ..Default::default()
        }))
        .unwrap()
        .into_inner();
    let cell_id = cladefs_core::CellId { tenant: created.tenant, id: created.cell };
    let cell_dir = daemon.cell_path(cell_id).expect("created cell must be registered in DiskPool");
    let objects = crate::cells::daemon_bucket().unwrap();
    // CreateCell answers once the cell is made here: its head is created behind, and its opening
    // closes behind, in `cleanup_work` (doc-33, board 16305). Both done before the path is held,
    // so that the head is there to compare and the only work of the cell's after is the sync's.
    let made = Instant::now() + HEALED_WITHIN;
    let epoch_before = loop {
        let head = daemon.block_on(bucket_cell::head::get(&*objects, cell_id)).unwrap();
        if let Some(head) = head
            && daemon.cleanup_work.count() == 0
        {
            break head.epoch;
        }
        assert!(Instant::now() < made, "CreateCell's head made and its opening closed behind");
        std::thread::sleep(Duration::from_millis(10));
    };

    // Hold the cell's path in `daemon.table` (simulating e.g. a concurrent `PlaceCell`).
    let path_hold = daemon
        .block_on(
            daemon.table.hold_async(&crate::cells::cell_dir_key(&cell_dir), Duration::from_secs(5)),
        )
        .unwrap();

    // Issue `SyncCell` and wait until both `calls_work` and `cleanup_work` are active.
    let mut rpc_client = client.clone();
    let call = runtime.spawn(async move {
        rpc_client.sync_cell(SyncCellRequest { tenant: created.tenant, cell: created.cell }).await
    });
    eventually(Duration::from_secs(5), Poll::Sleep(10), || {
        daemon.calls_work.count() == 1 && daemon.cleanup_work.count() == 1
    });
    assert_eq!(daemon.calls_work.count(), 1, "SyncCell RPC must be active");
    assert_eq!(daemon.cleanup_work.count(), 1, "SyncCell must register cleanup_work before hold");

    // Disconnect the client while the sync is still blocked on `path_hold`.
    call.abort();
    // Aborted JoinHandle returns `Err(JoinError::is_cancelled)`; ignore the expected abort.
    let _ = runtime.block_on(call);
    eventually(Duration::from_secs(5), Poll::Sleep(10), || daemon.calls_work.count() == 0);
    assert_eq!(daemon.calls_work.count(), 0, "abandoned SyncCell must free calls_work immediately");
    assert_eq!(
        daemon.cleanup_work.count(),
        1,
        "detached closed-cell SyncCell must keep running in cleanup_work while path is held"
    );

    // Release the path hold, the daemon's disk holding its writes and syncs unanswered for a while:
    // the detached sync must acquire the hold and open the cell, which writes to the cell's disk,
    // nothing else of the daemon's writing there meanwhile. (Its head's epoch tells nothing: under
    // doc-33 an opening goes on from the taking CreateCell's opening left on this host, writing no
    // head, `local_cell`'s takings, board 16305.) Once the disk answers, it syncs and closes the
    // cell, and `cleanup_work` drops to 0.
    let window = injector.fault(rule.under(dir.path()));
    drop(path_hold);
    until("the detached SyncCell's opening writing to the cell's disk", &window, &injector, || {
        window.failed().total() > 0
    });
    drop(window.end());
    eventually(HEALED_WITHIN, Poll::Sleep(10), || daemon.cleanup_work.count() == 0);
    assert_eq!(daemon.cleanup_work.count(), 0, "detached SyncCell must complete once hold drops");
    let epoch_after = daemon
        .block_on(bucket_cell::head::get(&*objects, cell_id))
        .unwrap()
        .expect("head exists")
        .epoch;
    assert_eq!(
        epoch_after, epoch_before,
        "an opening of a cell on the host that last opened it goes on from its taking, taking it \
         anew never (doc-33)"
    );

    let drained = daemon.block_on(crate::drain::drain_daemon(daemon, Duration::from_secs(5)));
    assert_eq!(drained, Ok(()), "drain must succeed after detached SyncCell finishes");
}

use super::surfaces::{Handshake, Services, Surface, memory_session};

impl Rig {
    /// The managed paths use the same process and storage throughout.
    /// Start every client on an exempt thread, including its tonic runtime.
    fn probe(services: &Services, surface: Surface, round: usize) -> Result<(), Failure> {
        match surface {
            Surface::VmSocket => {
                CellClient::connect_new(&services.socket, 0, 16 << 20).map(drop).map_err(Into::into)
            }
            Surface::GuestStream => services.stream(&services.guest),
            Surface::Disk => services.stream(&services.disk),
            Surface::MemoryBackend => memory_session(
                &services.dir.path().join(format!("memory-{round}")),
                Handshake::Valid,
            ),
            Surface::ExportVsock => services.export(false),
            Surface::Control => services.stat(),
            Surface::Granted => {
                let cell = CellClient::connect_new(&services.granted, 2, 16 << 20)?;
                assert_eq!(cell.tenant(), 2);
                let extent = ExtentId { cell: cell.cell(), sequence: 1 };
                let data = pattern(0x43, BLOCK);
                write(&cell, extent, 0, &data)?;
                cell.commit(None)?;
                assert_eq!(read(&cell, extent, 0, BLOCK)?, data);
                Ok(())
            }
            Surface::Peer => match services.peer_part(0) {
                Err(status) if status.code() == tonic::Code::NotFound => Ok(()),
                other => Err(Failure::Other(format!("missing peer part: {other:?}"))),
            },
        }
    }
}

#[test]
fn managed_surfaces_recover_after_fault_windows() {
    let mut accepts = Rule::descriptors()
        .threads(the_daemons())
        .only(|(call, _)| [libc::SYS_accept, libc::SYS_accept4].contains(&call.nr));
    for (_, errors) in &mut accepts.calls {
        *errors = vec![libc::EMFILE];
    }
    let full = Rule::no_space().threads(the_daemons());
    let stall = Rule::stalled_disk().threads(the_daemons());
    let io_error = Rule::failing_disk().threads(the_daemons());
    // The S3 service and its proxy represent a remote machine. Only
    // threads started after installation inherit the daemon's filter.
    let bucket = Bucket::host();
    let injector = Injector::install([&accepts, &full, &io_error, &stall], fault_injection::seed());
    injector.exempt();
    let services = Arc::new(Services::start());
    let prove = |round: usize| {
        for &surface in Surface::ALL {
            let services = services.clone();
            let result = exempt_within(&injector, HEALED_WITHIN, move || {
                Rig::probe(&services, surface, round)
            });
            assert_eq!(result, Ok(()), "round {round}, {surface:?}");
        }
        services.honest(round as u64 + 1).unwrap();
    };
    prove(0);
    for (index, (rule, expected)) in [
        (Some(accepts), Some(Errno::EMFILE)),
        (Some(full.under(services.dir.path())), Some(Errno::ENOSPC)),
        (Some(io_error.under(services.dir.path())), Some(Errno::EIO)),
        (Some(stall.under(services.dir.path())), None),
        (None, Some(Errno::EIO)),
    ]
    .into_iter()
    .enumerate()
    {
        let before = bucket.proxy.counts().requests;
        let window = rule.map(|r| injector.fault(r));
        if window.is_none() {
            bucket.proxy.set_mode(Mode::INTERNAL);
        }
        let probes: Vec<_> = Surface::ALL
            .iter()
            .map(|&surface| {
                let (injector, services) = (injector.clone(), services.clone());
                std::thread::spawn(move || {
                    injector.exempt();
                    (surface, Rig::probe(&services, surface, 100 + index))
                })
            })
            .collect();
        if let Some(window) = window {
            until("managed service fault", &window, &injector, || window.failed().total() > 0);
            std::thread::sleep(Duration::from_millis(150));
            window.end();
        } else {
            assert!(
                eventually(HEALED_WITHIN, Poll::Sleep(10), || bucket.proxy.counts().requests
                    != before),
                "no bucket request during outage"
            );
            bucket.proxy.set_mode(Mode::Serve);
        }
        let results = super::within(ANSWERED_WITHIN, move || {
            probes.into_iter().map(|p| p.join().unwrap()).collect::<Vec<_>>()
        })
        .expect("managed calls hung");
        for (surface, result) in results {
            match result {
                Ok(()) => {}
                Err(Failure::Errno(errno)) => {
                    assert_eq!(Some(errno), expected, "window {index}, {surface:?}");
                }
                Err(Failure::Other(message)) if matches!(surface, Surface::MemoryBackend) => {
                    // A one-shot VM listener reports accept errors to its owner.
                    assert_eq!(expected, Some(Errno::EMFILE));
                    assert!(message.contains("accepting: Too many open files"), "{message}");
                }
                // Peer responses carry gRPC statuses instead of a host errno.
                Err(Failure::Other(message)) => {
                    assert!(
                        expected.is_some() && matches!(surface, Surface::Peer),
                        "window {index}, {surface:?}: {message}"
                    );
                }
            }
        }
        prove(index + 1);
    }
    Arc::into_inner(services).expect("all probes joined").finish();
}
