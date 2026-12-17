// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Migration target tests.

use super::*;

/// Board 5374: a peer's path names a file in the staging directory only as names joined by
/// `/`; an absolute one, one through `..` or `.`, an empty one or one with an empty name, none.
#[test]
fn peers_paths_stay_in_their_staging_directory() {
    let staged = Path::new("/cells/.cell.migrating-1");
    assert_eq!(within(staged, "segments/a.0"), Some(staged.join("segments/a.0")));
    for path in ["", "/etc/passwd", "../x", "a/../../x", "a//b", "./a", "a/.", "a/"] {
        assert_eq!(within(staged, path), None, "{path:?}");
    }
}

/// Board 8447: a peer's `to` names a cell's path only as a name directly in the directory
/// of migrated cells, as its path resolves: an absolute path elsewhere, a relative one, one
/// through `.` or `..`, deeper, of a name a staging's, or too long, the directory itself, a
/// path of another directory sharing its name's start, none.
#[test]
fn peers_cell_paths_are_new_names_in_the_directory_of_migrated_cells() {
    let root = Path::new("/cells/migrated");
    let longest = "n".repeat(NAME_MOST);
    for name in ["vm1", "a.b", "-x", longest.as_str()] {
        let to = format!("/cells/migrated/{name}");
        assert_eq!(cell_path(root, &to), Some(root.join(name)), "{to:?}");
    }
    let too_long = format!("/cells/migrated/{longest}n");
    for to in [
        "",
        "vm1",
        "cells/migrated/vm1",
        "/cells/migrated",
        "/cells/migrated/",
        "/cells/migrated/.",
        "/cells/migrated/..",
        "/cells/migrated/../x",
        "/cells/migrated/./x",
        "/cells/migrated/a/b",
        "/cells/migrated/a/",
        "/cells/migrated//a",
        "/cells/migrated/.a.migrating-1",
        "/cells/migrated/a\0b",
        "/cells/migratedx",
        "/cells/migrated-other/a",
        "/etc/systemd/system/cladefsd.service.d",
        "//cells/migrated/a",
        too_long.as_str(),
    ] {
        assert_eq!(cell_path(root, to), None, "{to:?}");
    }
}

/// Board 8451: what a peer stages is counted in its staging directory's footprint as it is
/// written, 10,000 files of it, and admitted by the disk governor first: a file whose
/// length the disk has no room for, a peer's terabyte of holes, refused
/// (`RESOURCE_EXHAUSTED`) before it is made; dropping the staging gives its count back.
#[test]
fn what_peers_stage_is_counted_and_admitted() {
    use bucket_cell::host_disk::GRANULE;
    use tonic::Code;
    let dir = crate::tests::isolated_test_dir();
    let staged = dir.path().join("cell.migrating-1");
    host_fs::create_dir(&staged).unwrap();
    let staging = local_cell::HostDir::new(&staged).unwrap();
    let footprint = staging.footprint().clone();
    let disk = footprint.disk().unwrap().clone();
    let before = disk.cells.bytes();
    let piece = |path: String, len: u64| MigrateFileRequest {
        migration: 1,
        path,
        offset: 0,
        bytes: vec![7; 100],
        len,
        holes: Vec::new(),
    };
    const FILES: u64 = 10_000;
    for file in 0..FILES {
        write(&staging, piece(format!("extents/{file}"), 100)).unwrap();
    }
    // Each file a granule, and its directory.
    assert_eq!(footprint.bytes(), (FILES + 1) * GRANULE);
    assert_eq!(disk.cells.bytes() - before, (FILES + 1) * GRANULE);
    disk.govern(disk.cells.bytes() + (64 << 20), 0, false);
    let refused = write(&staging, piece("huge".into(), 128 << 20)).unwrap_err();
    assert_eq!(refused.code(), Code::ResourceExhausted, "{refused:?}");
    assert!(!staged.join("huge").exists(), "a file refused made");
    write(&staging, piece("small".into(), 1 << 20)).unwrap();
    assert_eq!(std::fs::metadata(staged.join("small")).unwrap().len(), 1 << 20);
    disk.govern(u64::MAX, 0, false);
    drop(staging);
    futures::executor::block_on(drop_staged(cladefs_core::Host::process().local(), &staged))
        .unwrap();
    assert!(!staged.exists());
    assert_eq!(disk.cells.bytes(), before);
}

/// The daemon's environment of a test of a target's prepares, in `dir`: its bucket in
/// memory, its ephemeral cells' directory, and `dir`, as it resolves, its directory of
/// migrated cells, which it answers.
fn target_host(daemon: &Daemon, dir: &Path) -> (Arc<ephemeral_host::Host>, PathBuf) {
    let root = host_fs::canonicalize(dir).unwrap();
    // SAFETY: nextest runs each test in a process of its own, whose other threads don't
    // read the environment yet.
    unsafe {
        std::env::set_var("CLADEFSD_BUCKET", "memory:///cells");
        std::env::set_var("CLADEFSD_TOKEN", "1");
    }
    daemon.configure_disks(std::slice::from_ref(&root)).unwrap();
    let _ =
        cladefs_core::bucket::set_kms_on(&daemon.host, Arc::new(extent_keys::testing::KnownKms));
    let cells_root = daemon.disk_pool().unwrap().cell_roots().into_iter().next().unwrap();
    (
        futures::executor::block_on(ephemeral_host::open_on(
            &daemon.host,
            &cells_root.join("ephemeral"),
        ))
        .unwrap(),
        cells_root,
    )
}

/// A prepare of migration `migration` of cell 1/7, of 1/2's segment 3, to `to`, as a
/// source of this build in this host's bucket asks it.
fn prepare_of(migration: u64, to: &Path) -> MigratePrepareRequest {
    MigratePrepareRequest {
        migration,
        tenant: 1,
        cell: 7,
        parent_tenant: 1,
        parent_cell: 2,
        at: 3,
        parent_epoch: 1,
        bucket: "memory:///cells".into(),
        to: to.display().to_string(),
        epoch: 1,
        #[allow(deprecated)]
        formats: String::new(),
        versions: Some(crate::peers::current_formats()),
        #[allow(deprecated)]
        bucket_backed: false,
        site: String::new(),
        streaming_migrate_file: true,
    }
}

#[test]
fn idle_reaping_skips_a_busy_cell_and_retries_it_later() {
    let daemon = Daemon::new();
    let dir = tempfile::tempdir().unwrap();
    let (host, root) = target_host(&daemon, dir.path());
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let busy = root.join("busy");
        prepare(&daemon, prepare_of(1, &busy)).await.unwrap();
        let mut other = prepare_of(2, &root.join("other"));
        other.cell = 8;
        prepare(&daemon, other).await.unwrap();
        let key = crate::cells::cell_dir_key(&busy);
        let held = daemon.table.try_hold(&key).unwrap();
        tokio::time::timeout(Duration::from_secs(3), reap_idle(&daemon, Duration::ZERO))
            .await
            .expect("one busy cell held up the sweep")
            .unwrap();
        assert!(host.receiving(1).await.unwrap().is_some());
        assert!(host.receiving(2).await.unwrap().is_none());
        drop(held);
        reap_idle(&daemon, Duration::ZERO).await.unwrap();
        assert!(host.receiving(1).await.unwrap().is_none());
    });
}

/// Boards 8443, 8447 and 8455: a prepare naming what this host is not is refused before
/// anything is noted, made or opened: formats not its own, an older build's naming none
/// among them (`FAILED_PRECONDITION`); a bucket not its own, a `file://` directory not
/// made by it, nor any of 10,000 others opened (`FAILED_PRECONDITION`); a `to` not a new
/// name in its directory of migrated cells, a link in it to elsewhere and a path through
/// a link to it among them (`INVALID_ARGUMENT`), or a name there already, the link to
/// nowhere among them (`ALREADY_EXISTS`).
#[test]
fn prepares_naming_what_this_host_is_not_are_refused_first() {
    use tonic::Code;
    let daemon = Daemon::new();
    let dir = tempfile::tempdir().unwrap();
    let (host, root) = target_host(&daemon, dir.path());
    let outside = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(outside.path(), root.join("link")).unwrap();
    std::os::unix::fs::symlink(root.join("nowhere"), root.join("dangling")).unwrap();
    let alias = outside.path().join("alias");
    std::os::unix::fs::symlink(&root, &alias).unwrap();
    let listed = |dir: &Path| -> Vec<String> {
        let mut names: Vec<String> = host_fs::read_dir(dir)
            .unwrap()
            .map(|found| found.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };
    let (before, opened) =
        (listed(&root), cladefs_core::host_cell::buckets_opened_on(&daemon.host));
    let refused = |request: MigratePrepareRequest| {
        let prepared = futures::executor::block_on(prepare(&daemon, request));
        prepared.map_err(|status| (status.code(), status.message().to_owned()))
    };
    let cell = root.join("vm");
    let ours = crate::peers::current_formats();
    let other = |versions: Option<crate::peers::proto::Formats>| MigratePrepareRequest {
        versions,
        ..prepare_of(0x11, &cell)
    };
    assert_eq!(
        refused(other(None)),
        Err((
            Code::FailedPrecondition,
            "migration 11: the source named no format versions (older build): refused".to_owned()
        ))
    );
    // Review 868 #5097: an older source that does not advertise streaming `MigrateFile`
    // is refused at `MigratePrepare` before any file transfer begins.
    assert_eq!(
        refused(MigratePrepareRequest { streaming_migrate_file: false, ..prepare_of(0x11, &cell) }),
        Err((
            Code::FailedPrecondition,
            "migration 11: source does not support streaming MigrateFile (older build): refused"
                .to_owned()
        ))
    );
    for (versions, family) in [
        (crate::peers::proto::Formats { cell_directory: 15, ..ours }, "cell directory version 15"),
        (crate::peers::proto::Formats { cell_records: 99, ..ours }, "cell records version 99"),
        (crate::peers::proto::Formats { extent_frame: 2, ..ours }, "extent frame version 2"),
        (crate::peers::proto::Formats { bucket_layout: 1, ..ours }, "bucket layout version 1"),
    ] {
        let (code, message) = refused(other(Some(versions))).unwrap_err();
        assert_eq!(code, Code::FailedPrecondition, "{family}: {message}");
        assert!(message.contains(family), "{family} not in {message:?}");
    }
    let made = outside.path().join("made");
    let file = format!("file://{}/", made.display());
    let buckets = (0..10_000).map(|bucket| format!("memory:///other{bucket}"));
    for bucket in [file, "memory:///cells/".to_owned()].into_iter().chain(buckets) {
        let request = MigratePrepareRequest { bucket, ..prepare_of(0x13, &cell) };
        assert_eq!(
            refused(request),
            Err((
                Code::FailedPrecondition,
                "migration 13: its bucket is not this host's".to_owned()
            ))
        );
    }
    assert!(!made.exists(), "the file bucket's directory made");
    assert_eq!(cladefs_core::host_cell::buckets_opened_on(&daemon.host), opened, "buckets opened");
    let out = outside.path().join("x");
    for to in [
        out.clone(),
        root.clone(),
        root.join("link").join("x"),
        alias.join("x"),
        root.join("a/b"),
        root.join(".vm.migrating-1"),
        root.join("ephemeral").join("cells"),
    ] {
        let message = format!(
            "migration 15: {:?} is no new name in {}",
            to.display().to_string(),
            root.display()
        );
        assert_eq!(
            refused(prepare_of(0x15, &to)),
            Err((Code::InvalidArgument, message)),
            "{}",
            to.display()
        );
    }
    for name in ["link", "dangling", "ephemeral"] {
        let to = root.join(name);
        assert_eq!(
            refused(prepare_of(0x17, &to)),
            Err((Code::AlreadyExists, format!("{} is there", to.display()))),
            "{name}"
        );
    }
    assert_eq!(futures::executor::block_on(host.entries()).unwrap(), vec![], "nothing noted");
    assert_eq!(listed(&root), before, "nothing made");
    assert_eq!(listed(outside.path()), vec!["alias".to_owned()], "nothing made");
}

/// The inverse of an immediate retry after a refusal. If the timer
/// wins, the worker still owns staging and the next Prepare must wait.
#[test]
fn timed_out_retirement_fences_the_child_through_detached_cleanup() {
    let daemon = Daemon::new();
    let dir = tempfile::tempdir().unwrap();
    let (_host, root) = target_host(&daemon, dir.path());
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let cell = root.join("vm");
    let child = CellId { tenant: 1, id: 7 };
    runtime.block_on(prepare(&daemon, prepare_of(1, &cell))).unwrap();
    let blocked = daemon.migrations.before_retire_reply.try_lock().unwrap();
    let error = runtime.block_on(async {
        // Only the caller's clock advances. The daemon runs the
        // DELETE and staging cleanup on its own runtime.
        tokio::time::pause();
        let result = give_up(daemon.clone(), 1).await;
        tokio::time::resume();
        result.unwrap_err()
    });
    assert_eq!(error.code(), tonic::Code::Unavailable);
    assert!(error.message().contains("timed out"), "{error}");
    let retry = runtime.block_on(prepare(&daemon, prepare_of(2, &cell)));
    assert_eq!(retry.unwrap_err().code(), tonic::Code::Unavailable);
    assert!(staging(&cell, 1).is_dir());
    drop(blocked);
    until("retirement did not finish", || !daemon.migrations.is_retiring(child));
    assert!(!staging(&cell, 1).exists());
    runtime.block_on(prepare(&daemon, prepare_of(2, &cell))).unwrap();
    runtime.block_on(abort(&daemon, MigrateAbortRequest { migration: 2 })).unwrap();
}

/// Board 8455: a hand-over naming every file it staged whole is refused if the cell they
/// make does not open as the cell prepared: a cell directory of another build's format,
/// its description's first line another, which its first opening would refuse (`ENOTSUP`)
/// once its source let go of it; and one whose description, of the cell prepared and this
/// format, is longer than a description is, which the check reads not (board 8455's
/// review: a staged file's length is the peer's to name). Nothing goes into place, and
/// what it took goes, its reference and entry with it.
#[test]
fn hand_overs_of_cells_that_do_not_open_are_refused() {
    let daemon = Daemon::new();
    let dir = tempfile::tempdir().unwrap();
    let (host, root) = target_host(&daemon, dir.path());
    // Its writes of a file's pieces run off a runtime's workers.
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    let runtime = runtime.unwrap();
    let other = b"cladefs extent store 15\nblock_size 4096\ncell 1/7\n".to_vec();
    let child = CellId { tenant: 1, id: 7 };
    let long = format!(
        "{}{}\nblock_size 4096\ncell {child}\ncapacity 4096\nbucket memory:///cells\n\
         ephemeral yes\npadding {}\n",
        local_cell::DESCRIPTION_HEADER,
        local_cell::FORMAT.current,
        "x".repeat(64 << 10)
    );
    // Let the next Prepare run while the worker that sent the first
    // refusal is still alive. Its reply must already release the child.
    let _pause = daemon.migrations.after_retire_reply.try_lock().unwrap();
    for (migration, bytes) in [(0x21, other), (0x23, long.into_bytes())] {
        let len = bytes.len() as u64;
        let cell = root.join("vm");
        let prepared = runtime.block_on(prepare(&daemon, prepare_of(migration, &cell)));
        let (incarnation, token) = prepared.unwrap();
        let staged = staging(&cell, migration);
        assert!(staged.is_dir());
        let crc = Some(extent_frame::crc(&bytes));
        let path = local_cell::DESCRIPTION.to_owned();
        let holes = Vec::new();
        let piece = MigrateFileRequest { migration, path, offset: 0, bytes, len, holes };
        runtime.block_on(file(&daemon, piece)).unwrap();
        let path = local_cell::DESCRIPTION.to_owned();
        let files = vec![FileDigest { path, len, crc }];
        let request = MigrateHandOverRequest {
            migration,
            incarnation,
            files,
            token,
            #[allow(deprecated)]
            placement_token: None,
            #[allow(deprecated)]
            bucket_backed: false,
        };
        let answered = runtime.block_on(hand_over(&daemon, request)).map_err(|s| s.code());
        assert_eq!(answered, Ok(false), "{migration:x}");
        assert!(!cell.exists(), "taken into place");
        assert!(!staged.exists(), "what it took kept");
        assert_eq!(futures::executor::block_on(host.entries()).unwrap(), vec![], "its entry kept");
        assert!(!futures::executor::block_on(host.accepted(migration)).unwrap());
    }
}

/// `target::take_over` calls `ephemeral_host::not_its_on` BEFORE `prune_extra_files`: if a
/// buggy or untrusted peer stages a valid cell (`store` + `local-checkpoint`) and sends a
/// hand-over whose `files` list omits `local-checkpoint`, `not_its_on` passes on the
/// pre-pruned directory, `prune_extra_files` deletes `local-checkpoint`, the gutted
/// unopenable directory is renamed into place, and `hand_over` returns `Ok(true)` so the
/// source deletes the only live copy.
#[test]
fn hand_over_must_validate_after_pruning_unlisted_files() {
    let daemon = Daemon::new();
    let dir = tempfile::tempdir().unwrap();
    let (host, root) = target_host(&daemon, dir.path());
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let migration = 0x25;
    let cell = root.join("vm-gutted");
    let child = CellId { tenant: 1, id: 7 };
    let origin = Origin { parent: CellId { tenant: 1, id: 2 }, at: 3, epoch: 1 };
    let (incarnation, token) =
        runtime.block_on(prepare(&daemon, prepare_of(migration, &cell))).unwrap();

    let store_bytes = format!(
        "{}{}\nblock_size 4096\ncell {child}\ncapacity 4096\nbucket memory:///cells\n\
         ephemeral yes\n",
        local_cell::DESCRIPTION_HEADER,
        local_cell::FORMAT.current,
    )
    .into_bytes();
    let ckpt_bytes = make_checkpoint_bytes(child, origin);

    for (path, bytes) in [
        (local_cell::DESCRIPTION.to_owned(), store_bytes.clone()),
        (local_cell::LOCAL_CHECKPOINT.to_owned(), ckpt_bytes),
    ] {
        let len = bytes.len() as u64;
        let piece =
            MigrateFileRequest { migration, path, offset: 0, bytes, len, holes: Vec::new() };
        runtime.block_on(file(&daemon, piece)).unwrap();
    }

    // Omit `local-checkpoint` from the hand-over manifest so `prune_extra_files` deletes
    // it after `not_its_on` has already validated the unpruned staging directory.
    let files = vec![FileDigest {
        path: local_cell::DESCRIPTION.to_owned(),
        len: store_bytes.len() as u64,
        crc: Some(extent_frame::crc(&store_bytes)),
    }];
    let request = MigrateHandOverRequest {
        migration,
        incarnation,
        files,
        token,
        #[allow(deprecated)]
        placement_token: None,
        #[allow(deprecated)]
        bucket_backed: false,
    };
    let answered = runtime.block_on(hand_over(&daemon, request)).map_err(|s| s.code());
    assert_eq!(
        answered,
        Ok(false),
        "hand-over omitting required local-checkpoint must be refused rather than \
         pruning it after validation and accepting a corrupt cell (local-checkpoint \
         exists after rename: {})",
        cell.join(local_cell::LOCAL_CHECKPOINT).exists()
    );
    assert!(!cell.exists(), "corrupt cell directory must not be moved into place");
    assert!(!futures::executor::block_on(host.accepted(migration)).unwrap());
}

/// A malformed hole must refuse the entire piece, even after a valid hole in the list.
#[test]
fn invalid_holes_are_refused_before_staged_files_change() {
    use local_cell::{Dir as _, File as _};

    let daemon = Daemon::new();
    let dir = tempfile::tempdir().unwrap();
    let (_host, root) = target_host(&daemon, dir.path());
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let (migration, cell) = (0x29, root.join("vm"));
    runtime.block_on(prepare(&daemon, prepare_of(migration, &cell))).unwrap();
    let staged = staging(&cell, migration);
    let path = "segments/one";
    let len = 8192;
    let piece = |path: &str, value, holes| MigrateFileRequest {
        migration,
        path: path.to_owned(),
        offset: 0,
        bytes: vec![value; len as usize],
        len,
        holes,
    };
    runtime.block_on(file(&daemon, piece(path, 7, Vec::new()))).unwrap();
    let first = Range { offset: 0, len: 4096 };
    let short = Range { offset: len, len: 1 };
    let excess = vec![first.clone(); HOLES_MOST + 1];
    for holes in [
        vec![first.clone(), short.clone()],
        vec![first.clone(), Range { offset: 1, len: u64::MAX }],
        vec![first.clone(), Range { offset: len - 1, len: 2 }],
        vec![first.clone(), Range { offset: 0, len: 0 }],
        excess,
    ] {
        let refused = runtime.block_on(file(&daemon, piece(path, 9, holes))).unwrap_err();
        assert_eq!(refused.code(), tonic::Code::InvalidArgument, "{refused:?}");
        let staging = staging_dir(&daemon, migration, &staged).unwrap();
        let mut bytes = vec![0; len as usize];
        let written = staging.open(path, false).unwrap();
        assert_eq!(written.size().unwrap(), len);
        written.read_at(&mut bytes, 0).unwrap();
        assert_eq!(bytes, vec![7; len as usize]);
    }
    let refused = runtime.block_on(file(&daemon, piece("new/two", 9, vec![short]))).unwrap_err();
    assert_eq!(refused.code(), tonic::Code::InvalidArgument);
    assert!(!staged.join("new").exists());

    let mut punch = piece(path, 0, vec![Range { offset: 4096, len: 4096 }]);
    punch.bytes.clear();
    runtime.block_on(file(&daemon, punch)).unwrap();
    let staging = staging_dir(&daemon, migration, &staged).unwrap();
    let mut bytes = vec![0; len as usize];
    staging.open(path, false).unwrap().read_at(&mut bytes, 0).unwrap();
    assert_eq!(&bytes[..4096], &[7; 4096]);
    assert_eq!(&bytes[4096..], &[0; 4096]);
}

/// The cell 1/7's locks held, by requests of its migrations and those waiting for it.
fn holders(daemon: &Daemon) -> usize {
    let child = CellId { tenant: 1, id: 7 };
    daemon.migrations.taking.lock().unwrap().get(&child).map_or(0, Arc::strong_count)
}

/// Waits until `done` holds, 30 s at most.
fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(std::time::Instant::now() < deadline, "{what}");
        std::thread::yield_now();
    }
}

/// Builds real `KnownKms`-wrapped `EphemeralKeys` bytes and matching `Ring` for `child`
/// (forked from `origin` if `Some`, or standalone if `None`), so keyed verification
/// (`open_ephemeral_ring` + `LocalCheckpoint::decode_under` + `Parts::of_suffix`) works
/// end-to-end in unit tests (review 402 #2453).
fn make_ephemeral_keys(
    child: CellId,
    origin: Option<Origin>,
) -> (Vec<u8>, Arc<bucket_cell::keys::Ring>) {
    let kms = extent_keys::testing::KnownKms;
    let kek_secret = extent_frame::Secret::from_bytes(&[0x22u8; 32]);
    let wrapped =
        futures::executor::block_on(extent_keys::kms::Kms::wrap(&kms, child.tenant, &kek_secret))
            .unwrap();
    let kek = bucket_cell::keys::Kek { generation: 1, wrapped };
    let dek_secret = extent_frame::Secret::from_bytes(&[0x33u8; 32]);
    let dek = bucket_cell::keys::wrap_dek((&kek_secret, kek.generation), child, 1, &dek_secret);
    let inherited = origin
        .map(|o| {
            let parent_dek = extent_frame::Secret::from_bytes(&[0x44u8; 32]);
            vec![bucket_cell::keys::wrap_inherited(
                (&kek_secret, kek.generation),
                child,
                o.parent,
                1,
                &parent_dek,
            )]
        })
        .unwrap_or_default();
    let promote = bucket_cell::lifecycle::PromoteKeys {
        owner: 1,
        kek: Some(kek),
        deks: vec![dek],
        inherited,
    };
    let encoded = local_cell::upload::encode_ephemeral_keys_for_test(&promote);
    let ring = bucket_cell::keys::Ring::writing_under(child, dek_secret);
    (encoded, ring)
}

/// Encodes a valid, key-authenticated ephemeral `local-checkpoint` whose parent matches
/// `origin`, for unit tests that stage synthetic ephemeral cell files (board 15174,
/// review 402 #2453).
fn make_checkpoint_bytes(child: CellId, origin: Origin) -> Vec<u8> {
    let dir = local_cell::MemDir::new();
    let (encoded_keys, keys) = make_ephemeral_keys(child, Some(origin));
    let state = bucket_cell::State::of(child, bucket_cell::recovery::Extents::new());
    let parent =
        local_cell::Parent { cell: origin.parent, version: 1, at: origin.at, epoch: origin.epoch };
    let checkpoint = local_cell::LocalCheckpoint::fork(parent, &state, encoded_keys);
    let desc = local_cell::Description { block_size: 4096, capacity: 4096, cell: child };
    local_cell::LocalCell::make_ephemeral(
        &dir,
        desc,
        Some("memory:///cells"),
        Some(bucket_cell::cell::Kind::RemovedFxfs),
        &checkpoint,
        keys.encrypting(),
        |_| Ok(()),
    )
    .unwrap();
    dir.files()
        .into_iter()
        .find(|(path, _)| path == local_cell::LOCAL_CHECKPOINT)
        .expect("local-checkpoint written")
        .1
}

/// Codex's review of board 8577 (hotbed review 83; board 5372): a migration accepted is
/// never given up. An abort waiting behind a hand-over that accepts the migration, whose
/// noting of the cell taken then fails (failpoint `migration::noting_taken`), its entry a
/// migration's still, gave up the cell taken into place, the one copy once its source heard
/// the hand-over accepted again. It is noted taken instead, and accepted again.
#[test]
fn migrations_accepted_are_never_given_up() {
    use std::sync::Barrier;
    use tonic::Code;
    let daemon = Daemon::new();
    let dir = tempfile::tempdir().unwrap();
    let (host, root) = target_host(&daemon, dir.path());
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let (migration, cell) = (0x43, root.join("vm"));
    let request = stage_handover(&runtime, &daemon, migration, &cell);
    let child = CellId { tenant: 1, id: 7 };
    let (entered, release) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
    let (entering, releasing) = (entered.clone(), release.clone());
    fail::cfg_callback("migration::accepting", move || {
        entering.wait();
        releasing.wait();
    })
    .unwrap();
    fail::cfg("migration::noting_taken", "1*return").unwrap();
    let d = Arc::clone(&daemon);
    let req = request.clone();
    let handing = runtime.spawn(async move { hand_over(&d, req).await });
    entered.wait();
    let d = Arc::clone(&daemon);
    let aborting = runtime.spawn(async move { abort(&d, MigrateAbortRequest { migration }).await });
    until("the abort never waited behind the hand-over", || holders(&daemon) == 3);
    fail::remove("migration::accepting");
    release.wait();
    let handed = runtime.block_on(handing).unwrap().map_err(|status| status.code());
    let aborted = runtime.block_on(aborting).unwrap().map_err(|status| status.code());
    fail::remove("migration::noting_taken");
    assert_eq!(handed, Err(Code::Internal), "its noting of the cell taken failing");
    assert_eq!(aborted, Ok(()));
    assert!(futures::executor::block_on(host.accepted(migration)).unwrap());
    assert!(cell.exists(), "the cell accepted, given up");
    let noted = futures::executor::block_on(host.entry(child)).unwrap();
    assert!(matches!(noted, Some(Entry { migrating: None, .. })), "{noted:?}");
    let again = runtime.block_on(hand_over(&daemon, request)).map_err(|status| status.code());
    assert_eq!(again, Ok(true));
    assert!(cell.exists());
}

fn stage_handover(
    runtime: &tokio::runtime::Runtime,
    daemon: &Arc<Daemon>,
    migration: u64,
    cell: &Path,
) -> MigrateHandOverRequest {
    let prepared = runtime.block_on(prepare(daemon, prepare_of(migration, cell)));
    let (incarnation, token) = prepared.unwrap();
    let child = CellId { tenant: 1, id: 7 };
    let origin = Origin { parent: CellId { tenant: 1, id: 2 }, at: 3, epoch: 1 };
    let description = format!(
        "{}{}\nblock_size 4096\ncell {child}\ncapacity 4096\nbucket memory:///cells\n\
         ephemeral yes\n",
        local_cell::DESCRIPTION_HEADER,
        local_cell::FORMAT.current,
    )
    .into_bytes();
    let (len, crc) = (description.len() as u64, Some(extent_frame::crc(&description)));
    let path = local_cell::DESCRIPTION.to_owned();
    let holes = Vec::new();
    let bytes = description;
    let piece = MigrateFileRequest { migration, path, offset: 0, bytes, len, holes };
    runtime.block_on(file(daemon, piece)).unwrap();
    let ckpt = make_checkpoint_bytes(child, origin);
    let (ckpt_len, ckpt_crc) = (ckpt.len() as u64, Some(extent_frame::crc(&ckpt)));
    runtime
        .block_on(file(
            daemon,
            MigrateFileRequest {
                migration,
                path: local_cell::LOCAL_CHECKPOINT.to_owned(),
                offset: 0,
                bytes: ckpt,
                len: ckpt_len,
                holes: Vec::new(),
            },
        ))
        .unwrap();
    let files = vec![
        FileDigest { path: local_cell::DESCRIPTION.to_owned(), len, crc },
        FileDigest { path: local_cell::LOCAL_CHECKPOINT.to_owned(), len: ckpt_len, crc: ckpt_crc },
    ];
    MigrateHandOverRequest {
        migration,
        incarnation,
        files,
        token,
        #[allow(deprecated)]
        placement_token: None,
        #[allow(deprecated)]
        bucket_backed: false,
    }
}

/// No source retry. Fail the transfer, then the journal directory
/// sync after rename. The reaper must finish both visible states.
#[test]
fn accepted_recovery_retries_transfer_and_journal_sync() {
    let daemon = Daemon::new();
    let dir = tempfile::tempdir().unwrap();
    let (host, root) = target_host(&daemon, dir.path());
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let migration = 0x43;
    let child = CellId { tenant: 1, id: 7 };
    let request = stage_handover(&runtime, &daemon, migration, &root.join("vm"));
    runtime.block_on(async {
        let mut other = prepare_of(0x44, &root.join("other"));
        other.cell = 8;
        prepare(&daemon, other).await.unwrap();
        fail::cfg("ephemeral_host::transfer_promotion", "return").unwrap();
        let err = hand_over(&daemon, request).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unavailable);
        reap_idle(&daemon, Duration::ZERO).await.unwrap();
        assert!(host.receiving(migration).await.unwrap().is_some());
        assert!(host.receiving(0x44).await.unwrap().is_none());
        fail::remove("ephemeral_host::transfer_promotion");

        fail::cfg("ephemeral_host::entry_renamed", "return").unwrap();
        reap_idle(&daemon, Duration::ZERO).await.unwrap();
        fail::remove("ephemeral_host::entry_renamed");
        assert!(host.entry(child).await.unwrap().unwrap().migrating.is_none());
        assert!(daemon.migrations.incoming.lock().unwrap().active.contains_key(&child));

        reap_idle(&daemon, Duration::ZERO).await.unwrap();
        for requested in [0, migration] {
            let done = tokio::time::timeout(
                Duration::from_secs(2),
                wait_hand_over_on(&daemon, child, requested),
            )
            .await
            .expect("accepted waiters stranded after journal sync failure")
            .unwrap();
            assert_eq!(done.migration, migration);
            assert_eq!(done.cell, child);
        }
    });
}

/// Board 5374: a hand-over naming a file outside its staging directory lacks it, as named,
/// rather than reading what is there: `/dev/zero` of 0 bytes, read to its end, had no end.
#[test]
fn hand_overs_naming_files_outside_lack_them() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("kept"), b"x").unwrap();
    let digest = |path: &str, len| FileDigest { path: path.to_owned(), len, crc: None };
    assert_eq!(futures::executor::block_on(lacking(dir.path(), &[digest("kept", 1)])), None);
    assert_eq!(
        futures::executor::block_on(lacking(
            dir.path(),
            &[digest("kept", 1), digest("/dev/zero", 0)]
        )),
        Some("\"/dev/zero\" leaves the cell".to_owned())
    );
}

/// Board 5997: streaming `crc_of` matches full-buffer `extent_frame::crc` across empty,
/// unaligned, and multi-chunk files, and `target::write` writes bypassing the host OS page
/// cache (failing hard when `direct::bypass` is refused).
#[test]
fn streaming_crc_and_direct_target_write() {
    let dir = tempfile::tempdir().unwrap();
    let staging = local_cell::HostDir::new(dir.path()).unwrap();
    for len in [0usize, 13, 4096, 4097, CRC_CHUNK, CRC_CHUNK * 2 + 123] {
        let data: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(31) ^ (i >> 5)) as u8).collect();
        let name = format!("f-{len}");
        let request = MigrateFileRequest {
            migration: 1,
            path: name.clone(),
            offset: 0,
            bytes: data.clone(),
            len: len as u64,
            holes: Vec::new(),
        };
        write(&staging, request).unwrap();
        let path = dir.path().join(&name);
        assert_eq!(std::fs::read(&path).unwrap(), data, "len {len}");
        assert_eq!(
            futures::executor::block_on(crc_of(&path)).unwrap(),
            extent_frame::crc(&data),
            "crc len {len}"
        );
    }
    // Refused when the filesystem cannot bypass the host OS page cache.
    fail::cfg("direct::bypass", "return").unwrap();
    let err_crc = futures::executor::block_on(crc_of(&dir.path().join("f-13")));
    let err_write = write(
        &staging,
        MigrateFileRequest {
            migration: 1,
            path: "refused".to_owned(),
            offset: 0,
            bytes: b"hello".to_vec(),
            len: 5,
            holes: Vec::new(),
        },
    );
    fail::cfg("direct::bypass", "off").unwrap();
    assert!(err_crc.is_err(), "crc_of must fail hard without page-cache bypass");
    assert!(err_write.is_err(), "target::write must fail hard without page-cache bypass");
    // Hostile peer offsets that would overflow `direct::write_at`'s block rounding are
    // rejected cleanly with InvalidArgument rather than panicking.
    for (bad_offset, bad_len) in
        [(u64::MAX, 1), (u64::MAX - 10, 1), (i64::MAX as u64, 1), (0, u64::MAX)]
    {
        let status = write(
            &staging,
            MigrateFileRequest {
                migration: 1,
                path: "bad-offset".to_owned(),
                offset: bad_offset,
                bytes: vec![1],
                len: bad_len,
                holes: Vec::new(),
            },
        )
        .unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument, "{bad_offset} {bad_len}");
    }
}

/// Board 5376, board 11530: `prune_extra_files` removes staged files not listed in the
/// hand-over manifest (including planted daemon control files like `migrating` or
/// `store.deleted`) while keeping all listed files intact.
#[test]
fn prune_extra_files_removes_only_unlisted_staged_files() {
    let dir = tempfile::tempdir().unwrap();
    let seg_dir = dir.path().join("segments/1");
    host_fs::create_dir_all(&seg_dir).unwrap();
    std::fs::write(dir.path().join("store"), b"desc").unwrap();
    std::fs::write(dir.path().join(MARKER), b"planted").unwrap();
    std::fs::write(dir.path().join("store.deleted"), b"planted").unwrap();
    std::fs::write(seg_dir.join("1"), b"uploaded-on-source").unwrap();
    std::fs::write(seg_dir.join("2"), b"still-unuploaded").unwrap();
    let keep = vec![
        FileDigest { path: "store".into(), len: 4, crc: None },
        FileDigest { path: "segments/1/2".into(), len: 16, crc: None },
    ];
    futures::executor::block_on(prune_extra_files(dir.path(), &keep)).unwrap();
    assert!(dir.path().join("store").exists());
    assert!(seg_dir.join("2").exists());
    assert!(!seg_dir.join("1").exists(), "stale pre-copied segment must be pruned");
    assert!(!dir.path().join(MARKER).exists());
    assert!(!dir.path().join("store.deleted").exists());
}

/// board 9316: `target::write` refuses oversized sparse files (such as a 1 TiB sparse
/// `local-checkpoint`) with `InvalidArgument` before touching disk.
#[test]
fn target_write_refuses_oversized_migration_files() {
    let dir = tempfile::tempdir().unwrap();
    let host = local_cell::Host::new();
    let staging = local_cell::HostDir::new_on(&host, dir.path()).unwrap();
    let cases = [
        ("local-checkpoint", 1u64 << 40),
        ("local-checkpoint", local_cell::MAX_LOCAL_CHECKPOINT_BYTES + 4096),
        ("store", MAX_METADATA_FILE_BYTES + 4096),
        ("logs/1/0", local_cell::MAX_LOG_BYTES + 4096),
        ("segments/1/0", MAX_DATA_FILE_BYTES + 4096),
    ];
    for (path, len) in cases {
        let status = write(
            &staging,
            MigrateFileRequest {
                migration: 1,
                path: path.to_owned(),
                offset: 0,
                bytes: Vec::new(),
                len,
                holes: Vec::new(),
            },
        )
        .unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument, "{path} len={len}");
        assert!(!dir.path().join(path).exists(), "{path} must not be created");
    }
}

/// Creates a real standalone ephemeral cell at `src`, prepares `migration` of it to `to`
/// with `epoch`, stages all of its files via `file()`, and returns its `CellId` and the
/// corresponding `MigrateHandOverRequest`.
fn stage_real_ephemeral(
    daemon: &Arc<Daemon>,
    runtime: &tokio::runtime::Runtime,
    src: &Path,
    migration: u64,
    to: &Path,
    epoch: u64,
) -> (CellId, MigrateHandOverRequest) {
    let keeping = cladefs_core::host_cell::keeping_on(&daemon.host).unwrap();
    let child = runtime
        .block_on(cladefs_core::OpenCell::create_ephemeral_closed_on(
            &daemon.host,
            src,
            1 << 20,
            1,
            bucket_cell::cell::Kind::RemovedFxfs,
            &keeping,
        ))
        .unwrap();
    let req = MigratePrepareRequest {
        tenant: child.tenant,
        cell: child.id,
        epoch,
        ..prepare_of(migration, to)
    };
    let (incarnation, token) = runtime.block_on(prepare(daemon, req)).unwrap();
    for subdir in runtime.block_on(dirs(src)).unwrap() {
        let piece = MigrateFileRequest {
            migration,
            path: format!("{subdir}/"),
            offset: 0,
            bytes: Vec::new(),
            len: 0,
            holes: Vec::new(),
        };
        runtime.block_on(file(daemon, piece)).unwrap();
    }
    let digests = runtime.block_on(named(src)).unwrap();
    for digest in &digests {
        let bytes = std::fs::read(src.join(&digest.path)).unwrap();
        let piece = MigrateFileRequest {
            migration,
            path: digest.path.clone(),
            offset: 0,
            bytes,
            len: digest.len,
            holes: Vec::new(),
        };
        runtime.block_on(file(daemon, piece)).unwrap();
    }
    let hand_over_req = MigrateHandOverRequest {
        migration,
        incarnation,
        files: digests,
        token,
        #[allow(deprecated)]
        placement_token: None,
        #[allow(deprecated)]
        bucket_backed: false,
    };
    (child, hand_over_req)
}

/// Creates a real forked ephemeral cell at `src` (with a valid parent origin in its
/// `local-checkpoint`), prepares `migration` of it to `to` with `epoch`, stages all of its
/// files via `file()`, and returns its `CellId`, `Origin`, and `MigrateHandOverRequest`.
fn stage_forked_ephemeral(
    daemon: &Arc<Daemon>,
    runtime: &tokio::runtime::Runtime,
    host: &Arc<ephemeral_host::Host>,
    src: &Path,
    migration: u64,
    to: &Path,
    epoch: u64,
) -> (CellId, Origin, MigrateHandOverRequest) {
    let parent_dir = src.with_extension("parent");
    let child = runtime.block_on(async {
        let parent = cladefs_core::Opening::here_on(
            daemon.host.clone(),
            cladefs_core::ArenaChoice::BypassCache,
        )
        .unwrap()
        .create(&parent_dir, 1 << 20, cladefs_core::host_cell::CellOf::New(1))
        .await
        .unwrap();
        let parent_id = parent.cell();
        parent.commit(None).await.unwrap();
        let version = parent.make_version(None).await.unwrap();
        parent.wait_uploaded().await.unwrap();
        parent.close().await;
        crate::cells::fork_ephemeral_of_version(
            daemon,
            parent_id,
            version,
            src.to_path_buf(),
            Some(1),
        )
        .await
        .unwrap()
    });
    let entry =
        futures::executor::block_on(host.entry(child)).unwrap().expect("forked ephemeral entry");
    let origin = entry.origin;
    let bucket = entry.bucket;
    // Remove the source's journal entry on `host` since this test uses one `host`
    // instance to simulate the target receiving `child` from another host.
    futures::executor::block_on(host.forget(child)).unwrap();
    let req = MigratePrepareRequest {
        tenant: child.tenant,
        cell: child.id,
        parent_tenant: origin.parent.tenant,
        parent_cell: origin.parent.id,
        at: origin.at,
        parent_epoch: origin.epoch,
        bucket,
        epoch,
        ..prepare_of(migration, to)
    };
    let (incarnation, token) = runtime.block_on(prepare(daemon, req)).unwrap();
    for subdir in runtime.block_on(dirs(src)).unwrap() {
        let piece = MigrateFileRequest {
            migration,
            path: format!("{subdir}/"),
            offset: 0,
            bytes: Vec::new(),
            len: 0,
            holes: Vec::new(),
        };
        runtime.block_on(file(daemon, piece)).unwrap();
    }
    let digests = runtime.block_on(named(src)).unwrap();
    for digest in &digests {
        let bytes = std::fs::read(src.join(&digest.path)).unwrap();
        let piece = MigrateFileRequest {
            migration,
            path: digest.path.clone(),
            offset: 0,
            bytes,
            len: digest.len,
            holes: Vec::new(),
        };
        runtime.block_on(file(daemon, piece)).unwrap();
    }
    let hand_over_req = MigrateHandOverRequest {
        migration,
        incarnation,
        files: digests,
        token,
        #[allow(deprecated)]
        placement_token: None,
        #[allow(deprecated)]
        bucket_backed: false,
    };
    (child, origin, hand_over_req)
}

/// Reproducer: `target::take_over` renames `staged` into `entry.path` with no `migrating`
/// marker before `host.accept()`. If hand-over fails before `host.accept()` (or while it
/// is in flight), `Opening::open` opens the unaccepted `Receiving` cell without checking
/// `ephemeral_host`, accepts committed writes on the target, and then `abort` calls
/// `host.drop_moved`, silently destroying the target's committed writes while the source
/// retains ownership (split-brain + dirty data loss).
#[test]
fn unaccepted_receiving_cell_cannot_be_opened_and_wiped_on_abort() {
    let daemon = Daemon::new();
    let dir = tempfile::tempdir().unwrap();
    let (host, root) = target_host(&daemon, dir.path());
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();

    let m1 = 0x53;
    let cell = root.join("vm");
    let (child, _origin, hand_over_m1) =
        stage_forked_ephemeral(&daemon, &runtime, &host, &root.join("src"), m1, &cell, 1);

    // Fail right before `host.accept()` after `staged` has already been renamed into
    // `cell` (`root.join("vm")`) with no `migrating` marker.
    fail::cfg("migration::accepting", "1*panic").unwrap();
    let handed = runtime.block_on(hand_over(&daemon, hand_over_m1));
    fail::remove("migration::accepting");
    assert!(handed.is_err(), "hand-over must fail before acceptance");
    assert!(!futures::executor::block_on(host.accepted(m1)).unwrap(), "M1 must NOT be accepted");
    let entry =
        futures::executor::block_on(host.entry(child)).unwrap().expect("journal entry present");
    assert!(entry.receiving().is_some(), "entry must still be Migrating::Receiving");
    assert!(cell.exists(), "cell directory was already moved into place before accept");

    // Opening the unaccepted `Receiving` cell directory on the target MUST be refused
    // with EBUSY, both with the host's ephemeral journal and on a host started without
    // `CLADEFSD_EPHEMERAL` (forked ephemerals require ownership evidence in the host
    // journal, review 318 #1838 / review 319 #1846-#1849).
    let without_journal = cladefs_core::Host::new();
    let opened_no_journal = runtime.block_on(
        cladefs_core::Opening::here_on(without_journal, cladefs_core::ArenaChoice::BypassCache)
            .unwrap()
            .open(&cell),
    );
    assert_eq!(
        opened_no_journal.err().and_then(|err| err.errno()),
        Some(Errno::EBUSY),
        "unaccepted Receiving cell must be refused with EBUSY even without ephemeral journal"
    );
    // Control mutations (`DropCell`, `PlaceCell`) must also refuse an unaccepted
    // `Receiving` cell directory with `EBUSY` and leave the directory intact (review 323
    // #1893).
    assert_eq!(
        runtime.block_on(crate::cells::drop_here(&daemon, cell.clone())),
        Err(Errno::EBUSY),
        "DropCell must refuse an unaccepted Receiving cell with EBUSY"
    );
    assert_eq!(
        runtime.block_on(crate::cells::place(&daemon, cell.clone(), 99)).map_err(|e| e.errno),
        Err(Errno::EBUSY),
        "PlaceCell must refuse an unaccepted Receiving cell with EBUSY"
    );
    assert!(cell.exists(), "refused DropCell must leave Receiving cell directory intact");
    // A daemon restarted with a fresh ephemeral journal (missing the fork's ownership
    // entry) must refuse `PrepareEphemeralPromotion`, `PlaceCell`, and `DropCell` on an
    // intact fork with `EBUSY` (review 323 #1894, review 337 #2007).
    let fresh_daemon = Daemon::new();
    let fresh_journal_dir = dir.path().join("fresh-ephemeral");
    let _fresh_eph = futures::executor::block_on(ephemeral_host::open_on(
        &fresh_daemon.host,
        &fresh_journal_dir,
    ))
    .unwrap();
    let prep_fresh = runtime.block_on(crate::promote::prepare_on(&fresh_daemon, cell.clone(), 0));
    assert_eq!(
        prep_fresh.err().and_then(|s| crate::control::errno(&s)),
        Some(Errno::EBUSY),
        "PrepareEphemeralPromotion must refuse a fork with no journal entry with EBUSY"
    );
    assert_eq!(
        runtime.block_on(crate::cells::place(&fresh_daemon, cell.clone(), 99)).map_err(|e| e.errno),
        Err(Errno::EBUSY),
        "PlaceCell must refuse a fork with no journal entry"
    );
    assert_eq!(
        runtime.block_on(crate::cells::drop_here(&fresh_daemon, cell.clone())),
        Err(Errno::EBUSY),
        "DropCell must refuse an intact fork with no journal entry"
    );
    assert!(cell.exists(), "refused fresh-journal DropCell must leave intact fork alone");
    // Renewing a migration already marked retiring must fail with `NOT_FOUND` (review 330
    // #1955).
    mark_retiring(&daemon, m1);
    assert_eq!(
        renew(&daemon, m1).err().map(|s| s.code()),
        Some(tonic::Code::NotFound),
        "renew must return NOT_FOUND once retirement begins"
    );
    let opened = runtime.block_on(
        cladefs_core::Opening::here_on(daemon.host.clone(), cladefs_core::ArenaChoice::BypassCache)
            .unwrap()
            .open(&cell),
    );
    match opened {
        Ok(open_cell) => {
            runtime.block_on(async {
                open_cell.commit(Some(b"committed-on-target")).await.unwrap();
                open_cell.close().await;
            });
            runtime.block_on(abort(&daemon, MigrateAbortRequest { migration: m1 })).unwrap();
            panic!(
                "Opening::open succeeded on unaccepted Receiving cell {child}, committed \
                 writes, and subsequent abort deleted cell (exists={})",
                cell.exists()
            );
        }
        Err(err) => {
            assert_eq!(
                err.errno(),
                Some(Errno::EBUSY),
                "unaccepted Receiving cell must be refused with EBUSY, got: {err:#}"
            );
        }
    }
}

/// Reproducer: `target::take_over` validates staged files only with
/// `ephemeral_host::not_its_on`, which checks `description` (`ephemeral`, `child`,
/// `bucket`) and never checks `local-checkpoint` presence, decodability, or whether
/// `local-checkpoint`'s parent origin matches the prepared `entry.origin`. An untrusted
/// peer can thus hand over (a) a cell missing `local-checkpoint` (accepted despite being
/// unopenable and `host.holds(&entry) == false`), or (b) a cell whose `local-checkpoint`
/// names a different parent origin than the bucket GC reference registered in `Prepare`.
#[test]
fn hand_over_must_refuse_missing_or_mismatched_local_checkpoint_origin() {
    let daemon = Daemon::new();
    let dir = tempfile::tempdir().unwrap();
    let (host, root) = target_host(&daemon, dir.path());
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();

    // Sub-case A: valid ephemeral `description` only, NO `local-checkpoint` at all.
    let m_missing = 0x61;
    let cell_missing = root.join("vm-missing-ckpt");
    let child_missing = CellId { tenant: 1, id: 7 };
    let (incarnation, token) =
        runtime.block_on(prepare(&daemon, prepare_of(m_missing, &cell_missing))).unwrap();
    let desc = format!(
        "{}{}\nblock_size 4096\ncell {child_missing}\ncapacity 4096\nbucket memory:///cells\n\
         ephemeral yes\n",
        local_cell::DESCRIPTION_HEADER,
        local_cell::FORMAT.current,
    )
    .into_bytes();
    let desc_len = desc.len() as u64;
    let desc_crc = Some(extent_frame::crc(&desc));
    runtime
        .block_on(file(
            &daemon,
            MigrateFileRequest {
                migration: m_missing,
                path: local_cell::DESCRIPTION.to_owned(),
                offset: 0,
                bytes: desc,
                len: desc_len,
                holes: Vec::new(),
            },
        ))
        .unwrap();
    let req_missing = MigrateHandOverRequest {
        migration: m_missing,
        incarnation,
        files: vec![FileDigest {
            path: local_cell::DESCRIPTION.to_owned(),
            len: desc_len,
            crc: desc_crc,
        }],
        token,
        #[allow(deprecated)]
        placement_token: None,
        #[allow(deprecated)]
        bucket_backed: false,
    };
    let ans_missing = runtime.block_on(hand_over(&daemon, req_missing)).unwrap();
    let missing_holds = futures::executor::block_on(host.entry(child_missing))
        .unwrap()
        .as_ref()
        .map(|e| futures::executor::block_on(host.holds(e)).map_err(|err| format!("{err:#}")));

    // Sub-case B: real ephemeral cell whose `local-checkpoint` has `parent() == None`
    // (different from `prepare_of`'s declared origin `parent_cell = 9`).
    let m_mismatch = 0x62;
    let cell_mismatch = root.join("vm-mismatch-origin");
    let (_child_mismatch, req_mismatch) = stage_real_ephemeral(
        &daemon,
        &runtime,
        &root.join("src-mismatch"),
        m_mismatch,
        &cell_mismatch,
        1,
    );
    let ans_mismatch = runtime.block_on(hand_over(&daemon, req_mismatch)).unwrap();
    assert!(
        !ans_missing && !ans_mismatch,
        "target::hand_over accepted invalid staged ephemeral cell(s): \
         missing_local_checkpoint_accepted={ans_missing} (host.holds={missing_holds:?}, \
         exists={}), mismatched_origin_accepted={ans_mismatch}",
        cell_missing.exists()
    );
}

/// Board 15860: an active outbound migration's `start_rounds` loop must stop promptly once
/// the daemon begins draining instead of continuing to run rounds and renew against peers.
#[test]
fn start_rounds_exits_promptly_on_drain() {
    let daemon = crate::Daemon::new();
    let dir = tempfile::tempdir().unwrap();
    let cell_path = dir.path().join("cell");
    std::fs::create_dir_all(&cell_path).unwrap();
    let rt = cladefs_core::bucket::bucket_runtime_on(&daemon.host).unwrap();
    rt.block_on(async {
        let (client, channel) = super::super::client(&daemon, "127.0.0.1:1").unwrap();
        let outgoing = Arc::new(super::super::Outgoing::new(
            super::super::Marker {
                migration: 0xdead_beef,
                peer: "127.0.0.1:1".into(),
                incarnation: 1,
                token: 1,
            },
            (client, channel),
        ));
        super::super::start_rounds(&daemon, &outgoing, cell_path).unwrap();
        let handle =
            outgoing.rounds.lock().unwrap().take().expect("start_rounds should store task handle");
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!handle.is_finished(), "rounds task should stay running before drain");

        let drained = daemon.drain(Duration::from_secs(2)).await;
        assert_eq!(drained, Ok(()));
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("board 15860: start_rounds did not exit promptly after drain started")
            .expect("start_rounds task panicked");
    });
}
