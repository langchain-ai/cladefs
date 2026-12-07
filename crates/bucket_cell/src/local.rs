// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs's own: a bucket on the host's filesystem (`file:///dir`, TASK-165.1, backlog doc-14),
//! for development, tests and images: objects are files under a directory, as `object_store`'s
//! [`LocalFileSystem`] keeps them, durably (`fsync` on), with the conditional updates cells rely on
//! (doc-7, The head), which `LocalFileSystem` refuses.
//!
//! What replaces or removes an object, an update, an overwrite, a delete, a copy or a rename, holds
//! the lock of the object's directory, an exclusive `flock` of one of [`LOCKS`] files in the
//! bucket's directory, [`lock_of`] the directory names: across processes, and within one, each
//! holding opening the file anew; the thread that takes it does the work and lets it go, so that
//! no caller giving up, nor a runtime shutting down, lets it go while a write goes on (hotbed
//! reviews 49, 51). An update compares the object's e-tag with the one it names
//! under the lock, then writes as an overwrite does, a new file renamed over the object. Creates
//! need no lock: `LocalFileSystem` creates by a hard link, which fails where an object is, and
//! replaces nothing. E-tags are `LocalFileSystem`'s: the file's inode, modification time in
//! microseconds and size. A replaced file's inode can't be the new one's, both existing as the
//! rename goes; one a later write reuses would need the same size and microsecond as the version
//! named, the clock not going back.
//!
//! cladefs: a lock a directory's, not one the bucket's (TASK-395.15): an update holds its lock over
//! its `fsync`, and a collector's passes over many cells at once, each updating its cell's lease a
//! few times, and deleting, waited for one another's on one lock, a sweep at 16 passes at once
//! slower than at 4. Objects of one directory share their lock, so that a batch of deletes, mostly
//! of a few directories, takes a few locks; objects of others mostly don't. Every process of a
//! bucket must lock so: one of a build before, locking `.cladefs-lock` alone, excludes none of
//! them.
//!
//! Deletes in a stream take each lock once for each [`DELETES_LOCKED`] of them ready at once, the
//! objects under one lock deleted several at once under it, as `LocalFileSystem` deletes, and the
//! locks taken at once (TASK-395.5): a collector's batch of deletes takes a lock a directory, not
//! one an object. A delete removes the directories it leaves empty (`LocalFileSystem`'s automatic
//! cleanup), which a listing by delimiter would list as prefixes of nothing, as no other backend
//! does, and which piled up before, a directory a cell, for good. A create racing it is unharmed:
//! `LocalFileSystem` makes its directory again where it finds none, and a directory holding its
//! staged file is not empty.

use async_trait::async_trait;
use futures::stream::BoxStream;
use futures::{StreamExt as _, TryStreamExt as _};
use object_store::list::{PaginatedListOptions, PaginatedListResult, PaginatedListStore};
use object_store::local::LocalFileSystem;
use object_store::path::{Path, PathPart};
use object_store::{
    CopyOptions, GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta, ObjectStore,
    ObjectStoreExt as _, PutMode, PutMultipartOptions, PutOptions, PutPayload, PutResult,
    RenameOptions, Result, UpdateVersion,
};
use std::fmt;
use std::ops::Range;
use std::sync::Arc;

/// The start of the names of the files in a bucket's directory whose `flock`s are its locks, each
/// followed by its number, two hexadecimal digits ([`lock_of`]). None is an object: listings leave
/// them out.
pub const LOCK: &str = ".cladefs-lock.";

/// How many locks a bucket has, which the directories of its objects share ([`lock_of`]).
pub const LOCKS: u8 = 64;

/// cladefs: the lock of the objects of the directory of `location`'s (TASK-395.15): the name of its
/// file in the bucket's directory, by a hash of the directory's path, the same in every process
/// and build (FNV-1a), so that each locks an object as the others do.
pub fn lock_of(location: &str) -> String {
    let directory = &location[..location.rfind('/').map_or(0, |slash| slash + 1)];
    let hash = directory.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    format!("{LOCK}{:02x}", hash % u64::from(LOCKS))
}

/// The most deletes of a stream one holding of the lock is for.
pub const DELETES_LOCKED: usize = crate::bucket::DELETE_BATCH;

/// A bucket's objects as files under a directory. See the module docs.
#[derive(Clone)]
pub struct Local {
    files: Arc<LocalFileSystem>,
    dir: Arc<std::path::Path>,
}

impl Local {
    /// The objects under `dir`, which is made if missing. Canonicalizes `dir` once at open so
    /// paginated listings and `LocalFileSystem` reads always resolve the exact same directory even
    /// if a symlink component in `dir` is retargeted later (review 605 #3836).
    pub fn new(dir: &std::path::Path) -> std::io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let canonical = std::fs::canonicalize(dir)?;
        let files = LocalFileSystem::new_with_prefix(&canonical).map_err(std::io::Error::other)?;
        let files = files.with_fsync(true).with_automatic_cleanup(true);
        Ok(Self { files: Arc::new(files), dir: Arc::from(canonical) })
    }

    /// Runs `write`, a write under the locks `locks` ([`lock_of`]), taken in their names' order,
    /// as every holding of several takes them, and held by the thread that runs it to its end, one
    /// that may block, if a Tokio runtime has one to give:
    /// so that neither a caller giving up on it nor its runtime shutting down, which drops its
    /// tasks but waits for such threads, lets the lock go while `LocalFileSystem`'s blocking write
    /// goes on, which would then publish after another process's update under the lock and undo
    /// it, a registry of buckets rolled back by a copy's spread that timed out (hotbed reviews 49,
    /// 51). A write whose caller gave up may so take effect, as a request of any bucket whose
    /// answer was lost may. Without a runtime, the caller's thread runs it, its I/O done there.
    async fn locked_write<T, F>(
        &self,
        mut locks: Vec<String>,
        write: impl FnOnce(Local) -> F + Send + 'static,
    ) -> Result<T>
    where
        T: Send + 'static,
        F: std::future::Future<Output = Result<T>> + Send + 'static,
    {
        locks.sort();
        locks.dedup();
        let paths: Vec<std::path::PathBuf> = locks.iter().map(|lock| self.dir.join(lock)).collect();
        let this = self.clone();
        let take = move || paths.iter().map(|path| take_lock(path)).collect::<Result<Vec<_>>>();
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            let _locked = take()?;
            return write(this).await;
        };
        let run = move || {
            let _locked = take()?;
            #[cfg(madsim)]
            {
                futures::executor::block_on(write(this))
            }
            #[cfg(not(madsim))]
            {
                outside_tokio::run(move || futures::executor::block_on(write(this)))?
            }
        };
        match runtime.spawn_blocking(run).await {
            Ok(done) => done,
            // madsim's `JoinError` gives no panic back to resume: said, as a panic here.
            Err(err) if err.is_panic() => panic!("a write under its lock panicked: {err}"),
            Err(err) => Err(generic(format!("a write under its lock, cancelled: {err}"))),
        }
    }

    /// Whether `name` is an object file rather than a `LocalFileSystem` `#<digits>` staging file.
    fn is_valid_file_name(name: &str) -> bool {
        match name.split_once('#') {
            Some((_, suffix)) if !suffix.is_empty() => {
                !suffix.as_bytes().iter().all(|b| b.is_ascii_digit())
            }
            _ => true,
        }
    }

    /// Scans one filesystem directory level in `O(max)` memory (board 16052): streams `read_dir`
    /// entries into a bounded top-(max + 1) `BTreeMap` without calling `stat()` on skipped entries,
    /// without opening files (preventing hangs on FIFO symlinks; review 595 #3771), and preserving
    /// percent-encoded `object_store` path segments without re-encoding (review 595 #3770).
    fn scan_page(
        dir: &std::path::Path,
        prefix: Option<&str>,
        after: Option<&str>,
        offset: Option<&str>,
        max: usize,
    ) -> Result<PaginatedListResult> {
        let raw_prefix = prefix.unwrap_or("");
        let (dir_prefix_str, name_prefix) = match raw_prefix.rsplit_once('/') {
            Some((parent, tail)) => (parent, tail),
            None => ("", raw_prefix),
        };
        let dir_path_obj =
            if dir_prefix_str.is_empty() { Path::default() } else { Path::parse(dir_prefix_str)? };
        let mut fs_dir = dir.to_path_buf();
        for part in dir_path_obj.parts() {
            fs_dir.push(part.as_ref());
        }
        let entries = match std::fs::read_dir(&fs_dir) {
            Ok(entries) => entries,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(PaginatedListResult {
                    result: ListResult {
                        common_prefixes: Vec::new(),
                        objects: Vec::new(),
                        extensions: Default::default(),
                    },
                    page_token: None,
                });
            }
            Err(err) => {
                return Err(generic(format!("reading directory {}: {err}", fs_dir.display())));
            }
        };
        // Bounded top-(max + 1) set ordered by canonical delimited listing key (`<path>/` for
        // directories, `<path>` for files), matching `crate::bucket::Listing::page`.
        let cap = max.saturating_add(1);
        let mut top: std::collections::BTreeMap<String, (Path, bool, std::path::PathBuf)> =
            std::collections::BTreeMap::new();
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(generic(format!(
                        "iterating directory {}: {err}",
                        fs_dir.display()
                    )));
                }
            };
            let Ok(file_name) = entry.file_name().into_string() else {
                continue;
            };
            if !name_prefix.is_empty() && !file_name.starts_with(name_prefix) {
                continue;
            }
            let file_type = match entry.file_type() {
                Ok(ft) => ft,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(generic(format!("stat {}: {err}", entry.path().display())));
                }
            };
            let is_dir = if file_type.is_dir() {
                true
            } else if file_type.is_file() {
                false
            } else if file_type.is_symlink() {
                match std::fs::metadata(entry.path()) {
                    Ok(meta) if meta.is_dir() => true,
                    Ok(meta) if meta.is_file() => false,
                    // Symlinks to special files (FIFOs, sockets, devices) are skipped so listing
                    // never blocks opening a special file (review 595 #3771).
                    Ok(_) => continue,
                    // Broken symlinks are skipped, while I/O or permission errors propagate so
                    // listings never silently omit objects (review 605 #3837).
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                        ) =>
                    {
                        continue;
                    }
                    Err(err) => {
                        return Err(generic(format!("stat {}: {err}", entry.path().display())));
                    }
                }
            } else {
                continue;
            };
            // Hide root lock files only (not directories starting with `LOCK`), matching
            // `Local::is_object` (review 605 #3838).
            if !is_dir && dir_path_obj.as_ref().is_empty() && file_name.starts_with(LOCK) {
                continue;
            }
            if !is_dir && !Self::is_valid_file_name(&file_name) {
                continue;
            }
            // Directory entries written by `LocalFileSystem` already use `object_store::path::Path`
            // percent-encoding; validate via `PathPart::parse` without double-encoding (review 595
            // #3770).
            let Ok(part) = PathPart::parse(file_name.as_str()) else {
                continue;
            };
            let location = Path::from_iter(dir_path_obj.parts().chain(std::iter::once(part)));
            // Order and paginate by decoded logical `Bucket` key rather than percent-encoded
            // `Path` bytes so keys like `#` (`%23`, 0x23) sort before `$` (0x24) consistently
            // across single-item pages and match unpaged listings (board 16138, review 630 #3993).
            let decoded = crate::object_bucket::decode_object_path(location.as_ref());
            let sort_key = if is_dir { format!("{decoded}/") } else { decoded };
            if let Some(after) = after
                && sort_key.as_str() <= after
            {
                continue;
            }
            if let Some(offset) = offset
                && sort_key.as_str() <= crate::object_bucket::decode_object_path(offset).as_str()
            {
                continue;
            }
            if top.len() == cap {
                if let Some((largest, _)) = top.last_key_value()
                    && sort_key.as_str() >= largest.as_str()
                {
                    continue;
                }
                top.pop_last();
            }
            top.insert(sort_key, (location, is_dir, entry.path()));
        }
        let has_more = top.len() > max;
        if has_more {
            top.pop_last();
        }
        let page_token = if has_more { top.last_key_value().map(|(k, _)| k.clone()) } else { None };
        let mut common_prefixes = Vec::new();
        let mut objects = Vec::with_capacity(top.len());
        for (_, (location, is_dir, fs_path)) in top {
            if is_dir {
                common_prefixes.push(location);
            } else {
                // `stat()` only — never open the path so a concurrent swap to a FIFO cannot block
                // the listing worker (review 595 #3771).
                let meta = match std::fs::metadata(&fs_path) {
                    Ok(meta) => meta,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(err) => {
                        return Err(generic(format!("stat {}: {err}", fs_path.display())));
                    }
                };
                if !meta.is_file() {
                    continue;
                }
                let modified = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                objects.push(ObjectMeta {
                    location,
                    last_modified: modified.into(),
                    size: meta.len(),
                    e_tag: Some(local_etag(&meta)),
                    version: None,
                });
            }
        }
        Ok(PaginatedListResult {
            result: ListResult { common_prefixes, objects, extensions: Default::default() },
            page_token,
        })
    }

    /// Whether `meta` is an object's, not a lock's.
    fn is_object(meta: &ObjectMeta) -> bool {
        let name = meta.location.as_ref();
        name.contains('/') || !name.starts_with(LOCK)
    }

    /// Deletes `paths`, whose objects' lock is `lock`, under it ([`Local::locked_write`]), held
    /// until every delete is answered: what each came to, each failing as taking the lock did, if
    /// it did.
    async fn delete_locked(self, lock: String, paths: Vec<Path>) -> Vec<Result<Path>> {
        let count = paths.len();
        let deleting = self.locked_write(vec![lock], move |this| async move {
            let paths = futures::stream::iter(paths.into_iter().map(Ok)).boxed();
            Ok(this.files.delete_stream(paths).collect::<Vec<_>>().await)
        });
        match deleting.await {
            Ok(deleted) => deleted,
            Err(failed) => (0..count).map(|_| Err(generic(failed.to_string()))).collect(),
        }
    }

    /// Writes `payload` at `location` as `opts` say, the lock held ([`Local::locked_write`]): an
    /// update only if the object there is of `version`, then as an overwrite.
    async fn update(
        &self,
        location: &Path,
        payload: PutPayload,
        opts: PutOptions,
        version: UpdateVersion,
    ) -> Result<PutResult> {
        let location = location.clone();
        let lock = lock_of(location.as_ref());
        self.locked_write(vec![lock], move |this| async move {
            this.update_locked(&location, payload, opts, version).await
        })
        .await
    }

    /// [`Local::update`], its lock held.
    async fn update_locked(
        &self,
        location: &Path,
        payload: PutPayload,
        opts: PutOptions,
        version: UpdateVersion,
    ) -> Result<PutResult> {
        let found = match self.files.head(location).await {
            Ok(meta) => meta.e_tag,
            Err(object_store::Error::NotFound { .. }) => None,
            Err(other) => return Err(other),
        };
        if found.is_none() || found != version.e_tag {
            return Err(object_store::Error::Precondition {
                path: location.to_string(),
                source: format!("{found:?} is not {:?}", version.e_tag).into(),
            });
        }
        // Checked, not yet published, the lock held: where a test holds a write (board 9578),
        // awaiting, as a write in flight awaits its blocking publication, so that whatever could
        // drop it there, a caller or a runtime shutting down, would.
        fail::fail_point!("local::update_checked");
        while held() {
            yield_now().await;
        }
        let opts = PutOptions { mode: PutMode::Overwrite, ..opts };
        self.files.put_opts(location, payload, opts).await
    }
    /// Streams `size` bytes from `file` into a hidden temporary file (`<dest>#<digits>`) in
    /// bounded 1 MiB slices while verifying `expected_sha256`, then atomically publishes it at
    /// `location` with create-if-absent (`hard_link` under [`Self::locked_write`]), syncing parent
    /// directories and cleaning up the hidden temp file on error or future cancellation (board
    /// 15908, review 861 #5034/#5037, review 865 #5081/#5082).
    pub(crate) async fn put_file_create(
        &self,
        location: &Path,
        file: Arc<host_fs::File>,
        size: u64,
        expected_sha256: [u8; 32],
        nonce: u64,
    ) -> Result<PutResult> {
        use sha2::Digest as _;
        use std::io::Write as _;
        use std::sync::atomic::{AtomicBool, Ordering};
        const CHUNK: usize = 1 << 20;

        fn unlink_staging(path: &std::path::Path) {
            if let Err(err) = std::fs::remove_file(path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                log::warn!("cladefs: removing local bucket staging file {}: {err}", path.display());
            }
        }

        /// Ensures the hidden staging file is removed if the caller is cancelled at any `.await`
        /// (both mid-staging via `cancelled` and after staging completes before unlink), and only
        /// once `create_new` established ownership so a nonce collision never unlinks another
        /// writer's staging file (review 905 #5319/#5320).
        struct CancelGuard {
            cancelled: Arc<AtomicBool>,
            created: Arc<AtomicBool>,
            tmp: Option<std::path::PathBuf>,
        }
        impl Drop for CancelGuard {
            fn drop(&mut self) {
                self.cancelled.store(true, Ordering::SeqCst);
                if self.created.load(Ordering::SeqCst)
                    && let Some(path) = self.tmp.take()
                {
                    #[cfg(madsim)]
                    host_fs::may_block(|| {
                        unlink_staging(&path);
                    });
                    #[cfg(not(madsim))]
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        handle.spawn_blocking(move || {
                            host_fs::may_block(|| {
                                unlink_staging(&path);
                            });
                        });
                    } else {
                        host_fs::may_block(|| {
                            unlink_staging(&path);
                        });
                    }
                }
            }
        }

        fn sync_dirs_to_root(root: &std::path::Path, dir: &std::path::Path) -> Result<()> {
            let mut cur = Some(dir);
            while let Some(d) = cur {
                let fd = std::fs::File::open(d)
                    .map_err(|err| generic(format!("open dir {}: {err}", d.display())))?;
                fd.sync_all().map_err(|err| generic(format!("sync dir {}: {err}", d.display())))?;
                if d == root {
                    break;
                }
                cur = d.parent();
            }
            Ok(())
        }

        let dest = self.files.path_to_filesystem(location)?;
        let parent = dest
            .parent()
            .ok_or_else(|| generic(format!("{}: no parent directory", dest.display())))?
            .to_path_buf();
        let file_name = dest
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| generic(format!("{}: invalid file name", dest.display())))?
            .to_owned();
        let tmp = parent.join(format!("{file_name}#{nonce}"));
        let cancelled = Arc::new(AtomicBool::new(false));
        let created = Arc::new(AtomicBool::new(false));
        let mut guard = CancelGuard {
            cancelled: Arc::clone(&cancelled),
            created: Arc::clone(&created),
            tmp: Some(tmp.clone()),
        };
        let tmp_copy = tmp.clone();
        let parent_copy = parent.clone();
        let loc_str = location.to_string();
        let cancelled_stage = Arc::clone(&cancelled);
        let created_stage = Arc::clone(&created);
        let stage = move || -> Result<()> {
            host_fs::may_block(|| {
                if cancelled_stage.load(Ordering::SeqCst) {
                    return Err(generic(format!("upload of {loc_str} cancelled")));
                }
                std::fs::create_dir_all(&parent_copy)
                    .map_err(|err| generic(format!("mkdir {}: {err}", parent_copy.display())))?;
                let mut out = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp_copy)
                    .map_err(|err| generic(format!("create {}: {err}", tmp_copy.display())))?;
                created_stage.store(true, Ordering::SeqCst);
                let mut hasher = sha2::Sha256::new();
                let mut buf = vec![0u8; CHUNK];
                let mut offset = 0u64;
                let res: Result<()> = (|| {
                    while offset < size {
                        if cancelled_stage.load(Ordering::SeqCst) {
                            return Err(generic(format!("upload of {loc_str} cancelled")));
                        }
                        let take = (size - offset).min(CHUNK as u64) as usize;
                        crate::direct::read_at(&file, &mut buf[..take], offset).map_err(|err| {
                            generic(format!("reading source pack at {offset}: {err}"))
                        })?;
                        hasher.update(&buf[..take]);
                        out.write_all(&buf[..take]).map_err(|err| {
                            generic(format!("writing {}: {err}", tmp_copy.display()))
                        })?;
                        offset = offset.saturating_add(take as u64);
                    }
                    let actual: [u8; 32] = hasher.finalize().into();
                    if actual != expected_sha256 {
                        return Err(object_store::Error::Generic {
                            store: "Local",
                            source: Box::new(crate::object_bucket::IntegrityMismatch(format!(
                                "pack content changed on disk before upload of {loc_str}"
                            ))),
                        });
                    }
                    out.sync_data()
                        .map_err(|err| generic(format!("sync {}: {err}", tmp_copy.display())))?;
                    Ok(())
                })();
                drop(out);
                if res.is_err() || cancelled_stage.load(Ordering::SeqCst) {
                    unlink_staging(&tmp_copy);
                }
                res
            })
        };
        #[cfg(madsim)]
        stage()?;
        #[cfg(not(madsim))]
        tokio::task::spawn_blocking(stage)
            .await
            .map_err(|err| generic(format!("staging {location}: {err}")))??;

        let loc_clone = location.clone();
        let lock = lock_of(location.as_ref());
        let tmp_link = tmp.clone();
        let dest_link = dest.clone();
        let parent_sync = parent.clone();
        let root_dir = Arc::clone(&self.dir);
        let unlinked = Arc::new(AtomicBool::new(false));
        let unlinked_in_lock = Arc::clone(&unlinked);
        let res = self
            .locked_write(vec![lock], move |_this| async move {
                host_fs::may_block(|| {
                    match std::fs::hard_link(&tmp_link, &dest_link) {
                        Ok(()) => {
                            unlink_staging(&tmp_link);
                            unlinked_in_lock.store(true, Ordering::Release);
                            sync_dirs_to_root(&root_dir, &parent_sync)?;
                            let meta = std::fs::metadata(&dest_link).map_err(|err| {
                                generic(format!("stat {}: {err}", dest_link.display()))
                            })?;
                            Ok(PutResult {
                                e_tag: Some(local_etag(&meta)),
                                version: None,
                                extensions: Default::default(),
                            })
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                            unlink_staging(&tmp_link);
                            unlinked_in_lock.store(true, Ordering::Release);
                            // Ensure directory durability even when colliding with an object
                            // created by an earlier attempt whose dir sync failed (review 865
                            // #5081).
                            sync_dirs_to_root(&root_dir, &parent_sync)?;
                            Err(object_store::Error::AlreadyExists {
                                path: loc_clone.to_string(),
                                source: Box::new(err),
                            })
                        }
                        Err(err) => {
                            unlink_staging(&tmp_link);
                            unlinked_in_lock.store(true, Ordering::Release);
                            Err(generic(format!(
                                "link {} -> {}: {err}",
                                tmp_link.display(),
                                dest_link.display()
                            )))
                        }
                    }
                })
            })
            .await;
        // Only disarm `guard` if `locked_write` actually entered the closure and unlinked
        // `tmp_link`; if lock acquisition itself failed, `guard` removes `tmp` on drop (#5319).
        if unlinked.load(Ordering::Acquire) {
            guard.tmp = None;
        }
        res
    }
}

/// The lock file `path`, locked, by blocking the calling thread: held until it is dropped.
fn take_lock(path: &std::path::Path) -> Result<std::fs::File> {
    let take = || -> std::io::Result<std::fs::File> {
        let file =
            std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(path)?;
        file.lock()?;
        Ok(file)
    };
    take().map_err(|source| generic(format!("locking {}: {source}", path.display())))
}

/// Whether a test holds an update past its check (failpoint `local::update_held` returning, board
/// 9578): never, without failpoints.
fn held() -> bool {
    fail::fail_point!("local::update_held", |_| true);
    false
}

/// Returns once, after letting whatever polls it run something else: a runtime's other tasks, or
/// its shutdown.
async fn yield_now() {
    let mut yielded = false;
    futures::future::poll_fn(|cx| {
        if std::mem::replace(&mut yielded, true) {
            return std::task::Poll::Ready(());
        }
        cx.waker().wake_by_ref();
        std::task::Poll::Pending
    })
    .await
}

/// The bucket's failure, saying `why`.
fn generic(why: String) -> object_store::Error {
    object_store::Error::Generic { store: "Local", source: why.into() }
}

/// Runs `Local::locked_write`'s body on a thread with no Tokio runtime entered (board 15997).
///
/// `Local::locked_write` holds its directory `flock` on a Tokio `spawn_blocking` thread so caller
/// cancellation and runtime shutdown both wait for the in-flight write before releasing the lock
/// (hotbed reviews 49, 51, board 9578). `object_store::local::LocalFileSystem`, however, calls
/// `tokio::runtime::Handle::try_current().spawn_blocking(...)` whenever a Tokio runtime context is
/// active on the current thread — which is true on Tokio's own blocking threads. When concurrent
/// `locked_write` calls saturate `max_blocking_threads` (64 on `cladefs bucket`), every blocking
/// thread parks inside `futures::executor::block_on` waiting for a nested `spawn_blocking` task
/// that can never be scheduled. Running `write` on a plain OS worker thread ensures
/// `Handle::try_current()` returns `Err`, so `LocalFileSystem` executes filesystem I/O inline on
/// that worker without re-entering Tokio's blocking pool.
#[cfg(not(madsim))]
mod outside_tokio {
    use super::{Result, generic};
    use std::collections::VecDeque;
    use std::sync::{Condvar, Mutex, OnceLock, mpsc};
    use std::time::Duration;

    const IDLE_TIMEOUT: Duration = Duration::from_secs(10);

    type Job = Box<dyn FnOnce() + Send + 'static>;

    struct State {
        queue: VecDeque<Job>,
        idle: usize,
        workers: usize,
    }

    struct Pool {
        state: Mutex<State>,
        wake: Condvar,
    }

    // The process's: I/O threads every file bucket shares, each job its caller's; no host's
    // state. File buckets are outside the simulation (doc-24).
    static POOL: OnceLock<Pool> = OnceLock::new();

    fn pool() -> &'static Pool {
        POOL.get_or_init(|| Pool {
            state: Mutex::new(State { queue: VecDeque::new(), idle: 0, workers: 0 }),
            wake: Condvar::new(),
        })
    }

    struct WorkerGuard {
        pool: &'static Pool,
        finished: bool,
    }

    impl WorkerGuard {
        fn new(pool: &'static Pool) -> Self {
            Self { pool, finished: false }
        }

        fn finish(&mut self, state: &mut State) {
            if !self.finished {
                self.finished = true;
                state.workers -= 1;
                if state.workers == 0 {
                    // No worker remains to drain queued jobs; drop them so waiters fail instead of
                    // hanging.
                    state.queue.clear();
                }
            }
        }
    }

    impl Drop for WorkerGuard {
        fn drop(&mut self) {
            if !self.finished {
                let mut state = self.pool.state.lock().unwrap_or_else(|err| err.into_inner());
                self.finish(&mut state);
            }
        }
    }

    fn worker(pool: &'static Pool) {
        let mut guard = WorkerGuard::new(pool);
        let mut state = pool.state.lock().unwrap_or_else(|err| err.into_inner());
        loop {
            if let Some(job) = state.queue.pop_front() {
                drop(state);
                job();
                state = pool.state.lock().unwrap_or_else(|err| err.into_inner());
                continue;
            }
            state.idle += 1;
            let (next, waited) = pool
                .wake
                .wait_timeout_while(state, IDLE_TIMEOUT, |state| state.queue.is_empty())
                .unwrap_or_else(|err| err.into_inner());
            state = next;
            state.idle -= 1;
            if let Some(job) = state.queue.pop_front() {
                drop(state);
                job();
                state = pool.state.lock().unwrap_or_else(|err| err.into_inner());
                continue;
            }
            if waited.timed_out() {
                guard.finish(&mut state);
                return;
            }
        }
    }

    pub(super) fn run<R: Send + 'static>(work: impl FnOnce() -> R + Send + 'static) -> Result<R> {
        let (tx, rx) = mpsc::sync_channel(1);
        let job: Job = Box::new(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
            // Its caller gone: no one to answer.
            let _ = tx.send(outcome);
        });
        let pool = pool();
        let spawn = {
            let mut state = pool.state.lock().unwrap_or_else(|err| err.into_inner());
            state.queue.push_back(job);
            if state.idle >= state.queue.len() {
                pool.wake.notify_one();
                false
            } else {
                state.workers += 1;
                true
            }
        };
        let mut spawn_err = None;
        if spawn
            && let Err(err) = std::thread::Builder::new()
                .name("cladefs local io".to_owned())
                .spawn(move || worker(pool))
        {
            let mut state = pool.state.lock().unwrap_or_else(|err| err.into_inner());
            state.workers -= 1;
            if state.workers == 0 {
                // Drop unserviceable queued jobs so waiters fail instead of hanging, then fall
                // through to `rx.recv()` in case an already-running worker completed this job
                // before exiting (hotbed review 542, finding #3492).
                state.queue.clear();
                spawn_err = Some(err);
            } else {
                pool.wake.notify_one();
            }
        }
        match rx.recv() {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(payload)) => std::panic::resume_unwind(payload),
            Err(_) => Err(generic(match spawn_err {
                Some(err) => format!("spawning local bucket worker: {err}"),
                None => "local bucket worker stopped before running write".to_owned(),
            })),
        }
    }
}

impl fmt::Display for Local {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Local({})", self.dir.display())
    }
}

impl fmt::Debug for Local {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[async_trait]
#[deny(clippy::missing_trait_methods)]
impl ObjectStore for Local {
    async fn put_opts(
        &self,
        location: &Path,
        payload: PutPayload,
        opts: PutOptions,
    ) -> Result<PutResult> {
        match opts.mode.clone() {
            PutMode::Create => self.files.put_opts(location, payload, opts).await,
            PutMode::Overwrite => {
                let location = location.clone();
                let lock = lock_of(location.as_ref());
                self.locked_write(vec![lock], move |this| async move {
                    this.files.put_opts(&location, payload, opts).await
                })
                .await
            }
            PutMode::Update(version) => self.update(location, payload, opts, version).await,
        }
    }

    /// Completes as an overwrite, as on S3, outside the lock: cells upload nothing by parts,
    /// and nothing completed so is updated.
    async fn put_multipart_opts(
        &self,
        location: &Path,
        opts: PutMultipartOptions,
    ) -> Result<Box<dyn MultipartUpload>> {
        self.files.put_multipart_opts(location, opts).await
    }

    async fn get_opts(&self, location: &Path, options: GetOptions) -> Result<GetResult> {
        self.files.get_opts(location, options).await
    }

    async fn get_ranges(
        &self,
        location: &Path,
        ranges: &[Range<u64>],
    ) -> Result<Vec<bytes::Bytes>> {
        self.files.get_ranges(location, ranges).await
    }

    fn delete_stream(
        &self,
        locations: BoxStream<'static, Result<Path>>,
    ) -> BoxStream<'static, Result<Path>> {
        let bucket = self.clone();
        locations
            .ready_chunks(DELETES_LOCKED)
            .flat_map(move |locations| {
                // Those under one lock together, each lock taken once, the locks at once; what
                // came as an error, as it came.
                let mut locked: std::collections::BTreeMap<String, Vec<Path>> =
                    std::collections::BTreeMap::new();
                let mut failed = Vec::new();
                for location in locations {
                    match location {
                        Ok(path) => locked.entry(lock_of(path.as_ref())).or_default().push(path),
                        Err(error) => failed.push(Err(error)),
                    }
                }
                let bucket = bucket.clone();
                let deleted = futures::stream::iter(locked)
                    .map(move |(lock, paths)| bucket.clone().delete_locked(lock, paths))
                    .buffer_unordered(usize::from(LOCKS))
                    .flat_map(futures::stream::iter);
                futures::stream::iter(failed).chain(deleted)
            })
            .boxed()
    }

    fn list(&self, prefix: Option<&Path>) -> BoxStream<'static, Result<ObjectMeta>> {
        let listed = self.files.list(prefix);
        listed.try_filter(|meta| std::future::ready(Self::is_object(meta))).boxed()
    }

    fn list_with_offset(
        &self,
        prefix: Option<&Path>,
        offset: &Path,
    ) -> BoxStream<'static, Result<ObjectMeta>> {
        let listed = self.files.list_with_offset(prefix, offset);
        listed.try_filter(|meta| std::future::ready(Self::is_object(meta))).boxed()
    }

    async fn list_with_delimiter(&self, prefix: Option<&Path>) -> Result<ListResult> {
        let mut listed = self.files.list_with_delimiter(prefix).await?;
        listed.objects.retain(Self::is_object);
        Ok(listed)
    }

    async fn copy_opts(&self, from: &Path, to: &Path, options: CopyOptions) -> Result<()> {
        let (from, to) = (from.clone(), to.clone());
        self.locked_write(vec![lock_of(to.as_ref())], move |this| async move {
            this.files.copy_opts(&from, &to, options).await
        })
        .await
    }

    /// Under the locks of both ([`Local::locked_write`]).
    async fn rename_opts(&self, from: &Path, to: &Path, options: RenameOptions) -> Result<()> {
        let locks = vec![lock_of(from.as_ref()), lock_of(to.as_ref())];
        let (from, to) = (from.clone(), to.clone());
        self.locked_write(locks, move |this| async move {
            this.files.rename_opts(&from, &to, options).await
        })
        .await
    }
}

#[async_trait]
impl PaginatedListStore for Local {
    async fn list_paginated(
        &self,
        prefix: Option<&str>,
        opts: PaginatedListOptions,
    ) -> Result<PaginatedListResult> {
        if opts.delimiter.as_deref() != Some("/") {
            return Err(object_store::Error::NotImplemented {
                operation: "`list_paginated` without `/` delimiter".into(),
                implementer: self.to_string(),
            });
        }
        let max = opts.max_keys.unwrap_or(crate::bucket::LIST_PAGE).max(1);
        let dir = Arc::clone(&self.dir);
        let prefix = prefix.map(str::to_owned);
        let after = opts.page_token;
        let offset = opts.offset;
        let scan = move || {
            Self::scan_page(&dir, prefix.as_deref(), after.as_deref(), offset.as_deref(), max)
        };
        #[cfg(not(madsim))]
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => rt
                .spawn_blocking(scan)
                .await
                .map_err(|err| generic(format!("listing local bucket page: {err}")))?,
            // Called outside a Tokio runtime (e.g. `futures::executor::block_on` unit test):
            // run the directory scan inline.
            Err(_) => scan(),
        }
        #[cfg(madsim)]
        scan()
    }
}

/// Computes the exact ETag format used by `object_store::local::LocalFileSystem::get_etag`
/// (`"<ino>-<mtime_us>-<size>"`) from `stat` metadata alone without opening the file.
fn local_etag(meta: &std::fs::Metadata) -> String {
    #[cfg(unix)]
    let inode = std::os::unix::fs::MetadataExt::ino(meta);
    #[cfg(not(unix))]
    let inode = 0u64;
    let size = meta.len();
    let mtime = meta
        .modified()
        // Platforms without mtime or pre-epoch timestamps yield 0, matching `LocalFileSystem`.
        .ok()
        .and_then(|t| t.duration_since(std::time::SystemTime::UNIX_EPOCH).ok())
        .unwrap_or_default()
        .as_micros();
    format!("\"{inode:x}-{mtime:x}-{size:x}\"")
}

#[cfg(test)]
mod tests {
    use super::{LOCK, LOCKS, lock_of};
    use crate::bucket::{Bucket as _, Error, PutMode};
    use crate::object_bucket::tests::file;

    /// Board 10060, doc-28: every build locks an object's directory by the same file, as builds
    /// of a rolling upgrade share a bucket's directory: one hashing otherwise would lock another
    /// file for the same object, and two updates of it both win. The names of fixed keys' locks,
    /// as FNV-1a gives them, pinned.
    #[test]
    fn every_build_locks_a_directory_by_the_same_file() {
        for (location, lock) in [
            ("identity", ".cladefs-lock.25"),
            ("tenants/0000000000001/cells/0000000000002/head/00", ".cladefs-lock.05"),
            ("tenants/0000000000001/cells/0000000000002/head/01", ".cladefs-lock.05"),
            ("tenants/0000000000001/cells/0000000000002/gc/lease", ".cladefs-lock.35"),
            ("ephemeral/0001/abc.decommissioned", ".cladefs-lock.1b"),
        ] {
            assert_eq!(lock_of(location), lock, "{location}");
        }
    }

    /// Updates of one version, many at once through two buckets of one directory, as two
    /// processes' would be: one wins, whose bytes the object holds, and the others find it changed.
    #[test]
    fn one_update_of_a_version_wins() {
        let dir = tempfile::tempdir().unwrap();
        let runtime =
            tokio::runtime::Builder::new_multi_thread().worker_threads(8).build().unwrap();
        runtime.block_on(async {
            let buckets = [file(dir.path()), file(dir.path())];
            let key = "heads/0000000000001";
            let version =
                buckets[0].put(key, b"first".to_vec().into(), PutMode::Create).await.unwrap();
            let updates = (0..32u8).map(|n| {
                let (bucket, version) = (buckets[usize::from(n % 2)].clone(), version.clone());
                tokio::spawn(async move {
                    (
                        n,
                        bucket
                            .put(key, vec![n; 64].into(), PutMode::Update(version))
                            .await
                            .map(|_| ()),
                    )
                })
            });
            let results = futures::future::try_join_all(updates).await.unwrap();
            let won: Vec<u8> =
                results.iter().filter(|(_, put)| put.is_ok()).map(|(n, _)| *n).collect();
            let lost = results.iter().filter(|(_, put)| *put == Err(Error::Precondition)).count();
            assert_eq!((won.len(), lost), (1, 31));
            assert_eq!(buckets[1].get(key).await.unwrap().bytes, vec![won[0]; 64]);
        });
    }

    /// Objects outlive the bucket that wrote them, read by another of their directory, made if
    /// missing; the lock is in the directory and lists as no object.
    #[test]
    fn objects_outlive_their_bucket_and_the_lock_is_none() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().join("made/here");
        futures::executor::block_on(async {
            let bucket = file(&dir);
            let version = bucket.put("a", vec![1].into(), PutMode::Create).await.unwrap();
            bucket.put("a", vec![2].into(), PutMode::Update(version)).await.unwrap();
            bucket.put("b", vec![3].into(), PutMode::Create).await.unwrap();
            bucket.delete("b").await.unwrap();
        });
        assert!(dir.join(lock_of("a")).exists());
        futures::executor::block_on(async {
            let bucket = file(&dir);
            let listed: Vec<String> =
                bucket.list("").await.unwrap().into_iter().map(|meta| meta.key).collect();
            assert_eq!(listed, ["a"]);
            let level = bucket.list_delimited("", crate::bucket::Page::FIRST).await.unwrap();
            let listed: Vec<String> = level.objects.into_iter().map(|meta| meta.key).collect();
            assert_eq!((level.prefixes, listed), (vec![], vec!["a".to_owned()]));
            assert_eq!(bucket.get("a").await.unwrap().bytes, [2]);
        });
    }

    /// TASK-395.15: the objects of a directory share a lock, by the directory's path alone, the
    /// same in every build; those of others mostly don't.
    #[test]
    fn objects_of_a_directory_share_their_lock() {
        let cell = "tenants/0000000000001/cells/0000000000002/";
        let lease = format!("{cell}gc/lease");
        assert_eq!(lock_of(&lease), ".cladefs-lock.35");
        let segment = |number: u64| {
            format!("{cell}segments/0000000000001/{number}", number = base32_id::Padded(number))
        };
        assert_eq!(lock_of(&segment(1)), lock_of(&segment(2)));
        assert_eq!(lock_of("a"), lock_of("b"));
        let leases: std::collections::BTreeSet<String> = (1..=16u64)
            .map(|id| {
                lock_of(&format!(
                    "tenants/0000000000001/cells/{id}/gc/lease",
                    id = base32_id::Padded(id)
                ))
            })
            .collect();
        // A sweep's 16 passes at once over a tenant's first cells, each updating its lease: no
        // two of them under one lock.
        assert_eq!(leases.len(), 16, "{leases:?}");
        let every: std::collections::BTreeSet<String> =
            (0..4096u64).map(|n| lock_of(&format!("{n:x}/object"))).collect();
        assert_eq!(every.len(), usize::from(LOCKS));
        assert!(every.iter().all(|lock| lock.starts_with(LOCK) && lock.len() == LOCK.len() + 2));
    }

    /// TASK-395.15: an update goes while another holding, as another process's, holds the lock of
    /// another directory: updates of objects of different directories wait for none of each
    /// other's, as before they all waited for the bucket's one lock. One of an object under the
    /// held lock goes once it is let go.
    #[test]
    fn updates_wait_only_for_their_own_lock() {
        let dir = tempfile::tempdir().unwrap();
        let runtime =
            tokio::runtime::Builder::new_multi_thread().worker_threads(2).build().unwrap();
        let (held, free) = ("held/object", "free/object");
        assert_ne!(lock_of(held), lock_of(free));
        runtime.block_on(async {
            let bucket = file(dir.path());
            let mut versions = Vec::new();
            for key in [held, free] {
                versions.push(bucket.put(key, vec![1].into(), PutMode::Create).await.unwrap());
            }
            let lock = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(dir.path().join(lock_of(held)))
                .unwrap();
            lock.lock().unwrap();
            let waiting = tokio::spawn({
                let (bucket, version) = (bucket.clone(), versions[0].clone());
                async move { bucket.put(held, vec![2].into(), PutMode::Update(version)).await }
            });
            bucket.put(free, vec![2].into(), PutMode::Update(versions[1].clone())).await.unwrap();
            assert!(!waiting.is_finished());
            lock.unlock().unwrap();
            waiting.await.unwrap().unwrap();
            assert_eq!(bucket.get(held).await.unwrap().bytes, [2]);
        });
    }

    /// hotbed review 49: an update whose caller gave up on it, waiting for its lock, runs to its
    /// end once the lock is let go: never dropped half-way, which let the lock go while the write
    /// it started went on, undoing an update made after it under the lock.
    #[test]
    fn updates_given_up_on_run_to_their_end() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let key = "held/object";
        runtime.block_on(async {
            let bucket = file(dir.path());
            let version = bucket.put(key, vec![1].into(), PutMode::Create).await.unwrap();
            let lock = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(dir.path().join(lock_of(key)))
                .unwrap();
            lock.lock().unwrap();
            let giving_up = tokio::spawn({
                let bucket = bucket.clone();
                async move { bucket.put(key, vec![2].into(), PutMode::Update(version)).await }
            });
            // Long enough for it to begin and wait for the lock, which nothing else shows: an update
            // aborted before it began does nothing, rightly, and fails this test.
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            giving_up.abort();
            assert!(giving_up.await.unwrap_err().is_cancelled());
            lock.unlock().unwrap();
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            while bucket.get(key).await.unwrap().bytes != [2] {
                assert!(tokio::time::Instant::now() < deadline, "the update was dropped");
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        });
    }

    /// Board 9578 (hotbed reviews 49, 51): an update held after its e-tag check, before it is
    /// published, awaiting (failpoints `local::update_checked`, `local::update_held`), keeps its
    /// directory's lock while its caller gives up on it and its runtime shuts down on another
    /// thread: another process's `try_lock` of the lock fails, and its overwrite waits, until the
    /// held write ends; that overwrite, made after it, is what the object holds. A lock owned by
    /// a task of the runtime, which its shutdown drops at the await (hotbed review 51), fails it,
    /// as one owned by the caller does.
    #[test]
    fn writes_held_past_their_check_keep_the_lock_as_their_runtime_shuts_down() {
        use std::sync::{Mutex, mpsc};
        use std::time::Duration;
        let scenario = fail::FailScenario::setup();
        let dir = tempfile::tempdir().unwrap();
        let key = "held/object";
        let runtime = || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap()
        };
        let (shut_down, other) = (runtime(), runtime());
        let version =
            other.block_on(file(dir.path()).put(key, vec![1].into(), PutMode::Create)).unwrap();
        // The update tells it reached its check's end, then awaits there until told to go on.
        let (reached, held) = mpsc::channel();
        let reached = Mutex::new(reached);
        fail::cfg_callback("local::update_checked", move || {
            reached.lock().unwrap().send(()).unwrap()
        })
        .unwrap();
        fail::cfg("local::update_held", "return").unwrap();
        let bucket = file(dir.path());
        let giving_up = shut_down
            .spawn(async move { bucket.put(key, vec![2].into(), PutMode::Update(version)).await });
        held.recv().unwrap();
        giving_up.abort();
        let shutting_down = std::thread::spawn(move || drop(shut_down));
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.path().join(lock_of(key)))
            .unwrap();
        let path = dir.path().to_owned();
        let overwriting = std::thread::spawn(move || {
            let bucket = file(&path);
            other.block_on(bucket.put(key, vec![3].into(), PutMode::Overwrite)).unwrap();
            other.block_on(bucket.get(key)).unwrap().bytes
        });
        // Long enough for the caller's abort, the runtime's shutdown and the overwrite to let the
        // lock go, or write, were they to: nothing shows they did not.
        std::thread::sleep(Duration::from_millis(200));
        let tried = lock.try_lock();
        assert!(matches!(tried, Err(std::fs::TryLockError::WouldBlock)), "locked: {tried:?}");
        assert!(!shutting_down.is_finished(), "the runtime shut down with its write held");
        assert!(!overwriting.is_finished(), "overwritten while the update held the lock");
        fail::cfg("local::update_held", "off").unwrap();
        shutting_down.join().unwrap();
        assert_eq!(overwriting.join().unwrap(), [3]);
        lock.try_lock().unwrap();
        scenario.teardown();
    }

    /// Board 15997: `Local::locked_write` must not deadlock Tokio's blocking pool even when
    /// `max_blocking_threads` is smaller than the number of concurrent writes (down to 1).
    /// Previously, running `LocalFileSystem` inside `runtime.spawn_blocking` re-entered
    /// `spawn_blocking` on the same runtime and deadlocked permanently once all blocking threads
    /// were occupied.
    #[cfg(not(madsim))]
    #[test]
    fn locked_writes_do_not_deadlock_a_small_blocking_pool() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let timed = runtime.block_on(async {
            let bucket = file(dir.path());
            let mut keys = Vec::new();
            for i in 0..16u32 {
                let key = format!("dir-{i}/object");
                let version =
                    bucket.put(&key, b"init".to_vec().into(), PutMode::Create).await.unwrap();
                keys.push((key, version));
            }
            let work = async {
                let tasks = keys.into_iter().enumerate().map(|(i, (key, version))| {
                    let bucket = bucket.clone();
                    tokio::spawn(async move {
                        bucket
                            .put(
                                &key,
                                format!("v{i}").into_bytes().into(),
                                PutMode::Update(version),
                            )
                            .await
                            .unwrap();
                        bucket
                            .put(&key, format!("ov{i}").into_bytes().into(), PutMode::Overwrite)
                            .await
                            .unwrap();
                        if i % 2 == 0 {
                            bucket.delete(&key).await.unwrap();
                        }
                    })
                });
                futures::future::try_join_all(tasks).await.unwrap();
            };
            if tokio::time::timeout(std::time::Duration::from_secs(10), work).await.is_err() {
                return Err("locked writes deadlocked a 1-thread Tokio blocking pool");
            }
            for i in 0..16u32 {
                let key = format!("dir-{i}/object");
                if i % 2 == 0 {
                    assert_eq!(bucket.get(&key).await.err(), Some(Error::NotFound));
                } else {
                    assert_eq!(bucket.get(&key).await.unwrap().bytes, format!("ov{i}").as_bytes());
                }
            }
            Ok(())
        });
        if let Err(msg) = timed {
            // Bound runtime teardown on regression so a wedged blocking thread does not hang
            // `Drop for Runtime` indefinitely (hotbed review 542, finding #3493).
            runtime.shutdown_background();
            panic!("{msg}");
        }
    }

    /// Board 16052: `Local` implements `PaginatedListStore` directly via bounded `O(max)` directory
    /// streaming rather than materializing whole directories into `list_with_delimiter`.
    #[test]
    fn list_paginated_streams_bounded_pages_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let bucket = file(dir.path());
        futures::executor::block_on(async {
            for i in 0..45u32 {
                let key = format!("day/obj-{i:03}.idx");
                bucket.put(&key, b"x".to_vec().into(), PutMode::Create).await.unwrap();
            }
            for sub in ["alpha", "mid", "zeta"] {
                let key = format!("day/{sub}/child");
                bucket.put(&key, b"y".to_vec().into(), PutMode::Create).await.unwrap();
            }
            // Write a lock-like root entry and a staging temp file that must both be excluded.
            std::fs::write(dir.path().join(format!("{LOCK}00")), b"").unwrap();
            std::fs::write(dir.path().join("day/staged#12345"), b"").unwrap();

            let mut after: Option<String> = None;
            let mut seen_objects = Vec::new();
            let mut seen_prefixes = Vec::new();
            let mut pages = 0usize;
            loop {
                let page = bucket
                    .list_delimited("day/", crate::bucket::Page { after: after.as_deref(), max: 7 })
                    .await
                    .unwrap();
                pages += 1;
                assert!(page.objects.len() + page.prefixes.len() <= 7);
                seen_prefixes.extend(page.prefixes);
                seen_objects.extend(page.objects.into_iter().map(|m| m.key));
                match page.next {
                    Some(token) => after = Some(token),
                    None => break,
                }
            }
            assert!(pages >= 7, "48 entries at max=7 should span at least 7 pages, got {pages}");
            assert_eq!(seen_prefixes, vec!["day/alpha/", "day/mid/", "day/zeta/"]);
            let expected_objects: Vec<String> =
                (0..45u32).map(|i| format!("day/obj-{i:03}.idx")).collect();
            assert_eq!(seen_objects, expected_objects);

            // Root listing must exclude `.cladefs-lock.*` files.
            let root = bucket
                .list_delimited("", crate::bucket::Page { after: None, max: 10 })
                .await
                .unwrap();
            assert_eq!(root.prefixes, vec!["day/"]);
            assert!(root.objects.is_empty(), "lock files must be hidden: {:?}", root.objects);

            // Review 595 #3770: keys with percent-encoded components (such as `#` -> `%23`) must
            // not be double-encoded into `%2523` by `Local::list_paginated`, matching
            // `LocalFileSystem::list_with_delimiter` and `head()` ETag verbatim.
            let local = super::Local::new(dir.path()).unwrap();
            let hash_path = object_store::path::Path::from("dir#1/obj#2");
            assert_eq!(hash_path.as_ref(), "dir%231/obj%232");
            object_store::ObjectStore::put_opts(
                &local,
                &hash_path,
                object_store::PutPayload::from(&b"hash-body"[..]),
                object_store::PutOptions::default(),
            )
            .await
            .unwrap();
            let root2 = object_store::list::PaginatedListStore::list_paginated(
                &local,
                None,
                object_store::list::PaginatedListOptions {
                    max_keys: Some(10),
                    delimiter: Some("/".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            assert!(
                root2.result.common_prefixes.iter().any(|p| p.as_ref() == "dir%231"),
                "expected dir%231 prefix without double-encoding, got {:?}",
                root2.result.common_prefixes
            );
            let sub = object_store::list::PaginatedListStore::list_paginated(
                &local,
                Some("dir%231/"),
                object_store::list::PaginatedListOptions {
                    max_keys: Some(10),
                    delimiter: Some("/".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            let expected = object_store::ObjectStore::list_with_delimiter(
                &local,
                Some(&object_store::path::Path::parse("dir%231").unwrap()),
            )
            .await
            .unwrap();
            assert_eq!(sub.result.objects.len(), 1, "expected 1 object: {:?}", sub.result.objects);
            assert_eq!(sub.result.objects[0].location, hash_path);
            assert_eq!(sub.result.objects[0].location, expected.objects[0].location);
            assert_eq!(sub.result.objects[0].e_tag, expected.objects[0].e_tag);
            let head_meta = object_store::ObjectStoreExt::head(&local, &hash_path).await.unwrap();
            assert_eq!(sub.result.objects[0].e_tag, head_meta.e_tag);
            let got = object_store::ObjectStoreExt::get(&local, &sub.result.objects[0].location)
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap();
            assert_eq!(&got[..], b"hash-body");

            // Review 605 #3838: a directory whose name starts with `LOCK` must remain visible as
            // a common prefix (only root lock files are hidden, matching `Local::is_object`).
            let lock_dir_key = format!("{LOCK}archive/child");
            bucket.put(&lock_dir_key, b"nested".to_vec().into(), PutMode::Create).await.unwrap();
            let root3 = bucket
                .list_delimited("", crate::bucket::Page { after: None, max: 20 })
                .await
                .unwrap();
            assert!(
                root3.prefixes.iter().any(|p| p == &format!("{LOCK}archive/")),
                "directory starting with LOCK must not be hidden: {:?}",
                root3.prefixes
            );
        });
    }

    /// Review 605 #3836: opening `Local` through a symlink must canonicalize its root once so
    /// retargeting the symlink does not split paginated listings from `LocalFileSystem` reads.
    #[cfg(unix)]
    #[test]
    fn list_paginated_uses_canonical_root_after_symlink_retarget() {
        let base = tempfile::tempdir().unwrap();
        let target_a = base.path().join("a");
        let target_b = base.path().join("b");
        std::fs::create_dir_all(&target_a).unwrap();
        std::fs::create_dir_all(&target_b).unwrap();
        let link = base.path().join("root-link");
        std::os::unix::fs::symlink(&target_a, &link).unwrap();

        let bucket = file(&link);
        futures::executor::block_on(async {
            bucket.put("only-a", b"from-a".to_vec().into(), PutMode::Create).await.unwrap();
            std::fs::write(target_b.join("only-b"), b"from-b").unwrap();

            // Retarget symlink from A -> B while `bucket` is open.
            std::fs::remove_file(&link).unwrap();
            std::os::unix::fs::symlink(&target_b, &link).unwrap();

            let listed = bucket
                .list_delimited("", crate::bucket::Page { after: None, max: 10 })
                .await
                .unwrap();
            let keys: Vec<&str> = listed.objects.iter().map(|m| m.key.as_str()).collect();
            assert_eq!(keys, vec!["only-a"]);
            assert_eq!(bucket.get("only-a").await.unwrap().bytes, b"from-a");
        });
    }

    /// Review 595 #3771: a symlink pointing to a FIFO inside the bucket directory must be skipped
    /// via `stat` metadata alone without opening the FIFO and hanging the listing worker.
    #[cfg(unix)]
    #[test]
    fn list_paginated_skips_fifo_symlink_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo_dir = tempfile::tempdir().unwrap();
        let fifo = fifo_dir.path().join("pipe");
        let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: valid NUL-terminated path passed to POSIX mkfifo.
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let bucket = file(dir.path());
        futures::executor::block_on(async {
            bucket.put("sub/real.txt", b"ok".to_vec().into(), PutMode::Create).await.unwrap();
            std::os::unix::fs::symlink(&fifo, dir.path().join("sub/fifo-link")).unwrap();
            let page = bucket
                .list_delimited("sub/", crate::bucket::Page { after: None, max: 10 })
                .await
                .unwrap();
            let keys: Vec<&str> = page.objects.iter().map(|m| m.key.as_str()).collect();
            assert_eq!(keys, vec!["sub/real.txt"]);
        });
    }

    /// Review 861 #5034/#5037: `ObjectBucket::put_file_create` on a local file bucket creates
    /// atomically without overwriting an existing object, and refuses publication when the file's
    /// contents fail `expected_sha256`.
    #[test]
    fn put_file_create_is_atomic_create_only_and_verifies_sha256() {
        use sha2::Digest as _;
        use std::sync::Arc;
        let dir = tempfile::tempdir().unwrap();
        let src_dir = tempfile::tempdir().unwrap();
        let src_path = src_dir.path().join("pack.bin");
        let payload = vec![0x42u8; (2 << 20) + 123];
        std::fs::write(&src_path, &payload).unwrap();
        let expected_sha: [u8; 32] = sha2::Sha256::digest(&payload).into();
        let mut wrong_sha = expected_sha;
        wrong_sha[0] ^= 0xff;

        let bucket = file(dir.path());
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let f1 = Arc::new(host_fs::may_block(|| host_fs::File::open(&src_path).unwrap()));
            let err = bucket
                .put_file_create("packs/bad.pack", f1, payload.len() as u64, wrong_sha)
                .await
                .unwrap_err();
            assert!(
                matches!(err, crate::object_bucket::PutFileError::Integrity(_)),
                "mismatched sha must fail with Integrity, got {err:?}"
            );
            assert!(matches!(
                bucket.get("packs/bad.pack").await,
                Err(crate::bucket::Error::NotFound)
            ));

            let f2 = Arc::new(host_fs::may_block(|| host_fs::File::open(&src_path).unwrap()));
            bucket
                .put_file_create("packs/good.pack", f2, payload.len() as u64, expected_sha)
                .await
                .unwrap();
            assert_eq!(bucket.get("packs/good.pack").await.unwrap().bytes.as_ref(), payload);

            // Second create at the same key with different contents must return AlreadyExists
            // without overwriting the existing object.
            let other_path = src_dir.path().join("other.bin");
            let other_payload = b"other-pack-bytes".to_vec();
            std::fs::write(&other_path, &other_payload).unwrap();
            let other_sha: [u8; 32] = sha2::Sha256::digest(&other_payload).into();
            let f3 = Arc::new(host_fs::may_block(|| host_fs::File::open(&other_path).unwrap()));
            let clash = bucket
                .put_file_create("packs/good.pack", f3, other_payload.len() as u64, other_sha)
                .await
                .unwrap_err();
            assert!(
                matches!(
                    clash,
                    crate::object_bucket::PutFileError::Bucket(crate::bucket::Error::AlreadyExists)
                ),
                "expected AlreadyExists on collision, got {clash:?}"
            );
            assert_eq!(bucket.get("packs/good.pack").await.unwrap().bytes.as_ref(), payload);
        });
    }
}
