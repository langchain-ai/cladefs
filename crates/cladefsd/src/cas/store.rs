// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the CAS's packs on the host's disk (board 15894), in `cas/` of a managed disk: each a
//! file `<yyyymmdd>-<id>.<state>`, its name its key's in the bucket (`<prefix>packs/<yyyymmdd>/
//! <id>.pack`), its state:
//!
//! - `open`: the pack blobs given are appended to, by the writer task alone ([`write`]): each
//!   batch of them written, then synced once, before any of their puts answers (group commit);
//!   its name synced as it is made.
//! - `pack`: closed, its table appended and synced, renamed so: waiting to be uploaded.
//! - `up`: uploaded; kept as a cache, given back first (oldest first) past `[cas].disk_bytes`,
//!   or all as the disk governor urges.
//! - `copen`, `cache`: of blobs read from elsewhere, kept as a cache alone: never uploaded, never
//!   synced; an open one is dropped as the daemon starts.
//!
//! Every file is read and written bypassing the host's page cache (`bucket_cell::direct`): what it
//! holds is a cache's, held in the CAS's own memory as it is (AGENTS.md, one memory budget). What
//! is read back is checked, as the host's disk is untrusted: a record's CRC, then its blob's
//! SHA-256 ([`format::Stored::unpack`]).
//!
//! As the daemon starts ([`Store::open`]), an `open` pack a crash left is read up to its first
//! torn record, cut there, and closed: every blob whose put answered was synced, and is in it.

use super::format::{self, MAX_ENTRIES, Record, Sha, Stored, Table};
use super::{Cas, Settings};
use bucket_cell::direct;
use bucket_cell::host_disk::HostDisk;
use host_fs::aio;
use sha2::Digest as _;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tonic::Status;

/// Local cache-directory marker binding cached `.up`/`.cache` packs to their originating bucket
/// and CAS prefix (board 15950).
const ORIGIN_FILE: &str = ".origin";
const ORIGIN_TMP: &str = ".origin.tmp";

/// Exact physical bytes occupied on disk by `records` excluding the per-pack trailer: record
/// headers, stored payloads, and table entries (board 15951, review 570 #3659).
pub(crate) fn records_disk_bytes(records: &[Record]) -> u64 {
    records.iter().fold(0u64, |acc, record| {
        acc.saturating_add(format::HEADER)
            .saturating_add(record.stored.len() as u64)
            .saturating_add(format::ENTRY)
    })
}

/// Exact physical bytes occupied on disk by a standalone sealed pack of `records` (record headers,
/// stored payloads, table entries, and one pack trailer; board 15951).
pub(crate) fn packed_bytes(records: &[Record]) -> u64 {
    records_disk_bytes(records).saturating_add(format::TRAILER)
}

/// Maximum encoded length of `.origin`: `bucket=<64 hex>\nprefix=<up to MAX_PREFIX>\n`.
const MAX_ORIGIN_BYTES: usize = 7 + 64 + 1 + 7 + cladefs_config::CasConfig::MAX_PREFIX + 1;

enum Origin {
    Missing,
    Valid { bucket: String, prefix: String },
    Corrupt(String),
}

fn origin_marker(origin_bucket: &str, prefix: &str) -> (String, String) {
    let bucket_hash = format::hex(&format::sha256(origin_bucket.as_bytes()));
    let content = format!("bucket={bucket_hash}\nprefix={prefix}\n");
    (bucket_hash, content)
}

async fn read_origin(dir: &Path) -> io::Result<Origin> {
    let path = dir.join(ORIGIN_FILE);
    let file = match aio::OpenOptions::new().read(true).open(&path).await {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Origin::Missing),
        Err(err) => return Err(err),
    };
    // Bound reads to `MAX_ORIGIN_BYTES + 1` so an oversized/sparse `.origin` cannot exhaust
    // memory during startup (review 571 #3670).
    let mut raw_bytes = Vec::new();
    let mut offset = 0u64;
    let limit = MAX_ORIGIN_BYTES + 1;
    let mut chunk = [0u8; 256];
    while raw_bytes.len() < limit {
        let take = (limit - raw_bytes.len()).min(chunk.len());
        let n = file.read_at(&mut chunk[..take], offset).await?;
        if n == 0 {
            break;
        }
        raw_bytes.extend_from_slice(&chunk[..n]);
        offset = offset.saturating_add(n as u64);
    }
    if raw_bytes.len() > MAX_ORIGIN_BYTES {
        return Ok(Origin::Corrupt(format!(
            "{}: exceeds maximum .origin size ({MAX_ORIGIN_BYTES} bytes)",
            path.display()
        )));
    }
    let Ok(raw) = String::from_utf8(raw_bytes) else {
        return Ok(Origin::Corrupt(format!("{}: non-UTF-8 .origin contents", path.display())));
    };
    let mut bucket = None;
    let mut prefix = None;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("bucket=") {
            if bucket.is_some()
                || rest.len() != 64
                || !rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Ok(Origin::Corrupt(format!("{}: malformed bucket line", path.display())));
            }
            bucket = Some(rest.to_owned());
        } else if let Some(rest) = line.strip_prefix("prefix=") {
            if prefix.is_some() || cladefs_config::CasConfig::validate_prefix(rest).is_err() {
                return Ok(Origin::Corrupt(format!("{}: malformed prefix line", path.display())));
            }
            prefix = Some(rest.to_owned());
        } else if !line.is_empty() {
            return Ok(Origin::Corrupt(format!("{}: unexpected line {line:?}", path.display())));
        }
    }
    match (bucket, prefix) {
        (Some(bucket), Some(prefix)) => Ok(Origin::Valid { bucket, prefix }),
        _ => Ok(Origin::Corrupt(format!("{}: missing bucket or prefix field", path.display()))),
    }
}

async fn write_origin(dir: &Path, content: &str) -> io::Result<()> {
    let tmp = dir.join(ORIGIN_TMP);
    let dst = dir.join(ORIGIN_FILE);
    {
        let file =
            aio::OpenOptions::new().write(true).create(true).truncate(true).open(&tmp).await?;
        file.write_all_at(content.as_bytes(), 0).await?;
        file.sync_data().await?;
    }
    aio::rename(&tmp, &dst).await?;
    Ok(())
}

#[cfg(test)]
pub(crate) fn write_origin_for_test(
    dir: &Path,
    origin_bucket: &str,
    prefix: &str,
) -> io::Result<()> {
    let (_, content) = origin_marker(origin_bucket, prefix);
    futures::executor::block_on(async {
        write_origin(dir, &content).await?;
        aio::sync_dir(dir).await
    })
}

/// A pack's ID: random, its key's in the bucket.
pub(crate) type PackId = u128;

/// What a pack is of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Blobs given this host: uploaded.
    Own,
    /// Blobs read from elsewhere: a cache.
    Cache,
}

/// Where a pack is in its life, as its file's name says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Open,
    Sealed,
    Uploaded,
}

/// The file name's extension of a pack of `kind` in `state`.
fn extension(kind: Kind, state: State) -> &'static str {
    match (kind, state) {
        (Kind::Own, State::Open) => "open",
        (Kind::Own, State::Sealed) => "pack",
        (Kind::Own, State::Uploaded) => "up",
        (Kind::Cache, State::Open) => "copen",
        (Kind::Cache, State::Sealed | State::Uploaded) => "cache",
    }
}

/// What a pack's file is called, if it is still there.
#[derive(Clone, Copy, Debug)]
struct Named {
    /// The state its name says.
    state: State,
    /// Whether it was removed: for good, renamed no more (review 509 finding 3226).
    removed: bool,
}

/// A pack on the host's disk. It holds no descriptor of its file: each read opens it
/// ([`Pack::open`]), so that the descriptors the CAS holds are its writer's few, however many packs
/// it keeps (review 501 finding 3168).
pub(crate) struct Pack {
    pub id: PackId,
    date: String,
    kind: Kind,
    dir: PathBuf,
    /// What its file is called, changed as it is renamed or removed, under `fs_lock`.
    named: Mutex<Named>,
    /// Serializes async `rename` and `unlink` operations on this pack file across `.await`.
    fs_lock: AsyncMutex<()>,
    /// Whether it is in the bucket: so as its upload answers ([`Store::in_bucket`]).
    in_bucket: AtomicBool,
    /// Whether this process has verified the pack exists in the bucket (either uploaded in this
    /// process or confirmed by a bucket manifest or `HEAD` check during startup recovery; review
    /// 595 #3766).
    verified_in_bucket: AtomicBool,
    /// Whether this process has live-verified the pack object in the bucket (either uploaded in
    /// this process or verified by reading the live bucket suffix table; distinct from
    /// `verified_in_bucket`, which can be set solely by a manifest match during startup recovery;
    /// board 16446, review 787 #4691).
    remote_verified: AtomicBool,
    /// Whether a durable bucket index manifest lists this pack: only once manifested is its file
    /// renamed `.pack -> .up` and eligible for cache eviction so a crash before manifest
    /// publication re-publishes it on recovery (board 15987).
    manifested: AtomicBool,
    /// Whether every entry currently in `entries` has crossed its durability boundary (synced to
    /// disk on `Own` packs or written on `Cache` packs), guarding `lookup_local_batch` from
    /// exposing uncommitted `pack_of` entries before `seal` succeeds (review 562 #3605).
    durable: AtomicBool,
    /// Whether this recovered `.up` pack had an unreadable/corrupt local table on disk and must
    /// reconcile from the verified remote suffix table then be discarded locally (review 605
    /// #3830).
    corrupt_local_table: AtomicBool,
    entries: Mutex<Vec<(Sha, Stored)>>,
    /// Specific `(Sha, Stored)` coordinates in this pack whose local bytes failed checksum/digest
    /// verification: excluded from local lookups and `Cas::place` revalidation while keeping
    /// `entries` intact for `seal()`/`upload::check()` `DATA_LOSS` reporting AND allowing a repair
    /// `PutBlob` appended at a fresh offset in the same open pack to succeed (review 563
    /// #3617/#3618, review 564 #3631).
    corrupt: Mutex<HashSet<(Sha, Stored)>>,
    /// Its file's length.
    size: AtomicU64,
    /// The bytes of the blobs given it, as admitted ([`Store::admit`]).
    admitted: AtomicU64,
    /// Actual physical `.pack` bytes charged to `Packs::pending_manifest` once uploaded until
    /// `manifested` (includes record headers, table, and trailer; review 563 #3619).
    pending_bytes: AtomicU64,
    /// Whether giving it back failed already, said once.
    unremoved: AtomicBool,
}

impl Pack {
    /// Its file's name in `state`.
    fn name(&self, state: State) -> String {
        format!("{}-{:032x}.{}", self.date, self.id, extension(self.kind, state))
    }

    /// Its file's path now, or last.
    fn path(&self) -> PathBuf {
        self.dir.join(self.name(self.named.lock().unwrap().state))
    }

    /// The state its file's name says.
    fn state(&self) -> State {
        self.named.lock().unwrap().state
    }

    /// Renames its file to `to`'s name, if not so already: its name's state changed only once it
    /// is (review 501 finding 3169), under `fs_lock`, so that [`Pack::open`] meets one or the
    /// other. Its file removed, nothing (review 509 finding 3226): there is none to rename.
    async fn rename(&self, to: State) -> io::Result<()> {
        let _fs = self.fs_lock.lock().await;
        let current = *self.named.lock().unwrap();
        if !current.removed && current.state != to {
            aio::rename_with(
                self.dir.join(self.name(current.state)),
                self.dir.join(self.name(to)),
                || self.named.lock().unwrap().state = to,
            )
            .await?;
        }
        Ok(())
    }

    /// Removes its file, under `fs_lock`, so that no renaming goes between its name read and its
    /// removal (review 509 finding 3226): removed, it is so for good, renamed no more. A file
    /// found gone is so.
    async fn unlink(&self) -> io::Result<()> {
        let _fs = self.fs_lock.lock().await;
        let current = *self.named.lock().unwrap();
        if current.removed {
            return Ok(());
        }
        let path = self.dir.join(self.name(current.state));
        match aio::remove_file(&path).await {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                log::warn!("cladefsd: CAS: removing {}: gone already", path.display());
            }
            Err(err) => return Err(err),
        }
        self.named.lock().unwrap().removed = true;
        Ok(())
    }

    /// Its file, opened read-only bypassing the host's page cache, for streaming chunk reads and
    /// multipart uploads (board 15908).
    pub(crate) async fn open_read(&self) -> io::Result<aio::File> {
        self.open(false).await
    }

    /// Reads `len` bytes starting at `offset` from this pack file and closes the descriptor before
    /// returning so streaming readers never pin an unlinked inode across async sends (review 861
    /// #5048).
    pub(crate) async fn read_slice(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        let file = self.open(false).await?;
        let mut buf = vec![0u8; len];
        direct::aio::read_at(&file, &mut buf, offset).await?;
        Ok(buf)
    }

    /// Its file, opened (to write too, if `write`), bypassing the host's page cache; renamed as it
    /// was opened, opened again by its new name. NOT_FOUND once removed.
    async fn open(&self, write: bool) -> io::Result<aio::File> {
        let mut tries = 0;
        loop {
            let named = *self.named.lock().unwrap();
            if named.removed {
                return Err(io::Error::new(io::ErrorKind::NotFound, "removed"));
            }
            let path = self.dir.join(self.name(named.state));
            match aio::OpenOptions::new().read(true).write(write).open(&path).await {
                Ok(file) => {
                    direct::aio::bypass(&file, &path).await?;
                    return Ok(file);
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound && tries < 3 => {
                    // A rename can have moved the file without publishing its
                    // new name yet. Only a miss needs to wait (board 17767).
                    let _fs = self.fs_lock.lock().await;
                    if self.path() == path {
                        return Err(err);
                    }
                    tries += 1;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// What it is of.
    pub(crate) fn kind(&self) -> Kind {
        self.kind
    }

    /// Its UTC creation date (`yyyymmdd`).
    pub(crate) fn date(&self) -> &str {
        &self.date
    }

    /// Its key in the bucket.
    pub(crate) fn key(&self, settings: &Settings) -> String {
        format!("{}{}/{:032x}.pack", settings.packs(), self.date, self.id)
    }

    /// Its key in the bucket, if verified present in the bucket in this process (review 595 #3766).
    pub(crate) fn uploaded_key(&self, settings: &Settings) -> Option<Arc<str>> {
        self.verified_in_bucket.load(Ordering::Acquire).then(|| self.key(settings).into())
    }

    /// Whether it is closed and not yet uploaded.
    pub(crate) fn waits_for_upload(&self) -> bool {
        self.kind == Kind::Own
            && !self.in_bucket.load(Ordering::Acquire)
            && self.state() == State::Sealed
    }

    /// Whether it is a host-owned pack whose file is already named `.up` (board 16051).
    pub(crate) fn is_uploaded_own(&self) -> bool {
        self.kind == Kind::Own && self.state() == State::Uploaded
    }

    /// Whether a durable bucket manifest is confirmed to list this pack (board 16051, review 595
    /// #3766).
    pub(crate) fn is_manifested(&self) -> bool {
        self.manifested.load(Ordering::Acquire)
    }

    /// Marks this pack's bucket object as live-verified in this process (uploaded here or
    /// reconciled against the live bucket pack suffix; board 16446, review 787 #4691).
    pub(crate) fn mark_remote_verified(&self) {
        self.remote_verified.store(true, Ordering::Release);
    }

    /// Whether this process has live-verified the pack's remote object in the bucket (rather than
    /// trusting a manifest match alone; board 16446, review 787 #4691).
    pub(crate) fn is_remote_verified(&self) -> bool {
        self.remote_verified.load(Ordering::Acquire)
    }

    /// Whether a recovered `.up` pack had a damaged local table on disk (review 605 #3830).
    pub(crate) fn has_corrupt_local_table(&self) -> bool {
        self.corrupt_local_table.load(Ordering::Acquire)
    }

    /// Its blobs, as its table says.
    pub(crate) fn entries(&self) -> Vec<(Sha, Stored)> {
        self.entries.lock().unwrap().clone()
    }

    /// Its table.
    pub(crate) fn table(&self) -> Table {
        Table { entries: self.entries() }
    }

    /// Its file's length.
    pub(crate) fn size(&self) -> u64 {
        self.size.load(Ordering::Relaxed)
    }

    /// The bytes of the blobs given it.
    pub(crate) fn admitted(&self) -> u64 {
        self.admitted.load(Ordering::Relaxed)
    }
}

/// Why a blob was not read from the host's disk ([`Store::read`]).
#[derive(Debug)]
pub(crate) enum Unread {
    /// What the disk holds is not the blob: its place there is none.
    Corrupt(String),
    /// The disk, or the process, failed the read: out of descriptors, or memory, or the disk a
    /// moment out of reach; read again later, its place kept (review 509 finding 3236).
    Failed(io::Error),
}

impl std::fmt::Display for Unread {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Corrupt(why) => write!(f, "{why}"),
            Self::Failed(err) => write!(f, "{err}"),
        }
    }
}

/// The packs on the host's disk, and what they take of it.
#[derive(Clone)]
pub(crate) struct Store {
    dir: PathBuf,
    disk: Arc<HostDisk>,
    /// `[cas].disk_bytes`.
    most: u64,
    packs: Arc<Mutex<Packs>>,
}

/// Eviction takes packs out of the index before unlinking them. Keep the
/// current pack in this iterator across the await so cancellation restores
/// it and every following pack, in their original order (board 17768).
struct Removals<'a> {
    store: &'a Store,
    pending: std::vec::IntoIter<Arc<Pack>>,
}

impl Drop for Removals<'_> {
    fn drop(&mut self) {
        if self.pending.len() != 0 {
            let mut packs = self.store.packs.lock().unwrap();
            for pack in self.pending.by_ref().rev() {
                packs.evictable.push_front(pack.id);
                packs.by_id.insert(pack.id, pack);
            }
        }
    }
}

/// A standalone pack and its admission stay together from creation until
/// sealing. An interrupted put gives both back (board 17771).
struct Uncommitted<'a> {
    store: &'a Store,
    pack: Arc<Pack>,
    reservation: Option<DirtyReservation>,
}

impl Uncommitted<'_> {
    async fn abort(mut self) {
        // Removals owns retry once unlink can suspend. Disarm Drop first so
        // cancellation cannot charge the restored pack a second time.
        let reservation = self.reservation.take().expect("active reservation");
        self.store.drop_uncommitted_pack(&self.pack).await;
        drop(reservation);
    }

    fn commit(mut self) -> Arc<Pack> {
        self.reservation.take().expect("active reservation").commit();
        self.pack.durable.store(true, Ordering::Release);
        Arc::clone(&self.pack)
    }
}

impl Drop for Uncommitted<'_> {
    fn drop(&mut self) {
        if let Some(reservation) = self.reservation.take() {
            self.store.remove_in_drop(&self.pack, reservation);
        }
    }
}

/// RAII reservation of dirty physical pack bytes (`records_bytes + trailer_bytes`) on [`Store`]:
/// automatically releases `Packs::dirty` and `HostDisk::cas_pinned` on drop if the caller cancels
/// or the append fails (board 15951, review 570 #3659/#3664).
pub(crate) struct DirtyReservation {
    packs: Arc<Mutex<Packs>>,
    disk: Arc<HostDisk>,
    records_bytes: u64,
    trailer_bytes: u64,
}

impl DirtyReservation {
    pub(crate) fn total(&self) -> u64 {
        self.records_bytes.saturating_add(self.trailer_bytes)
    }

    fn disarm(&mut self) -> (u64, u64) {
        let r = std::mem::take(&mut self.records_bytes);
        let t = std::mem::take(&mut self.trailer_bytes);
        (r, t)
    }

    /// Transfers this reservation permanently onto `pack` (used after `pack_of` succeeds).
    pub(crate) fn commit(mut self) -> u64 {
        let (r, t) = self.disarm();
        r.saturating_add(t)
    }
}

impl Drop for DirtyReservation {
    fn drop(&mut self) {
        let total = self.records_bytes.saturating_add(self.trailer_bytes);
        if total > 0
            && let Ok(mut packs) = self.packs.lock()
        {
            packs.dirty = packs.dirty.saturating_sub(total);
            packs.sync_disk(&self.disk);
        }
    }
}

/// RAII reservation of non-evictable cache-fill disk bytes (queued fills and open `.copen` cache
/// packs; board 15951, review 570 #3660/#3661).
pub(crate) struct CacheReservation {
    packs: Arc<Mutex<Packs>>,
    disk: Arc<HostDisk>,
    bytes: u64,
}

impl CacheReservation {
    fn disarm(&mut self) -> u64 {
        std::mem::take(&mut self.bytes)
    }
}

impl Drop for CacheReservation {
    fn drop(&mut self) {
        if self.bytes > 0
            && let Ok(mut packs) = self.packs.lock()
        {
            packs.cache_pinned = packs.cache_pinned.saturating_sub(self.bytes);
            packs.sync_disk(&self.disk);
        }
    }
}

#[derive(Default)]
struct Packs {
    by_id: HashMap<PackId, Arc<Pack>>,
    /// Those that may be given back, oldest first: uploaded, or caches closed.
    evictable: VecDeque<PackId>,
    /// Physical bytes of every evictable pack on disk (those in `evictable` plus any currently
    /// popped for unlink until `Pack::unlink` succeeds; board 16099). Combined with
    /// `non_evictable()` this gives the exact worst-case physical disk commitment across all
    /// live packs and all concurrent admitted writes.
    evictable_bytes: u64,
    /// What all of them take, those being given back among them until their files are gone.
    bytes: u64,
    /// What the blobs given and not yet uploaded take, as admitted.
    dirty: u64,
    /// What uploaded packs awaiting durable manifest publication still pin on disk, as admitted
    /// (non-evictable until `manifested`; review 562 #3604).
    pending_manifest: u64,
    /// Aggregate bytes pinned by queued `Cas::cache` fills and any currently open (un-evictable)
    /// `.copen` cache pack (review 570 #3660).
    cache_pinned: u64,
    /// Snapshot of the currently open `Kind::Own` pack so subsequent small puts sharing that pack
    /// do not each reserve an extra `format::TRAILER` (review 570 #3659).
    open_own_trailer_held: bool,
    open_own_entries: usize,
    open_own_end: u64,
    /// Those uploaded whose files' renaming failed, to rename again ([`Store::rename_uploaded`]).
    misnamed: Vec<Arc<Pack>>,
}

impl Packs {
    fn non_evictable(&self) -> u64 {
        self.dirty.saturating_add(self.pending_manifest).saturating_add(self.cache_pinned)
    }

    fn sync_disk(&self, disk: &HostDisk) {
        disk.cas.set(self.bytes);
        disk.cas_pinned.set(self.non_evictable());
    }
}

impl Store {
    /// The packs in `dir`, on `disk`, made if it isn't there: an open one a crash left closed,
    /// a cache's open one dropped. Those kept, the oldest first. Refused, the directory untouched,
    /// if two files hold packs of one ID (review 501 finding 3170): which is the pack is the
    /// operator's to say.
    ///
    /// Binds local packs to `(origin_bucket, prefix)` via a local `.origin` marker (board 15950,
    /// review 570 #3654/#3655):
    /// - Malformed `.origin` fails with `InvalidData` without touching any file.
    /// - Missing `.origin` or a different `bucket` with un-uploaded dirty `.open`/`.pack` files
    ///   fails with `InvalidData` without touching any file.
    /// - On prefix/origin mismatch with no unverified dirty packs, cached `.up`/`.cache`/`.copen`
    ///   files are unlinked and `sync_dir`'d BEFORE renaming the new `.origin` marker so a crash
    ///   cannot preserve the new `.origin` alongside a resurrected stale `.up`.
    pub(crate) async fn open(
        dir: &Path,
        disk: Arc<HostDisk>,
        most: u64,
        origin_bucket: &str,
        legacy_origin_bucket: Option<&str>,
        prefix: &str,
    ) -> io::Result<(Self, Vec<Arc<Pack>>)> {
        aio::create_dir_all_durably(dir).await?;
        let mut names: Vec<String> = Vec::new();
        let mut entries = aio::read_dir(dir).await?;
        while let Some(entry) = entries.next_entry().await? {
            if entry.file_type().await?.is_file()
                && let Ok(name) = entry.file_name().into_string()
            {
                if name == ORIGIN_FILE || name == ORIGIN_TMP {
                    continue;
                }
                names.push(name);
            }
        }
        names.sort();
        let mut found: Vec<(String, PackId)> = Vec::with_capacity(names.len());
        let mut seen: HashMap<PackId, String> = HashMap::new();
        for name in names {
            let Some((_, id, _)) = parse_name(&name) else {
                log::warn!(
                    "cladefsd: CAS: {}: not a pack's file: left as it is",
                    dir.join(&name).display()
                );
                continue;
            };
            if let Some(other) = seen.insert(id, name.clone()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{}: pack {id:032x} is in {other} and {name} both: neither touched; \
                         remove the one that is not it",
                        dir.display()
                    ),
                ));
            }
            found.push((name, id));
        }
        let (expected_bucket, expected_marker) = origin_marker(origin_bucket, prefix);
        let legacy_expected_bucket = legacy_origin_bucket.map(|b| origin_marker(b, prefix).0);
        let has_dirty = found.iter().any(|(name, _)| {
            parse_name(name).is_some_and(|(_, _, ext)| matches!(ext, "open" | "pack"))
        });
        let (origin_matches, needs_marker_write) = match read_origin(dir).await? {
            Origin::Corrupt(why) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{why}: refuse to adopt CAS directory with corrupt .origin"),
                ));
            }
            Origin::Missing => {
                if has_dirty {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "{}: un-uploaded CAS packs lack .origin provenance; refuse to upload \
                             them into an unverified bucket",
                            dir.display()
                        ),
                    ));
                }
                (false, true)
            }
            Origin::Valid { bucket, prefix: stored_prefix } => {
                let exact = bucket == expected_bucket && stored_prefix == prefix;
                // Formatted buckets carry a verified `(number, id)` identity inside `.origin`,
                // allowing safe in-place upgrade from pre-board-16098 markers without rejecting
                // dirty packs or discarding `.up` files (review 595 #3761).
                let legacy = !exact
                    && stored_prefix == prefix
                    && legacy_expected_bucket.as_deref() == Some(bucket.as_str());
                let matches = exact || legacy;
                if !matches && has_dirty {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "{}: un-uploaded CAS packs belong to a different bucket or CAS prefix; \
                             refuse to upload them into another namespace",
                            dir.display()
                        ),
                    ));
                }
                (matches, !exact)
            }
        };
        let store = Self { dir: dir.to_owned(), disk, most, packs: Arc::default() };
        let mut kept = Vec::new();
        for (name, _) in found {
            // Parsed above.
            let Some((date, id, ext)) = parse_name(&name) else { continue };
            if !origin_matches && matches!(ext, "up" | "cache" | "copen") {
                log::info!(
                    "cladefsd: CAS: {}: dropping cached pack from previous bucket/prefix",
                    dir.join(&name).display()
                );
                aio::remove_file(dir.join(&name)).await?;
                continue;
            }
            if let Some(pack) = store.recover(&name, date, id, ext).await? {
                kept.push(pack);
            }
        }
        if !origin_matches {
            // Unconditionally sync the directory BEFORE replacing `.origin` so stale-pack
            // removals from this startup OR an interrupted earlier startup are durable before the
            // new marker is renamed into place (review 570 #3654, review 571 #3667).
            aio::sync_dir(dir).await?;
        }
        if needs_marker_write {
            write_origin(dir, &expected_marker).await?;
        }
        aio::sync_dir(dir).await?;
        Ok((store, kept))
    }

    /// The pack of the file `name` as the daemon starts, if it is kept.
    async fn recover(
        &self,
        name: &str,
        date: &str,
        id: PackId,
        ext: &str,
    ) -> io::Result<Option<Arc<Pack>>> {
        let path = self.dir.join(name);
        let (kind, state) = match ext {
            "open" => (Kind::Own, State::Open),
            "pack" => (Kind::Own, State::Sealed),
            "up" => (Kind::Own, State::Uploaded),
            "cache" => (Kind::Cache, State::Sealed),
            // A cache's open pack, never synced: dropped.
            _ => {
                aio::remove_file(&path).await?;
                return Ok(None);
            }
        };
        let pack = Pack {
            id,
            date: date.to_owned(),
            kind,
            dir: self.dir.clone(),
            named: Mutex::new(Named { state, removed: false }),
            fs_lock: AsyncMutex::new(()),
            in_bucket: AtomicBool::new(state == State::Uploaded),
            verified_in_bucket: AtomicBool::new(false),
            remote_verified: AtomicBool::new(false),
            // Recovered `.up` packs stay non-evictable (`manifested = false`, pinned in
            // `pending_manifest`) until startup `bootstrap` confirms a durable bucket manifest
            // lists them or publishes one, so disk pressure + crash cannot erase a legacy
            // manifest obligation (board 16051, review 595 #3765).
            manifested: AtomicBool::new(false),
            durable: AtomicBool::new(true),
            corrupt_local_table: AtomicBool::new(false),
            entries: Mutex::default(),
            corrupt: Mutex::default(),
            size: AtomicU64::new(0),
            admitted: AtomicU64::new(0),
            pending_bytes: AtomicU64::new(0),
            unremoved: AtomicBool::new(false),
        };
        let file = pack.open(true).await?;
        let size = file.metadata().await?.len();
        pack.size.store(size, Ordering::Relaxed);
        let table = match state {
            State::Open => None,
            _ => match read_table(&file, size).await {
                Ok(table) => Some(table),
                Err(err) if kind == Kind::Own && state == State::Sealed => {
                    if err.kind() != io::ErrorKind::InvalidData {
                        return Err(err);
                    }
                    log::error!(
                        "cladefsd: CAS: {}: {err}: closing it again from its records",
                        path.display()
                    );
                    None
                }
                Err(err) if kind == Kind::Own && state == State::Uploaded => {
                    // Propagate transient I/O errors (e.g. EIO) without deleting the `.up` file so
                    // startup preserves the legacy manifest obligation (review 605 #3830).
                    if err.kind() != io::ErrorKind::InvalidData {
                        return Err(err);
                    }
                    // Damaged local `.up` table: keep pinned in `pending_manifest` with
                    // `durable = false` so local reads never use it while startup reconciliation
                    // verifies and publishes its remote suffix table (review 605 #3830).
                    log::warn!(
                        "cladefsd: CAS: {}: local .up table unreadable ({err}): deferring \
                         reconciliation to bucket suffix table",
                        path.display()
                    );
                    pack.durable.store(false, Ordering::Release);
                    pack.corrupt_local_table.store(true, Ordering::Release);
                    Some(Table { entries: Vec::new() })
                }
                Err(err) => {
                    log::warn!("cladefsd: CAS: {}: {err}: dropped, a cache's", path.display());
                    drop(file);
                    aio::remove_file(&path).await?;
                    return Ok(None);
                }
            },
        };
        let table = match table {
            Some(table) => {
                bucket_cell::buggify::probe("cas_recover_sealed_pack");
                table
            }
            None => {
                // Its records, up to the first torn one, read a record at a time: closed anew
                // there.
                let (entries, end) = format::scan_with_async(size, |at, len| {
                    let file = &file;
                    async move {
                        let len = len.min(usize::try_from(size.saturating_sub(at)).unwrap_or(len));
                        let mut bytes = vec![0; len];
                        direct::aio::read_at(file, &mut bytes, at).await?;
                        Ok::<_, io::Error>(bytes)
                    }
                })
                .await?;
                if end < size {
                    bucket_cell::buggify::probe("cas_recover_torn_pack");
                }
                if entries.is_empty() {
                    bucket_cell::buggify::probe("cas_recover_empty_pack");
                    log::info!("cladefsd: CAS: {}: no blobs: dropped", path.display());
                    drop(file);
                    aio::remove_file(&path).await?;
                    return Ok(None);
                }
                let table = Table { entries };
                file.set_len(end).await?;
                let tail = table.encode(end);
                direct::aio::write_at(&file, &mut direct::Tail::default(), &tail, end).await?;
                file.sync_data().await?;
                pack.size.store(end.saturating_add(tail.len() as u64), Ordering::Relaxed);
                pack.rename(State::Sealed).await?;
                bucket_cell::buggify::probe("cas_recover_open_pack");
                log::info!(
                    "cladefsd: CAS: {}: closed, {} blobs, as a crash left it",
                    path.display(),
                    table.entries.len()
                );
                table
            }
        };
        drop(file);
        // Charge actual physical sealed file size (headers + stored payloads + TOC + trailer)
        // rather than raw payload sum (board 15951).
        let physical = pack.size();
        pack.admitted.store(physical, Ordering::Relaxed);
        if pack.is_uploaded_own() {
            pack.pending_bytes.store(physical, Ordering::Release);
        }
        *pack.entries.lock().unwrap() = table.entries;
        let pack = Arc::new(pack);
        let mut packs = self.packs.lock().unwrap();
        packs.bytes = packs.bytes.saturating_add(physical);
        if pack.waits_for_upload() {
            packs.dirty = packs.dirty.saturating_add(physical);
        } else if pack.is_uploaded_own() {
            packs.pending_manifest = packs.pending_manifest.saturating_add(physical);
        } else {
            packs.evictable.push_back(pack.id);
            packs.evictable_bytes = packs.evictable_bytes.saturating_add(physical);
        }
        packs.by_id.insert(pack.id, Arc::clone(&pack));
        packs.sync_disk(&self.disk);
        Ok(Some(pack))
    }

    /// The host disk it is on.
    pub(crate) fn disk(&self) -> &Arc<HostDisk> {
        &self.disk
    }

    /// What its packs take of the disk.
    pub(crate) fn bytes(&self) -> u64 {
        self.packs.lock().unwrap().bytes
    }

    /// What the blobs given and not yet uploaded take.
    pub(crate) fn dirty(&self) -> u64 {
        self.packs.lock().unwrap().dirty
    }

    /// What uploaded packs awaiting durable manifest publication still pin on disk (review 562
    /// #3604).
    pub(crate) fn pending_manifest(&self) -> u64 {
        self.packs.lock().unwrap().pending_manifest
    }

    /// Whether it holds the pack `id`: none given back, or being given back.
    pub(crate) fn holds(&self, id: PackId) -> bool {
        self.packs.lock().unwrap().by_id.contains_key(&id)
    }

    /// The blobs of its packs of blobs given this host not yet in the bucket: those found through
    /// it alone.
    pub(crate) fn dirty_entries(&self) -> Vec<(Sha, Stored)> {
        let packs: Vec<Arc<Pack>> = self.packs.lock().unwrap().by_id.values().cloned().collect();
        let dirty = packs
            .iter()
            .filter(|pack| pack.kind == Kind::Own && !pack.in_bucket.load(Ordering::Acquire));
        dirty.flat_map(|pack| pack.entries()).collect()
    }

    /// Fast-fails before compressing payloads if the managed disk is read-only or offline (board
    /// 15951).
    pub(crate) fn check_writable(&self) -> Result<(), Status> {
        if !self.disk.accepts_writes() {
            bucket_cell::buggify::probe("cas_disk_admit_exhausted");
            return Err(Status::resource_exhausted(
                "the CAS's managed disk is read-only or offline",
            ));
        }
        Ok(())
    }

    /// What open `.copen` packs and queued cache fills currently pin on disk (review 571 #3672).
    pub(crate) fn cache_pinned(&self) -> u64 {
        self.packs.lock().unwrap().cache_pinned
    }

    /// Returns `(evictable_bytes, non_evictable_bytes)` so synchronous write-time eviction sees
    /// every concurrent admitted write plus every evictable pack still occupying physical disk
    /// space (board 16099).
    pub(crate) fn committed_parts(&self) -> (u64, u64) {
        let packs = self.packs.lock().unwrap();
        (packs.evictable_bytes, packs.non_evictable())
    }

    /// Revalidates whether aggregate physical CAS commitment (`evictable_bytes + non_evictable`,
    /// including an already admitted `CacheReservation`) still fits within the managed disk's
    /// write policy, pressure state, `disk_bytes`, and live `spare_for_cas()` so cache fills
    /// cannot push physical usage past the cap (review 570 #3660, review 571 #3677, review 595
    /// #3775).
    pub(crate) fn cache_write_allowed(&self) -> bool {
        if !self.disk.accepts_writes() || self.disk.under_pressure() {
            return false;
        }
        std::sync::atomic::fence(Ordering::SeqCst);
        let packs = self.packs.lock().unwrap();
        let committed = packs.evictable_bytes.saturating_add(packs.non_evictable());
        (self.most == 0 || committed <= self.most) && committed <= self.disk.spare_for_cas()
    }

    /// Reserves aggregate disk space for a best-effort `Cas::cache` fill against both the CAS
    /// `disk_bytes` cap (`self.most`) and the managed disk's write policy, pressure state, and
    /// spare allowance using Dekker publish-before-check ordering against concurrent cell and
    /// part-cache admissions (board 15951, review 570 #3660/#3661, review 571 #3672/#3673).
    pub(crate) fn reserve_cache(&self, bytes: u64) -> Option<CacheReservation> {
        if !self.disk.accepts_writes() || self.disk.under_pressure() {
            return None;
        }
        let mut packs = self.packs.lock().unwrap();
        if self.most > 0 && packs.non_evictable().saturating_add(bytes) > self.most {
            return None;
        }
        packs.cache_pinned = packs.cache_pinned.saturating_add(bytes);
        packs.sync_disk(&self.disk);
        std::sync::atomic::fence(Ordering::SeqCst);
        if packs.non_evictable() > self.disk.spare_for_cas() {
            packs.cache_pinned = packs.cache_pinned.saturating_sub(bytes);
            packs.sync_disk(&self.disk);
            return None;
        }
        Some(CacheReservation {
            packs: Arc::clone(&self.packs),
            disk: Arc::clone(&self.disk),
            bytes,
        })
    }

    /// Admits a standalone pack of `bytes` physical bytes (`records + trailer`) for large blobs,
    /// returning an RAII [`DirtyReservation`] (board 15951, review 570 #3661/#3664).
    pub(crate) fn admit(&self, bytes: u64) -> Result<DirtyReservation, Status> {
        self.admit_parts(bytes, 0, true)
    }

    /// Admits `records_bytes` for a small-blob batch destined for the open `Kind::Own` pack,
    /// reserving `format::TRAILER` ONLY when no open own pack with a claimed trailer has room to
    /// take the batch (review 570 #3659/#3661/#3664, review 571 #3673).
    pub(crate) fn admit_for_open(
        &self,
        records_bytes: u64,
        record_count: usize,
        pack_bytes: u64,
    ) -> Result<DirtyReservation, Status> {
        self.check_writable()?;
        let mut packs = self.packs.lock().unwrap();
        let shares_open = packs.open_own_trailer_held
            && packs.open_own_end < pack_bytes
            && packs.open_own_entries.saturating_add(record_count) <= MAX_ENTRIES as usize;
        let trailer_bytes = if shares_open { 0 } else { format::TRAILER };
        let total = records_bytes.saturating_add(trailer_bytes);
        // Include non-evictable `cache_pinned` bytes in the CAS `disk_bytes` check so durable
        // puts that need space pinned by partial `.copen` packs trigger reclaim instead of
        // exceeding `disk_bytes` (review 578 #3717).
        let cas_reserved = packs.non_evictable().saturating_add(total);
        if cas_reserved > self.most {
            bucket_cell::buggify::probe("cas_disk_admit_exhausted");
            return Err(Status::resource_exhausted(format!(
                "the host's disk holds {} bytes of non-evictable CAS packs (dirty {}, pending \
                 manifest {}, pinned cache {}), of {} it may",
                packs.non_evictable(),
                packs.dirty,
                packs.pending_manifest,
                packs.cache_pinned,
                self.most
            )));
        }
        // Publish `cas_pinned` BEFORE reading `cells.charged()` / `cache` so concurrent cell and
        // part-cache admissions cannot both observe stale counters (review 571 #3673/#3674).
        packs.dirty = packs.dirty.saturating_add(total);
        packs.sync_disk(&self.disk);
        std::sync::atomic::fence(Ordering::SeqCst);
        let disk_spare = self.disk.spare_for_cas();
        let disk_reserved = packs.non_evictable();
        if disk_reserved > disk_spare {
            packs.dirty = packs.dirty.saturating_sub(total);
            packs.sync_disk(&self.disk);
            self.disk.wake_governor();
            bucket_cell::buggify::probe("cas_disk_admit_exhausted");
            return Err(Status::resource_exhausted(format!(
                "the CAS's managed disk has {disk_spare} spare bytes available, short of \
                 {disk_reserved} required non-evictable CAS bytes"
            )));
        }
        Ok(DirtyReservation {
            packs: Arc::clone(&self.packs),
            disk: Arc::clone(&self.disk),
            records_bytes,
            trailer_bytes,
        })
    }

    /// Reserves temporary physical space for repacking an existing dirty pack (checking managed
    /// disk write policy and `HostDisk::spare_for_cas` BEFORE writing the replacement file; review
    /// 570 #3662).
    pub(crate) fn admit_repack(&self, bytes: u64) -> Result<DirtyReservation, Status> {
        self.admit_parts(bytes, 0, false)
    }

    fn admit_parts(
        &self,
        records_bytes: u64,
        trailer_bytes: u64,
        enforce_cas_cap: bool,
    ) -> Result<DirtyReservation, Status> {
        self.check_writable()?;
        let total = records_bytes.saturating_add(trailer_bytes);
        let mut packs = self.packs.lock().unwrap();
        if enforce_cas_cap {
            let cas_reserved = packs.non_evictable().saturating_add(total);
            if cas_reserved > self.most {
                bucket_cell::buggify::probe("cas_disk_admit_exhausted");
                return Err(Status::resource_exhausted(format!(
                    "the host's disk holds {} bytes of non-evictable CAS packs (dirty {}, pending \
                     manifest {}, pinned cache {}), of {} it may",
                    packs.non_evictable(),
                    packs.dirty,
                    packs.pending_manifest,
                    packs.cache_pinned,
                    self.most
                )));
            }
        }
        packs.dirty = packs.dirty.saturating_add(total);
        packs.sync_disk(&self.disk);
        std::sync::atomic::fence(Ordering::SeqCst);
        let disk_spare = self.disk.spare_for_cas();
        let disk_reserved = packs.non_evictable();
        if disk_reserved > disk_spare {
            packs.dirty = packs.dirty.saturating_sub(total);
            packs.sync_disk(&self.disk);
            self.disk.wake_governor();
            bucket_cell::buggify::probe("cas_disk_admit_exhausted");
            return Err(Status::resource_exhausted(format!(
                "the CAS's managed disk has {disk_spare} spare bytes available, short of \
                 {disk_reserved} required non-evictable CAS bytes"
            )));
        }
        Ok(DirtyReservation {
            packs: Arc::clone(&self.packs),
            disk: Arc::clone(&self.disk),
            records_bytes,
            trailer_bytes,
        })
    }

    /// A new pack of `kind`, open, empty, and its file, for its writer alone. Its name made
    /// durable at once if its blobs are given this host (review 501 finding 3147): its first
    /// blobs' puts answer once synced in it, and the file a crash leaves is found by its name.
    async fn make(&self, kind: Kind) -> io::Result<(Arc<Pack>, aio::File)> {
        let millis = bucket_cell::clock::Clock::Host.now();
        let pack = Arc::new(Pack {
            id: {
                let half = || u128::from(node_local::sim_random_u64().unwrap_or_else(rand::random));
                (half() << 64) | half()
            },
            date: format::date(millis),
            kind,
            dir: self.dir.clone(),
            named: Mutex::new(Named { state: State::Open, removed: false }),
            fs_lock: AsyncMutex::new(()),
            in_bucket: AtomicBool::new(false),
            verified_in_bucket: AtomicBool::new(false),
            remote_verified: AtomicBool::new(false),
            manifested: AtomicBool::new(false),
            durable: AtomicBool::new(false),
            corrupt_local_table: AtomicBool::new(false),
            entries: Mutex::default(),
            corrupt: Mutex::default(),
            size: AtomicU64::new(0),
            admitted: AtomicU64::new(0),
            pending_bytes: AtomicU64::new(0),
            unremoved: AtomicBool::new(false),
        });
        let path = pack.path();
        let file =
            aio::OpenOptions::new().read(true).write(true).create_new(true).open(&path).await?;
        let made = match direct::aio::bypass(&file, &path).await {
            Ok(()) => match kind {
                Kind::Own => aio::sync_dir(&self.dir).await,
                Kind::Cache => Ok(()),
            },
            Err(err) => Err(err),
        };
        if let Err(err) = made {
            drop(file);
            if let Err(removing) = aio::remove_file(&path).await {
                log::warn!("cladefsd: CAS: removing {}: {removing}", path.display());
            }
            return Err(err);
        }
        self.packs.lock().unwrap().by_id.insert(pack.id, Arc::clone(&pack));
        Ok((pack, file))
    }

    /// `pack`'s file is `size` bytes long now.
    fn resized(&self, pack: &Pack, size: u64) {
        let was = pack.size.swap(size, Ordering::Relaxed);
        let mut packs = self.packs.lock().unwrap();
        packs.bytes = packs.bytes.saturating_sub(was).saturating_add(size);
        packs.sync_disk(&self.disk);
    }

    /// Closes `pack`, whose records end at `end`, writing `file`: what a failed write left past
    /// them cut, its table appended, synced if its blobs are given this host, its file renamed so
    /// and that made durable. Tried again after a failure, it goes on from where it failed.
    async fn seal(
        &self,
        pack: &Pack,
        file: &aio::File,
        tail: &mut direct::Tail,
        end: u64,
    ) -> io::Result<()> {
        if pack.state() == State::Open {
            file.set_len(end).await?;
            self.resized(pack, end);
            let table = pack.table().encode(end);
            direct::aio::write_at(file, tail, &table, end).await?;
            if pack.kind == Kind::Own {
                file.sync_data().await?;
            }
            self.resized(pack, end.saturating_add(table.len() as u64));
            pack.rename(State::Sealed).await?;
            if pack.kind == Kind::Cache {
                let mut packs = self.packs.lock().unwrap();
                let pinned = pack.admitted.swap(0, Ordering::Relaxed);
                packs.cache_pinned = packs.cache_pinned.saturating_sub(pinned);
                packs.evictable.push_back(pack.id);
                packs.evictable_bytes = packs.evictable_bytes.saturating_add(pack.size());
                packs.sync_disk(&self.disk);
            }
        }
        if pack.kind == Kind::Own {
            aio::sync_dir(&self.dir).await?;
        }
        Ok(())
    }

    fn remove_in_drop(&self, pack: &Arc<Pack>, reservation: DirtyReservation) {
        let store = self.clone();
        let pack = Arc::clone(pack);
        crate::run::async_in_drop(async move {
            store.drop_uncommitted_pack(&pack).await;
            drop(reservation);
        });
    }

    /// A pack of blobs given this host of `records`: written, closed and
    /// synced, waiting to be uploaded. A large blob's, or the blobs of a pack that could not be
    /// uploaded as it was ([`super::upload`]).
    pub(crate) async fn pack_of(
        &self,
        records: &[Record],
        reservation: DirtyReservation,
    ) -> io::Result<Arc<Pack>> {
        let admitted = reservation.total();
        let (pack, file) = self.make(Kind::Own).await?;
        let pending = Uncommitted { store: self, pack, reservation: Some(reservation) };
        let pack = &pending.pack;
        pack.admitted.store(admitted, Ordering::Relaxed);
        let written: io::Result<()> = async {
            let mut bytes = Vec::new();
            let mut entries = Vec::with_capacity(records.len());
            for record in records {
                entries.push((record.sha, record.stored_at(bytes.len() as u64)));
                bytes.extend_from_slice(&record.encode());
            }
            let mut tail = direct::Tail::default();
            direct::aio::write_at(&file, &mut tail, &bytes, 0).await?;
            *pack.entries.lock().unwrap() = entries;
            self.resized(pack, bytes.len() as u64);
            self.seal(pack, &file, &mut tail, bytes.len() as u64).await
        }
        .await;
        if let Err(err) = written {
            drop(file);
            pending.abort().await;
            return Err(err);
        }
        bucket_cell::buggify::probe("cas_pack_large_blob");
        Ok(pending.commit())
    }

    /// Returns the live [`Pack`] handle for `id`, if still present in the store (for streaming
    /// chunked reads of large raw blobs; board 15908).
    pub(crate) fn pack(&self, id: PackId) -> Option<Arc<Pack>> {
        self.packs.lock().unwrap().by_id.get(&id).cloned()
    }

    /// Begins a standalone `Kind::Own` pack whose single `Encoding::Raw` blob is streamed directly
    /// to disk chunk-by-chunk while hashing SHA-256 and CRC32C, never holding the blob whole in
    /// memory (board 15908). Owns `reservation` until [`StreamingPack::finish`] commits it or
    /// [`StreamingPack::abort`] / `Drop` finishes unlinking the partial `.open` file (review 861
    /// #5038).
    pub(crate) async fn begin_stream_pack(
        &self,
        expected_size: u64,
        reservation: DirtyReservation,
    ) -> io::Result<StreamingPack> {
        let admitted = reservation.total();
        let (pack, file) = self.make(Kind::Own).await?;
        pack.admitted.store(admitted, Ordering::Relaxed);
        let mut tail = direct::Tail::default();
        let placeholder = [0u8; format::HEADER as usize];
        if let Err(err) = direct::aio::write_at(&file, &mut tail, &placeholder, 0).await {
            drop(file);
            self.drop_uncommitted_pack(&pack).await;
            return Err(err);
        }
        self.resized(&pack, format::HEADER);
        Ok(StreamingPack {
            store: self.clone(),
            pack,
            file: Some(file),
            tail,
            offset: format::HEADER,
            written: 0,
            expected_size,
            crc: extent_frame::Crc::new(),
            sha: sha2::Sha256::new(),
            reservation: Some(reservation),
            finished: false,
        })
    }

    /// Copies and verifies entries from `old` into a fresh standalone `Kind::Own` pack on disk in
    /// bounded `STREAM_CHUNK` slices without buffering the full pack in memory (used when a large
    /// pack hits `Put::Taken` or `force_repack`; board 15908). Validates every entry's CRC32C and
    /// SHA-256 (or full unpack for compressed entries) during the copy so transient read corruption
    /// aborts replacement while `old` is still intact (review 865 #5080).
    pub(crate) async fn repack_streaming(
        &self,
        old: &Pack,
        entries: &[(Sha, Stored)],
        admitted: u64,
    ) -> io::Result<Arc<Pack>> {
        use sha2::Digest as _;
        let src = old.open(false).await?;
        let (pack, file) = self.make(Kind::Own).await?;
        pack.admitted.store(admitted, Ordering::Relaxed);
        let written: io::Result<()> = async {
            let mut tail = direct::Tail::default();
            let mut out_entries = Vec::with_capacity(entries.len());
            let mut out_at = 0u64;
            let mut buf = vec![0u8; format::STREAM_CHUNK];
            for &(sha, stored) in entries {
                let header = format::Record::encode_header(
                    sha,
                    stored.raw_len,
                    stored.len,
                    stored.encoding,
                    stored.crc,
                );
                direct::aio::write_at(&file, &mut tail, &header, out_at).await?;
                let data_start = out_at.saturating_add(format::HEADER);
                match stored.encoding {
                    format::Encoding::Raw => {
                        if stored.len != stored.raw_len {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("repack {}: raw length mismatch", format::hex(&sha)),
                            ));
                        }
                        let mut crc = extent_frame::Crc::new();
                        let mut hasher = sha2::Sha256::new();
                        let mut pos = 0u64;
                        while pos < stored.len {
                            let take = (stored.len - pos).min(format::STREAM_CHUNK as u64) as usize;
                            direct::aio::read_at(
                                &src,
                                &mut buf[..take],
                                stored.offset.saturating_add(pos),
                            )
                            .await?;
                            crc.update(&buf[..take]);
                            hasher.update(&buf[..take]);
                            direct::aio::write_at(
                                &file,
                                &mut tail,
                                &buf[..take],
                                data_start.saturating_add(pos),
                            )
                            .await?;
                            pos = pos.saturating_add(take as u64);
                        }
                        let actual_crc = crc.finish();
                        let actual_sha: Sha = hasher.finalize().into();
                        if actual_crc != stored.crc || actual_sha != sha {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "repack {}: corrupt bytes read from source pack",
                                    format::hex(&sha)
                                ),
                            ));
                        }
                    }
                    format::Encoding::Zstd => {
                        if stored.len > format::MAX_UNARY_BLOB
                            || stored.raw_len > format::MAX_UNARY_BLOB
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "repack {}: compressed entry exceeds unary cap",
                                    format::hex(&sha)
                                ),
                            ));
                        }
                        let len = usize::try_from(stored.len).map_err(io::Error::other)?;
                        let mut raw = vec![0u8; len];
                        direct::aio::read_at(&src, &mut raw, stored.offset).await?;
                        stored.unpack(&sha, &raw).map_err(|err| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("repack {}: {err}", format::hex(&sha)),
                            )
                        })?;
                        direct::aio::write_at(&file, &mut tail, &raw, data_start).await?;
                    }
                }
                out_entries.push((sha, Stored { offset: data_start, ..stored }));
                out_at = data_start.saturating_add(stored.len);
            }
            *pack.entries.lock().unwrap() = out_entries;
            self.resized(&pack, out_at);
            self.seal(&pack, &file, &mut tail, out_at).await
        }
        .await;
        if let Err(err) = written {
            drop(file);
            self.drop_uncommitted_pack(&pack).await;
            return Err(err);
        }
        pack.durable.store(true, Ordering::Release);
        bucket_cell::buggify::probe("cas_pack_large_blob");
        Ok(pack)
    }

    /// Removes an uncommitted pack (e.g. an aborted [`StreamingPack`] or failed repack) through
    /// [`Store::remove`] so a failed `unlink` keeps the pack counted in `packs.bytes` and
    /// `packs.evictable_bytes` and queued on `packs.evictable` for retry rather than leaking
    /// untracked disk space (review 865 #5084).
    pub(crate) async fn drop_uncommitted_pack(&self, pack: &Arc<Pack>) {
        {
            let mut packs = self.packs.lock().unwrap();
            if packs.by_id.remove(&pack.id).is_none() {
                return;
            }
            pack.durable.store(false, Ordering::Release);
            // A padded write may have landed before truncation failed.
            // Until unlink succeeds, retain the admitted upper bound rounded
            // up to a direct I/O block even if no write completed (review 1209).
            let upper =
                pack.admitted().checked_next_multiple_of(direct::DIRECT_BLOCK).unwrap_or(u64::MAX);
            let was = pack.size.fetch_max(upper, Ordering::Relaxed);
            packs.bytes = packs.bytes.saturating_add(upper.saturating_sub(was));
            if pack.kind == Kind::Cache {
                let pinned = pack.admitted.swap(0, Ordering::Relaxed);
                packs.cache_pinned = packs.cache_pinned.saturating_sub(pinned);
            }
            packs.evictable_bytes = packs.evictable_bytes.saturating_add(pack.size());
            packs.sync_disk(&self.disk);
        }
        self.remove(vec![Arc::clone(pack)]).await;
    }

    /// Forgets `pack`, which failed as it was made or holds nothing, and removes its file.
    async fn drop_pack(&self, pack: &Pack) {
        {
            let mut packs = self.packs.lock().unwrap();
            packs.by_id.remove(&pack.id);
            packs.bytes = packs.bytes.saturating_sub(pack.size());
            if pack.kind == Kind::Cache {
                let pinned = pack.admitted.swap(0, Ordering::Relaxed);
                packs.cache_pinned = packs.cache_pinned.saturating_sub(pinned);
            }
            packs.sync_disk(&self.disk);
        }
        if let Err(err) = pack.unlink().await {
            log::warn!("cladefsd: CAS: removing {}: {err}", pack.path().display());
        }
    }

    /// Forgets `pack`, of blobs given this host and never uploaded, as made again of its blobs
    /// that were whole, or as none: what it was admitted for given back, its file removed as
    /// one given back is ([`Store::remove`]).
    pub(crate) async fn discard(&self, pack: &Arc<Pack>) {
        {
            let mut packs = self.packs.lock().unwrap();
            if packs.by_id.remove(&pack.id).is_none() {
                return;
            }
            pack.durable.store(false, Ordering::Release);
            let admitted = pack.admitted();
            if !pack.manifested.load(Ordering::Acquire) {
                if pack.in_bucket.load(Ordering::Acquire) {
                    let pinned = pack.pending_bytes.swap(0, Ordering::AcqRel);
                    packs.pending_manifest = packs.pending_manifest.saturating_sub(pinned);
                } else {
                    packs.dirty = packs.dirty.saturating_sub(admitted);
                }
                packs.evictable_bytes = packs.evictable_bytes.saturating_add(pack.size());
            } else {
                packs.evictable.retain(|&id| id != pack.id);
            }
            packs.sync_disk(&self.disk);
        }
        self.remove(vec![Arc::clone(pack)]).await;
    }

    /// `pack` is in the bucket (`PUT` succeeded): releases its raw `dirty` reservation and charges
    /// its full physical sealed `.pack` size on disk (including record headers, table, and
    /// trailer) to `pending_manifest` so non-evictable `.pack` files stay bounded by `disk_bytes`
    /// even under an index-only bucket outage with tiny blobs until [`Store::manifested`] confirms
    /// a durable index manifest lists it (board 15987, review 562 #3604, review 563 #3619).
    pub(crate) fn in_bucket(&self, pack: &Arc<Pack>) {
        let mut packs = self.packs.lock().unwrap();
        pack.verified_in_bucket.store(true, Ordering::Release);
        if pack.in_bucket.swap(true, Ordering::AcqRel) {
            return;
        }
        let admitted = pack.admitted();
        packs.dirty = packs.dirty.saturating_sub(admitted);
        if !pack.manifested.load(Ordering::Acquire) {
            let pinned = pack.size().max(admitted);
            pack.pending_bytes.store(pinned, Ordering::Release);
            packs.pending_manifest = packs.pending_manifest.saturating_add(pinned);
        }
        packs.sync_disk(&self.disk);
    }

    /// Marks `pack` manifested and evictable in memory only (no disk I/O), so callers can perform
    /// this transition atomically inside CAS metadata locks before releasing them (review 688
    /// #4311). Must be followed by [`Store::rename_manifested`] outside the locks.
    pub(crate) fn mark_manifested(&self, pack: &Arc<Pack>) {
        let mut packs = self.packs.lock().unwrap();
        pack.verified_in_bucket.store(true, Ordering::Release);
        if pack.manifested.swap(true, Ordering::AcqRel) {
            return;
        }
        let admitted = pack.admitted();
        if pack.in_bucket.swap(true, Ordering::AcqRel) {
            let pinned = pack.pending_bytes.swap(0, Ordering::AcqRel);
            packs.pending_manifest = packs.pending_manifest.saturating_sub(pinned);
        } else {
            packs.dirty = packs.dirty.saturating_sub(admitted);
        }
        if packs.by_id.contains_key(&pack.id) {
            packs.evictable.push_back(pack.id);
            packs.evictable_bytes = packs.evictable_bytes.saturating_add(pack.size());
        }
        packs.sync_disk(&self.disk);
    }

    /// Renames an already-[`Store::mark_manifested`] pack file from `.pack` to `.up` on disk,
    /// recording it in `misnamed` for retry on failure.
    pub(crate) async fn rename_manifested(&self, pack: &Arc<Pack>) -> io::Result<()> {
        pack.rename(State::Uploaded).await.inspect_err(|_| {
            self.packs.lock().unwrap().misnamed.push(Arc::clone(pack));
        })
    }

    /// A durable bucket index manifest now lists `pack`: releases its disk admission reservation
    /// (`pending_manifest` physical bytes if already uploaded, or `dirty` otherwise), marks it
    /// evictable as a cache (oldest first, whatever becomes of renaming; review 501 finding 3169),
    /// and renames `.pack` -> `.up`. A renaming that fails is retried by [`Store::rename_uploaded`]
    /// (board 15987, review 562 #3604, review 563 #3619).
    pub(crate) async fn manifested(&self, pack: &Arc<Pack>) -> io::Result<()> {
        self.mark_manifested(pack);
        self.rename_manifested(pack).await
    }

    /// Marks the specific `(sha, stored)` coordinate in pack `id` as proven-corrupt for local
    /// lookups and `Cas::place` revalidation WITHOUT mutating `pack.entries` and without hiding a
    /// repair record appended for `sha` at a fresh offset in the same open pack (review 562 #3606,
    /// review 563 #3617/#3618, review 564 #3631).
    pub(crate) fn forget_entry(&self, id: PackId, sha: &Sha, stored: Stored) {
        let packs = self.packs.lock().unwrap();
        if let Some(pack) = packs.by_id.get(&id) {
            pack.corrupt.lock().unwrap().insert((*sha, stored));
        }
    }

    /// Whether `id` is still held by this store AND the specific `(sha, stored)` coordinate has
    /// not been marked corrupt inside it (called under `Cas::index` to serialize `Cas::place`
    /// against concurrent `Cas::forget_placed`; strict `index -> store.packs -> pack.corrupt` lock
    /// order; review 563 #3618, review 564 #3631).
    pub(crate) fn holds_live_entry(&self, id: PackId, sha: &Sha, stored: Stored) -> bool {
        let packs = self.packs.lock().unwrap();
        let Some(pack) = packs.by_id.get(&id) else {
            return false;
        };
        !pack.corrupt.lock().unwrap().contains(&(*sha, stored))
    }

    /// Whether `id` is a live `Kind::Own` pack that has NOT yet been marked uploaded to the bucket
    /// (i.e. pinned on disk and scheduled to upload on `Flush`; board 16053 / review 565 #3632).
    /// An already-uploaded own pack sits on `evictable` and will not be re-uploaded by `Flush`, so
    /// `Cas::put` must NOT deduplicate a repair write against it once its remote pack is retired.
    pub(crate) fn is_dirty_own_pack(&self, id: PackId) -> bool {
        let packs = self.packs.lock().unwrap();
        packs
            .by_id
            .get(&id)
            .is_some_and(|pack| pack.kind == Kind::Own && !pack.in_bucket.load(Ordering::Acquire))
    }

    /// Scans live durable local packs' in-memory tables in ONE pass for all digests in `wanted`
    /// when the bounded digest index has evicted entries (boards 15954, 15979, review 562
    /// #3605/#3610, review 563 #3617, review 564 #3631). Skips uncommitted packs and corrupt
    /// `(sha, stored)` coordinates, and prefers `Kind::Own` packs over `Kind::Cache`.
    pub(crate) fn lookup_local_batch(
        &self,
        wanted: &HashSet<Sha>,
        settings: &Settings,
    ) -> HashMap<Sha, (PackId, Stored, bool, Option<(Arc<str>, bool)>)> {
        let mut found: HashMap<Sha, (PackId, Stored, bool, Option<(Arc<str>, bool)>)> =
            HashMap::new();
        if wanted.is_empty() {
            return found;
        }
        let packs: Vec<Arc<Pack>> = self
            .packs
            .lock()
            .unwrap()
            .by_id
            .values()
            .filter(|pack| {
                pack.durable.load(Ordering::Acquire)
                    && !(pack.is_uploaded_own() && !pack.is_manifested())
            })
            .cloned()
            .collect();
        let mut own_hits = 0usize;
        for pack in packs {
            if own_hits == wanted.len() {
                break;
            }
            let own = pack.kind == Kind::Own;
            let remote_key =
                pack.uploaded_key(settings).map(|key| (key, pack.is_remote_verified()));
            let corrupt = pack.corrupt.lock().unwrap().clone();
            let entries = pack.entries.lock().unwrap();
            for &(sha, stored) in entries.iter() {
                if !wanted.contains(&sha) || corrupt.contains(&(sha, stored)) {
                    continue;
                }
                match found.get_mut(&sha) {
                    Some(existing) if existing.2 => {}
                    Some(existing) if own => {
                        *existing = (pack.id, stored, true, remote_key.clone());
                        own_hits += 1;
                    }
                    Some(_) => {}
                    None => {
                        found.insert(sha, (pack.id, stored, own, remote_key.clone()));
                        if own {
                            own_hits += 1;
                        }
                    }
                }
            }
        }
        found
    }

    /// Renames again the files of packs uploaded whose renaming failed: whether any is left. One
    /// given back meanwhile is renamed no more (review 509 finding 3226).
    pub(crate) async fn rename_uploaded(&self) -> bool {
        let misnamed = std::mem::take(&mut self.packs.lock().unwrap().misnamed);
        if misnamed.is_empty() {
            return false;
        }
        let mut left = Vec::new();
        for pack in misnamed {
            if let Err(err) = pack.rename(State::Uploaded).await {
                log::warn!("cladefsd: CAS: renaming {} uploaded: {err}", pack.path().display());
                left.push(pack);
            }
        }
        let mut packs = self.packs.lock().unwrap();
        packs.misnamed.extend(left);
        !packs.misnamed.is_empty()
    }

    /// The stored bytes of blob `sha` in pack `id` at `stored`, unpacked and checked: none if the
    /// pack was given back.
    pub(crate) async fn read(
        &self,
        id: PackId,
        sha: &Sha,
        stored: &Stored,
    ) -> Result<Option<Vec<u8>>, Unread> {
        let Some(pack) = self.packs.lock().unwrap().by_id.get(&id).cloned() else {
            return Ok(None);
        };
        let len =
            usize::try_from(stored.len).map_err(|err| Unread::Failed(io::Error::other(err)))?;
        let file = match pack.open(false).await {
            Ok(file) => file,
            // Given back since.
            Err(err) if err.kind() == io::ErrorKind::NotFound && !self.holds(id) => {
                return Ok(None);
            }
            Err(err) => return Err(Unread::Failed(err)),
        };
        match direct::aio::read_at_with(&file, stored.offset, len, |bytes| {
            stored.unpack(sha, bytes)
        })
        .await
        {
            Ok(Ok(blob)) => Ok(Some(blob)),
            Ok(Err(corrupt)) => Err(Unread::Corrupt(corrupt.to_string())),
            // Its file shorter than its table says: what it held is gone.
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                Err(Unread::Corrupt(err.to_string()))
            }
            Err(err) => Err(Unread::Failed(err)),
        }
    }

    /// `pack`'s file's bytes, whole: what is uploaded.
    pub(crate) async fn bytes_of(&self, pack: &Pack) -> io::Result<Vec<u8>> {
        let size = pack.size();
        if size > format::MAX_PACK {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} bytes, past the largest pack", size),
            ));
        }
        let mut bytes = vec![0; usize::try_from(size).map_err(io::Error::other)?];
        direct::aio::read_at(&pack.open(false).await?, &mut bytes, 0).await?;
        Ok(bytes)
    }

    /// Packs to give back, oldest first, until all take `most` at most: out of the store, so that
    /// nothing reads them or is placed in them, but counted until their files are gone
    /// ([`Store::remove`], review 501 finding 3177).
    pub(crate) fn select(&self, most: u64) -> Vec<Arc<Pack>> {
        let mut packs = self.packs.lock().unwrap();
        let mut freed = 0u64;
        let mut chosen = Vec::new();
        while packs.bytes.saturating_sub(freed) > most {
            let Some(id) = packs.evictable.pop_front() else { break };
            let Some(pack) = packs.by_id.remove(&id) else { continue };
            freed = freed.saturating_add(pack.size());
            chosen.push(pack);
        }
        if !chosen.is_empty() {
            bucket_cell::buggify::probe("cas_disk_evict");
        }
        chosen
    }

    /// Packs to give back, oldest first, until `evictable_bytes + non_evictable <= cap`, so
    /// concurrent admitted writes never double-spend the same physical disk headroom (board 16099).
    pub(crate) fn select_for_committed(&self, cap: u64) -> Vec<Arc<Pack>> {
        let mut packs = self.packs.lock().unwrap();
        let non_evictable = packs.non_evictable();
        let mut freed = 0u64;
        let mut chosen = Vec::new();
        while packs.evictable_bytes.saturating_add(non_evictable).saturating_sub(freed) > cap {
            let Some(id) = packs.evictable.pop_front() else { break };
            let Some(pack) = packs.by_id.remove(&id) else { continue };
            freed = freed.saturating_add(pack.size());
            chosen.push(pack);
        }
        if !chosen.is_empty() {
            bucket_cell::buggify::probe("cas_disk_evict");
        }
        chosen
    }

    /// Removes the files of `chosen` ([`Store::select`]'s), with no lock of the store's held (each
    /// pack's name's alone, [`Pack::unlink`]): each counted no more once its file is gone; one
    /// whose removal failed put back, given back first, to be tried again as the next eviction
    /// goes. Returns the number of packs whose unlink failed.
    pub(crate) async fn remove(&self, chosen: Vec<Arc<Pack>>) -> usize {
        let mut failed = 0usize;
        let mut removals = Removals { store: self, pending: chosen.into_iter() };
        while let Some(next) = removals.pending.as_slice().first() {
            let result = next.unlink().await;
            let pack = removals.pending.next().expect("pack just unlinked");
            match result {
                Ok(()) => {}
                Err(err) => {
                    failed = failed.saturating_add(1);
                    if !pack.unremoved.swap(true, Ordering::Relaxed) {
                        log::warn!(
                            "cladefsd: CAS: giving back {}: {err}: kept, counted, and tried again",
                            pack.path().display()
                        );
                    }
                    let mut packs = self.packs.lock().unwrap();
                    packs.evictable.push_front(pack.id);
                    packs.by_id.insert(pack.id, pack);
                    continue;
                }
            }
            let mut packs = self.packs.lock().unwrap();
            packs.bytes = packs.bytes.saturating_sub(pack.size());
            packs.evictable_bytes = packs.evictable_bytes.saturating_sub(pack.size());
            packs.sync_disk(&self.disk);
        }
        failed
    }
}

/// `<yyyymmdd>-<32 hex>.<ext>`'s parts.
fn parse_name(name: &str) -> Option<(&str, PackId, &str)> {
    let (stem, ext) = name.rsplit_once('.')?;
    let (date, id) = stem.split_once('-')?;
    let digits = date.len() == 8 && date.bytes().all(|byte| byte.is_ascii_digit());
    let hex = id.len() == 32 && id.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    let known = matches!(ext, "open" | "pack" | "up" | "copen" | "cache");
    if !(digits && hex && known) {
        return None;
    }
    // Invalid input yields no usable record.
    Some((date, PackId::from_str_radix(id, 16).ok()?, ext))
}

/// The table of the closed pack `file` of `size` bytes, from its suffix: checked.
async fn read_table(file: &aio::File, size: u64) -> io::Result<Table> {
    let corrupt = |err: format::Corrupt| io::Error::new(io::ErrorKind::InvalidData, err);
    if size < format::TRAILER {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "shorter than a pack's trailer"));
    }
    let mut trailer = vec![0; usize::try_from(format::TRAILER).map_err(io::Error::other)?];
    direct::aio::read_at(file, &mut trailer, size.saturating_sub(format::TRAILER)).await?;
    let len = Table::suffix_len(&trailer, size).map_err(corrupt)?;
    let mut suffix = vec![0; usize::try_from(len).map_err(io::Error::other)?];
    direct::aio::read_at(file, &mut suffix, size.saturating_sub(len)).await?;
    Table::decode(&suffix, size).map_err(corrupt)
}

/// Converts a byte count into 1 KiB semaphore permits (minimum 1) so `u32` semaphore permits
/// represent multi-gigabyte memory budgets cleanly without overflow.
fn bytes_to_kib(bytes: u64) -> u32 {
    u32::try_from(bytes.saturating_add(1023) / 1024).unwrap_or(u32::MAX).max(1)
}

/// What the writer task is asked.
enum Command {
    /// Append blobs given, synced before it answers where each is, transferring ownership of its
    /// RAII [`DirtyReservation`] (released automatically if append fails or caller cancels; review
    /// 570 #3664) and bounded writer-backlog memory permit (boards 15951, 15952).
    Append(
        Vec<Record>,
        DirtyReservation,
        OwnedSemaphorePermit,
        oneshot::Sender<io::Result<Vec<(PackId, Stored)>>>,
    ),
    /// Append a blob read from elsewhere, as a cache, carrying its aggregate [`CacheReservation`].
    Cache(Record, CacheReservation, oneshot::Sender<io::Result<(PackId, Stored)>>),
    /// Close the open pack, and every one that failed to close before, sending each to be
    /// uploaded before it answers: an error if one still fails to. Also seals any open cache pack
    /// so its space becomes evictable (review 571 #3672).
    Seal(oneshot::Sender<io::Result<()>>),
    /// Close the open `.copen` cache pack so its pinned bytes become evictable (review 571 #3672).
    ReclaimCache(Option<oneshot::Sender<()>>),
}

/// What asks the writer task, bounding foreground append backlog bytes so a slow disk cannot grow
/// resident memory without limit while keeping `Seal` unblocked (board 15952).
pub(crate) struct Writer {
    tx: mpsc::UnboundedSender<Command>,
    append_kib: Arc<Semaphore>,
    append_limit_kib: u32,
}

/// What the writer task is asked, as it reads it.
pub(crate) struct Writing(mpsc::UnboundedReceiver<Command>);

/// The writer task's answer that it went: the daemon going.
fn gone() -> io::Error {
    io::Error::other("the CAS's writer is gone, the daemon with it")
}

impl Writer {
    pub(crate) fn with_limit(limit_bytes: u64) -> (Self, Writing) {
        let (sending, receiving) = mpsc::unbounded_channel();
        let append_limit_kib = bytes_to_kib(limit_bytes);
        (
            Self {
                tx: sending,
                append_kib: Arc::new(Semaphore::new(append_limit_kib as usize)),
                append_limit_kib,
            },
            Writing(receiving),
        )
    }

    /// Reserves `retained_bytes` of writer-backlog memory permits upfront so callers never wait on
    /// the writer (including `reclaim_cache` or `append`) while holding uncharged payload buffers
    /// (board 15952, review 570 #3663, review 578 #3716).
    pub(crate) fn try_reserve_memory(
        &self,
        retained_bytes: u64,
    ) -> io::Result<OwnedSemaphorePermit> {
        let needed_kib = bytes_to_kib(retained_bytes);
        if needed_kib > self.append_limit_kib {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "CAS writer backlog memory limit exceeded",
            ));
        }
        self.append_kib.clone().try_acquire_many_owned(needed_kib).map_err(|_| {
            io::Error::new(io::ErrorKind::WouldBlock, "CAS writer backlog memory limit exceeded")
        })
    }

    /// Expands an already-held `existing` writer memory permit (e.g. acquired before buffering a
    /// streaming `PutBlob`) so it covers at least `retained_bytes` without double-charging or
    /// releasing the permit in between (review 861 #5045).
    pub(crate) fn upgrade_memory_permit(
        &self,
        mut existing: OwnedSemaphorePermit,
        retained_bytes: u64,
    ) -> io::Result<OwnedSemaphorePermit> {
        let needed_kib = bytes_to_kib(retained_bytes);
        if needed_kib > self.append_limit_kib {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "CAS writer backlog memory limit exceeded",
            ));
        }
        let held_kib = u32::try_from(existing.num_permits()).unwrap_or(u32::MAX);
        if needed_kib > held_kib {
            let extra =
                self.append_kib.clone().try_acquire_many_owned(needed_kib - held_kib).map_err(
                    |_| {
                        io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "CAS writer backlog memory limit exceeded",
                        )
                    },
                )?;
            existing.merge(extra);
        }
        Ok(existing)
    }

    /// Appends `records`, blobs given with owned `reservation` and pre-acquired memory `permit`
    /// transferred to the writer, to the open pack, synced: where each is.
    pub(crate) async fn append_with_permit(
        &self,
        records: Vec<Record>,
        reservation: DirtyReservation,
        permit: OwnedSemaphorePermit,
    ) -> io::Result<Vec<(PackId, Stored)>> {
        let (answer, answered) = oneshot::channel();
        self.tx.send(Command::Append(records, reservation, permit, answer)).map_err(|_| gone())?;
        answered.await.map_err(|_| gone())?
    }

    /// Appends `record`, of a blob read from elsewhere, to the open cache pack: where it is.
    pub(crate) async fn cache(
        &self,
        record: Record,
        reservation: CacheReservation,
    ) -> io::Result<(PackId, Stored)> {
        let (answer, answered) = oneshot::channel();
        self.tx.send(Command::Cache(record, reservation, answer)).map_err(|_| gone())?;
        answered.await.map_err(|_| gone())?
    }

    /// Closes the open pack, and those that failed to close before, each sent to be uploaded
    /// before this returns: the error of one that fails to close still (review 501 finding 3149).
    pub(crate) async fn seal(&self) -> io::Result<()> {
        let (answer, answered) = oneshot::channel();
        self.tx.send(Command::Seal(answer)).map_err(|_| gone())?;
        answered.await.map_err(|_| gone())?
    }

    /// Fire-and-forget request to seal any open `.copen` cache pack so its bytes become evictable
    /// during disk pressure or eviction (review 571 #3672).
    pub(crate) fn seal_cache_soon(&self) {
        // Reclamation is advisory and the packer may already have stopped.
        let _ = self.tx.send(Command::ReclaimCache(None));
    }

    /// Seals any open `.copen` cache pack and waits for the writer to release its `cache_pinned`
    /// reservation so a durable `PutBlob` can reclaim space occupied by partial cache packs
    /// (review 571 #3672).
    pub(crate) async fn reclaim_cache(&self) {
        let (answer, answered) = oneshot::channel();
        if self.tx.send(Command::ReclaimCache(Some(answer))).is_ok() {
            // Reclamation is advisory and the packer may already have stopped.
            let _ = answered.await;
        }
    }
}

/// A pack the writer appends to, and its file.
struct Open {
    pack: Arc<Pack>,
    file: aio::File,
    tail: direct::Tail,
    /// Where its records end.
    end: u64,
    /// When its first record was appended.
    since: Instant,
    /// Whether this open `Kind::Own` pack has already claimed its single `format::TRAILER`
    /// reservation in `pack.admitted` (review 570 #3659).
    trailer_claimed: bool,
}

impl Open {
    /// How many more records it holds.
    fn room(open: &Option<Self>) -> usize {
        let held = open.as_ref().map_or(0, |open| open.pack.entries.lock().unwrap().len());
        usize::try_from(MAX_ENTRIES).unwrap_or(usize::MAX).saturating_sub(held)
    }
}

/// A pack of blobs given this host that failed to close, as the writer keeps it to close again:
/// no descriptor of its file held (review 509 finding 3228), however many fail, its file opened
/// again as it is tried again.
struct Unsealed {
    pack: Arc<Pack>,
    /// Where its records end.
    end: u64,
}

/// What the writer task holds: its open packs, its own and its cache's, and those of its own that
/// failed to close, tried again every [`RETRY`].
struct Packing {
    own: Option<Open>,
    cache: Option<Open>,
    unsealed: Vec<Unsealed>,
    retry: Option<Instant>,
}

impl Packing {
    /// The open pack of `kind`, if any.
    fn slot(&mut self, kind: Kind) -> &mut Option<Open> {
        match kind {
            Kind::Own => &mut self.own,
            Kind::Cache => &mut self.cache,
        }
    }
}

/// How long after a pack failed to close it is tried again.
const RETRY: Duration = Duration::from_secs(1);

/// The most bytes of blobs given, as their records, one batch of appends writes.
const BATCH_BYTES: usize = 16 << 20;

/// The bytes of `records` in a pack.
fn encoded(records: &[Record]) -> usize {
    records.iter().map(|record| record.stored.len().saturating_add(format::HEADER as usize)).sum()
}

/// The writer task of `cas`: appends what `writing` asks to its open packs, its own and its
/// cache's, and closes each at `[cas].pack_bytes` or [`MAX_ENTRIES`] records, and its own
/// `[cas].flush_ms` after its first blob.
pub(crate) async fn write(cas: Arc<Cas>, Writing(mut asked): Writing) {
    let mut packing = Packing { own: None, cache: None, unsealed: Vec::new(), retry: None };
    let mut waiting: VecDeque<Command> = VecDeque::new();
    loop {
        let command = match waiting.pop_front() {
            Some(command) => command,
            None => {
                let due = packing
                    .own
                    .as_ref()
                    .and_then(|open| open.since.checked_add(cas.settings.flush));
                let due = [due, packing.retry].into_iter().flatten().min();
                let received = match due {
                    Some(due) => tokio::select! {
                        received = asked.recv() => received,
                        () = tokio::time::sleep_until(due.into()) => {
                            if packing.retry.is_some_and(|retry| retry <= Instant::now()) {
                                // Said as it failed; tried again on the next.
                                let _ = retry_unsealed(&cas, &mut packing).await;
                            }
                            let flush = cas.settings.flush;
                            if packing.own.as_ref().is_some_and(|open| {
                                open.since.checked_add(flush).is_some_and(|due| due <= Instant::now())
                            }) {
                                bucket_cell::buggify::probe("cas_pack_rolled_flush");
                                seal(&cas, &mut packing, Kind::Own).await;
                            }
                            continue;
                        }
                    },
                    None => asked.recv().await,
                };
                // Every writer gone, the CAS is: what is open is closed, and recovered as the
                // daemon starts again if not.
                let Some(command) = received else {
                    seal(&cas, &mut packing, Kind::Own).await;
                    return;
                };
                command
            }
        };
        match command {
            Command::Append(records, reservation, permit, answer) => {
                let mut bytes = encoded(&records);
                let mut batch = vec![(records, reservation, permit, answer)];
                while bytes < BATCH_BYTES {
                    match asked.try_recv() {
                        Ok(Command::Append(records, reservation, permit, answer)) => {
                            bytes = bytes.saturating_add(encoded(&records));
                            batch.push((records, reservation, permit, answer));
                        }
                        Ok(other) => {
                            waiting.push_back(other);
                            break;
                        }
                        // End this batch on timeout or channel closure.
                        Err(_) => break,
                    }
                }
                append_own(&cas, &mut packing, batch).await;
            }
            Command::Cache(record, mut reservation, answer) => {
                // Revalidate managed-disk write policy, pressure, `disk_bytes`, and live
                // `spare_for_cas()` right before writing so a queued cache fill never writes after
                // a policy/cap reduction (review 570 #3660, review 571 #3677).
                if !cas.store.cache_write_allowed() {
                    drop(reservation);
                    if packing.cache.is_some() && !cas.store.cache_write_allowed() {
                        seal(&cas, &mut packing, Kind::Cache).await;
                    }
                    drop(answer.send(Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "managed disk no longer accepts cache fills",
                    ))));
                } else {
                    let placed = append_cache(&cas, &mut packing, record, &mut reservation).await;
                    drop(answer.send(placed));
                }
            }
            Command::Seal(answer) => {
                let retried = retry_unsealed(&cas, &mut packing).await;
                seal(&cas, &mut packing, Kind::Own).await;
                seal(&cas, &mut packing, Kind::Cache).await;
                let sealed = match packing.unsealed.first() {
                    None => Ok(()),
                    Some(unsealed) => retried.and(Err(io::Error::other(format!(
                        "closing {}: failed, tried again every {RETRY:?}",
                        unsealed.pack.path().display()
                    )))),
                };
                // Its asker gone, nothing waits for the answer.
                let _ = answer.send(sealed);
            }
            Command::ReclaimCache(done) => {
                seal(&cas, &mut packing, Kind::Cache).await;
                if let Some(done) = done {
                    // A closed channel means the receiver has gone.
                    let _ = done.send(());
                }
            }
        }
        cas.evict_soon(cas.settings.disk_bytes);
    }
}

/// Appends the blobs of `batch`, each asker's answered where its are once they are synced: as
/// many askers' at once as the open pack has room for, a pack holding [`MAX_ENTRIES`] at most
/// (review 501 finding 3172). Any failed append drops its [`DirtyReservation`]s automatically so
/// canceled callers never leak disk admission (review 570 #3664).
#[allow(clippy::type_complexity)]
async fn append_own(
    cas: &Arc<Cas>,
    packing: &mut Packing,
    batch: Vec<(
        Vec<Record>,
        DirtyReservation,
        OwnedSemaphorePermit,
        oneshot::Sender<io::Result<Vec<(PackId, Stored)>>>,
    )>,
) {
    let mut batch = batch.into_iter().peekable();
    while batch.peek().is_some() {
        let room = Open::room(&packing.own);
        let mut records = Vec::new();
        let mut reservations = Vec::new();
        let mut permits = Vec::new();
        let mut answers = Vec::new();
        while let Some((next, _, _, _)) = batch.peek() {
            if !answers.is_empty() && records.len().saturating_add(next.len()) > room {
                break;
            }
            let Some((next, reservation, permit, answer)) = batch.next() else { break };
            reservations.push(reservation);
            permits.push(permit);
            answers.push((next.len(), answer));
            records.extend(next);
        }
        let res = append_own_chunk(cas, packing, &records, &mut reservations).await;
        // Release writer-backlog memory permits and any uncommitted reservations immediately.
        drop(reservations);
        drop(permits);
        match res {
            Ok(placed) => {
                let mut placed = placed.into_iter();
                for (count, answer) in answers {
                    drop(answer.send(Ok(placed.by_ref().take(count).collect())));
                }
            }
            Err(err) => {
                for (_, answer) in answers {
                    drop(answer.send(Err(io::Error::new(err.kind(), err.to_string()))));
                }
            }
        }
    }
}

async fn append_own_chunk(
    cas: &Arc<Cas>,
    packing: &mut Packing,
    records: &[Record],
    reservations: &mut [DirtyReservation],
) -> io::Result<Vec<(PackId, Stored)>> {
    if records.len() as u64 > MAX_ENTRIES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} blobs at once, past a pack's {MAX_ENTRIES}", records.len()),
        ));
    }
    let store = &cas.store;
    if !store.disk.accepts_writes() {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "the CAS's managed disk is read-only or offline",
        ));
    }
    if Open::room(&packing.own) < records.len() {
        seal(cas, packing, Kind::Own).await;
    }
    // If all queued reservations assumed they would share the previous open pack, and a flush or
    // rollover sealed that pack before this chunk ran, reserve the new pack's single trailer
    // upfront against both `store.most` and `disk.spare_for_cas()` before opening a new file
    // (review 570 #3659).
    let needs_trailer = !packing.own.as_ref().is_some_and(|open| open.trailer_claimed);
    let queued_trailers: u64 =
        reservations.iter().fold(0u64, |acc, res| acc.saturating_add(res.trailer_bytes));
    if needs_trailer && queued_trailers < format::TRAILER {
        let extra = format::TRAILER.saturating_sub(queued_trailers);
        {
            let mut packs = store.packs.lock().unwrap();
            let cas_reserved = packs.non_evictable().saturating_add(extra);
            if cas_reserved > store.most {
                bucket_cell::buggify::probe("cas_disk_admit_exhausted");
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "CAS disk allowance exceeded after pack rollover",
                ));
            }
            packs.dirty = packs.dirty.saturating_add(extra);
            packs.sync_disk(&store.disk);
            std::sync::atomic::fence(Ordering::SeqCst);
            if packs.non_evictable() > store.disk.spare_for_cas() {
                packs.dirty = packs.dirty.saturating_sub(extra);
                packs.sync_disk(&store.disk);
                store.disk.wake_governor();
                bucket_cell::buggify::probe("cas_disk_admit_exhausted");
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "CAS disk allowance exceeded after pack rollover",
                ));
            }
            if let Some(first) = reservations.first_mut() {
                first.trailer_bytes = first.trailer_bytes.saturating_add(extra);
            }
        }
        // Reclaim sealed evictable packs if the extra rollover trailer pushed
        // `evictable_bytes + non_evictable` past the physical disk cap (review 605 #3835).
        if let Err(status) = cas.evict_for_write_locked(true, true).await {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, status.message().to_owned()));
        }
    }
    let mut current = match packing.own.take() {
        Some(current) => current,
        None => {
            let (pack, file) = store.make(Kind::Own).await?;
            Open {
                pack,
                file,
                tail: direct::Tail::default(),
                end: 0,
                since: Instant::now(),
                trailer_claimed: false,
            }
        }
    };
    if current.end == 0 {
        current.since = Instant::now();
    }
    let mut bytes = Vec::with_capacity(encoded(records));
    let mut placed = Vec::with_capacity(records.len());
    for record in records {
        let at = current.end.saturating_add(bytes.len() as u64);
        placed.push((record.sha, record.stored_at(at)));
        bytes.extend_from_slice(&record.encode());
    }
    let written: io::Result<()> = async {
        direct::aio::write_at(&current.file, &mut current.tail, &bytes, current.end).await?;
        current.file.sync_data().await?;
        Ok(())
    }
    .await;
    if let Err(err) = written {
        log::error!(
            "cladefsd: CAS: appending to {}: {err}: closing it at its last whole blob",
            current.pack.path().display()
        );
        packing.own = Some(current);
        seal(cas, packing, Kind::Own).await;
        return Err(err);
    }
    store.resized(&current.pack, current.end.saturating_add(bytes.len() as u64));
    // Reconcile per-pack trailer reservation so every open own pack holds EXACTLY one
    // `format::TRAILER` (32 B) in `pack.admitted` and `packs.dirty`, releasing any surplus
    // trailer reservations from concurrent callers sharing the same pack (review 570 #3659).
    let mut batch_records = 0u64;
    let mut batch_trailers = 0u64;
    for res in reservations.iter_mut() {
        let (r, t) = res.disarm();
        batch_records = batch_records.saturating_add(r);
        batch_trailers = batch_trailers.saturating_add(t);
    }
    let claimed_trailer = if current.trailer_claimed {
        0
    } else {
        current.trailer_claimed = true;
        format::TRAILER
    };
    current
        .pack
        .admitted
        .fetch_add(batch_records.saturating_add(claimed_trailer), Ordering::Relaxed);
    current.end = current.end.saturating_add(bytes.len() as u64);
    let total_entries = {
        let mut entries = current.pack.entries.lock().unwrap();
        entries.extend(placed.iter().copied());
        entries.len()
    };
    current.pack.durable.store(true, Ordering::Release);
    {
        let mut packs = store.packs.lock().unwrap();
        if batch_trailers > claimed_trailer {
            packs.dirty = packs.dirty.saturating_sub(batch_trailers - claimed_trailer);
        } else if claimed_trailer > batch_trailers {
            packs.dirty = packs.dirty.saturating_add(claimed_trailer - batch_trailers);
        }
        packs.open_own_trailer_held = true;
        packs.open_own_entries = total_entries;
        packs.open_own_end = current.end;
        packs.sync_disk(&store.disk);
    }
    let id = current.pack.id;
    let full = current.end >= cas.settings.pack_bytes;
    packing.own = Some(current);
    if full {
        bucket_cell::buggify::probe("cas_pack_rolled_size");
        seal(cas, packing, Kind::Own).await;
    }
    Ok(placed.into_iter().map(|(_, stored)| (id, stored)).collect())
}

async fn append_cache(
    cas: &Arc<Cas>,
    packing: &mut Packing,
    record: Record,
    reservation: &mut CacheReservation,
) -> io::Result<(PackId, Stored)> {
    if Open::room(&packing.cache) < 1 {
        seal(cas, packing, Kind::Cache).await;
    }
    let store = &cas.store;
    let mut current = match packing.cache.take() {
        Some(current) => current,
        None => {
            let (pack, file) = store.make(Kind::Cache).await?;
            Open {
                pack,
                file,
                tail: direct::Tail::default(),
                end: 0,
                since: Instant::now(),
                trailer_claimed: false,
            }
        }
    };
    if current.end == 0 {
        current.since = Instant::now();
    }
    let at = current.end;
    let stored = record.stored_at(at);
    let bytes = record.encode();
    let written =
        direct::aio::write_at(&current.file, &mut current.tail, &bytes, current.end).await;
    if let Err(err) = written {
        log::error!(
            "cladefsd: CAS: appending to {}: {err}: closing it at its last whole blob",
            current.pack.path().display()
        );
        packing.cache = Some(current);
        seal(cas, packing, Kind::Cache).await;
        return Err(err);
    }
    store.resized(&current.pack, current.end.saturating_add(bytes.len() as u64));
    // Reconcile the conservative uncompressed upper-bound reservation down to the actual physical
    // bytes added to this open `.copen` pack so `packs.cache_pinned` tracks exact physical pinned
    // space until `seal` converts it into an evictable `.cache` pack (review 570 #3660).
    let reserved = reservation.disarm();
    let claimed_trailer = if current.trailer_claimed {
        0
    } else {
        current.trailer_claimed = true;
        format::TRAILER
    };
    let actual_pinned =
        (bytes.len() as u64).saturating_add(format::ENTRY).saturating_add(claimed_trailer);
    let kept_pinned = actual_pinned.min(reserved);
    let surplus = reserved.saturating_sub(kept_pinned);
    current.pack.admitted.fetch_add(kept_pinned, Ordering::Relaxed);
    if surplus > 0 {
        let mut packs = store.packs.lock().unwrap();
        packs.cache_pinned = packs.cache_pinned.saturating_sub(surplus);
        packs.sync_disk(&store.disk);
    }
    current.end = current.end.saturating_add(bytes.len() as u64);
    current.pack.entries.lock().unwrap().push((record.sha, stored));
    current.pack.durable.store(true, Ordering::Release);
    let id = current.pack.id;
    let cache_target = if cas.settings.disk_bytes > 0 {
        cas.settings.pack_bytes.min(cas.settings.disk_bytes)
    } else {
        cas.settings.pack_bytes
    };
    let full = current.end >= cache_target;
    packing.cache = Some(current);
    if full {
        bucket_cell::buggify::probe("cas_pack_rolled_size");
        seal(cas, packing, Kind::Cache).await;
    }
    Ok((id, stored))
}

/// Closes the open pack of `kind`, if it holds anything, and sends it to be uploaded if its blobs
/// are given this host. One of its own failing is kept, its blobs read from its file still, and
/// tried again every [`RETRY`] and on each flush, which fails meanwhile (review 501 finding
/// 3149); a cache's is dropped.
async fn seal(cas: &Arc<Cas>, packing: &mut Packing, kind: Kind) {
    let Some(current) = packing.slot(kind).take() else { return };
    if kind == Kind::Own {
        let mut packs = cas.store.packs.lock().unwrap();
        packs.open_own_trailer_held = false;
        packs.open_own_entries = 0;
        packs.open_own_end = 0;
    }
    if let Err((unsealed, err)) = close(cas, current).await {
        log::error!(
            "cladefsd: CAS: closing {}: {err}: tried again every {RETRY:?}",
            unsealed.pack.path().display()
        );
        packing.unsealed.push(unsealed);
        packing.retry = Some(Instant::now() + RETRY);
    }
}

/// Closes again the packs that failed to close, each its file opened again for it: the first
/// error of one that fails again.
async fn retry_unsealed(cas: &Arc<Cas>, packing: &mut Packing) -> io::Result<()> {
    let mut failed = None;
    for Unsealed { pack, end } in std::mem::take(&mut packing.unsealed) {
        let reopened = pack.open(true).await;
        let closed = match reopened {
            Ok(file) => {
                let tail = direct::Tail::default();
                close(
                    cas,
                    Open { pack, file, tail, end, since: Instant::now(), trailer_claimed: true },
                )
                .await
            }
            Err(err) => Err((Unsealed { pack, end }, err)),
        };
        if let Err((unsealed, err)) = closed {
            failed.get_or_insert(err);
            packing.unsealed.push(unsealed);
        }
    }
    packing.retry = (!packing.unsealed.is_empty()).then(|| Instant::now() + RETRY);
    failed.map_or(Ok(()), Err)
}

/// Closes `current`: dropped if it holds nothing, or a cache's that fails to close; sent to be
/// uploaded once closed if its blobs are given this host. Given back, its file let go of, if one
/// of those fails.
async fn close(cas: &Arc<Cas>, mut current: Open) -> Result<(), (Unsealed, io::Error)> {
    let store = &cas.store;
    if current.end == 0 && current.pack.entries.lock().unwrap().is_empty() {
        let Open { pack, file, .. } = current;
        drop(file);
        store.drop_pack(&pack).await;
        return Ok(());
    }
    let sealed = store.seal(&current.pack, &current.file, &mut current.tail, current.end).await;
    match (sealed, current.pack.kind) {
        (Ok(()), Kind::Own) => {
            bucket_cell::buggify::probe("cas_pack_sealed_own");
            cas.uploads.sealed(current.pack);
            Ok(())
        }
        (Ok(()), Kind::Cache) => {
            bucket_cell::buggify::probe("cas_pack_sealed_cache");
            Ok(())
        }
        (Err(err), Kind::Cache) => {
            log::warn!(
                "cladefsd: CAS: closing {}: {err}: dropped, a cache's",
                current.pack.path().display()
            );
            let Open { pack, file, .. } = current;
            drop(file);
            store.drop_pack(&pack).await;
            cas.forget_local(&[pack]);
            Ok(())
        }
        (Err(err), Kind::Own) => {
            let Open { pack, file, end, .. } = current;
            drop(file);
            Err((Unsealed { pack, end }, err))
        }
    }
}

/// Outcome of [`StreamingPack::finish`].
pub(crate) enum StreamFinishError {
    /// Received byte count or SHA-256 digest did not match what the caller declared.
    Mismatch(String),
    /// Disk I/O failure finalizing or syncing the pack.
    Io(io::Error),
}

/// Standalone `Kind::Own` pack written directly to disk chunk-by-chunk while streaming a large
/// `PutBlob` RPC (board 15908). Owns its [`DirtyReservation`] and unlinks the partial `.open` file
/// asynchronously before releasing accounting on [`StreamingPack::abort`] or `Drop` (review 861
/// #5038).
pub(crate) struct StreamingPack {
    store: Store,
    pack: Arc<Pack>,
    file: Option<aio::File>,
    tail: direct::Tail,
    offset: u64,
    written: u64,
    expected_size: u64,
    crc: extent_frame::Crc,
    sha: sha2::Sha256,
    reservation: Option<DirtyReservation>,
    finished: bool,
}

impl StreamingPack {
    /// Appends `chunk` to the pack file on disk (bypassing the host OS page cache) and updates the
    /// incremental SHA-256 and CRC32C hashers.
    pub(crate) async fn write_chunk(&mut self, chunk: &[u8]) -> io::Result<()> {
        if chunk.is_empty() {
            return Ok(());
        }
        let file = self.file.as_ref().ok_or_else(|| io::Error::other("stream pack closed"))?;
        self.sha.update(chunk);
        self.crc.update(chunk);
        direct::aio::write_at(file, &mut self.tail, chunk, self.offset).await?;
        self.offset = self.offset.saturating_add(chunk.len() as u64);
        self.written = self.written.saturating_add(chunk.len() as u64);
        self.store.resized(&self.pack, self.offset);
        Ok(())
    }

    /// Closes and unlinks the partial `.open` pack and releases its disk reservation.
    pub(crate) async fn abort(mut self) {
        self.abort_async().await;
    }

    async fn abort_async(&mut self) {
        if !self.finished {
            self.finished = true;
            self.file.take();
            self.store.drop_uncommitted_pack(&self.pack).await;
            self.reservation.take();
        }
    }

    /// Verifies total length and SHA-256 against `(expected_size, expected_sha)`, writes the final
    /// 64-byte record header at offset 0, seals (table + trailer + `sync_data` + rename `.open ->
    /// .pack` + `sync_dir`), marks the pack durable, and commits its [`DirtyReservation`].
    pub(crate) async fn finish(
        mut self,
        expected_sha: Sha,
    ) -> Result<Arc<Pack>, StreamFinishError> {
        let result: Result<Arc<Pack>, StreamFinishError> = async {
            if self.written != self.expected_size {
                return Err(StreamFinishError::Mismatch(format!(
                    "{}: {} bytes given, not {}",
                    format::hex(&expected_sha),
                    self.written,
                    self.expected_size
                )));
            }
            let actual: Sha = std::mem::take(&mut self.sha).finalize().into();
            if actual != expected_sha {
                return Err(StreamFinishError::Mismatch(format!(
                    "{}: the bytes given are {}, not it",
                    format::hex(&expected_sha),
                    format::hex(&actual)
                )));
            }
            let stored_crc = std::mem::take(&mut self.crc).finish();
            let header = format::Record::encode_header(
                expected_sha,
                self.expected_size,
                self.expected_size,
                format::Encoding::Raw,
                stored_crc,
            );
            let stored = Stored {
                offset: format::HEADER,
                len: self.expected_size,
                raw_len: self.expected_size,
                encoding: format::Encoding::Raw,
                crc: stored_crc,
            };
            let file = self
                .file
                .as_ref()
                .ok_or_else(|| StreamFinishError::Io(io::Error::other("stream pack closed")))?;
            // Overwrite placeholder header at offset 0 (merges the first 4 KiB direct block
            // safely) and seal the pack at `self.offset`.
            self.tail.clear();
            direct::aio::write_at(file, &mut self.tail, &header, 0)
                .await
                .map_err(StreamFinishError::Io)?;
            *self.pack.entries.lock().unwrap() = vec![(expected_sha, stored)];
            self.tail.clear();
            self.store
                .seal(&self.pack, file, &mut self.tail, self.offset)
                .await
                .map_err(StreamFinishError::Io)?;
            self.pack.durable.store(true, Ordering::Release);
            self.finished = true;
            if let Some(reservation) = self.reservation.take() {
                // Commit the reservation. Its byte count is already accounted for.
                let _ = reservation.commit();
            }
            bucket_cell::buggify::probe("cas_pack_large_blob");
            Ok(Arc::clone(&self.pack))
        }
        .await;
        if result.is_err() {
            self.abort_async().await;
        }
        result
    }
}

impl Drop for StreamingPack {
    fn drop(&mut self) {
        if !self.finished {
            self.finished = true;
            self.file.take();
            if let Some(reservation) = self.reservation.take() {
                self.store.remove_in_drop(&self.pack, reservation);
            }
        }
    }
}

#[cfg(all(test, not(madsim)))]
mod cancellation_tests {
    use super::*;

    async fn store(dir: &Path) -> Store {
        let disk = HostDisk::in_memory(Default::default);
        Store::open(dir, disk, 1 << 20, "memory://test", None, "test/").await.unwrap().0
    }

    #[tokio::test]
    async fn open_during_rename_waits_for_name_publication() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path()).await;
        let (pack, file) = store.make(Kind::Own).await.unwrap();
        drop(file);
        let guard = pack.fs_lock.lock().await;
        aio::rename(pack.path(), pack.dir.join(pack.name(State::Sealed))).await.unwrap();
        let mut read = Box::pin(pack.open_read());
        assert!(futures::poll!(&mut read).is_pending());
        pack.named.lock().unwrap().state = State::Sealed;
        drop(guard);
        read.await.unwrap();
    }

    #[tokio::test]
    async fn cancelled_seal_keeps_admission_until_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path()).await;
        let reservation = store.admit(4096).unwrap();
        let (pack, file) = store.make(Kind::Own).await.unwrap();
        let guard = pack.fs_lock.lock().await;
        let pending =
            Uncommitted { store: &store, pack: pack.clone(), reservation: Some(reservation) };
        let mut sealing = Box::pin(async {
            store.seal(&pending.pack, &file, &mut direct::Tail::default(), 0).await.unwrap();
            pending.commit()
        });
        assert!(futures::poll!(&mut sealing).is_pending());
        drop(sealing);
        drop(file);
        tokio::task::yield_now().await;
        assert_eq!(store.dirty(), 4096);
        drop(guard);
        tokio::time::timeout(Duration::from_secs(5), async {
            while store.dirty() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(!store.holds(pack.id));
        assert_eq!(store.bytes(), 0);
        assert!(!pack.path().exists());
    }

    #[tokio::test]
    async fn cancelled_write_error_cleanup_leaves_one_charge_until_retry() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path()).await;
        let reservation = store.admit(123).unwrap();
        let (pack, file) = store.make(Kind::Own).await.unwrap();
        pack.admitted.store(reservation.total(), Ordering::Relaxed);
        drop(file);
        let guard = pack.fs_lock.lock().await;
        let pending =
            Uncommitted { store: &store, pack: pack.clone(), reservation: Some(reservation) };
        let mut abort = Box::pin(pending.abort());
        assert!(futures::poll!(&mut abort).is_pending());
        drop(abort);
        assert_eq!(store.dirty(), 0);
        assert_eq!(store.committed_parts(), (direct::DIRECT_BLOCK, 0));
        drop(guard);
        let retry = store.select_for_committed(0);
        assert_eq!(retry.len(), 1);
        assert_eq!(store.remove(retry).await, 0);
        assert!(!pack.path().exists());
        assert_eq!(store.committed_parts(), (0, 0));
    }

    #[tokio::test]
    async fn failed_unlink_keeps_a_partial_write_counted_and_retryable() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path()).await;
        let reservation = store.admit(123).unwrap();
        let (pack, file) = store.make(Kind::Own).await.unwrap();
        pack.admitted.store(reservation.total(), Ordering::Relaxed);
        file.set_len(direct::DIRECT_BLOCK).await.unwrap();
        drop(file);
        // Force unlink to fail even as root. Restore the partial file for retry.
        let saved = dir.path().join("saved");
        aio::rename(pack.path(), &saved).await.unwrap();
        aio::create_dir(pack.path()).await.unwrap();
        store.drop_uncommitted_pack(&pack).await;
        drop(reservation);
        assert_eq!(store.bytes(), direct::DIRECT_BLOCK);
        aio::remove_dir(pack.path()).await.unwrap();
        aio::rename(&saved, pack.path()).await.unwrap();
        assert_eq!(store.remove(store.select_for_committed(0)).await, 0);
        assert_eq!(store.bytes(), 0);
        assert!(!pack.path().exists());
    }

    #[tokio::test]
    async fn cancelled_removal_preserves_every_unfinished_pack_for_retry() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path()).await;
        for _ in 0..3 {
            let (pack, file) = store.make(Kind::Cache).await.unwrap();
            store.seal(&pack, &file, &mut direct::Tail::default(), 0).await.unwrap();
        }
        let chosen = store.select_for_committed(0);
        assert_eq!(chosen.len(), 3);
        let second = chosen[1].clone();
        let guard = second.fs_lock.lock().await;
        let mut remove = Box::pin(store.remove(chosen));
        assert!(futures::poll!(&mut remove).is_pending());
        drop(remove);
        drop(guard);
        let retry = store.select_for_committed(0);
        assert_eq!(retry.len(), 2);
        assert_eq!(store.remove(retry).await, 0);
        assert_eq!(store.bytes(), 0);
    }
}
