// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the CAS's packs on the host's disk (board 15894), in `cas/` of a managed disk: each a
//! file `<yyyymmdd>-<id>.<state>`, its name its key's in the bucket (`<prefix>packs/<yyyymmdd>/
//! <id>.pack`), its state:
//!
//! - `open`: the pack blobs given are appended to, by the writer task alone ([`write`]): each
//!   batch of them written, then synced once, before any of their puts answers (group commit).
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

use super::format::{self, Record, Sha, Stored, Table};
use super::{Cas, Settings};
use bucket_cell::direct;
use bucket_cell::host_disk::HostDisk;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::{mpsc, oneshot};
use tonic::Status;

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

/// Where a pack is in its life.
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

/// A pack on the host's disk.
pub(crate) struct Pack {
    pub id: PackId,
    date: String,
    kind: Kind,
    dir: PathBuf,
    file: host_fs::File,
    state: Mutex<State>,
    entries: Mutex<Vec<(Sha, Stored)>>,
    /// Its file's length.
    size: AtomicU64,
    /// The bytes of the blobs given it, as admitted ([`Store::admit`]).
    admitted: AtomicU64,
}

impl Pack {
    /// Its file's name in `state`.
    fn name(&self, state: State) -> String {
        format!("{}-{:032x}.{}", self.date, self.id, extension(self.kind, state))
    }

    /// Its file's path now.
    fn path(&self) -> PathBuf {
        self.dir.join(self.name(*self.state.lock().unwrap()))
    }

    /// Its key in the bucket.
    pub(crate) fn key(&self, settings: &Settings) -> String {
        format!("{}{}/{:032x}.pack", settings.packs(), self.date, self.id)
    }

    /// Its key in the bucket, if it is there.
    pub(crate) fn uploaded_key(&self, settings: &Settings) -> Option<Arc<str>> {
        (*self.state.lock().unwrap() == State::Uploaded).then(|| self.key(settings).into())
    }

    /// Whether it is closed and not yet uploaded.
    pub(crate) fn waits_for_upload(&self) -> bool {
        self.kind == Kind::Own && *self.state.lock().unwrap() == State::Sealed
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

    /// Its file's bytes, whole: what is uploaded.
    pub(crate) fn bytes(&self) -> io::Result<Vec<u8>> {
        let mut bytes = vec![0; usize::try_from(self.size()).map_err(io::Error::other)?];
        direct::read_at(&self.file, &mut bytes, 0)?;
        Ok(bytes)
    }
}

/// The packs on the host's disk, and what they take of it.
pub(crate) struct Store {
    dir: PathBuf,
    disk: Arc<HostDisk>,
    /// `[cas].disk_bytes`.
    most: u64,
    packs: Mutex<Packs>,
}

#[derive(Default)]
struct Packs {
    by_id: HashMap<PackId, Arc<Pack>>,
    /// Those that may be given back, oldest first: uploaded, or caches closed.
    evictable: VecDeque<PackId>,
    /// What all of them take.
    bytes: u64,
    /// What the blobs given and not yet uploaded take, as admitted.
    dirty: u64,
}

impl Store {
    /// The packs in `dir`, on `disk`, made if it isn't there: an open one a crash left closed,
    /// a cache's open one dropped. Those kept, the oldest first.
    pub(crate) fn open(
        dir: &Path,
        disk: Arc<HostDisk>,
        settings: &Settings,
    ) -> io::Result<(Self, Vec<Arc<Pack>>)> {
        host_fs::create_dir_all_durably(dir)?;
        let mut names: Vec<String> = Vec::new();
        for entry in host_fs::read_dir(dir)? {
            let entry = entry?;
            if entry.file_type()?.is_file()
                && let Ok(name) = entry.file_name().into_string()
            {
                names.push(name);
            }
        }
        names.sort();
        let store =
            Self { dir: dir.to_owned(), disk, most: settings.disk_bytes, packs: Mutex::default() };
        let mut kept = Vec::new();
        for name in names {
            let Some((date, id, ext)) = parse_name(&name) else {
                log::warn!(
                    "cladefsd: CAS: {}: not a pack's file: left as it is",
                    dir.join(&name).display()
                );
                continue;
            };
            if let Some(pack) = store.recover(&name, date, id, ext)? {
                kept.push(pack);
            }
        }
        host_fs::sync_dir(dir)?;
        Ok((store, kept))
    }

    /// The pack of the file `name` as the daemon starts, if it is kept.
    fn recover(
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
                host_fs::remove_file(&path)?;
                return Ok(None);
            }
        };
        let file = host_fs::OpenOptions::new().read(true).write(true).open(&path)?;
        direct::bypass(&file, &path)?;
        let size = file.metadata()?.len();
        let pack = Pack {
            id,
            date: date.to_owned(),
            kind,
            dir: self.dir.clone(),
            file,
            state: Mutex::new(state),
            entries: Mutex::default(),
            size: AtomicU64::new(size),
            admitted: AtomicU64::new(0),
        };
        let table = match state {
            State::Open => None,
            _ => match read_table(&pack.file, size) {
                Ok(table) => Some(table),
                Err(err) if kind == Kind::Own && state == State::Sealed => {
                    log::error!(
                        "cladefsd: CAS: {}: {err}: closing it again from its records",
                        path.display()
                    );
                    None
                }
                Err(err) => {
                    log::warn!("cladefsd: CAS: {}: {err}: dropped, a cache's", path.display());
                    host_fs::remove_file(&path)?;
                    return Ok(None);
                }
            },
        };
        let table = match table {
            Some(table) => table,
            None => {
                // Its records, up to the first torn one: closed anew there.
                let bytes = pack.bytes()?;
                let (entries, end) = format::scan(&bytes);
                if entries.is_empty() {
                    log::info!("cladefsd: CAS: {}: no blobs: dropped", path.display());
                    host_fs::remove_file(&path)?;
                    return Ok(None);
                }
                let table = Table { entries };
                pack.file.set_len(end)?;
                let tail = table.encode(end);
                direct::write_at(&pack.file, &mut direct::Tail::default(), &tail, end)?;
                pack.file.sync_data()?;
                pack.size.store(end.saturating_add(tail.len() as u64), Ordering::Relaxed);
                if state == State::Open {
                    *pack.state.lock().unwrap() = State::Sealed;
                    host_fs::rename(&path, pack.path())?;
                }
                log::info!(
                    "cladefsd: CAS: {}: closed, {} blobs, as a crash left it",
                    path.display(),
                    table.entries.len()
                );
                table
            }
        };
        let raw: u64 = table.entries.iter().map(|(_, stored)| stored.raw_len).sum();
        pack.admitted.store(raw, Ordering::Relaxed);
        *pack.entries.lock().unwrap() = table.entries;
        let pack = Arc::new(pack);
        let mut packs = self.packs.lock().unwrap();
        packs.bytes = packs.bytes.saturating_add(pack.size());
        if pack.waits_for_upload() {
            packs.dirty = packs.dirty.saturating_add(raw);
        } else {
            packs.evictable.push_back(pack.id);
        }
        packs.by_id.insert(pack.id, Arc::clone(&pack));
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

    /// Admits `bytes` of blobs given: RESOURCE_EXHAUSTED while those not yet uploaded take
    /// `[cas].disk_bytes`, the bucket behind.
    pub(crate) fn admit(&self, bytes: u64) -> Result<(), Status> {
        let mut packs = self.packs.lock().unwrap();
        let dirty = packs.dirty.saturating_add(bytes);
        if dirty > self.most {
            return Err(Status::resource_exhausted(format!(
                "the host's disk holds {} bytes of blobs not yet in the bucket, of {} it may",
                packs.dirty, self.most
            )));
        }
        packs.dirty = dirty;
        Ok(())
    }

    /// Gives back `bytes` admitted: not kept after all, or uploaded.
    pub(crate) fn release(&self, bytes: u64) {
        let mut packs = self.packs.lock().unwrap();
        packs.dirty = packs.dirty.saturating_sub(bytes);
    }

    /// A new pack of `kind`, open, empty.
    fn make(&self, kind: Kind) -> io::Result<Arc<Pack>> {
        let millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| u64::try_from(since.as_millis()).unwrap_or(u64::MAX));
        let id: PackId = rand::random();
        let date = format::date(millis);
        let path = self.dir.join(format!("{date}-{id:032x}.{}", extension(kind, State::Open)));
        let file =
            host_fs::OpenOptions::new().read(true).write(true).create_new(true).open(&path)?;
        direct::bypass(&file, &path)?;
        let pack = Arc::new(Pack {
            id,
            date,
            kind,
            dir: self.dir.clone(),
            file,
            state: Mutex::new(State::Open),
            entries: Mutex::default(),
            size: AtomicU64::new(0),
            admitted: AtomicU64::new(0),
        });
        self.packs.lock().unwrap().by_id.insert(id, Arc::clone(&pack));
        Ok(pack)
    }

    /// `pack` grew by `bytes` of its file, `admitted` of them blobs given.
    fn grew(&self, pack: &Pack, bytes: u64, admitted: u64) {
        pack.size.fetch_add(bytes, Ordering::Relaxed);
        pack.admitted.fetch_add(admitted, Ordering::Relaxed);
        let mut packs = self.packs.lock().unwrap();
        packs.bytes = packs.bytes.saturating_add(bytes);
    }

    /// Closes `pack`, whose records end at `end`: its table appended, synced if its blobs are
    /// given this host, and its file renamed so.
    fn seal(&self, pack: &Pack, tail: &mut direct::Tail, end: u64) -> io::Result<()> {
        let table = pack.table().encode(end);
        direct::write_at(&pack.file, tail, &table, end)?;
        if pack.kind == Kind::Own {
            pack.file.sync_data()?;
        }
        let from = pack.path();
        *pack.state.lock().unwrap() = State::Sealed;
        host_fs::rename(&from, pack.path())?;
        if pack.kind == Kind::Own {
            host_fs::sync_dir(&self.dir)?;
        }
        self.grew(pack, table.len() as u64, 0);
        if pack.kind == Kind::Cache {
            self.packs.lock().unwrap().evictable.push_back(pack.id);
        }
        Ok(())
    }

    /// A pack of its own of `record`, a large blob's, `admitted` bytes of it: written, closed and
    /// synced, waiting to be uploaded.
    pub(crate) fn standalone(
        &self,
        record: &Record,
        admitted: u64,
        _settings: &Settings,
    ) -> io::Result<Arc<Pack>> {
        let pack = self.make(Kind::Own)?;
        let written = (|| {
            let bytes = record.encode();
            let mut tail = direct::Tail::default();
            direct::write_at(&pack.file, &mut tail, &bytes, 0)?;
            pack.entries.lock().unwrap().push((record.sha, record.stored_at(0)));
            self.grew(&pack, bytes.len() as u64, admitted);
            self.seal(&pack, &mut tail, bytes.len() as u64)
        })();
        if let Err(err) = written {
            self.drop_pack(&pack);
            return Err(err);
        }
        Ok(pack)
    }

    /// Forgets `pack`, which failed as it was made, and removes its file.
    fn drop_pack(&self, pack: &Pack) {
        let mut packs = self.packs.lock().unwrap();
        packs.by_id.remove(&pack.id);
        packs.bytes = packs.bytes.saturating_sub(pack.size());
        drop(packs);
        let path = pack.path();
        if let Err(err) = host_fs::remove_file(&path) {
            log::warn!("cladefsd: CAS: removing {}: {err}", path.display());
        }
    }

    /// `pack` is in the bucket: renamed so, what it was admitted for given back, and kept as a
    /// cache, given back first.
    pub(crate) fn uploaded(&self, pack: &Pack) -> io::Result<()> {
        let from = pack.path();
        *pack.state.lock().unwrap() = State::Uploaded;
        host_fs::rename(&from, pack.path())?;
        let mut packs = self.packs.lock().unwrap();
        packs.dirty = packs.dirty.saturating_sub(pack.admitted.load(Ordering::Relaxed));
        packs.evictable.push_back(pack.id);
        Ok(())
    }

    /// The stored bytes of blob `sha` in pack `id` at `stored`, unpacked and checked: none if the
    /// pack was given back.
    pub(crate) fn read(
        &self,
        id: PackId,
        sha: &Sha,
        stored: &Stored,
    ) -> io::Result<Option<Vec<u8>>> {
        let Some(pack) = self.packs.lock().unwrap().by_id.get(&id).cloned() else {
            return Ok(None);
        };
        let len = usize::try_from(stored.len).map_err(io::Error::other)?;
        let unpacked = local_cell::upload::blocking(|| {
            direct::read_at_with(&pack.file, stored.offset, len, |bytes| stored.unpack(sha, bytes))
        })?;
        unpacked.map(Some).map_err(io::Error::other)
    }

    /// Gives back packs that may be, oldest first, until all take `most` at most: the blobs of
    /// each given back.
    pub(crate) fn evict_to(&self, most: u64) -> Vec<(PackId, Vec<Sha>)> {
        let mut evicted = Vec::new();
        let mut packs = self.packs.lock().unwrap();
        while packs.bytes > most {
            let Some(id) = packs.evictable.pop_front() else { break };
            let Some(pack) = packs.by_id.remove(&id) else { continue };
            packs.bytes = packs.bytes.saturating_sub(pack.size());
            let path = pack.path();
            if let Err(err) = host_fs::remove_file(&path) {
                log::warn!("cladefsd: CAS: giving back {}: {err}", path.display());
            }
            evicted.push((id, pack.entries().into_iter().map(|(sha, _)| sha).collect()));
        }
        evicted
    }

    /// Gives back what takes more than `[cas].disk_bytes`.
    pub(crate) fn evict(&self) -> Vec<(PackId, Vec<Sha>)> {
        self.evict_to(self.most)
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
    Some((date, PackId::from_str_radix(id, 16).ok()?, ext))
}

/// The table of the closed pack `file` of `size` bytes, from its suffix: checked.
fn read_table(file: &host_fs::File, size: u64) -> io::Result<Table> {
    let suffix = |len: u64| -> io::Result<Vec<u8>> {
        let mut bytes = vec![0; usize::try_from(len).map_err(io::Error::other)?];
        direct::read_at(file, &mut bytes, size.saturating_sub(len))?;
        Ok(bytes)
    };
    let corrupt = |err: format::Corrupt| io::Error::new(io::ErrorKind::InvalidData, err);
    if size < format::TRAILER {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "shorter than a pack's trailer"));
    }
    let len = Table::suffix_len(&suffix(format::TRAILER)?, size).map_err(corrupt)?;
    Table::decode(&suffix(len)?, size).map_err(corrupt)
}

/// What the writer task is asked.
enum Command {
    /// Append blobs given, synced before it answers where each is.
    Append(Vec<Record>, oneshot::Sender<io::Result<Vec<(PackId, Stored)>>>),
    /// Append a blob read from elsewhere, as a cache.
    Cache(Record, oneshot::Sender<io::Result<(PackId, Stored)>>),
    /// Close the open pack, if it holds anything, sending it to be uploaded before it answers.
    Seal(oneshot::Sender<()>),
}

/// What asks the writer task.
pub(crate) struct Writer(mpsc::UnboundedSender<Command>);

/// What the writer task is asked, as it reads it.
pub(crate) struct Writing(mpsc::UnboundedReceiver<Command>);

/// The writer task's answer that it went: the daemon going.
fn gone() -> io::Error {
    io::Error::other("the CAS's writer is gone, the daemon with it")
}

impl Writer {
    pub(crate) fn new() -> (Self, Writing) {
        let (sending, receiving) = mpsc::unbounded_channel();
        (Self(sending), Writing(receiving))
    }

    /// Appends `records`, blobs given, to the open pack, synced: where each is.
    pub(crate) async fn append(&self, records: Vec<Record>) -> io::Result<Vec<(PackId, Stored)>> {
        let (answer, answered) = oneshot::channel();
        self.0.send(Command::Append(records, answer)).map_err(|_| gone())?;
        answered.await.map_err(|_| gone())?
    }

    /// Appends `record`, of a blob read from elsewhere, to the open cache pack: where it is.
    pub(crate) async fn cache(&self, record: Record) -> io::Result<(PackId, Stored)> {
        let (answer, answered) = oneshot::channel();
        self.0.send(Command::Cache(record, answer)).map_err(|_| gone())?;
        answered.await.map_err(|_| gone())?
    }

    /// Closes the open pack, which is sent to be uploaded before this returns.
    pub(crate) async fn seal(&self) {
        let (answer, answered) = oneshot::channel();
        if self.0.send(Command::Seal(answer)).is_ok() {
            // The writer gone, the daemon is: nothing is left to close.
            let _ = answered.await;
        }
    }
}

/// A pack the writer appends to.
struct Open {
    pack: Arc<Pack>,
    tail: direct::Tail,
    /// Where its records end.
    end: u64,
    /// When its first record was appended.
    since: Instant,
}

/// The most bytes of blobs given one batch of appends writes.
const BATCH_BYTES: usize = 16 << 20;

/// The writer task of `cas`: appends what `writing` asks to its open packs, its own and its
/// cache's, and closes each at `[cas].pack_bytes`, and its own `[cas].flush_ms` after its first
/// blob.
pub(crate) async fn write(cas: Arc<Cas>, Writing(mut asked): Writing) {
    let mut own: Option<Open> = None;
    let mut cache: Option<Open> = None;
    let mut waiting: VecDeque<Command> = VecDeque::new();
    loop {
        let command = match waiting.pop_front() {
            Some(command) => command,
            None => {
                let due = own.as_ref().map(|open| open.since + cas.settings.flush);
                let received = match due {
                    Some(due) => tokio::select! {
                        received = asked.recv() => received,
                        () = tokio::time::sleep_until(due.into()) => {
                            seal(&cas, &mut own);
                            continue;
                        }
                    },
                    None => asked.recv().await,
                };
                // Every writer gone, the CAS is: what is open is closed, and recovered as the
                // daemon starts again if not.
                let Some(command) = received else {
                    seal(&cas, &mut own);
                    return;
                };
                command
            }
        };
        match command {
            Command::Append(records, answer) => {
                let mut batch = vec![(records, answer)];
                let mut bytes: usize = batch[0].0.iter().map(|r| r.stored.len()).sum();
                while bytes < BATCH_BYTES {
                    match asked.try_recv() {
                        Ok(Command::Append(records, answer)) => {
                            bytes +=
                                records.iter().map(|record| record.stored.len()).sum::<usize>();
                            batch.push((records, answer));
                        }
                        Ok(other) => {
                            waiting.push_back(other);
                            break;
                        }
                        Err(_) => break,
                    }
                }
                append_own(&cas, &mut own, batch);
            }
            Command::Cache(record, answer) => {
                let placed = append(&cas, &mut cache, Kind::Cache, vec![record]);
                drop(answer.send(placed.map(|mut placed| placed.remove(0))));
                if cache.as_ref().is_some_and(|open| open.end >= cas.settings.pack_bytes) {
                    seal(&cas, &mut cache);
                }
            }
            Command::Seal(answer) => {
                seal(&cas, &mut own);
                // Its asker gone, nothing waits for the answer.
                let _ = answer.send(());
            }
        }
        let evicted = cas.store.evict();
        cas.forget_local(&evicted);
    }
}

/// Appends the blobs of `batch`, each answered where it is once all are synced.
fn append_own(
    cas: &Arc<Cas>,
    own: &mut Option<Open>,
    batch: Vec<(Vec<Record>, oneshot::Sender<io::Result<Vec<(PackId, Stored)>>>)>,
) {
    let counts: Vec<usize> = batch.iter().map(|(records, _)| records.len()).collect();
    let (records, answers): (Vec<Vec<Record>>, Vec<_>) = batch.into_iter().unzip();
    let placed = append(cas, own, Kind::Own, records.into_iter().flatten().collect());
    match placed {
        Ok(placed) => {
            let mut placed = placed.into_iter();
            for (count, answer) in counts.into_iter().zip(answers) {
                drop(answer.send(Ok(placed.by_ref().take(count).collect())));
            }
        }
        Err(err) => {
            for answer in answers {
                drop(answer.send(Err(io::Error::new(err.kind(), err.to_string()))));
            }
        }
    }
    if own.as_ref().is_some_and(|open| open.end >= cas.settings.pack_bytes) {
        seal(cas, own);
    }
}

/// Appends `records` to `open`, a pack of `kind` (made if there is none), in one write, synced if
/// its blobs are given: where each is. Failing, the pack is closed at its last record that was
/// whole, so that every blob whose put answered goes to the bucket.
fn append(
    cas: &Arc<Cas>,
    open: &mut Option<Open>,
    kind: Kind,
    records: Vec<Record>,
) -> io::Result<Vec<(PackId, Stored)>> {
    let store = &cas.store;
    let current = match open.take() {
        Some(current) => current,
        None => {
            let pack = local_cell::upload::blocking(|| store.make(kind))?;
            Open { pack, tail: direct::Tail::default(), end: 0, since: Instant::now() }
        }
    };
    let mut current = current;
    if current.end == 0 {
        current.since = Instant::now();
    }
    let mut bytes = Vec::new();
    let mut placed = Vec::with_capacity(records.len());
    let mut admitted = 0u64;
    for record in &records {
        let at = current.end.saturating_add(bytes.len() as u64);
        placed.push((record.sha, record.stored_at(at)));
        admitted = admitted.saturating_add(record.raw_len);
        bytes.extend_from_slice(&record.encode());
    }
    let written = local_cell::upload::blocking(|| {
        direct::write_at(&current.pack.file, &mut current.tail, &bytes, current.end)?;
        if kind == Kind::Own {
            current.pack.file.sync_data()?;
        }
        Ok::<_, io::Error>(())
    });
    if let Err(err) = written {
        log::error!(
            "cladefsd: CAS: appending to {}: {err}: closing it at its last whole blob",
            current.pack.path().display()
        );
        let mut failed = Some(current);
        seal(cas, &mut failed);
        return Err(err);
    }
    store.grew(&current.pack, bytes.len() as u64, if kind == Kind::Own { admitted } else { 0 });
    current.end = current.end.saturating_add(bytes.len() as u64);
    current.pack.entries.lock().unwrap().extend(placed.iter().copied());
    let id = current.pack.id;
    *open = Some(current);
    Ok(placed.into_iter().map(|(_, stored)| (id, stored)).collect())
}

/// Closes `open`, if it holds anything, and sends it to be uploaded if its blobs are given this
/// host. Failing, it is left open on the host's disk, its blobs read from there, and closed and
/// uploaded as the daemon starts again.
fn seal(cas: &Arc<Cas>, open: &mut Option<Open>) {
    let Some(mut current) = open.take() else { return };
    if current.end == 0 && current.pack.entries.lock().unwrap().is_empty() {
        // Nothing appended: its file goes.
        cas.store.drop_pack(&current.pack);
        return;
    }
    let sealed = local_cell::upload::blocking(|| {
        // What a failed append left past its last whole record is cut first.
        current.pack.file.set_len(current.end)?;
        cas.store.seal(&current.pack, &mut current.tail, current.end)
    });
    match sealed {
        Ok(()) if current.pack.kind == Kind::Own => cas.uploads.sealed(current.pack),
        Ok(()) => {}
        Err(err) => log::error!(
            "cladefsd: CAS: closing {}: {err}: left as it is, to close as the daemon starts again",
            current.pack.path().display()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pack's file names are its date, its ID, and its state, and nothing else is one.
    #[test]
    fn pack_names_are_parsed_or_refused() {
        let id = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            parse_name(&format!("20261204-{id}.pack")),
            Some(("20261204", 0x0123456789abcdef0123456789abcdef, "pack"))
        );
        for refused in [
            format!("2026120-{id}.pack"),
            format!("2026120x-{id}.pack"),
            format!("20261204-{id}0.pack"),
            format!("20261204-{}.pack", id.to_uppercase()),
            format!("20261204-{id}.packs"),
            format!("20261204-{id}"),
            format!("20261204{id}.pack"),
            "".to_owned(),
        ] {
            assert_eq!(parse_name(&refused), None, "{refused}");
        }
    }
}
