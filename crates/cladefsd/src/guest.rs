// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: a simulated guest, under madsim: a VM process's side of a connection to its host's
//! daemon, in memory (`server::connect_in_memory`), as the simulation's guests have no VM socket
//! (doc-24's boundary, TASK-685.6). Its requests are the wire's, encoded by the codec as a VM
//! process's are, served by the daemon's own handling of them: OPEN, READ, WRITE, COMMIT at each
//! level, FREE, versions. No window: nothing is mapped, no stage operation made. The daemon's asks
//! of it, its stats and a shrink, it answers as a VM process without a guest of its own would.

use crate::Daemon;
use crate::codec::{Data, Forked, Opened, Opening, ReadInto, Request, Told};
use crate::wire::{AsyncReceiver, AsyncSender, Header, Message, REPLY};
use bucket_cell::cell::Kind;
use cladefs_core::{Commit, Errno, ExtentId, WriteBarriers};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// The replies a guest waits for, by the IDs of their requests; none once its connection went.
type Waiting = Arc<Mutex<Option<HashMap<u64, futures::channel::oneshot::Sender<Message>>>>>;

/// A simulated guest's connection to its host's daemon (see the module's docs).
pub struct Guest {
    sender: Arc<AsyncSender>,
    next: AtomicU64,
    waiting: Waiting,
}

impl Guest {
    /// A guest of `daemon`, of its default tenant, its connection served as a VM process's is.
    pub fn connect(daemon: &Arc<Daemon>) -> Result<Self, Errno> {
        Self::connect_as(crate::server::default_tenant_on(daemon)?)
    }

    /// The simulated counterpart of a granted VM socket. Use the real
    /// tenant, including its disk allotment and its own arena.
    pub fn connect_tenant(daemon: &Arc<Daemon>, id: u64) -> Result<Self, Errno> {
        crate::grants::check_tenant(id)?;
        let pool = daemon.disk_pool().ok_or(Errno::EINVAL)?;
        let mut dirs = pool.ensure_tenant_dirs(id)?;
        dirs.sort();
        let tenant = match crate::memory::alive_on(daemon, id, &dirs) {
            Some(tenant) => tenant,
            None => crate::server::Tenant::new_many_on(daemon, id, &dirs)
                .map_err(|err| Errno::from_raw(err.raw_os_error().unwrap_or(libc::EIO)))?,
        };
        Self::connect_as(tenant)
    }

    fn connect_as(tenant: Arc<crate::server::Tenant>) -> Result<Self, Errno> {
        let failed = |err: std::io::Error| {
            log::error!("a simulated guest's connection: {err}");
            Errno::EIO
        };
        let stream = crate::server::connect_in_memory(tenant).map_err(failed)?;
        let sender =
            Arc::new(AsyncSender::new(stream.try_clone().map_err(failed)?).map_err(failed)?);
        let receiver = AsyncReceiver::new(stream).map_err(failed)?;
        let waiting: Waiting = Arc::new(Mutex::new(Some(HashMap::new())));
        drop(tokio::spawn(receive(receiver, sender.clone(), waiting.clone())));
        Ok(Self { sender, next: AtomicU64::new(1), waiting })
    }

    /// Sends `request` and returns its reply: `Err` with the errno it failed with, or `EIO` once
    /// the connection went.
    async fn call(&self, request: &Request<'_>) -> Result<Message, Errno> {
        let encoded = request.encode();
        let mut header = encoded.header;
        header.id = self.next.fetch_add(1, Ordering::Relaxed);
        // Whole parts, as memcpy's (board 16640).
        let payload: Vec<u8> = encoded.payload.concat();
        header.len = payload.len() as u64;
        let (reply, replied) = futures::channel::oneshot::channel();
        match self.waiting.lock().unwrap().as_mut() {
            Some(waiting) => drop(waiting.insert(header.id, reply)),
            None => return Err(Errno::EIO),
        }
        let fds: Vec<_> = encoded.fd.into_iter().collect();
        if self.sender.send(header, payload, &fds).is_err() {
            return Err(Errno::EIO);
        }
        let message = replied.await.map_err(|_| Errno::EIO)?;
        match message.header.status {
            0 => Ok(message),
            status => Err(Errno::from_raw(-status)),
        }
    }

    /// Opens the cell at `path` to write, made of `capacity` bytes if it isn't there: its cell's
    /// ID.
    pub async fn open(&self, path: &Path, capacity: u64) -> Result<u64, Errno> {
        self.opening(path, Opening::Create(capacity, Kind::Disk)).await
    }

    /// cladefs: opens a new managed cell of `tenant`'s, of `capacity` bytes, forked from version
    /// `version` of `from`, as a VM restored from a snapshot opens its cell (`OPEN_FORK`, board
    /// 15001): its cell's ID.
    pub async fn open_forked(
        &self,
        tenant: u64,
        from: cladefs_core::CellId,
        version: u64,
        capacity: u64,
    ) -> Result<u64, Errno> {
        let target = cladefs_core::CellId { tenant, id: 0 }.to_string();
        let opening = Opening::ForkOf { tenant: from.tenant, cell: from.id, version, capacity };
        self.opening(Path::new(&target), opening).await
    }

    /// Opens the cell at `path` to write, as `opening` says: its cell's ID.
    async fn opening(&self, path: &Path, opening: Opening) -> Result<u64, Errno> {
        let reply = self
            .call(&Request::Open {
                path: path.to_owned(),
                opening,
                build: cladefs_core::BUILD_COMMIT,
            })
            .await?;
        Ok(Opened::decode(&reply.header, &reply.payload)?.cell)
    }

    /// Opens an existing managed cell `cell` (hotbed question 547).
    pub async fn open_cell(&self, cell: cladefs_core::CellId) -> Result<u64, Errno> {
        self.open(Path::new(&cell.to_string()), 0).await
    }

    /// Open an uploaded version through the VM wire without placing its cell.
    pub async fn open_disk_version(
        &self,
        cell: cladefs_core::CellId,
        version: u64,
    ) -> Result<u64, Errno> {
        self.opening(Path::new(&cell.to_string()), Opening::DiskVersion(version)).await
    }

    /// Opens an existing managed SQLite cell `cell` for writing (`Opening::ExistingSqlite`).
    pub async fn open_sqlite_cell(&self, cell: cladefs_core::CellId) -> Result<u64, Errno> {
        self.opening(Path::new(&cell.to_string()), Opening::ExistingSqlite).await
    }

    /// Opens an existing SQLite cell `cell` strictly read-only at its latest uploaded bucket state
    /// without placing it or modifying its head (`Opening::ReadOnlySqlite`, board 16957).
    pub async fn open_sqlite_cell_read_only(
        &self,
        cell: cladefs_core::CellId,
    ) -> Result<u64, Errno> {
        self.opening(Path::new(&cell.to_string()), Opening::ReadOnlySqlite).await
    }

    /// Creates and opens a new managed cell for `tenant` with `capacity` bytes on a daemon-chosen
    /// disk (hotbed question 547).
    pub async fn open_new(&self, tenant: u64, capacity: u64) -> Result<u64, Errno> {
        let sentinel = cladefs_core::CellId { tenant, id: 0 }.to_string();
        self.open(Path::new(&sentinel), capacity).await
    }

    /// Writes `data` at `offset` in `extent`.
    pub async fn write(&self, extent: ExtentId, offset: u64, data: &[u8]) -> Result<(), Errno> {
        self.write_barriers(extent, offset, data, WriteBarriers::default()).await
    }

    /// Writes `data` at `offset` in `extent` with explicit ordering barriers / piggybacked root.
    pub async fn write_barriers(
        &self,
        extent: ExtentId,
        offset: u64,
        data: &[u8],
        barriers: WriteBarriers<'_>,
    ) -> Result<(), Errno> {
        let data = Data::Inline(data);
        self.call(&Request::Write { extent, offset, data, barriers }).await.map(drop)
    }

    /// Commits what it wrote, the commit complete as `commit` says.
    pub async fn commit(&self, commit: Commit) -> Result<(), Errno> {
        self.call(&Request::Commit { commit, root: None }).await.map(drop)
    }

    /// Commits what it wrote and sets the cell's root bytes across a barrier.
    pub async fn commit_root(&self, commit: Commit, root: &[u8]) -> Result<(), Errno> {
        self.call(&Request::Commit { commit, root: Some(root) }).await.map(drop)
    }

    /// Returns the cell's committed root bytes (empty if unset).
    pub async fn root(&self) -> Result<Vec<u8>, Errno> {
        Ok(self.call(&Request::Root).await?.payload)
    }

    /// `len` bytes at `offset` in `extent`.
    pub async fn read(&self, extent: ExtentId, offset: u64, len: u64) -> Result<Vec<u8>, Errno> {
        let read = Request::Read { extent, offset, len, into: ReadInto::Reply };
        Ok(self.call(&read).await?.payload)
    }

    /// The sequence its cell gives the next extent minted: as a guest that took the cell over
    /// mints from, past its extents and past its writer's floor, as fxfs's allocator and the
    /// block device mint (`Device::sequence_floor`). Past its extents alone, a cell whose every
    /// extent was freed before another host took it over was minted from 0 again, sequences
    /// spent, every write refused, `EPERM` (board 10663).
    pub async fn next_sequence(&self) -> Result<u64, Errno> {
        let reply = self.call(&Request::Info).await?;
        let info = crate::codec::Info::decode(&reply.header)?.0;
        Ok(info.next_sequence.max(info.sequence_floor))
    }

    /// The lowest sequence number the writer may mint from.
    pub async fn sequence_floor(&self) -> Result<u64, Errno> {
        let reply = self.call(&Request::Info).await?;
        let info = crate::codec::Info::decode(&reply.header)?.0;
        Ok(info.sequence_floor)
    }

    /// Frees `extent`.
    pub async fn free(&self, extent: ExtentId) -> Result<(), Errno> {
        let free = Request::Free { first: extent, rest: std::borrow::Cow::Borrowed(&[]) };
        self.call(&free).await.map(drop)
    }

    /// Makes a version of its cell, as a VM snapshot does: its number. cladefs: the reply's
    /// version, as `CellClient::make_version` reads it, not its first argument, the cell's
    /// (TASK-698.5 found it so).
    pub async fn make_version(&self) -> Result<u64, Errno> {
        Ok(Forked::decode(&self.call(&Request::Version { require_frozen: false }).await?.header)?
            .version)
    }

    /// Closes its connection, as a VM process that exits does: the daemon lets its cell go once
    /// what it committed is durable.
    pub fn close(self) {
        self.sender.shutdown();
    }
}

/// Receives the daemon's messages to the guest at the other end of `receiver`, until it hangs up:
/// each reply to the request waiting for it; its asks answered through `sender`, its stats with
/// none, a shrink refused.
async fn receive(mut receiver: AsyncReceiver, sender: Arc<AsyncSender>, waiting: Waiting) {
    loop {
        let message = match receiver
            .receive(|header: &Header| {
                let bad_refused = header.kind == crate::wire::REFUSED
                    && (header.len == 0 || header.len > crate::wire::MAX_REFUSED_REASON as u64);
                async move {
                    if bad_refused {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "invalid refused payload length",
                        ));
                    }
                    Ok(())
                }
            })
            .await
        {
            Ok(Some((message, ()))) => message,
            Ok(None) => break,
            Err(err) => {
                log::warn!("a simulated guest's connection: {err}");
                break;
            }
        };
        let header = message.header;
        if header.kind == REPLY {
            let replied =
                waiting.lock().unwrap().as_mut().and_then(|waiting| waiting.remove(&header.id));
            if let Some(replied) = replied {
                // Its waiter gone: nothing to tell.
                let _ = replied.send(message);
            }
            continue;
        }
        let answer = match Told::decode(&header, &message.payload) {
            Ok(Told::Stats { ask }) => Request::Stats { ask, guest: None },
            Ok(Told::Capacity { capacity, ask: true }) => {
                Request::Resized { capacity, took: false }
            }
            Ok(Told::Capacity { ask: false, .. } | Told::Prefault { .. }) => continue,
            Ok(Told::Resized { id, .. }) => {
                let (header, payload) = crate::codec::Made::ResizedAck { id }.encode();
                if sender.send(header, payload, &[]).is_err() {
                    break;
                }
                continue;
            }
            Ok(Told::MakePrivate { id, .. }) => {
                let (header, payload) =
                    crate::codec::Made::PrivateAck { id, status: Err(Errno::EINVAL) }.encode();
                if sender.send(header, payload, &[]).is_err() {
                    break;
                }
                continue;
            }
            Ok(Told::DiskDirty { id }) => {
                let (header, payload) =
                    crate::codec::Made::DiskDirtyAck { id, status: Err(Errno::EINVAL) }.encode();
                if sender.send(header, payload, &[]).is_err() {
                    break;
                }
                continue;
            }
            Ok(Told::Stage(stage)) => {
                log::error!(
                    "a simulated guest, with no window, told of a stage operation: {stage:?}"
                );
                break;
            }
            Ok(Told::Refused { reason }) => {
                log::error!("a simulated guest's connection refused: {reason}");
                break;
            }
            Err(errno) => {
                log::error!(
                    "a simulated guest refuses the daemon's message ({errno:?}): {header:?}"
                );
                break;
            }
        };
        let encoded = answer.encode();
        // Whole parts, as memcpy's (board 16640).
        let payload: Vec<u8> = encoded.payload.concat();
        let mut header = encoded.header;
        header.len = payload.len() as u64;
        if sender.send(header, payload, &[]).is_err() {
            break;
        }
    }
    // Those waiting, answered with nothing: the connection went.
    drop(waiting.lock().unwrap().take());
}
