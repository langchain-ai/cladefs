// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! What machined and a machine's helper process say to each other, over the socket that is the
//! helper's standard input: frames of a little-endian u32 length and a protobuf message, at most
//! [`MAX_FRAME`] bytes. It is the build's own (machined runs the helper of its own build, from
//! beside it), unfrozen: a start of another [`PROTOCOL`] is refused.
//!
//! - **machined to the helper:** [`Start`] first, once (either booting `spec` or restoring
//!   `restore`); then [`Command`] frames (`Stop`, `Pause`, `Resume`, `Snapshot`, `ReleaseCells`,
//!   `ReopenCells`).
//! - **The helper to machined:** [`event::Kind::Started`] once the machine is ready (or [`Ended`]
//!   if it never did); its console's bytes as they come; [`event::Kind::Reply`] answering each
//!   [`Command`]; [`Ended`] last, once it is freed.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

/// The wire's version: a helper of another refuses its start.
pub(crate) const PROTOCOL: u32 = 4;
/// The largest frame either side takes: a console chunk, a spec.
pub(crate) const MAX_FRAME: usize = 4 << 20;

/// How the helper starts its machine (either cold-booting `spec`, or restoring `restore`).
#[derive(Clone, PartialEq, prost::Message)]
pub(crate) struct Start {
    #[prost(uint32, tag = "1")]
    pub(crate) protocol: u32,
    /// The machine, as its caller gave it: the helper checks and plans it again, as machined did.
    #[prost(message, optional, tag = "2")]
    pub(crate) spec: Option<crate::proto::MachineSpec>,
    /// machined's images directory, which the spec's paths are in.
    #[prost(string, tag = "3")]
    pub(crate) images: String,
    /// Where the helper serves the machine's vsock socket.
    #[prost(string, tag = "4")]
    pub(crate) vsock_socket: String,
    /// Where machined's cladefs daemon serves VM processes, which the machine's extent store
    /// devices (its root's) connect to.
    #[prost(string, tag = "5")]
    pub(crate) cladefs_socket: String,
    /// When set, restores a snapshot instead of cold-booting `spec`.
    #[prost(message, optional, tag = "6")]
    pub(crate) restore: Option<Restore>,
}

/// Snapshot restore parameters sent from machined to its helper.
#[derive(Clone, PartialEq, prost::Message)]
pub(crate) struct Restore {
    #[prost(string, tag = "1")]
    pub(crate) snapshot_path: String,
    #[prost(string, tag = "2")]
    pub(crate) memory_path: String,
    #[prost(string, tag = "3")]
    pub(crate) memory_backend_socket: String,
    #[prost(message, optional, tag = "4")]
    pub(crate) root: Option<crate::proto::Cell>,
    #[prost(message, optional, tag = "5")]
    pub(crate) network: Option<crate::proto::Network>,
    #[prost(uint32, repeated, tag = "6")]
    pub(crate) vsock_listen_ports: Vec<u32>,
    #[prost(bool, tag = "7")]
    pub(crate) resume: bool,
    #[prost(message, repeated, tag = "8")]
    pub(crate) extra_disks: Vec<crate::proto::ExtraDisk>,
}

/// Maximum encoded byte length accepted for [`MacSnapshotMeta`] in `Snapshot::caller_data()`
/// (8 tags x 36 bytes + framing << 4 KiB; rejects unbounded legacy caller data before decoding;
/// review 593 #3779).
pub(crate) const MAX_MAC_SNAPSHOT_META_BYTES: usize = 4096;

/// Snapshot caller metadata stored inside `libmachine`'s `SnapshotOptions::caller_data` on macOS
/// so `RestoreMachine` preserves per-extra-disk `read_only` enforcement across snapshot/restore.
#[derive(Clone, PartialEq, prost::Message)]
pub(crate) struct MacSnapshotMeta {
    #[prost(string, repeated, tag = "1")]
    pub(crate) read_only_tags: Vec<String>,
}

impl MacSnapshotMeta {
    /// Decodes and validates `MacSnapshotMeta` from `Snapshot::caller_data()` (empty slice =
    /// legacy snapshot with no read-only extra disks). Enforces byte length, count, tag syntax, and
    /// uniqueness before returning (review 593 #3779).
    pub(crate) fn decode_caller_data(caller_data: &[u8]) -> Result<Self, tonic::Status> {
        use prost::Message as _;
        if caller_data.is_empty() {
            return Ok(Self::default());
        }
        if caller_data.len() > MAX_MAC_SNAPSHOT_META_BYTES {
            return Err(tonic::Status::failed_precondition(format!(
                "macOS snapshot metadata is {} bytes, exceeding maximum \
                 {MAX_MAC_SNAPSHOT_META_BYTES}",
                caller_data.len()
            )));
        }
        let meta = Self::decode(caller_data).map_err(|e| {
            tonic::Status::failed_precondition(format!("decoding macOS snapshot metadata: {e}"))
        })?;
        if meta.read_only_tags.len() > crate::checks::MAX_EXTRA_DISKS {
            return Err(tonic::Status::failed_precondition(format!(
                "macOS snapshot metadata lists {} read-only tags, exceeding maximum {}",
                meta.read_only_tags.len(),
                crate::checks::MAX_EXTRA_DISKS
            )));
        }
        let mut seen = std::collections::BTreeSet::new();
        for tag in &meta.read_only_tags {
            crate::checks::disk_tag(tag).map_err(|e| {
                tonic::Status::failed_precondition(format!(
                    "macOS snapshot metadata invalid read-only tag: {e}"
                ))
            })?;
            if !seen.insert(tag.as_str()) {
                return Err(tonic::Status::failed_precondition(format!(
                    "macOS snapshot metadata contains duplicate read-only tag {tag:?}"
                )));
            }
        }
        Ok(meta)
    }
}

/// Empty payload for commands with no arguments.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub(crate) struct Empty {}

/// A command sent from machined to a running helper after `Start`.
#[derive(Clone, PartialEq, prost::Message)]
pub(crate) struct Command {
    #[prost(uint64, tag = "1")]
    pub(crate) id: u64,
    #[prost(oneof = "command::Kind", tags = "2, 3, 4, 5, 6, 7")]
    pub(crate) kind: Option<command::Kind>,
}

pub(crate) mod command {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub(crate) enum Kind {
        #[prost(message, tag = "2")]
        Stop(super::Empty),
        #[prost(message, tag = "3")]
        Pause(super::Empty),
        #[prost(message, tag = "4")]
        Resume(super::Empty),
        #[prost(message, tag = "5")]
        Snapshot(super::SnapshotCmd),
        #[prost(message, tag = "6")]
        ReleaseCells(super::Empty),
        #[prost(message, tag = "7")]
        ReopenCells(super::Empty),
    }
}

/// Snapshot command arguments sent from machined to its helper.
#[derive(Clone, PartialEq, prost::Message)]
pub(crate) struct SnapshotCmd {
    #[prost(string, tag = "1")]
    pub(crate) snapshot_path: String,
    #[prost(string, tag = "2")]
    pub(crate) memory_path: String,
    #[prost(bool, tag = "3")]
    pub(crate) for_migration: bool,
}

/// Sent by the helper once the machine is built and ready (running, or paused on restore).
#[derive(Clone, PartialEq, prost::Message)]
pub(crate) struct Started {
    #[prost(string, tag = "1")]
    pub(crate) cpu_fingerprint: String,
    /// Reconstructed spec when started via `Restore` (absent on cold boot).
    #[prost(message, optional, tag = "2")]
    pub(crate) restored_spec: Option<crate::proto::MachineSpec>,
}

/// Answer to a [`Command`] of the same `id`.
#[derive(Clone, PartialEq, prost::Message)]
pub(crate) struct Reply {
    #[prost(uint64, tag = "1")]
    pub(crate) id: u64,
    /// `tonic::Code` as i32; 0 (`Code::Ok`) on success.
    #[prost(int32, tag = "2")]
    pub(crate) code: i32,
    #[prost(string, tag = "3")]
    pub(crate) message: String,
    #[prost(message, optional, tag = "4")]
    pub(crate) snapshot: Option<SnapshotReply>,
}

/// Snapshot result returned in [`Reply::snapshot`].
#[derive(Clone, PartialEq, prost::Message)]
pub(crate) struct SnapshotReply {
    #[prost(uint64, tag = "1")]
    pub(crate) memory_tenant: u64,
    #[prost(uint64, tag = "2")]
    pub(crate) memory_cell: u64,
    #[prost(uint64, tag = "3")]
    pub(crate) memory_version: u64,
    #[prost(bool, tag = "4")]
    pub(crate) memory_ephemeral: bool,
    #[prost(string, tag = "5")]
    pub(crate) cpu_fingerprint: String,
}

/// What the helper says.
#[derive(Clone, PartialEq, prost::Message)]
pub(crate) struct Event {
    #[prost(oneof = "event::Kind", tags = "1, 2, 3, 4")]
    pub(crate) kind: Option<event::Kind>,
}

pub(crate) mod event {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub(crate) enum Kind {
        /// The machine started (running, or suspended if restored with `resume == false`).
        #[prost(message, tag = "1")]
        Started(Box<super::Started>),
        /// Its console's bytes.
        #[prost(bytes = "vec", tag = "2")]
        Console(Vec<u8>),
        /// How it ended: the last event.
        #[prost(message, tag = "3")]
        Ended(super::Ended),
        /// Answer to a [`Command`](super::Command).
        #[prost(message, tag = "4")]
        Reply(super::Reply),
    }
}

/// How a machine ended.
#[derive(Clone, PartialEq, prost::Message)]
pub(crate) struct Ended {
    #[prost(enumeration = "How", tag = "1")]
    pub(crate) how: i32,
    /// What failed, for FAILED and BOOT_FAILED.
    #[prost(string, tag = "2")]
    pub(crate) detail: String,
    /// BOOT_FAILED's status code (machined's API's).
    #[prost(int32, tag = "3")]
    pub(crate) code: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub(crate) enum How {
    Unspecified = 0,
    /// machined stopped it.
    Stopped = 1,
    Poweroff = 2,
    Reset = 3,
    Shutdown = 4,
    /// Running it failed, or its guest made an exit libmachine doesn't handle.
    Failed = 5,
    /// It never ran: making it failed.
    BootFailed = 6,
}

/// Writes `message` as a frame.
pub(crate) async fn write<W: AsyncWrite + Unpin>(
    w: &mut W,
    message: &impl prost::Message,
) -> io::Result<()> {
    let body = message.encode_to_vec();
    if body.len() > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "a helper frame past its bound"));
    }
    let len = u32::try_from(body.len()).map_err(io::Error::other)?;
    let mut frame = Vec::with_capacity(body.len() + 4);
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&body);
    w.write_all(&frame).await?;
    w.flush().await
}

/// Reads a frame's message: None at the end of the stream, between frames.
pub(crate) async fn read<R: AsyncRead + Unpin, M: prost::Message + Default>(
    r: &mut R,
) -> io::Result<Option<M>> {
    let mut len = [0; 4];
    match r.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = usize::try_from(u32::from_le_bytes(len)).map_err(io::Error::other)?;
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("a helper frame of {len} bytes"),
        ));
    }
    let mut body = vec![0; len];
    r.read_exact(&mut body).await?;
    M::decode(body.as_slice()).map(Some).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}
