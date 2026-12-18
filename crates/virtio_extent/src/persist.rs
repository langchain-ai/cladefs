// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The device in a snapshot of its VM (TASK-39.1), serialized as a version-prefixed tuple
//! `(version, StateV2)` ([`FORMAT`], doc-28, board 10058), beside its transport's state and
//! [`VIRTIO_EXTENT_VERSION`], which a restore checks ([`check_version`]).
//!
//! Because a VMM's snapshot format (Firecracker's `bitcode`) is not self-describing, [`State`]
//! serializes in serde as the 2-tuple `(FORMAT.current, StateV2)` so `bitcode` keeps full
//! columnar packing of `StateV2`'s fields while [`Deserialize`] reads the leading `u32` version
//! and calls [`FORMAT::check`] before decoding any payload fields, refusing an unsupported version
//! by name rather than failing with a raw bitcode schema error.
//!
//! The protocol (doc-4, Snapshots): the guest's filesystem is frozen, nothing open on the device
//! (`VIRTIO_EXTENT_T_FREEZE`), and the VM paused, its requests in flight served; the device forks
//! its cell then, to the version the snapshot holds of it, and records the window's mappings
//! ([`Device::take_snapshot`](crate::Device::take_snapshot)). A VM restored from the snapshot opens
//! a cell of its own, forked from that version if it doesn't exist (each restore its own, given
//! its path as it loads), and maps the window as it was, where it was in guest memory
//! ([`Device::restore`](crate::Device::restore)); its guest learns its cell ID as its
//! filesystem thaws.
//!
//! [`VIRTIO_EXTENT_VERSION`]: crate::protocol::VIRTIO_EXTENT_VERSION
//! [`check_version`]: crate::protocol::check_version

use bincode::Options as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::config::{CacheType, Config};

/// The family of an extent-store device's saved state in a VM snapshot (doc-28, board 10058):
/// 1, unversioned bitcode fields with `dax_private_max` in pages; 2, frozen: version-prefixed
/// payload (`[version: u32 LE][bincode(StateV2)]`, trailing bytes refused), read by
/// [`FORMAT::check`] before decoding, with `dax_private_max_bytes` in bytes; 3: replaces
/// `version: CellVersionV2` with `target: SnapshotTargetV3` to support both bucket-backed versions
/// and host-local quiesced ephemeral cell checkpoints (`CellSnapshot::LocalEphemeral`).
pub const FORMAT: formats::Format = formats::Format::new("snapshot extent state", 2, 3);

/// Maximum encoded device state accepted from a snapshot (64 MiB): bounds allocations from hostile
/// or corrupted snapshot bytes before bincode allocates `Vec<MappingStateV2>` (AGENTS.md, Trust
/// boundaries).
pub const MAX_STATE_BYTES: u64 = 64 << 20;

/// What a snapshot of its VM holds of an extent-store device, besides its transport's state and
/// its protocol version. Serializes as a version-prefixed byte payload ([`State::encode`],
/// [`State::decode`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    /// Its configuration: its cell's path is the one a restore opens, unless the snapshot's
    /// load overrides it.
    pub config: ConfigState,
    /// Where the window was in guest memory, if the device has one.
    pub window_addr: Option<u64>,
    /// What cell state the snapshot holds: either a bucket-backed version (forked on restore on
    /// any host) or a host-local ephemeral cell quiesced at its latest commit (reopened in place
    /// on the same host).
    pub target: cladefs::CellSnapshot,
    /// The window's mappings.
    pub mappings: Vec<MappingState>,
    /// Whether the guest's filesystem was frozen: it is, as a snapshot is taken.
    pub frozen: bool,
}

/// A device's configuration ([`Config`]), as a snapshot holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigState {
    pub id: String,
    pub tag: String,
    pub path_on_host: String,
    pub capacity: u64,
    pub dax_window_size: Option<u64>,
    /// cladefs: the most bytes of private pages the window holds, as configured (doc-13, TASK-502,
    /// board 10058).
    pub dax_private_max_bytes: Option<u64>,
    pub cladefsd_socket: String,
    /// cladefs: what it does with the guest's asks for uploaded commits (TASK-363).
    pub cache_type: CacheType,
    /// cladefs: where its guest's data requests go over vsock (board 14663): never in a snapshot,
    /// whose format has no place for it, so none decoded; a restore gives its own, as its vsock
    /// device's path is its own (its load's override, `cladefs_overrides`). A snapshot of a guest
    /// that sent them so, restored without one, refuses its driver's features.
    pub stream: Option<crate::config::StreamConfig>,
    /// cladefs: whether the window is the cell's block device (`VIRTIO_EXTENT_F_DISK`): carried
    /// in-memory here rather than inside frozen V3 `State` (Firecracker restores it from
    /// `virtio_state.avail_features`, libmachine from its own snapshot header).
    pub disk: bool,
}

impl From<&Config> for ConfigState {
    fn from(config: &Config) -> Self {
        Self {
            id: config.id.clone(),
            tag: config.tag.clone(),
            path_on_host: config.path_on_host.clone(),
            capacity: config.capacity,
            dax_window_size: config.dax_window_size,
            dax_private_max_bytes: config.dax_private_max_bytes,
            cladefsd_socket: config.cladefsd_socket.clone(),
            cache_type: config.cache_type,
            stream: config.stream.clone(),
            disk: config.disk,
        }
    }
}

impl From<&ConfigState> for Config {
    fn from(config: &ConfigState) -> Self {
        Self {
            id: config.id.clone(),
            tag: config.tag.clone(),
            path_on_host: config.path_on_host.clone(),
            capacity: config.capacity,
            dax_window_size: config.dax_window_size,
            dax_private_max_bytes: config.dax_private_max_bytes,
            cladefsd_socket: config.cladefsd_socket.clone(),
            cache_type: config.cache_type,
            stream: config.stream.clone(),
            disk: config.disk,
        }
    }
}

/// A mapping of the window ([`cladefs::WindowMapping`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MappingState {
    pub window_offset: u64,
    pub len: u64,
    pub contents: MappingContentsState,
}

/// What a mapping of the window maps ([`cladefs::MappingContents`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MappingContentsState {
    Extent { cell: u64, sequence: u64, offset: u64 },
    Zeros,
}

impl From<&cladefs::WindowMapping> for MappingState {
    fn from(mapping: &cladefs::WindowMapping) -> Self {
        Self {
            window_offset: mapping.window_offset,
            len: mapping.len,
            contents: match mapping.contents {
                cladefs::MappingContents::Extent { extent, offset } => {
                    MappingContentsState::Extent {
                        cell: extent.cell,
                        sequence: extent.sequence,
                        offset,
                    }
                }
                cladefs::MappingContents::Zeros => MappingContentsState::Zeros,
            },
        }
    }
}

impl From<&MappingState> for cladefs::WindowMapping {
    fn from(mapping: &MappingState) -> Self {
        Self {
            window_offset: mapping.window_offset,
            len: mapping.len,
            contents: match mapping.contents {
                MappingContentsState::Extent { cell, sequence, offset } => {
                    cladefs::MappingContents::Extent {
                        extent: cladefs::ExtentId { cell, sequence },
                        offset,
                    }
                }
                MappingContentsState::Zeros => cladefs::MappingContents::Zeros,
            },
        }
    }
}

/// Errors decoding a versioned extent device [`State`].
#[derive(Debug, thiserror::Error)]
pub enum DecodeError {
    #[error("snapshot extent state: truncated before version")]
    Truncated,
    #[error("snapshot extent state: {len} bytes exceeds maximum {max}")]
    TooLarge { len: usize, max: u64 },
    #[error("{0}")]
    Version(#[from] formats::Refused),
    #[error("snapshot extent state: {0}")]
    Decode(#[from] bincode::Error),
}

// Frozen wire types for version 2 (doc-28, board 10058). Never edit these types; a schema change
// adds `StateV3` and converts `StateV2 -> State`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, formats::TypeFingerprint)]
struct StateV2 {
    config: ConfigStateV2,
    window_addr: Option<u64>,
    version: CellVersionV2,
    mappings: Vec<MappingStateV2>,
    frozen: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, formats::TypeFingerprint)]
struct ConfigStateV2 {
    id: String,
    tag: String,
    path_on_host: String,
    capacity: u64,
    dax_window_size: Option<u64>,
    dax_private_max_bytes: Option<u64>,
    cladefsd_socket: String,
    cache_type: CacheTypeV2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, formats::TypeFingerprint)]
enum CacheTypeV2 {
    Unsafe,
    Writeback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, formats::TypeFingerprint)]
struct CellVersionV2 {
    tenant: u64,
    cell: u64,
    version: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, formats::TypeFingerprint)]
struct MappingStateV2 {
    window_offset: u64,
    len: u64,
    contents: MappingContentsStateV2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, formats::TypeFingerprint)]
enum MappingContentsStateV2 {
    Extent { cell: u64, sequence: u64, offset: u64 },
    Zeros,
}

// Version 3 wire types (doc-28): generalizes `version: CellVersionV2` to `target: SnapshotTargetV3`
// so host-local ephemeral cells can be suspended and resumed in place without bucket versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, formats::TypeFingerprint)]
struct StateV3 {
    config: ConfigStateV2,
    window_addr: Option<u64>,
    target: SnapshotTargetV3,
    mappings: Vec<MappingStateV2>,
    frozen: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, formats::TypeFingerprint)]
enum SnapshotTargetV3 {
    Version(CellVersionV2),
    LocalEphemeral { tenant: u64, cell: u64, committed: u64 },
}

#[cfg(test)]
impl From<&State> for StateV3 {
    fn from(state: &State) -> Self {
        Self {
            config: ConfigStateV2 {
                id: state.config.id.clone(),
                tag: state.config.tag.clone(),
                path_on_host: state.config.path_on_host.clone(),
                capacity: state.config.capacity,
                dax_window_size: state.config.dax_window_size,
                dax_private_max_bytes: state.config.dax_private_max_bytes,
                cladefsd_socket: state.config.cladefsd_socket.clone(),
                cache_type: match state.config.cache_type {
                    CacheType::Unsafe => CacheTypeV2::Unsafe,
                    CacheType::Writeback => CacheTypeV2::Writeback,
                },
            },
            window_addr: state.window_addr,
            target: match state.target {
                cladefs::CellSnapshot::Version(v) => SnapshotTargetV3::Version(CellVersionV2 {
                    tenant: v.tenant,
                    cell: v.cell,
                    version: v.version,
                }),
                cladefs::CellSnapshot::LocalEphemeral { tenant, cell, committed } => {
                    SnapshotTargetV3::LocalEphemeral { tenant, cell, committed }
                }
            },
            mappings: state
                .mappings
                .iter()
                .map(|m| MappingStateV2 {
                    window_offset: m.window_offset,
                    len: m.len,
                    contents: match m.contents {
                        MappingContentsState::Extent { cell, sequence, offset } => {
                            MappingContentsStateV2::Extent { cell, sequence, offset }
                        }
                        MappingContentsState::Zeros => MappingContentsStateV2::Zeros,
                    },
                })
                .collect(),
            frozen: state.frozen,
        }
    }
}

impl From<StateV3> for State {
    fn from(state: StateV3) -> Self {
        Self {
            config: ConfigState {
                id: state.config.id,
                tag: state.config.tag,
                path_on_host: state.config.path_on_host,
                capacity: state.config.capacity,
                dax_window_size: state.config.dax_window_size,
                dax_private_max_bytes: state.config.dax_private_max_bytes,
                cladefsd_socket: state.config.cladefsd_socket,
                cache_type: match state.config.cache_type {
                    CacheTypeV2::Unsafe => CacheType::Unsafe,
                    CacheTypeV2::Writeback => CacheType::Writeback,
                },
                // Never in a snapshot: its restore's own, as its load gives it.
                stream: None,
                disk: false,
            },
            window_addr: state.window_addr,
            target: match state.target {
                SnapshotTargetV3::Version(v) => {
                    cladefs::CellSnapshot::Version(cladefs::CellVersion {
                        tenant: v.tenant,
                        cell: v.cell,
                        version: v.version,
                    })
                }
                SnapshotTargetV3::LocalEphemeral { tenant, cell, committed } => {
                    cladefs::CellSnapshot::LocalEphemeral { tenant, cell, committed }
                }
            },
            mappings: state
                .mappings
                .into_iter()
                .map(|m| MappingState {
                    window_offset: m.window_offset,
                    len: m.len,
                    contents: match m.contents {
                        MappingContentsStateV2::Extent { cell, sequence, offset } => {
                            MappingContentsState::Extent { cell, sequence, offset }
                        }
                        MappingContentsStateV2::Zeros => MappingContentsState::Zeros,
                    },
                })
                .collect(),
            frozen: state.frozen,
        }
    }
}

impl From<StateV2> for State {
    fn from(state: StateV2) -> Self {
        Self {
            config: ConfigState {
                id: state.config.id,
                tag: state.config.tag,
                path_on_host: state.config.path_on_host,
                capacity: state.config.capacity,
                dax_window_size: state.config.dax_window_size,
                dax_private_max_bytes: state.config.dax_private_max_bytes,
                cladefsd_socket: state.config.cladefsd_socket,
                cache_type: match state.config.cache_type {
                    CacheTypeV2::Unsafe => CacheType::Unsafe,
                    CacheTypeV2::Writeback => CacheType::Writeback,
                },
                // Never in a snapshot: its restore's own, as its load gives it.
                stream: None,
                disk: false,
            },
            window_addr: state.window_addr,
            target: cladefs::CellSnapshot::Version(cladefs::CellVersion {
                tenant: state.version.tenant,
                cell: state.version.cell,
                version: state.version.version,
            }),
            mappings: state
                .mappings
                .into_iter()
                .map(|m| MappingState {
                    window_offset: m.window_offset,
                    len: m.len,
                    contents: match m.contents {
                        MappingContentsStateV2::Extent { cell, sequence, offset } => {
                            MappingContentsState::Extent { cell, sequence, offset }
                        }
                        MappingContentsStateV2::Zeros => MappingContentsState::Zeros,
                    },
                })
                .collect(),
            frozen: state.frozen,
        }
    }
}

fn bincode_options() -> impl bincode::Options {
    bincode::DefaultOptions::new().with_fixint_encoding().reject_trailing_bytes()
}

impl State {
    /// Encodes this device state as `[version: u32 LE][bincode(StateV3)]` at [`FORMAT::current`].
    /// Unbounded on encode so valid large DAX mapping tables never panic (hotbed review 90 finding
    /// 323, hotbed review 89 finding 326).
    pub fn encode(&self) -> Vec<u8> {
        bincode_options().serialize(self).expect("snapshot extent state serializes")
    }

    /// Like [`encode`](Self::encode), but preflights the exact serialized length and refuses to
    /// allocate or serialize if it would exceed `max_bytes` (review 370 #2194).
    pub fn encode_bounded(&self, max_bytes: u64) -> Result<Vec<u8>, DecodeError> {
        let len = bincode_options().serialized_size(self).expect("snapshot extent state size");
        if len > max_bytes {
            return Err(DecodeError::TooLarge {
                len: usize::try_from(len).unwrap_or(usize::MAX),
                max: max_bytes,
            });
        }
        let mut buf = Vec::with_capacity(len as usize);
        bincode_options().serialize_into(&mut buf, self).expect("snapshot extent state serializes");
        Ok(buf)
    }

    /// Decodes a version-prefixed device state, bounding the input size and checking [`FORMAT`]
    /// before decoding its payload and refusing trailing bytes (doc-28, board 10058; hotbed review
    /// 89 finding 326).
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(DecodeError::TooLarge { len: bytes.len(), max: MAX_STATE_BYTES });
        }
        let (version, payload) = bytes.split_first_chunk::<4>().ok_or(DecodeError::Truncated)?;
        let version = FORMAT.check(u32::from_le_bytes(*version))?;
        match version {
            2 => {
                let state: StateV2 = bincode_options().deserialize(payload)?;
                Ok(Self::from(state))
            }
            3 => {
                let state: StateV3 = bincode_options().deserialize(payload)?;
                Ok(Self::from(state))
            }
            _ => unreachable!("FORMAT.check admitted unknown version {version}"),
        }
    }
}

// Borrowed serialization mirror of `StateV3` so `State::serialize` and `serialized_size`
// preflight and encode without cloning strings or copying the mapping table (review 371 #2204).
#[derive(Serialize)]
struct ConfigStateV2Ref<'a> {
    id: &'a str,
    tag: &'a str,
    path_on_host: &'a str,
    capacity: u64,
    dax_window_size: Option<u64>,
    dax_private_max_bytes: Option<u64>,
    cladefsd_socket: &'a str,
    cache_type: CacheTypeV2,
}

struct MappingsRef<'a>(&'a [MappingState]);

impl Serialize for MappingsRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq as _;
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for m in self.0 {
            seq.serialize_element(&MappingStateV2 {
                window_offset: m.window_offset,
                len: m.len,
                contents: match m.contents {
                    MappingContentsState::Extent { cell, sequence, offset } => {
                        MappingContentsStateV2::Extent { cell, sequence, offset }
                    }
                    MappingContentsState::Zeros => MappingContentsStateV2::Zeros,
                },
            })?;
        }
        seq.end()
    }
}

#[derive(Serialize)]
struct StateV3Ref<'a> {
    config: ConfigStateV2Ref<'a>,
    window_addr: Option<u64>,
    target: SnapshotTargetV3,
    mappings: MappingsRef<'a>,
    frozen: bool,
}

impl<'a> From<&'a State> for StateV3Ref<'a> {
    fn from(state: &'a State) -> Self {
        Self {
            config: ConfigStateV2Ref {
                id: &state.config.id,
                tag: &state.config.tag,
                path_on_host: &state.config.path_on_host,
                capacity: state.config.capacity,
                dax_window_size: state.config.dax_window_size,
                dax_private_max_bytes: state.config.dax_private_max_bytes,
                cladefsd_socket: &state.config.cladefsd_socket,
                cache_type: match state.config.cache_type {
                    CacheType::Unsafe => CacheTypeV2::Unsafe,
                    CacheType::Writeback => CacheTypeV2::Writeback,
                },
            },
            window_addr: state.window_addr,
            target: match state.target {
                cladefs::CellSnapshot::Version(v) => SnapshotTargetV3::Version(CellVersionV2 {
                    tenant: v.tenant,
                    cell: v.cell,
                    version: v.version,
                }),
                cladefs::CellSnapshot::LocalEphemeral { tenant, cell, committed } => {
                    SnapshotTargetV3::LocalEphemeral { tenant, cell, committed }
                }
            },
            mappings: MappingsRef(&state.mappings),
            frozen: state.frozen,
        }
    }
}

impl Serialize for State {
    /// Serializes as `(FORMAT.current, StateV3)` so `bitcode` keeps columnar field packing and
    /// never blows Firecracker's 10 MB `Snapshot::load` limit (hotbed review 90 finding 324),
    /// using a borrowed wire view so preflighting and encoding do not copy the mapping table
    /// (review 371 #2204).
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple as _;
        let mut tuple = serializer.serialize_tuple(2)?;
        tuple.serialize_element(&FORMAT.current)?;
        tuple.serialize_element(&StateV3Ref::from(self))?;
        tuple.end()
    }
}

impl<'de> Deserialize<'de> for State {
    /// Deserializes `(version, StateV2|StateV3)`, running [`FORMAT::check`] on `version` before
    /// asking the deserializer to read the versioned payload fields.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = State;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a versioned snapshot extent device state (version, state)")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let version: u32 = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom(DecodeError::Truncated))?;
                let version = FORMAT.check(version).map_err(serde::de::Error::custom)?;
                match version {
                    2 => {
                        let state: StateV2 = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(1, &self))?;
                        Ok(State::from(state))
                    }
                    3 => {
                        let state: StateV3 = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(1, &self))?;
                        Ok(State::from(state))
                    }
                    _ => unreachable!("FORMAT.check admitted unknown version {version}"),
                }
            }
        }

        deserializer.deserialize_tuple(2, Visitor)
    }
}

/// What a snapshot of the device holds of its cell (TASK-39.1): either the version of its cell it
/// was taken at (forked on restore) or a host-local ephemeral cell checkpoint (reopened in place),
/// and the window's mappings then, which the restored VM's window maps again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub target: cladefs::CellSnapshot,
    pub mappings: Vec<cladefs::WindowMapping>,
}

impl From<&State> for Snapshot {
    fn from(state: &State) -> Self {
        Self {
            target: state.target,
            mappings: state.mappings.iter().map(cladefs::WindowMapping::from).collect(),
        }
    }
}

/// How a snapshot of an extent-store device is taken ([`Device::take_snapshot_with`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SnapshotMode {
    /// Normal forkable VM snapshot: requires the guest's filesystem to be frozen
    /// (`VIRTIO_EXTENT_T_FREEZE`), checks that no private DAX pages remain, and makes a new cell
    /// version that restores fork from.
    #[default]
    Versioned,
    /// Live-migration snapshot: skips the guest frozen check and makes no cell version
    /// (`version.version == 0`, keeping `version.cell` for restore verification), recording the
    /// DAX window's mappings for a cell moved whole via `HandOverCell`. Still refuses if private
    /// DAX pages or uncommitted open extents exist, which would be lost when releasing the cell.
    Migration,
}

/// Errors taking a snapshot of a device (TASK-39.1).
#[derive(Debug, thiserror::Error)]
pub enum SnapshotError {
    #[error(
        "Extent device {0}: its guest's filesystem is not frozen (fsfreeze it before the \
         snapshot, and thaw it after)"
    )]
    NotFrozen(String),
    #[error("Extent device {0}: its cell is currently released (reopen it first)")]
    Released(String),
    #[error(
        "Extent device {0}: its cell has uncommitted open extents (sync or freeze the guest's \
         filesystem before taking a migration snapshot)"
    )]
    NotQuiescent(String),
    #[error("Extent device {0}: cannot make a version of its cell: {1}")]
    Version(String, cladefs::Errno),
    #[error("Extent device {0}: cannot list its DAX window's mappings: {1}")]
    Mappings(String, cladefs::Errno),
    #[error(
        "Extent device {0}: its DAX window holds {1} private pages, whose bytes no extent holds \
         (freeze the guest's filesystem, which rebinds them)"
    )]
    Private(String, u64),
    #[error(
        "Extent device {0}: its DAX window is a pmem device's memory, of a memory backend's VM, \
         whose cells aren't migrated"
    )]
    PmemWindow(String),
    #[error(
        "Extent device {0} is a disk, whose window is its cell's image: no snapshot keeps it yet \
         (board 14870)"
    )]
    Disk(String),
}

#[cfg(test)]
mod tests {
    use formats::TypeFingerprint;

    use super::*;

    fn sample_state() -> State {
        State {
            config: ConfigState {
                id: "extents".into(),
                tag: "fxfs".into(),
                path_on_host: "/store".into(),
                capacity: 1 << 30,
                dax_window_size: Some(64 << 20),
                dax_private_max_bytes: Some(1 << 20),
                cladefsd_socket: "/cladefsd.sock".into(),
                cache_type: CacheType::Unsafe,
                stream: None,
                disk: false,
            },
            window_addr: Some(1 << 40),
            target: cladefs::CellSnapshot::Version(cladefs::CellVersion {
                tenant: 2,
                cell: 77,
                version: 5,
            }),
            mappings: vec![
                MappingState {
                    window_offset: 4096,
                    len: 8192,
                    contents: MappingContentsState::Extent { cell: 3, sequence: 9, offset: 0 },
                },
                MappingState {
                    window_offset: 1 << 21,
                    len: 4096,
                    contents: MappingContentsState::Zeros,
                },
            ],
            frozen: true,
        }
    }

    fn minimal_state() -> State {
        State {
            config: ConfigState {
                id: "root".into(),
                tag: "data".into(),
                path_on_host: "/var/lib/cladefs/cell".into(),
                capacity: 16 << 20,
                dax_window_size: None,
                dax_private_max_bytes: None,
                cladefsd_socket: "/run/cladefsd.sock".into(),
                cache_type: CacheType::Writeback,
                stream: None,
                disk: false,
            },
            window_addr: None,
            target: cladefs::CellSnapshot::Version(cladefs::CellVersion {
                tenant: 0,
                cell: 1,
                version: 0,
            }),
            mappings: Vec::new(),
            frozen: false,
        }
    }

    fn ephemeral_state() -> State {
        State {
            target: cladefs::CellSnapshot::LocalEphemeral { tenant: 2, cell: 88, committed: 42 },
            ..sample_state()
        }
    }

    #[test]
    fn every_frozen_version_is_read() {
        formats::golden::check::<SnapshotState>(env!("CARGO_MANIFEST_DIR"));
    }

    struct SnapshotState;

    impl formats::golden::Family for SnapshotState {
        const FORMAT: formats::Format = FORMAT;

        fn write() -> Vec<(&'static str, Vec<u8>)> {
            vec![
                ("state", sample_state().encode()),
                ("state-minimal", minimal_state().encode()),
                ("state-ephemeral", ephemeral_state().encode()),
            ]
        }

        fn written(version: u32, _: &str, bytes: &[u8]) -> Result<String, String> {
            let (found, payload) = bytes
                .split_first_chunk::<4>()
                .ok_or_else(|| "truncated before version".to_owned())?;
            let found = u32::from_le_bytes(*found);
            if found != version {
                return Err(format!("expected version {version}, found {found}"));
            }
            match version {
                2 => {
                    let state: StateV2 =
                        bincode_options().deserialize(payload).map_err(|err| err.to_string())?;
                    Ok(format!("{state:#?}"))
                }
                3 => {
                    let state: StateV3 =
                        bincode_options().deserialize(payload).map_err(|err| err.to_string())?;
                    Ok(format!("{state:#?}"))
                }
                _ => Err(format!("no decoder of version {version}")),
            }
        }

        fn read(_: &str, bytes: &[u8]) -> Result<(), String> {
            State::decode(bytes).map(drop).map_err(|err| err.to_string())
        }

        fn fingerprint(version: u32) -> Option<String> {
            match version {
                2 => Some(format!("{}\n", StateV2::fingerprint())),
                3 => Some(format!("{}\n", StateV3::fingerprint())),
                _ => None,
            }
        }
    }

    #[test]
    fn v2_state_converts_to_version_target_in_v3() {
        let v2 = StateV2 {
            config: ConfigStateV2 {
                id: "extents".into(),
                tag: "fxfs".into(),
                path_on_host: "/store".into(),
                capacity: 1 << 30,
                dax_window_size: Some(64 << 20),
                dax_private_max_bytes: Some(1 << 20),
                cladefsd_socket: "/cladefsd.sock".into(),
                cache_type: CacheTypeV2::Unsafe,
            },
            window_addr: Some(1 << 40),
            version: CellVersionV2 { tenant: 2, cell: 77, version: 5 },
            mappings: vec![
                MappingStateV2 {
                    window_offset: 4096,
                    len: 8192,
                    contents: MappingContentsStateV2::Extent { cell: 3, sequence: 9, offset: 0 },
                },
                MappingStateV2 {
                    window_offset: 1 << 21,
                    len: 4096,
                    contents: MappingContentsStateV2::Zeros,
                },
            ],
            frozen: true,
        };
        let encoded = bincode_options().serialize(&(2u32, &v2)).unwrap();
        let decoded = State::decode(&encoded).unwrap();
        assert_eq!(decoded, sample_state());
        let serde_decoded: State = bincode_options().deserialize(&encoded).unwrap();
        assert_eq!(serde_decoded, sample_state());
    }

    #[test]
    fn versions_outside_the_range_and_malformed_bytes_are_refused() {
        // Truncated before version.
        for short in [&[][..], &[2], &[2, 0, 0]] {
            assert!(matches!(State::decode(short), Err(DecodeError::Truncated)));
        }
        // Unsupported versions are refused by FORMAT.check before bincode runs, even when the
        // payload after the 4-byte version is arbitrary bytes of a future schema.
        for bad_version in [0u32, 1, 4, u32::MAX] {
            let mut bytes = bad_version.to_le_bytes().to_vec();
            bytes.extend_from_slice(b"future schema bytes");
            let err = State::decode(&bytes).unwrap_err();
            assert_eq!(
                err.to_string(),
                format!(
                    "snapshot extent state version {bad_version}: this build reads versions 2 to 3"
                )
            );
        }
        // Trailing bytes after a valid v3 payload are refused.
        let mut trailing = sample_state().encode();
        trailing.push(0);
        assert!(matches!(State::decode(&trailing), Err(DecodeError::Decode(_))));

        // Serde round-trip via bincode directly (both Version and LocalEphemeral), and unsupported
        // version refused by serde Deserialize before reading StateV3 fields.
        for state in [sample_state(), ephemeral_state()] {
            let encoded = bincode_options().serialize(&state).unwrap();
            assert_eq!(encoded, state.encode());
            let decoded: State = bincode_options().deserialize(&encoded).unwrap();
            assert_eq!(decoded, state);
        }
        let future_encoded = bincode_options().serialize(&(4u32, "incompatible future")).unwrap();
        let err = bincode_options().deserialize::<State>(&future_encoded).unwrap_err();
        assert!(
            err.to_string()
                .contains("snapshot extent state version 4: this build reads versions 2 to 3"),
            "{err}"
        );

        // Hotbed review 90 finding 323 & review 89 finding 326: encoding a valid state larger than
        // MAX_STATE_BYTES does not panic, while decode enforces MAX_STATE_BYTES explicitly.
        let mut huge = sample_state();
        huge.mappings = (0..1_550_000u64)
            .map(|i| MappingState {
                window_offset: i * 4096,
                len: 4096,
                contents: MappingContentsState::Extent { cell: 3, sequence: i, offset: 0 },
            })
            .collect();
        let huge_bytes = huge.encode();
        assert!(huge_bytes.len() as u64 > MAX_STATE_BYTES);
        assert!(matches!(
            State::decode(&huge_bytes),
            Err(DecodeError::TooLarge { len, max }) if len == huge_bytes.len() && max == MAX_STATE_BYTES
        ));
    }

    #[test]
    fn config_state_preserves_dax_private_max_bytes_directly() {
        let config = Config {
            id: "extents".into(),
            tag: "fxfs".into(),
            path_on_host: "/store".into(),
            capacity: 1 << 30,
            dax_window_size: Some(64 << 20),
            dax_private_max_bytes: Some(3 * 4096),
            cladefsd_socket: "/cladefsd.sock".into(),
            cache_type: CacheType::Writeback,
            stream: None,
            disk: false,
        };
        let state = ConfigState::from(&config);
        assert_eq!(state.dax_private_max_bytes, Some(3 * 4096));
        assert_eq!(Config::from(&state), config);
    }

    #[test]
    fn borrowed_v3_serializer_matches_owned_and_bounds_without_copying() {
        let state = sample_state();
        let expected =
            bincode_options().serialize(&(FORMAT.current, StateV3::from(&state))).unwrap();
        let encoded = state.encode();
        assert_eq!(encoded, expected);
        assert_eq!(state.encode_bounded(encoded.len() as u64).unwrap(), encoded);
        assert!(matches!(
            state.encode_bounded(encoded.len() as u64 - 1),
            Err(DecodeError::TooLarge { len, max })
                if len == encoded.len() && max == encoded.len() as u64 - 1
        ));
    }

    mod proptests {
        use proptest::prelude::*;

        use super::*;
        use crate::protocol::DAX_WINDOW_ALIGNMENT;

        fn edge_u64() -> BoxedStrategy<u64> {
            prop_oneof![
                Just(0u64),
                Just(1),
                Just(4096),
                Just(DAX_WINDOW_ALIGNMENT - 1),
                Just(DAX_WINDOW_ALIGNMENT),
                Just(DAX_WINDOW_ALIGNMENT + 1),
                Just(MAX_STATE_BYTES - 1),
                Just(MAX_STATE_BYTES),
                Just(MAX_STATE_BYTES + 1),
                Just(u64::MAX - 1),
                Just(u64::MAX),
                any::<u64>(),
            ]
            .boxed()
        }

        fn arb_mapping() -> BoxedStrategy<MappingState> {
            let contents = prop_oneof![
                (edge_u64(), edge_u64(), edge_u64()).prop_map(|(cell, sequence, offset)| {
                    MappingContentsState::Extent { cell, sequence, offset }
                }),
                Just(MappingContentsState::Zeros),
            ];
            (edge_u64(), edge_u64(), contents)
                .prop_map(|(window_offset, len, contents)| MappingState {
                    window_offset,
                    len,
                    contents,
                })
                .boxed()
        }

        fn arb_config_state() -> BoxedStrategy<ConfigState> {
            let text = "[a-zA-Z0-9_./@-]{0,40}";
            let cache_type = prop_oneof![Just(CacheType::Unsafe), Just(CacheType::Writeback)];
            let stream = prop::option::of(
                (any::<u32>(), text)
                    .prop_map(|(port, listener)| crate::config::StreamConfig { port, listener }),
            );
            (
                text,
                text,
                text,
                edge_u64(),
                prop::option::of(edge_u64()),
                prop::option::of(edge_u64()),
                text,
                cache_type,
                stream,
                any::<bool>(),
            )
                .prop_map(
                    |(
                        id,
                        tag,
                        path_on_host,
                        capacity,
                        dax_window_size,
                        dax_private_max_bytes,
                        cladefsd_socket,
                        cache_type,
                        stream,
                        disk,
                    )| ConfigState {
                        id,
                        tag,
                        path_on_host,
                        capacity,
                        dax_window_size,
                        dax_private_max_bytes,
                        cladefsd_socket,
                        cache_type,
                        stream,
                        disk,
                    },
                )
                .boxed()
        }

        fn arb_target() -> BoxedStrategy<cladefs::CellSnapshot> {
            prop_oneof![
                (edge_u64(), edge_u64(), edge_u64()).prop_map(|(tenant, cell, version)| {
                    cladefs::CellSnapshot::Version(cladefs::CellVersion { tenant, cell, version })
                }),
                (edge_u64(), edge_u64(), edge_u64()).prop_map(|(tenant, cell, committed)| {
                    cladefs::CellSnapshot::LocalEphemeral { tenant, cell, committed }
                }),
            ]
            .boxed()
        }

        fn arb_state() -> BoxedStrategy<State> {
            (
                arb_config_state(),
                prop::option::of(edge_u64()),
                arb_target(),
                prop::collection::vec(arb_mapping(), 0..24),
                any::<bool>(),
            )
                .prop_map(|(config, window_addr, target, mappings, frozen)| State {
                    config,
                    window_addr,
                    target,
                    mappings,
                    frozen,
                })
                .boxed()
        }

        /// Expected persisted form of `state`: `stream` and `disk` are not carried in the frozen
        /// V2/V3 wire format and always decode as `None` and `false`.
        fn persisted_projection(mut state: State) -> State {
            state.config.stream = None;
            state.config.disk = false;
            state
        }

        proptest! {
            #[test]
            fn state_encode_decode_roundtrip_and_bounded_preflight(
                state in arb_state(),
                extra_bound in prop_oneof![Just(0u64), Just(1), Just(64), Just(MAX_STATE_BYTES)],
            ) {
                let encoded = state.encode();
                let expected = persisted_projection(state.clone());

                // Direct decode and serde bincode deserialize agree on every field.
                let decoded = State::decode(&encoded).expect("valid state decodes");
                prop_assert_eq!(&decoded, &expected);
                let serde_encoded = bincode_options().serialize(&state).expect("serde encode");
                prop_assert_eq!(&serde_encoded, &encoded);
                let serde_decoded: State =
                    bincode_options().deserialize(&encoded).expect("serde decode");
                prop_assert_eq!(&serde_decoded, &expected);

                // Borrowed serializer matches owned StateV3 serialization byte-for-byte.
                let owned_encoded = bincode_options()
                    .serialize(&(FORMAT.current, StateV3::from(&state)))
                    .expect("owned v3 encode");
                prop_assert_eq!(&owned_encoded, &encoded);

                // encode_bounded exact boundary: len succeeds, len - 1 fails with TooLarge.
                let len = encoded.len() as u64;
                prop_assert_eq!(&state.encode_bounded(len).unwrap(), &encoded);
                prop_assert_eq!(
                    &state.encode_bounded(len.saturating_add(extra_bound)).unwrap(),
                    &encoded
                );
                let too_large = matches!(
                    state.encode_bounded(len - 1),
                    Err(DecodeError::TooLarge { len: got, max })
                        if got == encoded.len() && max == len - 1
                );
                prop_assert!(too_large);
            }

            #[test]
            fn v2_state_always_decodes_to_matching_version_target(
                config in arb_config_state(),
                window_addr in prop::option::of(edge_u64()),
                (tenant, cell, version) in (edge_u64(), edge_u64(), edge_u64()),
                mappings in prop::collection::vec(arb_mapping(), 0..16),
                frozen in any::<bool>(),
            ) {
                let v2 = StateV2 {
                    config: ConfigStateV2 {
                        id: config.id.clone(),
                        tag: config.tag.clone(),
                        path_on_host: config.path_on_host.clone(),
                        capacity: config.capacity,
                        dax_window_size: config.dax_window_size,
                        dax_private_max_bytes: config.dax_private_max_bytes,
                        cladefsd_socket: config.cladefsd_socket.clone(),
                        cache_type: match config.cache_type {
                            CacheType::Unsafe => CacheTypeV2::Unsafe,
                            CacheType::Writeback => CacheTypeV2::Writeback,
                        },
                    },
                    window_addr,
                    version: CellVersionV2 { tenant, cell, version },
                    mappings: mappings
                        .iter()
                        .map(|m| MappingStateV2 {
                            window_offset: m.window_offset,
                            len: m.len,
                            contents: match m.contents {
                                MappingContentsState::Extent { cell, sequence, offset } => {
                                    MappingContentsStateV2::Extent { cell, sequence, offset }
                                }
                                MappingContentsState::Zeros => MappingContentsStateV2::Zeros,
                            },
                        })
                        .collect(),
                    frozen,
                };
                let expected = persisted_projection(State {
                    config,
                    window_addr,
                    target: cladefs::CellSnapshot::Version(cladefs::CellVersion {
                        tenant,
                        cell,
                        version,
                    }),
                    mappings,
                    frozen,
                });

                let encoded = bincode_options().serialize(&(2u32, &v2)).expect("v2 encode");
                prop_assert_eq!(State::decode(&encoded).unwrap(), expected.clone());
                let serde_decoded: State =
                    bincode_options().deserialize(&encoded).expect("v2 serde decode");
                prop_assert_eq!(serde_decoded, expected);
            }

            #[test]
            fn unknown_versions_truncations_trailing_bytes_and_bitflips(
                state in arb_state(),
                bad_version in prop_oneof![
                    Just(0u32),
                    Just(1),
                    Just(FORMAT.oldest - 1),
                    Just(FORMAT.current + 1),
                    Just(u32::MAX),
                    (FORMAT.current + 1)..=u32::MAX,
                ],
                raw_payload in prop::collection::vec(any::<u8>(), 0..64),
                trunc_ratio in 0.0f64..1.0,
                trailing in prop::collection::vec(any::<u8>(), 1..=16),
                flip_pos in any::<proptest::sample::Index>(),
                flip_bit in 0u8..8,
            ) {
                // Unsupported version is always refused by FORMAT.check before reading payload.
                let mut bad_ver_bytes = bad_version.to_le_bytes().to_vec();
                bad_ver_bytes.extend_from_slice(&raw_payload);
                prop_assert!(matches!(State::decode(&bad_ver_bytes), Err(DecodeError::Version(_))));

                let encoded = state.encode();

                // Any proper prefix is rejected: Truncated for < 4 bytes, Decode for >= 4 bytes.
                let cut = ((encoded.len() as f64) * trunc_ratio).floor() as usize;
                let cut = cut.min(encoded.len() - 1);
                let truncated = State::decode(&encoded[..cut]);
                if cut < 4 {
                    prop_assert!(matches!(truncated, Err(DecodeError::Truncated)));
                } else {
                    prop_assert!(matches!(truncated, Err(DecodeError::Decode(_))));
                }

                // Trailing bytes after a valid payload are always refused.
                let mut with_trailing = encoded.clone();
                with_trailing.extend_from_slice(&trailing);
                prop_assert!(matches!(State::decode(&with_trailing), Err(DecodeError::Decode(_))));

                // Single-bit flip anywhere in the encoded buffer must never panic; if a flipped
                // buffer happens to remain a valid state (e.g. a flipped integer/string bit), its
                // decode -> re-encode -> decode roundtrip must be exact.
                let mut flipped = encoded;
                let idx = flip_pos.index(flipped.len());
                flipped[idx] ^= 1u8 << flip_bit;
                if let Ok(decoded) = State::decode(&flipped) {
                    let reencoded = decoded.encode();
                    prop_assert_eq!(State::decode(&reencoded).unwrap(), decoded);
                }
            }
        }
    }
}
