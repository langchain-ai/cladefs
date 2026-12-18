// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Property tests for `virtio_extent` trust boundaries: DAX window placement, device
//! configuration validation, `Bounds` / `ConfigSpace` range checks, protocol flag helpers, and
//! guest request header/flag decoding through [`handle`].

use std::future::Future;
use std::ops::Range;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use cladefs::{
    Commit, Errno, ExtentId, ExtentInfo, MappingContents, VolatileSlice, VolatileSliceMut,
    WindowMapping, WriteBarriers,
};
use proptest::prelude::*;
use zerocopy::IntoBytes as _;

use crate::protocol::{
    Bounds, CommitArgs, ConfigSpace, DAX_WINDOW_ALIGNMENT, DirtyRun, EXTENT_RING_MAP_WARM,
    ExtentIdLe, IoArgs, MAX_EXTENT, MAX_MANY_DATA, MAX_ROOT, MAX_STATS, MAX_TAG_LEN, MAX_TRANSFER,
    MapArgs, MapEntry, RequestHeader, ReserveArgs, ResizedArgs, Response, StatsArgs, UnmapArgs,
    VIRTIO_EXTENT_COMMIT_DIRTY, VIRTIO_EXTENT_COMMIT_ROOT, VIRTIO_EXTENT_COMMIT_UPLOADED,
    VIRTIO_EXTENT_F_DAX, VIRTIO_EXTENT_F_DISK, VIRTIO_EXTENT_F_FREE_MANY, VIRTIO_EXTENT_F_FREEZE,
    VIRTIO_EXTENT_F_GRANT, VIRTIO_EXTENT_F_MAP_MANY, VIRTIO_EXTENT_F_MAP_PREFAULT,
    VIRTIO_EXTENT_F_READ_ONLY, VIRTIO_EXTENT_F_RESIZE, VIRTIO_EXTENT_F_STATS,
    VIRTIO_EXTENT_F_WRITE_COMMIT, VIRTIO_EXTENT_FREE_MANY, VIRTIO_EXTENT_FREEZE_FROZEN,
    VIRTIO_EXTENT_MAP_MANY, VIRTIO_EXTENT_MAP_PREFAULT, VIRTIO_EXTENT_MAP_ZEROS,
    VIRTIO_EXTENT_RESIZED_TOOK, VIRTIO_EXTENT_T_COMMIT, VIRTIO_EXTENT_T_FREE,
    VIRTIO_EXTENT_T_FREEZE, VIRTIO_EXTENT_T_INFO, VIRTIO_EXTENT_T_LAST, VIRTIO_EXTENT_T_MAP,
    VIRTIO_EXTENT_T_PRIVATE, VIRTIO_EXTENT_T_READ, VIRTIO_EXTENT_T_RESERVE,
    VIRTIO_EXTENT_T_RESIZED, VIRTIO_EXTENT_T_ROOT, VIRTIO_EXTENT_T_STATS, VIRTIO_EXTENT_T_UNMAP,
    VIRTIO_EXTENT_T_WRITE, VIRTIO_EXTENT_VERSION, VIRTIO_EXTENT_WRITE_BARRIER,
    VIRTIO_EXTENT_WRITE_COMMIT, VIRTIO_EXTENT_WRITE_ROOT, VIRTIO_EXTENT_WRITE_UPLOADED,
    check_acked, check_version, known_flags, ordered_only, write_barriers,
};
use crate::{
    Backend, Buffers, CacheType, Config, ConfigError, DaxWindowError, Guest, GuestBackend,
    GuestNotices, PRIVATE_MAX_DEFAULT, StreamConfig, handle, private_max,
    validate_window_placement,
};

const ALL_KNOWN_TYPES: [u32; 13] = [
    VIRTIO_EXTENT_T_READ,
    VIRTIO_EXTENT_T_WRITE,
    VIRTIO_EXTENT_T_FREE,
    VIRTIO_EXTENT_T_MAP,
    VIRTIO_EXTENT_T_UNMAP,
    VIRTIO_EXTENT_T_COMMIT,
    VIRTIO_EXTENT_T_ROOT,
    VIRTIO_EXTENT_T_INFO,
    VIRTIO_EXTENT_T_RESIZED,
    VIRTIO_EXTENT_T_FREEZE,
    VIRTIO_EXTENT_T_PRIVATE,
    VIRTIO_EXTENT_T_STATS,
    VIRTIO_EXTENT_T_RESERVE,
];

/// Independent specification of valid guest flag masks per opcode, verified against
/// `protocol::known_flags` so widening a production mask cannot silently hide reserved bits.
fn expected_known_flags(req_type: u32) -> u32 {
    match req_type {
        VIRTIO_EXTENT_T_WRITE => {
            VIRTIO_EXTENT_WRITE_BARRIER
                | VIRTIO_EXTENT_WRITE_COMMIT
                | VIRTIO_EXTENT_WRITE_UPLOADED
                | VIRTIO_EXTENT_WRITE_ROOT
        }
        VIRTIO_EXTENT_T_FREE => VIRTIO_EXTENT_FREE_MANY,
        VIRTIO_EXTENT_T_MAP => {
            VIRTIO_EXTENT_MAP_MANY | VIRTIO_EXTENT_MAP_PREFAULT | VIRTIO_EXTENT_MAP_ZEROS
        }
        VIRTIO_EXTENT_T_COMMIT => {
            VIRTIO_EXTENT_COMMIT_UPLOADED | VIRTIO_EXTENT_COMMIT_ROOT | VIRTIO_EXTENT_COMMIT_DIRTY
        }
        VIRTIO_EXTENT_T_RESIZED => VIRTIO_EXTENT_RESIZED_TOOK,
        VIRTIO_EXTENT_T_FREEZE => VIRTIO_EXTENT_FREEZE_FROZEN,
        VIRTIO_EXTENT_T_READ
        | VIRTIO_EXTENT_T_UNMAP
        | VIRTIO_EXTENT_T_ROOT
        | VIRTIO_EXTENT_T_INFO
        | VIRTIO_EXTENT_T_PRIVATE
        | VIRTIO_EXTENT_T_STATS
        | VIRTIO_EXTENT_T_RESERVE => 0,
        other => panic!("unexpected opcode in ALL_KNOWN_TYPES: {other}"),
    }
}

/// Edge-heavy `u64` strategy hitting `0`, `1`, page/window alignments, protocol limits ± 1, and
/// `u64::MAX` neighbours.
fn edge_u64() -> BoxedStrategy<u64> {
    let page = cladefs::pages::page_size();
    let edges = vec![
        0u64,
        1,
        page.saturating_sub(1),
        page,
        page.saturating_add(1),
        page.saturating_mul(2),
        DAX_WINDOW_ALIGNMENT - 1,
        DAX_WINDOW_ALIGNMENT,
        DAX_WINDOW_ALIGNMENT + 1,
        DAX_WINDOW_ALIGNMENT * 2,
        u64::from(MAX_TRANSFER) - 1,
        u64::from(MAX_TRANSFER),
        u64::from(MAX_TRANSFER) + 1,
        MAX_EXTENT - 1,
        MAX_EXTENT,
        MAX_EXTENT + 1,
        PRIVATE_MAX_DEFAULT - page,
        PRIVATE_MAX_DEFAULT,
        PRIVATE_MAX_DEFAULT + page,
        u64::MAX - DAX_WINDOW_ALIGNMENT,
        u64::MAX - DAX_WINDOW_ALIGNMENT + 1,
        u64::MAX - page,
        u64::MAX - 1,
        u64::MAX,
    ];
    prop_oneof![
        proptest::sample::select(edges),
        (1u64..=64).prop_map(|n| n * DAX_WINDOW_ALIGNMENT),
        (1u64..=64).prop_map(move |n| n * page),
        any::<u64>(),
    ]
    .boxed()
}

fn edge_u32() -> BoxedStrategy<u32> {
    let edges = vec![
        0u32,
        1,
        2,
        VIRTIO_EXTENT_VERSION.saturating_sub(1),
        VIRTIO_EXTENT_VERSION,
        VIRTIO_EXTENT_VERSION.saturating_add(1),
        MAX_ROOT.saturating_sub(1),
        MAX_ROOT,
        MAX_ROOT.saturating_add(1),
        MAX_TRANSFER.saturating_sub(1),
        MAX_TRANSFER,
        MAX_TRANSFER.saturating_add(1),
        MAX_STATS as u32,
        MAX_MANY_DATA as u32,
        u32::MAX - 1,
        u32::MAX,
    ];
    prop_oneof![proptest::sample::select(edges), any::<u32>()].boxed()
}

fn poll_ready<F: Future>(fut: F) -> F::Output {
    let waker = futures::task::noop_waker_ref();
    let mut cx = Context::from_waker(waker);
    let mut fut = std::pin::pin!(fut);
    match Pin::as_mut(&mut fut).poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("synchronous mock virtio_extent backend returned Pending"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RecordedCall {
    Write { before: bool, after: Option<Commit>, root: Option<Vec<u8>> },
    Commit { commit: Commit, root: Option<Vec<u8>> },
    CommitDirty { commit: Commit, runs: Vec<Range<u64>> },
    MapMany { mappings: Vec<WindowMapping>, warm: bool },
    Prefault { offset: u64, len: u64 },
    Freeze(bool),
    Resized { capacity: u64, took: bool },
    Other,
}

#[derive(Default)]
struct RecordingNotices {
    calls: AtomicUsize,
    events: Mutex<Vec<RecordedCall>>,
}

impl GuestNotices for RecordingNotices {
    fn set_frozen(&self, frozen: bool) {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.events.lock().unwrap().push(RecordedCall::Freeze(frozen));
    }

    fn resize_answered(&self, capacity: u64, took: bool) {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.events.lock().unwrap().push(RecordedCall::Resized { capacity, took });
    }
}

struct RecordingBackend {
    cow: bool,
    calls: AtomicUsize,
    events: Mutex<Vec<RecordedCall>>,
}

impl RecordingBackend {
    fn new(cow: bool) -> Self {
        Self { cow, calls: AtomicUsize::new(0), events: Mutex::new(Vec::new()) }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }

    fn take_events(&self) -> Vec<RecordedCall> {
        std::mem::take(&mut *self.events.lock().unwrap())
    }
}

impl Backend for RecordingBackend {
    fn cell(&self) -> u64 {
        7
    }

    fn copies_on_write(&self) -> bool {
        self.cow
    }

    async fn read(
        &self,
        _extent: ExtentId,
        _offset: u64,
        _buffers: &mut [VolatileSliceMut<'_>],
    ) -> Result<(), Errno> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.events.lock().unwrap().push(RecordedCall::Other);
        Ok(())
    }

    async fn write(
        &self,
        _extent: ExtentId,
        _offset: u64,
        _buffers: &[VolatileSlice<'_>],
        barriers: WriteBarriers<'_>,
    ) -> Result<(), Errno> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.events.lock().unwrap().push(RecordedCall::Write {
            before: barriers.before,
            after: barriers.after,
            root: barriers.root.map(<[u8]>::to_vec),
        });
        Ok(())
    }

    async fn free_many(&self, _extents: &[ExtentId]) -> Result<(), Errno> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.events.lock().unwrap().push(RecordedCall::Other);
        Ok(())
    }

    async fn map_many(&self, mappings: &[WindowMapping], warm: bool) -> Result<(), Errno> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.events
            .lock()
            .unwrap()
            .push(RecordedCall::MapMany { mappings: mappings.to_vec(), warm });
        Ok(())
    }

    async fn unmap(&self, _window_offset: u64, _len: u64) -> Result<(), Errno> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.events.lock().unwrap().push(RecordedCall::Other);
        Ok(())
    }

    async fn commit(&self, root: Option<&[u8]>, commit: Commit) -> Result<(), Errno> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.events
            .lock()
            .unwrap()
            .push(RecordedCall::Commit { commit, root: root.map(<[u8]>::to_vec) });
        Ok(())
    }

    async fn commit_dirty(&self, runs: &[Range<u64>], commit: Commit) -> Result<(), Errno> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.events.lock().unwrap().push(RecordedCall::CommitDirty { commit, runs: runs.to_vec() });
        Ok(())
    }

    async fn root(&self) -> Result<Vec<u8>, Errno> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.events.lock().unwrap().push(RecordedCall::Other);
        Ok(b"root".to_vec())
    }

    async fn info(&self) -> Result<ExtentInfo, Errno> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.events.lock().unwrap().push(RecordedCall::Other);
        Ok(ExtentInfo {
            capacity: 64 << 20,
            used: 4096,
            available: (64 << 20) - 4096,
            next_sequence: 2,
            sequence_floor: 1,
        })
    }
}

impl GuestBackend for RecordingBackend {
    fn prefault(&self, window_offset: u64, len: u64) {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.events.lock().unwrap().push(RecordedCall::Prefault { offset: window_offset, len });
    }

    async fn make_private(&self, _window_offset: u64, _len: u64) -> Result<(), Errno> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.events.lock().unwrap().push(RecordedCall::Other);
        Ok(())
    }

    async fn answer_stats(&self, _ask: u64, _guest: Option<&str>) -> Result<(), Errno> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.events.lock().unwrap().push(RecordedCall::Other);
        Ok(())
    }

    async fn grant(&self, _ceiling: u64) -> Result<(), Errno> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.events.lock().unwrap().push(RecordedCall::Other);
        Ok(())
    }

    async fn resized(&self, _capacity: u64, _took: bool) -> Result<(), Errno> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

fn dispatch_guest(
    backend: &RecordingBackend,
    notices: &RecordingNotices,
    ordered_only: bool,
    bounds: Bounds,
    readable: &[u8],
    writable_room: usize,
) -> Result<(), Errno> {
    let mut readable_buf = readable.to_vec();
    let mut writable_buf = vec![0u8; writable_room + size_of::<Response>()];
    let mut buffers = Buffers::new();
    if !readable_buf.is_empty() {
        // SAFETY: `readable_buf` stays alive and unmodified until `handle` completes.
        unsafe {
            buffers.push_readable(readable_buf.as_mut_ptr(), readable_buf.len());
        }
    }
    // SAFETY: `writable_buf` is exclusively owned by `buffers` for the duration of `handle`.
    unsafe {
        buffers
            .push_writable(writable_buf.as_mut_ptr(), writable_buf.len())
            .expect("writable buffer fits in u32");
    }
    let dialect = Guest { notices, ordered_only };
    let handled = poll_ready(handle(backend, &dialect, bounds, buffers));
    assert_eq!(handled.len as usize, writable_buf.len());
    handled.status
}

/// Builds a minimally well-formed body for `type_` so flag validation is what decides refusal.
fn valid_body_for_type(type_: u32) -> (Vec<u8>, usize) {
    match type_ {
        VIRTIO_EXTENT_T_READ => (
            IoArgs {
                id: ExtentIdLe { cell: 1, sequence: 1 },
                offset: 0,
                len: 4096u32.to_le(),
                root_len: 0,
            }
            .as_bytes()
            .to_vec(),
            4096,
        ),
        VIRTIO_EXTENT_T_WRITE => (
            IoArgs { id: ExtentIdLe { cell: 1, sequence: 1 }, offset: 0, len: 0, root_len: 0 }
                .as_bytes()
                .to_vec(),
            0,
        ),
        VIRTIO_EXTENT_T_FREE => (ExtentIdLe { cell: 1, sequence: 1 }.as_bytes().to_vec(), 0),
        VIRTIO_EXTENT_T_MAP => (
            MapArgs {
                id: ExtentIdLe { cell: 1, sequence: 1 },
                offset: 0,
                len: 4096u64.to_le(),
                window_offset: 0,
            }
            .as_bytes()
            .to_vec(),
            0,
        ),
        VIRTIO_EXTENT_T_UNMAP | VIRTIO_EXTENT_T_PRIVATE => {
            (UnmapArgs { window_offset: 0, len: 4096u64.to_le() }.as_bytes().to_vec(), 0)
        }
        VIRTIO_EXTENT_T_COMMIT => (CommitArgs { root_len: 0, reserved: 0 }.as_bytes().to_vec(), 0),
        VIRTIO_EXTENT_T_ROOT => (Vec::new(), MAX_ROOT as usize + 8),
        VIRTIO_EXTENT_T_INFO => (Vec::new(), 64),
        VIRTIO_EXTENT_T_RESIZED => {
            (ResizedArgs { capacity: (64u64 << 20).to_le() }.as_bytes().to_vec(), 0)
        }
        VIRTIO_EXTENT_T_FREEZE => (Vec::new(), 0),
        VIRTIO_EXTENT_T_STATS => (StatsArgs { asked: 1 }.as_bytes().to_vec(), 0),
        VIRTIO_EXTENT_T_RESERVE => (ReserveArgs { grant: 4096u64.to_le() }.as_bytes().to_vec(), 0),
        _ => (Vec::new(), 0),
    }
}

fn arb_path_on_host() -> BoxedStrategy<String> {
    prop_oneof![
        Just("/var/lib/cladefs/cell".to_owned()),
        Just("/var/lib/cladefs/cell@1".to_owned()),
        Just("relative/cell".to_owned()),
        Just("1/1@1".to_owned()),
        Just("1/0@1".to_owned()),
        Just("1/1@0".to_owned()),
        Just("1/1@18446744073709551615".to_owned()),
        Just("1/1@18446744073709551616".to_owned()),
        Just("1/1@+1".to_owned()),
        Just("1/1@abc".to_owned()),
        Just("bad-cell@1".to_owned()),
        (any::<u64>(), 1u64..=100, 1u64..=100).prop_map(|(tenant, cell, ver)| {
            format!("{}/{cell}@{ver}", cladefs::CellId { tenant, id: cell }.tenant)
        }),
        "[a-z0-9/@._-]{0,32}",
    ]
    .boxed()
}

fn arb_tag() -> BoxedStrategy<String> {
    prop_oneof![
        Just(String::new()),
        Just("a".to_owned()),
        Just("x".repeat(MAX_TAG_LEN)),
        Just("x".repeat(MAX_TAG_LEN + 1)),
        "[a-zA-Z0-9_-]{0,44}",
    ]
    .boxed()
}

fn expected_disk_version(cfg: &Config) -> Result<Option<(&str, u64)>, ConfigError> {
    if std::path::Path::new(&cfg.path_on_host).is_absolute() {
        return Ok(None);
    }
    let Some((cell, raw)) = cfg.path_on_host.rsplit_once('@') else {
        return Ok(None);
    };
    if !cfg.disk
        || cfg.dax_window_size.is_some()
        || !cell.parse::<cladefs::CellId>().is_ok_and(|id| id.id != 0)
        || !raw.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(ConfigError::InvalidDiskVersion);
    }
    let ver = raw.parse::<u64>().map_err(|_| ConfigError::InvalidDiskVersion)?;
    if ver == 0 {
        return Err(ConfigError::InvalidDiskVersion);
    }
    Ok(Some((cell, ver)))
}

fn valid_dax_len(len: u64) -> bool {
    let Ok(len_usize) = usize::try_from(len) else {
        return false;
    };
    len > 0
        && len.is_multiple_of(DAX_WINDOW_ALIGNMENT)
        && len.checked_add(DAX_WINDOW_ALIGNMENT).is_some()
        && len_usize.checked_add(DAX_WINDOW_ALIGNMENT as usize).is_some()
}

proptest! {
    #[test]
    fn window_placement_and_private_max_match_oracle(
        len in edge_u64(),
        at in prop::option::of(edge_u64()),
        configured_private in prop::option::of(edge_u64()),
    ) {
        let len_ok = valid_dax_len(len);
        let at_ok = at.is_none_or(|start| {
            start.is_multiple_of(DAX_WINDOW_ALIGNMENT) && start.checked_add(len).is_some()
        });

        match validate_window_placement(len, at) {
            Ok(()) => prop_assert!(len_ok && at_ok),
            Err(DaxWindowError::Size(got)) => {
                prop_assert!(!len_ok);
                prop_assert_eq!(got, len);
            }
            Err(DaxWindowError::GuestAddresses(_)) => prop_assert!(len_ok && !at_ok),
            Err(other) => prop_assert!(false, "unexpected error variant: {other:?}"),
        }

        let page = cladefs::pages::page_size();
        let expected_private = (configured_private.unwrap_or(PRIVATE_MAX_DEFAULT.min(len)) / page).max(1);
        let got_private = private_max(len, configured_private);
        prop_assert!(got_private >= 1);
        prop_assert_eq!(got_private, expected_private);
    }

    #[test]
    fn config_validate_and_features_match_oracle(
        tag in arb_tag(),
        path_on_host in arb_path_on_host(),
        capacity in edge_u64(),
        dax_window_size in prop::option::of(edge_u64()),
        dax_private_max_bytes in prop::option::of(edge_u64()),
        cache_type in prop_oneof![Just(CacheType::Unsafe), Just(CacheType::Writeback)],
        stream_port in prop::option::of(edge_u32()),
        disk in any::<bool>(),
    ) {
        let cfg = Config {
            id: "ext0".into(),
            tag: tag.clone(),
            path_on_host,
            capacity,
            dax_window_size,
            dax_private_max_bytes,
            cladefsd_socket: "/run/cladefsd.sock".into(),
            cache_type,
            stream: stream_port.map(|port| StreamConfig { port, listener: "/tmp/v.sock".into() }),
            disk,
        };

        let dv = expected_disk_version(&cfg);
        let is_disk_version = matches!(dv, Ok(Some(_)));
        let actual_dv = cfg.disk_version();
        prop_assert_eq!(actual_dv.as_ref(), dv.as_ref());

        let expected = if let Err(err) = dv {
            Err(err)
        } else if tag.is_empty() || tag.len() > MAX_TAG_LEN {
            Err(ConfigError::InvalidTag(tag))
        } else if let Some(size) = dax_window_size && !valid_dax_len(size) {
            Err(ConfigError::InvalidDaxWindowSize(size))
        } else if let Some(most) = dax_private_max_bytes
            && (most == 0
                || !most.is_multiple_of(cladefs::pages::page_size())
                || most > dax_window_size.unwrap_or(u64::MAX))
        {
            Err(ConfigError::InvalidDaxPrivateMaxBytes(most))
        } else if let Some(port) = stream_port && (port == 0 || port == u32::MAX) {
            Err(ConfigError::InvalidStreamPort(port))
        } else {
            Ok(())
        };
        prop_assert_eq!(cfg.validate(), expected);

        let features = cfg.features();
        let required_base = (1u64 << VIRTIO_EXTENT_F_WRITE_COMMIT)
            | (1 << VIRTIO_EXTENT_F_RESIZE)
            | (1 << VIRTIO_EXTENT_F_FREEZE)
            | (1 << VIRTIO_EXTENT_F_FREE_MANY)
            | (1 << VIRTIO_EXTENT_F_STATS)
            | (1 << VIRTIO_EXTENT_F_GRANT);
        prop_assert_eq!(features & required_base, required_base);
        prop_assert_eq!(
            (features & (1 << VIRTIO_EXTENT_F_READ_ONLY)) != 0,
            is_disk_version
        );
        prop_assert_eq!((features & (1 << VIRTIO_EXTENT_F_DAX)) != 0, dax_window_size.is_some());
        prop_assert_eq!(
            (features & (1 << VIRTIO_EXTENT_F_DISK)) != 0,
            dax_window_size.is_some() && disk
        );
        prop_assert_eq!(
            (features & (1 << VIRTIO_EXTENT_F_MAP_MANY)) != 0,
            dax_window_size.is_some() && !disk
        );
        prop_assert_eq!(
            (features & (1 << VIRTIO_EXTENT_F_MAP_PREFAULT)) != 0,
            dax_window_size.is_some() && !disk
        );
    }

    #[test]
    fn bounds_and_config_space_read_match_u128_oracle(
        block_size in edge_u64(),
        max_extent in edge_u64(),
        map_alignment in edge_u64(),
        window in edge_u64(),
        offset in edge_u64(),
        len in edge_u64(),
        raw_cfg in prop::collection::vec(any::<u8>(), size_of::<ConfigSpace>()),
        read_offset in prop_oneof![
            Just(0u64),
            Just(1),
            Just(size_of::<ConfigSpace>() as u64 - 1),
            Just(size_of::<ConfigSpace>() as u64),
            Just(size_of::<ConfigSpace>() as u64 + 1),
            Just(usize::MAX as u64),
            Just(u64::MAX),
            0u64..=(size_of::<ConfigSpace>() as u64 * 2),
        ],
        read_len in 0usize..=256,
    ) {
        let bounds = Bounds { block_size, max_extent, map_alignment, window };

        let end = u128::from(offset) + u128::from(len);
        let io_ok = block_size > 0
            && offset.is_multiple_of(block_size)
            && len.is_multiple_of(block_size)
            && end <= u128::from(max_extent);
        prop_assert_eq!(bounds.io(offset, len), if io_ok { Ok(()) } else { Err(Errno::EINVAL) });

        let mapped_ok = map_alignment > 0
            && offset.is_multiple_of(map_alignment)
            && len.is_multiple_of(map_alignment)
            && end <= u128::from(u64::MAX);
        prop_assert_eq!(
            bounds.mapped(offset, len),
            if mapped_ok { Ok(()) } else { Err(Errno::EINVAL) }
        );

        let window_ok = len > 0
            && map_alignment > 0
            && offset.is_multiple_of(map_alignment)
            && len.is_multiple_of(map_alignment)
            && end <= u128::from(window);
        prop_assert_eq!(
            bounds.window(offset, len),
            if window_ok { Ok(()) } else { Err(Errno::EINVAL) }
        );

        // ConfigSpace::read byte-for-byte oracle (verifies trailing zero fill overwrites old bytes).
        let cfg_space =
            <ConfigSpace as zerocopy::FromBytes>::read_from_bytes(&raw_cfg).expect("ConfigSpace size");
        let mut out = vec![0xAAu8; read_len];
        cfg_space.read(read_offset, &mut out);
        for (i, &got) in out.iter().enumerate() {
            let at = u128::from(read_offset) + i as u128;
            let expected = usize::try_from(at).ok().and_then(|idx| raw_cfg.get(idx).copied()).unwrap_or(0);
            prop_assert_eq!(got, expected);
        }
    }

    #[test]
    fn protocol_helpers_and_extent_id_decode(
        cell in edge_u64(),
        sequence in edge_u64(),
        offered in edge_u64(),
        acked in edge_u64(),
        version in edge_u32(),
        req_type in prop_oneof![
            2 => Just(VIRTIO_EXTENT_T_WRITE),
            2 => Just(VIRTIO_EXTENT_T_COMMIT),
            2 => edge_u32(),
        ],
        flags in prop_oneof![
            3 => 0u32..16,
            1 => any::<u32>(),
        ],
    ) {
        let id = ExtentIdLe { cell: cell.to_le(), sequence: sequence.to_le() };
        if sequence == u64::MAX {
            prop_assert_eq!(id.decode(), Err(Errno::EINVAL));
        } else {
            prop_assert_eq!(id.decode(), Ok(ExtentId { cell, sequence }));
        }

        prop_assert_eq!(check_acked(offered, acked).is_ok(), offered == acked);
        prop_assert_eq!(check_version(version).is_ok(), version == VIRTIO_EXTENT_VERSION);

        let stripped = ordered_only(req_type, flags);
        match req_type {
            VIRTIO_EXTENT_T_COMMIT => {
                prop_assert_eq!(stripped, flags & !VIRTIO_EXTENT_COMMIT_UPLOADED);
            }
            VIRTIO_EXTENT_T_WRITE => {
                prop_assert_eq!(stripped, flags & !VIRTIO_EXTENT_WRITE_UPLOADED);
            }
            _ => prop_assert_eq!(stripped, flags),
        }

        let write_known = VIRTIO_EXTENT_WRITE_BARRIER
            | VIRTIO_EXTENT_WRITE_COMMIT
            | VIRTIO_EXTENT_WRITE_UPLOADED
            | VIRTIO_EXTENT_WRITE_ROOT;
        let has = |bit: u32| (flags & bit) != 0;
        let valid_write_flags = (flags & !write_known) == 0
            && (has(VIRTIO_EXTENT_WRITE_COMMIT)
                || (!has(VIRTIO_EXTENT_WRITE_UPLOADED) && !has(VIRTIO_EXTENT_WRITE_ROOT)));
        match write_barriers(flags) {
            Some(barriers) => {
                prop_assert!(valid_write_flags);
                prop_assert_eq!(barriers.before, has(VIRTIO_EXTENT_WRITE_BARRIER));
                let expected_after = has(VIRTIO_EXTENT_WRITE_COMMIT).then_some(
                    if has(VIRTIO_EXTENT_WRITE_UPLOADED) {
                        Commit::Uploaded
                    } else {
                        Commit::Ordered
                    },
                );
                prop_assert_eq!(barriers.after, expected_after);
                prop_assert!(barriers.root.is_none());
            }
            None => prop_assert!(!valid_write_flags),
        }
    }

    #[test]
    fn guest_handle_refuses_unknown_types_and_every_unknown_flag_bit(
        req_type in proptest::sample::select(ALL_KNOWN_TYPES.to_vec()),
        unknown_type in prop_oneof![
            Just(0u32),
            11u32..=15,
            Just(VIRTIO_EXTENT_T_LAST + 1),
            Just(u32::MAX),
            (VIRTIO_EXTENT_T_LAST + 1)..=u32::MAX,
        ],
        raw_flags in any::<u32>(),
        unknown_bit in 0u32..32,
        ordered in any::<bool>(),
        cow in any::<bool>(),
    ) {
        let bounds = Bounds {
            block_size: 4096,
            max_extent: 64 << 20,
            map_alignment: 4096,
            window: 64 << 20,
        };

        // Unknown request types are always refused with EINVAL before touching backend/notices.
        {
            prop_assert_eq!(known_flags(unknown_type), None);
            let backend = RecordingBackend::new(cow);
            let notices = RecordingNotices::default();
            let hdr = RequestHeader {
                type_: unknown_type.to_le(),
                flags: raw_flags.to_le(),
                unique: 1,
            };
            let status = dispatch_guest(&backend, &notices, ordered, bounds, hdr.as_bytes(), 64);
            prop_assert_eq!(status, Err(Errno::EINVAL));
            prop_assert_eq!(backend.call_count(), 0);
            prop_assert_eq!(notices.calls.load(Ordering::Relaxed), 0);
        }

        // For every known request type, compare `known_flags` against the independent mask table
        // and confirm any flag bit outside it is refused with EINVAL before touching backend/notices.
        let mask = expected_known_flags(req_type);
        prop_assert_eq!(known_flags(req_type), Some(mask));
        let unknown_mask = !mask;
        prop_assert_ne!(unknown_mask, 0);
        let forced_bit = if (unknown_mask & (1u32 << unknown_bit)) != 0 {
            1u32 << unknown_bit
        } else {
            1u32 << unknown_mask.trailing_zeros()
        };
        let bad_flags = (raw_flags & mask) | forced_bit;
        let (body, room) = valid_body_for_type(req_type);
        let mut req = RequestHeader {
            type_: req_type.to_le(),
            flags: bad_flags.to_le(),
            unique: 2,
        }
        .as_bytes()
        .to_vec();
        req.extend_from_slice(&body);
        let backend = RecordingBackend::new(cow);
        let notices = RecordingNotices::default();
        let status = dispatch_guest(&backend, &notices, ordered, bounds, &req, room);
        prop_assert_eq!(status, Err(Errno::EINVAL));
        prop_assert_eq!(backend.call_count(), 0);
        prop_assert_eq!(notices.calls.load(Ordering::Relaxed), 0);

        // Local-ring-only `EXTENT_RING_MAP_WARM` is always refused by the Guest dialect.
        let mut warm_map = RequestHeader {
            type_: VIRTIO_EXTENT_T_MAP.to_le(),
            flags: ((raw_flags & known_flags(VIRTIO_EXTENT_T_MAP).unwrap()) | EXTENT_RING_MAP_WARM)
                .to_le(),
            unique: 3,
        }
        .as_bytes()
        .to_vec();
        warm_map.extend_from_slice(&valid_body_for_type(VIRTIO_EXTENT_T_MAP).0);
        let backend = RecordingBackend::new(true);
        let notices = RecordingNotices::default();
        prop_assert_eq!(
            dispatch_guest(&backend, &notices, ordered, bounds, &warm_map, 0),
            Err(Errno::EINVAL)
        );
        prop_assert_eq!(backend.call_count(), 0);
    }

    #[test]
    fn guest_handle_valid_flag_combinations_decode_consistently(
        write_flags in 0u32..16,
        commit_flags in 0u32..8,
        map_flags_bits in 0u32..8,
        entry_flags_raw in prop_oneof![
            3 => (0u32..4).prop_map(|bits| {
                let mut f = 0u32;
                if (bits & 1) != 0 {
                    f |= VIRTIO_EXTENT_MAP_PREFAULT;
                }
                if (bits & 2) != 0 {
                    f |= VIRTIO_EXTENT_MAP_ZEROS;
                }
                f
            }),
            1 => any::<u32>(),
        ],
        root_payload in prop::collection::vec(any::<u8>(), 0..24),
        dirty_runs in prop::collection::vec((0u64..16, 1u64..=8), 0..6),
        ordered in any::<bool>(),
        cow in any::<bool>(),
        freeze_flag in any::<bool>(),
        resized_took in any::<bool>(),
        resized_cap in edge_u64(),
    ) {
        let bounds = Bounds {
            block_size: 4096,
            max_extent: 64 << 20,
            map_alignment: 4096,
            window: 64 << 20,
        };

        // 1. WRITE flag combinations (all 16 subsets of WRITE_SHARED_FLAGS).
        {
            let has_commit = (write_flags & VIRTIO_EXTENT_WRITE_COMMIT) != 0;
            let has_uploaded = (write_flags & VIRTIO_EXTENT_WRITE_UPLOADED) != 0;
            let has_root = (write_flags & VIRTIO_EXTENT_WRITE_ROOT) != 0;
            let effective_uploaded = has_uploaded && !ordered;
            let valid = has_commit || (!effective_uploaded && !has_root);

            let mut req = RequestHeader {
                type_: VIRTIO_EXTENT_T_WRITE.to_le(),
                flags: write_flags.to_le(),
                unique: 10,
            }
            .as_bytes()
            .to_vec();
            req.extend_from_slice(
                IoArgs {
                    id: ExtentIdLe { cell: 1, sequence: 1 },
                    offset: 0,
                    len: 0,
                    root_len: if has_root { (root_payload.len() as u32).to_le() } else { 0 },
                }
                .as_bytes(),
            );
            if has_root {
                req.extend_from_slice(&root_payload);
            }
            let backend = RecordingBackend::new(cow);
            let notices = RecordingNotices::default();
            let status = dispatch_guest(&backend, &notices, ordered, bounds, &req, 0);
            if valid {
                prop_assert_eq!(status, Ok(()));
                let expected_after = has_commit.then_some(if effective_uploaded {
                    Commit::Uploaded
                } else {
                    Commit::Ordered
                });
                prop_assert_eq!(
                    backend.take_events(),
                    vec![RecordedCall::Write {
                        before: (write_flags & VIRTIO_EXTENT_WRITE_BARRIER) != 0,
                        after: expected_after,
                        root: has_root.then(|| root_payload.clone()),
                    }]
                );
            } else {
                prop_assert_eq!(status, Err(Errno::EINVAL));
                prop_assert_eq!(backend.call_count(), 0);
            }
        }

        // 2. COMMIT flag combinations (all 8 subsets of COMMIT_UPLOADED | COMMIT_ROOT | COMMIT_DIRTY).
        {
            let has_uploaded = (commit_flags & VIRTIO_EXTENT_COMMIT_UPLOADED) != 0;
            let has_root = (commit_flags & VIRTIO_EXTENT_COMMIT_ROOT) != 0;
            let has_dirty = (commit_flags & VIRTIO_EXTENT_COMMIT_DIRTY) != 0;
            let effective_uploaded = has_uploaded && !ordered;

            let mut req = RequestHeader {
                type_: VIRTIO_EXTENT_T_COMMIT.to_le(),
                flags: commit_flags.to_le(),
                unique: 11,
            }
            .as_bytes()
            .to_vec();
            let root_len = if has_root { root_payload.len() as u32 } else { 0 };
            req.extend_from_slice(CommitArgs { root_len: root_len.to_le(), reserved: 0 }.as_bytes());
            let mut expected_runs = Vec::new();
            if has_dirty && !has_root {
                for &(page_off, pages) in &dirty_runs {
                    let off = page_off * 4096;
                    let len = pages * 4096;
                    req.extend_from_slice(
                        DirtyRun { offset: off.to_le(), len: len.to_le() }.as_bytes(),
                    );
                    expected_runs.push(off..off + len);
                }
            } else if has_root {
                req.extend_from_slice(&root_payload);
            }
            let backend = RecordingBackend::new(cow);
            let notices = RecordingNotices::default();
            let status = dispatch_guest(&backend, &notices, ordered, bounds, &req, 0);
            if has_dirty {
                if has_root || effective_uploaded {
                    prop_assert_eq!(status, Err(Errno::EINVAL));
                    prop_assert_eq!(backend.call_count(), 0);
                } else {
                    prop_assert_eq!(status, Ok(()));
                    prop_assert_eq!(
                        backend.take_events(),
                        vec![RecordedCall::CommitDirty {
                            commit: Commit::Ordered,
                            runs: expected_runs,
                        }]
                    );
                }
            } else {
                prop_assert_eq!(status, Ok(()));
                let expected_commit =
                    if effective_uploaded { Commit::Uploaded } else { Commit::Ordered };
                prop_assert_eq!(
                    backend.take_events(),
                    vec![RecordedCall::Commit {
                        commit: expected_commit,
                        root: has_root.then(|| root_payload.clone()),
                    }]
                );
            }
        }

        // 3. MAP / MAP_MANY flag combinations and per-entry flag validation.
        {
            let map_many = (map_flags_bits & 1) != 0;
            let map_prefault = (map_flags_bits & 2) != 0;
            let map_zeros = (map_flags_bits & 4) != 0;
            let flags = (if map_many { VIRTIO_EXTENT_MAP_MANY } else { 0 })
                | (if map_prefault { VIRTIO_EXTENT_MAP_PREFAULT } else { 0 })
                | (if map_zeros { VIRTIO_EXTENT_MAP_ZEROS } else { 0 });

            let mut req = RequestHeader {
                type_: VIRTIO_EXTENT_T_MAP.to_le(),
                flags: flags.to_le(),
                unique: 12,
            }
            .as_bytes()
            .to_vec();
            req.extend_from_slice(
                MapArgs {
                    id: ExtentIdLe { cell: 1, sequence: 5 },
                    offset: 0,
                    len: 4096u64.to_le(),
                    window_offset: 0,
                }
                .as_bytes(),
            );
            let allowed_entry_flags = VIRTIO_EXTENT_MAP_PREFAULT
                | if cow { VIRTIO_EXTENT_MAP_ZEROS } else { 0 };
            if map_many {
                req.extend_from_slice(
                    MapEntry {
                        map: MapArgs {
                            id: ExtentIdLe { cell: 1, sequence: 6 },
                            offset: 4096u64.to_le(),
                            len: 4096u64.to_le(),
                            window_offset: 4096u64.to_le(),
                        },
                        flags: entry_flags_raw.to_le(),
                        reserved: 0,
                    }
                    .as_bytes(),
                );
            }
            let backend = RecordingBackend::new(cow);
            let notices = RecordingNotices::default();
            let status = dispatch_guest(&backend, &notices, ordered, bounds, &req, 0);
            let header_ok = !map_zeros || cow;
            let entry_ok = !map_many || (entry_flags_raw & !allowed_entry_flags) == 0;
            if header_ok && entry_ok {
                prop_assert_eq!(status, Ok(()));
                let mut expected_maps = vec![WindowMapping {
                    window_offset: 0,
                    len: 4096,
                    contents: if map_zeros {
                        MappingContents::Zeros
                    } else {
                        MappingContents::Extent {
                            extent: ExtentId { cell: 1, sequence: 5 },
                            offset: 0,
                        }
                    },
                }];
                if map_many {
                    expected_maps.push(WindowMapping {
                        window_offset: 4096,
                        len: 4096,
                        contents: if (entry_flags_raw & VIRTIO_EXTENT_MAP_ZEROS) != 0 {
                            MappingContents::Zeros
                        } else {
                            MappingContents::Extent {
                                extent: ExtentId { cell: 1, sequence: 6 },
                                offset: 4096,
                            }
                        },
                    });
                }
                let mut expected_events =
                    vec![RecordedCall::MapMany { mappings: expected_maps, warm: false }];
                if map_prefault {
                    expected_events.push(RecordedCall::Prefault { offset: 0, len: 4096 });
                }
                if map_many && (entry_flags_raw & VIRTIO_EXTENT_MAP_PREFAULT) != 0 {
                    expected_events.push(RecordedCall::Prefault { offset: 4096, len: 4096 });
                }
                prop_assert_eq!(backend.take_events(), expected_events);
            } else {
                prop_assert_eq!(status, Err(Errno::EINVAL));
                prop_assert_eq!(backend.call_count(), 0);
            }
        }

        // 4. FREEZE and RESIZED valid flag propagation.
        {
            let backend = RecordingBackend::new(cow);
            let notices = RecordingNotices::default();
            let freeze_req = RequestHeader {
                type_: VIRTIO_EXTENT_T_FREEZE.to_le(),
                flags: if freeze_flag { VIRTIO_EXTENT_FREEZE_FROZEN.to_le() } else { 0 },
                unique: 13,
            };
            prop_assert_eq!(
                dispatch_guest(&backend, &notices, ordered, bounds, freeze_req.as_bytes(), 0),
                Ok(())
            );
            let mut resized_req = RequestHeader {
                type_: VIRTIO_EXTENT_T_RESIZED.to_le(),
                flags: if resized_took { VIRTIO_EXTENT_RESIZED_TOOK.to_le() } else { 0 },
                unique: 14,
            }
            .as_bytes()
            .to_vec();
            resized_req.extend_from_slice(ResizedArgs { capacity: resized_cap.to_le() }.as_bytes());
            prop_assert_eq!(
                dispatch_guest(&backend, &notices, ordered, bounds, &resized_req, 0),
                Ok(())
            );
            prop_assert_eq!(
                notices.events.lock().unwrap().clone(),
                vec![
                    RecordedCall::Freeze(freeze_flag),
                    RecordedCall::Resized { capacity: resized_cap, took: resized_took },
                ]
            );
        }
    }
}
