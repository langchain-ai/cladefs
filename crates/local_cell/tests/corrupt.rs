// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: a byte of a framed file, a closed segment's or a sealed extent's own, that the host's
//! disk damaged fails whatever reads it, rather than giving another byte, and goes nowhere under a
//! CRC of its own (TASK-153.11): the cell's reads, which the guest's and the extent cache's
//! page-ins are (`LocalCell::read`), the uploader's (`LocalCell::read_kept`, and the segments it
//! takes as they are, `Closed::bytes`), a fork's of what it
//! inherited, and the copies of a seal. Of parts stored compressed and stored raw alike: a raw part
//! was read in place, unchecked, until TASK-153.11.

mod common;

use base32_id::Padded;
use common::noise;
use extent_device::ExtentId;
use extent_frame::{Corrupt, Encoding, PART, Parts};
use local_cell::{Description, Dir, File as _, LocalCell, MemDir, Options, Place};

const BLOCK: usize = 4096;
const MIB: usize = 1 << 20;
const CELL: bucket_cell::layout::CellId = bucket_cell::layout::test_cell(7);

/// Segments of a few parts, and extents on their own from 8 MiB.
const OPTIONS: Options = Options {
    max_extent: 64 << 20,
    segment_size: 4 << 20,
    segment_age: std::time::Duration::from_secs(3600),
    large_extent: 8 << 20,
    open_files: 2,
    held_most: 256 << 10,
};

fn extent(sequence: u64) -> ExtentId {
    ExtentId::new(CELL.id, sequence)
}

/// Bytes each their offset modulo 251, plus `seed`: they compress.
fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8 ^ seed).collect()
}

fn create(dir: &MemDir, options: Options) -> LocalCell<MemDir> {
    let description = Description { block_size: BLOCK as u32, capacity: 256 << 20, cell: CELL };
    LocalCell::create(dir.clone(), description, options).unwrap()
}

/// The extents [`holding`] writes: in a segment, compressed and raw, and on their own, compressed
/// and raw, each across parts.
fn contents() -> Vec<(ExtentId, Vec<u8>, Encoding)> {
    vec![
        (extent(1), pattern(1, 3 * MIB / 2), Encoding::Zstd),
        (extent(2), noise(2, MIB + 8 * BLOCK), Encoding::Raw),
        (extent(3), pattern(3, 9 * MIB), Encoding::Zstd),
        (extent(4), noise(4, 9 * MIB), Encoding::Raw),
    ]
}

/// A cell holding [`contents`], sealed, its segment closed.
async fn holding(dir: &MemDir) -> LocalCell<MemDir> {
    let cell = create(dir, OPTIONS);
    for (extent, data, _) in contents() {
        cell.write(extent, 0, &data).await.unwrap();
    }
    cell.close_segment().unwrap();
    cell.commit(None).await.unwrap();
    cell
}

/// A byte of a framed file, as stored: in a file at a path, at an offset.
struct Stored {
    path: String,
    at: u64,
    /// How the part it is in is stored.
    encoding: Encoding,
}

/// The stored byte of `extent`, which `open_cell` holds sealed, at `offset` in it: the byte itself
/// in a part stored raw, the middle of the part's stored bytes in one stored compressed.
fn stored(dir: &MemDir, open_cell: &LocalCell<MemDir>, extent: ExtentId, offset: u64) -> Stored {
    let (path, at) = match open_cell.place(extent).unwrap().unwrap() {
        Place::Run { cell, number, offset: run } => {
            (format!("segments/{}/{}", Padded(cell), Padded(number)), run + offset)
        }
        Place::Own => {
            (format!("extents/{}/{}", Padded(extent.cell), Padded(extent.sequence)), offset)
        }
        place => panic!("{extent:?} is {place:?}"),
    };
    let bytes = local_cell::read_whole(&dir.open(&path, true).unwrap()).unwrap();
    let opened = Parts::of(&bytes, &extent_frame::NoKeys).unwrap().part(at / PART).unwrap();
    let (place, part) = (opened.place, opened.stored);
    let at = match part.encoding {
        Encoding::Raw => part.offset + (at - place.start),
        Encoding::Zstd => part.offset + part.len / 2,
    };
    Stored { path, at, encoding: part.encoding }
}

/// Flips a bit of `byte`, or flips it back.
fn flip(dir: &MemDir, byte: &Stored) {
    let file = dir.open(&byte.path, true).unwrap();
    let mut bytes = [0];
    file.read_at(&mut bytes, byte.at).unwrap();
    bytes[0] ^= 0x10;
    file.write_at(&bytes, byte.at).unwrap();
}

/// That `result` failed for a part failing its CRC.
fn corrupt<T>(result: Result<T, anyhow::Error>) {
    let Err(error) = result else { panic!("read a flipped byte") };
    let expected = Corrupt("an object's part, by its CRC".into());
    assert_eq!(error.downcast_ref::<Corrupt>(), Some(&expected), "{error:#}");
}

/// A byte flipped in a part of a closed segment or of a sealed extent's own file, stored
/// compressed or raw, fails the cell's reads of the part, and its uploader's, read
/// by a cell opened anew, which has none of it unpacked: of a block, or the whole extent. Its
/// other parts read as written.
#[tokio::test(flavor = "multi_thread")]
async fn flipped_bytes_fail_the_reads_of_their_parts() {
    let dir = MemDir::new();
    drop(holding(&dir).await);
    for (extent, data, encoding) in contents() {
        // Its last block, in another part than its first.
        let offset = (data.len() - BLOCK) as u64;
        let cell = LocalCell::open(dir.clone(), OPTIONS).unwrap();
        let byte = stored(&dir, &cell, extent, offset);
        assert_eq!(byte.encoding, encoding, "{extent:?}");
        flip(&dir, &byte);
        drop(cell);

        let cell = LocalCell::open(dir.clone(), OPTIONS).unwrap();
        let mut block = vec![0; BLOCK];
        corrupt(cell.read(extent, offset, &mut block));
        corrupt(cell.read(extent, 0, &mut vec![0; data.len()]));
        // Its first block is in another part, whole.
        cell.read(extent, 0, &mut block).unwrap();
        assert!(block == data[..BLOCK], "{extent:?}'s first block");

        flip(&dir, &byte);
        drop(cell);
    }
    let cell = LocalCell::open(dir.clone(), OPTIONS).unwrap();
    for (extent, data, _) in contents() {
        let mut read = vec![0; data.len()];
        cell.read(extent, 0, &mut read).unwrap();
        assert!(read == data, "{extent:?}, flipped back");
    }
}

/// An open extent's piece in a segment closed between commits, framed, is read checked: a byte
/// flipped there fails its reads, and the seal that would copy it to a file of its own.
#[tokio::test(flavor = "multi_thread")]
async fn flipped_bytes_fail_reads_and_seals_of_open_extents_in_closed_segments() {
    let dir = MemDir::new();
    let cell = create(&dir, OPTIONS);
    cell.write(extent(1), 0, &noise(1, BLOCK)).await.unwrap();
    cell.commit(None).await.unwrap();
    // Open, in pieces, the first in the segment closed between commits.
    cell.write(extent(2), 0, &noise(2, BLOCK)).await.unwrap();
    assert!(cell.close_now().await.unwrap());
    cell.write(extent(2), BLOCK as u64, &noise(3, BLOCK)).await.unwrap();
    let segment = format!("segments/{}/{}", Padded(CELL.id), Padded(0));
    let bytes = local_cell::read_whole(&dir.open(&segment, true).unwrap()).unwrap();
    let part = Parts::of(&bytes, &extent_frame::NoKeys).unwrap().stored[0];
    assert_eq!(part.encoding, Encoding::Raw);
    // Extent 2's first block follows extent 1's.
    flip(
        &dir,
        &Stored { path: segment, at: part.offset + BLOCK as u64 + 7, encoding: part.encoding },
    );
    corrupt(cell.read(extent(2), 0, &mut vec![0; 2 * BLOCK]));
    corrupt(cell.commit(None).await);
}

/// The bytes of a closed segment the uploader takes, which it uploads as they are, are checked:
/// a byte flipped in them fails them, rather than going to object storage under the CRC it fails.
#[tokio::test(flavor = "multi_thread")]
async fn closed_segments_with_flipped_bytes_are_not_taken() {
    for compressed in [false, true] {
        let dir = MemDir::new();
        let cell = create(&dir, OPTIONS);
        let data = if compressed { pattern(1, 2 * MIB) } else { noise(1, 2 * MIB) };
        cell.write(extent(1), 0, &data).await.unwrap();
        cell.close_segment().unwrap();
        cell.commit(None).await.unwrap();
        cell.flush().await.unwrap();
        let [closed] = <[_; 1]>::try_from(cell.closed(usize::MAX).await.unwrap()).ok().unwrap();
        let bytes = closed.bytes().unwrap();
        assert_eq!(
            extent_frame::data(&bytes, &bucket_cell::testing::ring([CELL]).of(CELL.id)).unwrap(),
            data
        );
        // The framed file under its own name, which the thread making framings durable renames it
        // to once durable, after the flush returns (TASK-399): what `stored` opens.
        cell.wait_idle().await.unwrap();
        let byte = stored(&dir, &cell, extent(1), MIB as u64 + 5);
        flip(&dir, &byte);
        let Err(error) = closed.bytes() else { panic!("took a flipped byte") };
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "an object's part, by its CRC");
    }
}
