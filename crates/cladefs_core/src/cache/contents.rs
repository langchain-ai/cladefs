// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Reading a cached extent from its holders or the bucket.

use super::*;

/// What a cached extent's parts are read from: its contents.
pub trait Contents: Send + Sync {
    /// Reads its bytes at `offset` into `buf`: a future, which a read that waits, as a fetch from
    /// object storage does, holds no thread while it waits on.
    fn read<'a>(
        &'a self,
        offset: u64,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, std::result::Result<(), anyhow::Error>>;

    /// Fills `slab` with its `len` bytes at `offset`, and zeros past them: read into a buffer
    /// ([`Contents::read`]), and written into the slab, as the daemon maps no slab (doc-26).
    fn fill<'a>(
        &'a self,
        offset: u64,
        len: u64,
        slab: &'a PartSlab,
    ) -> BoxFuture<'a, std::result::Result<(), anyhow::Error>> {
        Box::pin(async move {
            let mut buffer = buffers::Buffer::take(slab.len() as usize);
            let (data, past) = buffer.split_at_mut(len as usize);
            past.fill(0);
            self.read(offset, data).await?;
            slab.write(0, &buffer)?;
            Ok(())
        })
    }

    /// Where, in the extent, its parts of `extent_frame::PART` bytes begin: an offset within the
    /// first, in whole pages. A part is decompressed whole, so reading less of it costs nearly as
    /// much.
    fn phase(&self) -> u64 {
        0
    }

    /// Monotonic generation bumped when a new open holder registers for this extent (board 19043).
    fn holders_generation(&self) -> u64 {
        0
    }

    /// Whether the bytes in `range` of this extent are already held readable in the host's local
    /// part cache (requiring zero remote bucket or peer GETs to read; board 15816).
    fn range_in_local_part_cache(&self, _range: Range<u64>) -> bool {
        false
    }

    /// Fills `slab` strictly from local storage / local `PartCache` with zero remote bucket or
    /// peer GETs and without triggering `Fetcher::read_ahead` (board 15816, review 461 #2938).
    /// Returns `Ok(true)` if filled, or `Ok(false)` on a local cache miss (e.g. concurrent
    /// eviction), allowing the caller to cancel the speculative page-in cleanly.
    fn fill_local_cached<'a>(
        &'a self,
        offset: u64,
        len: u64,
        slab: &'a PartSlab,
    ) -> BoxFuture<'a, std::result::Result<bool, anyhow::Error>> {
        Box::pin(async move {
            if !self.range_in_local_part_cache(offset..offset.saturating_add(len)) {
                return Ok(false);
            }
            self.fill(offset, len, slab).await?;
            Ok(true)
        })
    }
}

/// A sealed extent's contents, in the cells that hold it, or in object storage, if one holds it
/// without its data.
pub(super) struct StoredExtent {
    /// The cells it is read through (TASK-79.7).
    pub(super) holders: Arc<Holders>,
    pub(super) extent: ExtentId,
    /// Where the parts of the object its data is in begin in it: its offset in the object, in
    /// whole pages, which page-ins are.
    pub(super) phase: u64,
}

impl StoredExtent {
    /// `extent`, read through `holders`, laid out as `source` holds it.
    pub(super) fn new(holders: Arc<Holders>, source: &ExtentHolder, extent: ExtentId) -> Self {
        // Its offset in the data of the object it is in: a segment's, its own file's, or the one
        // object storage holds it in.
        let offset = match source.place(extent) {
            Ok(Some(local_cell::Place::Run { offset, .. })) => offset,
            Ok(Some(local_cell::Place::Bucket(location))) => location.offset,
            _ => 0,
        };
        let phase = offset % extent_frame::PART / page_size() * page_size();
        Self { holders, extent, phase }
    }
}

/// Where a stored extent's bytes were found ([`StoredExtent::look`]).
pub(super) enum Found {
    /// Read from a cell of the host's.
    Read,
    /// In object storage, which the fetch fetches: zero-copy part slices, as many bytes as there
    /// are (board 15886).
    Fetch(BoxFuture<'static, std::result::Result<bucket_cell::fetch::ReadChunks, anyhow::Error>>),
}

impl StoredExtent {
    /// Reads its bytes at `offset` into `buf` from the first of `holders` that holds it still
    /// (TASK-79.7), which doesn't wait for long, on the pager's thread; or finds them in object
    /// storage, to fetch, which the page-in waits for holding no thread. Advances `holders` past
    /// any holder already tried so a mid-fetch `NoExtent` (holder closed/freed) can continue with
    /// remaining sibling holders (board 19043).
    fn look_from(
        &self,
        holders: &mut std::vec::IntoIter<OpenHolder>,
        offset: u64,
        buf: &mut [u8],
        failed: &mut anyhow::Error,
    ) -> Option<Found> {
        let id = self.extent;
        for (source, fetcher) in holders {
            match local_cell::upload::blocking(|| source.read_local(id, offset, buf)) {
                Ok(()) => {
                    stats::add(Counter::PageInBytes, buf.len() as u64);
                    return Some(Found::Read);
                }
                Err(ref error)
                    if let Some(data) = error.downcast_ref::<local_cell::BucketData>()
                        && let Some(fetcher) = fetcher =>
                {
                    let (source, location) = (source.downgrade(), data.location.clone());
                    let len = buf.len() as u64;
                    let fetched = fetched_holder(source, fetcher, id, location, offset, len);
                    return Some(Found::Fetch(Box::pin(fetched)));
                }
                Err(error) => *failed = error,
            }
        }
        None
    }
}

impl Contents for StoredExtent {
    fn read<'a>(
        &'a self,
        offset: u64,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, std::result::Result<(), anyhow::Error>> {
        Box::pin(async move {
            stats::add(Counter::PageIns, 1);
            let mut holders = self.holders.open().into_iter();
            let mut failed = anyhow::Error::new(NoExtent(self.extent));
            while let Some(found) = self.look_from(&mut holders, offset, buf, &mut failed) {
                match found {
                    Found::Read => return Ok(()),
                    Found::Fetch(fetched) => match fetched.await {
                        Ok(data) => {
                            let copied = data.copy_into(buf);
                            buf[copied..].fill(0);
                            return Ok(());
                        }
                        Err(error) if error.downcast_ref::<NoExtent>().is_some() => {
                            failed = error;
                        }
                        Err(error) => return Err(error),
                    },
                }
            }
            Err(failed)
        })
    }

    /// Read from a cell into a buffer, and written; or fetched, and what is fetched written, the
    /// buffer given back while the fetch waits, so that page-ins hold buffers only as their
    /// threads read (`process::PAGE_INS`).
    fn fill<'a>(
        &'a self,
        offset: u64,
        len: u64,
        slab: &'a PartSlab,
    ) -> BoxFuture<'a, std::result::Result<(), anyhow::Error>> {
        Box::pin(async move {
            stats::add(Counter::PageIns, 1);
            let mut holders = self.holders.open().into_iter();
            fail::fail_point!("cache::stored_extent_after_holders");
            let mut failed = anyhow::Error::new(NoExtent(self.extent));
            loop {
                let mut buffer = buffers::Buffer::take(slab.len() as usize);
                let (data, past) = buffer.split_at_mut(len as usize);
                past.fill(0);
                let Some(found) = self.look_from(&mut holders, offset, data, &mut failed) else {
                    return Err(failed);
                };
                match found {
                    Found::Read => {
                        slab.write(0, &buffer)?;
                        return Ok(());
                    }
                    Found::Fetch(fetched) => {
                        drop(buffer);
                        match fetched.await {
                            Ok(data) => {
                                let mut pos = 0u64;
                                for slice in data.slices() {
                                    slab.write(pos, slice)?;
                                    pos += slice.len() as u64;
                                }
                                slab.zero(pos)?;
                                return Ok(());
                            }
                            Err(error) if error.downcast_ref::<NoExtent>().is_some() => {
                                failed = error;
                            }
                            Err(error) => return Err(error),
                        }
                    }
                }
            }
        })
    }

    fn phase(&self) -> u64 {
        self.phase
    }

    fn holders_generation(&self) -> u64 {
        self.holders.generation()
    }

    fn range_in_local_part_cache(&self, range: Range<u64>) -> bool {
        if range.start >= range.end {
            return false;
        }
        for (local, fetcher) in self.holders.open() {
            let Some(fetcher) = fetcher else { continue };
            let Some(cache) = fetcher.cache() else { continue };
            if let Ok(Some(local_cell::Place::Bucket(location))) = local.place(self.extent) {
                let Some(start) = location.offset.checked_add(range.start) else {
                    return false;
                };
                let Some(end) = location.offset.checked_add(range.end) else {
                    return false;
                };
                let first_part = start / extent_frame::PART;
                let last_part = (end - 1) / extent_frame::PART;
                return (first_part..=last_part)
                    .all(|part| cache.holds_readable_part(&location.key, part));
            }
        }
        false
    }

    fn fill_local_cached<'a>(
        &'a self,
        offset: u64,
        len: u64,
        slab: &'a PartSlab,
    ) -> BoxFuture<'a, std::result::Result<bool, anyhow::Error>> {
        Box::pin(async move {
            let id = self.extent;
            for (local, fetcher) in self.holders.open() {
                let Some(fetcher) = fetcher else { continue };
                if let Ok(Some(local_cell::Place::Bucket(location))) = local.place(id) {
                    let Some(data) =
                        fetcher.read_local_cached_chunks(id, location, offset, len).await?
                    else {
                        return Ok(false);
                    };
                    stats::add(Counter::PageInBytes, data.len() as u64);
                    let mut pos = 0u64;
                    for slice in data.slices() {
                        slab.write(pos, slice)?;
                        pos += slice.len() as u64;
                    }
                    slab.zero(pos)?;
                    return Ok(true);
                }
            }
            Ok(false)
        })
    }
}

/// cladefs: reads `buf.len()` bytes at `offset` in `id`, as `local` holds it: an extent freed
/// since it was mapped, which its uploader keeps, reads as kept. One `local` holds
/// in the bucket fails with [`local_cell::BucketData`], saying where.
pub(super) fn read_local(
    local: &LocalCell<HostDir>,
    id: ExtentId,
    offset: u64,
    buf: &mut [u8],
) -> anyhow::Result<()> {
    match local.read(id, offset, buf) {
        Err(error) if error.downcast_ref::<NoExtent>().is_some() => {
            local.read_kept(id, offset, buf)
        }
        read => read,
    }
}

pub(super) async fn fetched_holder(
    source: WeakHolder,
    fetcher: Arc<crate::bucket::HostFetcher>,
    id: ExtentId,
    location: extent_frame::segment::Location,
    offset: u64,
    len: u64,
) -> anyhow::Result<bucket_cell::fetch::ReadChunks> {
    let again = || {
        let source = source.upgrade().ok_or_else(|| {
            anyhow::Error::new(NoExtent(id)).context("its cell closed as it was fetched")
        })?;
        let mut here = vec![0; len as usize];
        source.read_local(id, offset, &mut here).map(|()| here)
    };
    match fetcher.read_following_chunks(id, location, (offset, len), again).await? {
        Followed::Fetched(data) => {
            stats::add(Counter::FetchedBytes, data.len() as u64);
            Ok(data)
        }
        Followed::Here(here) => {
            stats::add(Counter::PageInBytes, here.len() as u64);
            Ok(bucket_cell::fetch::ReadChunks::from_vec(here))
        }
    }
}
