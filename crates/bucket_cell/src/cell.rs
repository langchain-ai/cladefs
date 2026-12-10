// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: cells (TASK-364, doc-20): a tenant's cell, one log, its objects under its prefix
//! ([`CellId::prefix`]), its one swapped object its head ([`crate::head`]), which says who holds
//! it, by which placement's fencing token, and its kind ([`Kind`]): one, given by its first
//! writer, never another ([`Error::OtherKind`](crate::Error::OtherKind)). Here: kinds, and the
//! listing of a bucket's cells.

use crate::bucket::{self, Bucket, BucketSend};
use crate::layout::{self, CellId};
use formats::TypeFingerprint;
use futures::{Stream, StreamExt as _};
use serde::{Deserialize, Serialize};

/// What a cell holds, which says what opens it (doc-20).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    /// Retired Fxfs filesystem cell (removed per hotbed question 673; discriminant 0 and on-disk
    /// name `"fxfs"` are retained only to decode pre-removal heads and cell descriptions).
    RemovedFxfs,
    /// A database of `sqlite_cladefs`.
    Sqlite,
    /// A VM's memory: a `block_device` whose contents are its image (TASK-456).
    Memory,
    /// A block-device disk image (`VIRTIO_EXTENT_F_DISK` / `/dev/vextN`, e.g. ext4 or XFS),
    /// ungated at `storage` v3 (`bucket layout` v37, `cell directory` v20).
    Disk,
}

// Discriminant 0 was frozen in `formats/bucket-layout/37/fingerprint` under its pre-removal Rust
// variant name `Fxfs`. Bincode encodes enum variants by discriminant index (0..=3), so renaming
// `Kind::Fxfs` to `Kind::RemovedFxfs` is wire-identical while keeping the frozen v37 fingerprint
// string unchanged (doc-28).
impl TypeFingerprint for Kind {
    fn fingerprint() -> String {
        "enum {Fxfs,Sqlite,Memory,Disk}".to_owned()
    }
}

impl Kind {
    /// Its name, as a cell's description says it: `fxfs` (retired), `sqlite`, `memory` or `disk`.
    pub fn name(self) -> &'static str {
        match self {
            Self::RemovedFxfs => "fxfs",
            Self::Sqlite => "sqlite",
            Self::Memory => "memory",
            Self::Disk => "disk",
        }
    }

    /// The kind `name` names ([`Kind::name`]).
    pub fn named(name: &str) -> Option<Self> {
        [Self::RemovedFxfs, Self::Sqlite, Self::Memory, Self::Disk]
            .into_iter()
            .find(|kind| kind.name() == name)
    }
}

/// Frozen `Kind` enum as serialized in `bucket layout` v31..=v36 heads (before `Kind::Disk` was
/// added at `storage` v3 / v37, doc-28). Kept with its exact 3-variant definition so frozen
/// `TypeFingerprint`s stay identical and v31..=v36 decoders reject `Kind::Disk` discriminants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub(crate) enum KindV1 {
    /// Frozen v31..=v36 discriminant 0; decodes into [`Kind::RemovedFxfs`].
    Fxfs,
    Sqlite,
    Memory,
}

impl KindV1 {
    pub(crate) fn into_current(self) -> Kind {
        match self {
            Self::Fxfs => Kind::RemovedFxfs,
            Self::Sqlite => Kind::Sqlite,
            Self::Memory => Kind::Memory,
        }
    }

    pub(crate) fn try_from_current(kind: Kind) -> Option<Self> {
        match kind {
            Kind::RemovedFxfs => Some(Self::Fxfs),
            Kind::Sqlite => Some(Self::Sqlite),
            Kind::Memory => Some(Self::Memory),
            Kind::Disk => None,
        }
    }
}

/// cladefs: every cell of `bucket` with an object under its prefix, in the order of their keys:
/// found by delimiter listings of `tenants/` then of each tenant's `cells/`, listing none of their
/// objects (TASK-395.4, TASK-395.5): what a sweep of the collector over every cell visits. A page
/// at a time, of tenants and of a tenant's cells, each listed as the cells before it are taken: so
/// it holds no more than a page of each, a tenant of millions of cells as one of a few. A request
/// for every [`LIST_PAGE`](bucket::LIST_PAGE) tenants, and one for every
/// [`LIST_PAGE`](bucket::LIST_PAGE) cells of each.
/// cladefs: a listing refused, the stream's last item, [`bucket::Refused`] (board 5861).
pub fn listed<B: Bucket>(
    bucket: &B,
) -> impl Stream<Item = Result<CellId, bucket::Refused>> + BucketSend + '_ {
    tenants(bucket).flat_map(move |tenant| {
        #[cfg(not(target_arch = "wasm32"))]
        {
            match tenant {
                Ok(tenant) => of_tenant(bucket, tenant).boxed(),
                Err(refused) => futures::stream::once(std::future::ready(Err(refused))).boxed(),
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            match tenant {
                Ok(tenant) => of_tenant(bucket, tenant).boxed_local(),
                Err(refused) => {
                    futures::stream::once(std::future::ready(Err(refused))).boxed_local()
                }
            }
        }
    })
}

/// cladefs: every tenant of `bucket` with a cell, in order: by a delimiter listing of `tenants/`, a
/// page at a time, listing none of their cells' objects. A page refused, its last item.
pub fn tenants<B: Bucket>(
    bucket: &B,
) -> impl Stream<Item = Result<u64, bucket::Refused>> + BucketSend + '_ {
    let tenants = bucket::prefixes(bucket, layout::TENANTS.to_owned());
    tenants.filter_map(|prefix| {
        std::future::ready(match prefix {
            Ok(prefix) => layout::tenant_of_prefix(&prefix).map(Ok),
            Err(refused) => Some(Err(refused)),
        })
    })
}

/// cladefs: every cell of `tenant` with an object under its prefix, in order: by a delimiter
/// listing of the tenant's `cells/`, a page at a time, listing none of their objects (`cladefs-gc
/// --usage`, TASK-395.8). A page refused, its last item.
pub fn of_tenant<B: Bucket>(
    bucket: &B,
    tenant: u64,
) -> impl Stream<Item = Result<CellId, bucket::Refused>> + BucketSend + '_ {
    let cells = bucket::prefixes(bucket, layout::cells_of(tenant));
    cells.filter_map(|prefix| {
        std::future::ready(match prefix {
            Ok(prefix) => layout::cell_of_prefix(&prefix).map(Ok),
            Err(refused) => Some(Err(refused)),
        })
    })
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use crate::bucket::LIST_PAGE;
    use crate::testing::{Direct, SimBucket};
    use futures::executor::block_on;

    /// TASK-395.5: a bucket's cells are listed a page at a time, of tenants and of each tenant's
    /// cells, each page asked for once the cells before it are taken: a tenant of more cells than
    /// a page, among others, all in order, each once, and no request made but for the pages of
    /// cells taken so far.
    #[test]
    fn cells_are_listed_a_page_at_a_time() {
        use crate::bucket::PutMode;
        let sim = SimBucket::new();
        let bucket = Direct(sim.clone());
        let many = LIST_PAGE as u64 * 2 + 5;
        let mut cells: Vec<CellId> = (0..many).map(|id| CellId { tenant: 2, id }).collect();
        cells.extend([CellId { tenant: 1, id: 7 }, CellId { tenant: 3, id: 1 }]);
        for &cell in &cells {
            let key = layout::head(cell);
            block_on(bucket.put(&key, vec![1].into(), PutMode::Create)).unwrap();
        }
        cells.sort();
        // Each page as it is asked for: its requests, as the bucket served them, completed as
        // they come.
        let mut stream = std::pin::pin!(listed(&*sim));
        let mut taken = Vec::new();
        let (first, asked) = sim.served(stream.next());
        taken.extend(first);
        assert_eq!(
            asked,
            [
                "list-delimited tenants/".to_owned(),
                "list-delimited tenants/0000000000001/cells/".to_owned()
            ]
        );
        let (rest, asked) = sim.served(async {
            let mut rest = Vec::new();
            while let Some(cell) = stream.next().await {
                rest.push(cell);
            }
            rest
        });
        taken.extend(rest);
        assert_eq!(taken, cells.iter().copied().map(Ok).collect::<Vec<_>>());
        let tenant = "tenants/0000000000002/cells/";
        let after = |id: u64| {
            format!("list-delimited {tenant} after {tenant}{id}/", id = base32_id::Padded(id))
        };
        assert_eq!(
            asked,
            [
                format!("list-delimited {tenant}"),
                after(LIST_PAGE as u64 - 1),
                after(LIST_PAGE as u64 * 2 - 1),
                "list-delimited tenants/0000000000003/cells/".to_owned(),
            ]
        );
    }

    #[test]
    fn removed_fxfs_preserves_wire_name_and_v1_discriminant() {
        assert_eq!(Kind::RemovedFxfs.name(), "fxfs");
        assert_eq!(Kind::named("fxfs"), Some(Kind::RemovedFxfs));
        assert_eq!(KindV1::Fxfs.into_current(), Kind::RemovedFxfs);
        assert_eq!(KindV1::try_from_current(Kind::RemovedFxfs), Some(KindV1::Fxfs));
        assert_eq!(layout::encode(&Kind::RemovedFxfs), layout::encode(&KindV1::Fxfs));
    }
}
