// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: what made a cell, which is what it is ([`Made`]), and what that allows, asked of its
//! head ([`Head`], doc-7, Layout; TASK-160.14, TASK-515): whether a writer takes it, whether the
//! collector removes it once dead, how its fork's reference retires.
//!
//! Every change of a head goes through [`crate::lifecycle`]'s one transition, or a writer's swap.

use crate::Error;
use crate::layout::{Head, Origin};
use formats::TypeFingerprint;
use serde::{Deserialize, Serialize};

/// What made a cell, and so what it is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub enum Made {
    /// A cell of no parent, which its first writer made ([`crate::head::take`]).
    Root,
    /// A cell a deletion found no head of, a fork's child before its head or no cell
    /// ([`crate::lifecycle::delete`], [`crate::lifecycle::delete_fork`]): deleted from the first.
    #[default]
    Own,
    /// A fork of a version, naming the origin the version names as its own, until the fork is made
    /// ([`crate::lifecycle::fork_version`]): until then it holds nothing, and nothing relies on it.
    /// The collector gives it up once its cell's head names the version no more
    /// ([`crate::lifecycle::abandon`]).
    Forking { origin: Origin, version: u64 },
    /// cladefs: a fork of a version, made: what [`Made::Forking`] becomes, given its head by its
    /// own host alone, and its reference, written before it was made, by that host alone
    /// (TASK-455). So, of an ID an allocator gave it, deleted, it goes with its cell
    /// ([`Head::removable`]), and its reference retires unmarked ([`Head::retires_unmarked`]).
    Clone(Origin),
}

impl Made {
    /// The cell it was forked from, and the segment of that cell's at whose end, if any.
    pub fn origin(self) -> Option<Origin> {
        match self {
            Self::Root | Self::Own => None,
            Self::Clone(origin) | Self::Forking { origin, .. } => Some(origin),
        }
    }
}

impl Head {
    /// The cell it was forked from, and the segment of that cell's at whose end, if any.
    pub fn origin(&self) -> Option<Origin> {
        self.made.origin()
    }

    /// The version it is being forked from, until the fork is made ([`Made::Forking`]).
    pub fn forking(&self) -> Option<u64> {
        match self.made {
            Made::Forking { version, .. } => Some(version),
            _ => None,
        }
    }

    /// Whether it is the head of the child of the fork whose child's owner is `owner`. Any other
    /// is another cell's, whose ID the fork was given (TASK-79.82).
    pub fn is_child_of(&self, owner: u64) -> bool {
        self.made != Made::Root && self.owner == owner
    }

    /// Whether a writer may take the cell, and if not why: not once it is deleted; nor a fork of
    /// a version not yet made, which holds nothing and may be given up on.
    pub fn writable(&self) -> Result<(), Error> {
        if self.transfer.is_some() || self.ephemeral_owner.is_some() {
            return Err(Error::Stale);
        }
        if self.deleted() {
            return Err(Error::Deleted);
        }
        match self.made {
            Made::Forking { .. } => Err(Error::NoCell),
            _ => Ok(()),
        }
    }

    /// cladefs: whether the collector may remove it, with its cell, the cell dead: deleted, a
    /// root's or a clone's made ([`Made::Clone`]), heads their makers alone make, once, of IDs an
    /// allocator gave (doc-7, Object IDs; TASK-455). Any other stays for good: a deletion's of a
    /// cell it found none of ([`Made::Own`]), which may be a fork's child whose head is yet to
    /// land, a dead host's; and a clone's never made, whose host may yet write its reference.
    pub fn removable(&self) -> bool {
        self.deleted() && matches!(self.made, Made::Root | Made::Clone(_))
    }

    /// cladefs: whether the reference of its fork, its cell deleted, is retired unmarked: a
    /// clone's made by its host alone, its one writer, which wrote it before it made the clone
    /// (TASK-455, board 6020). One never made stays marked, as its host may yet write its reference.
    pub fn retires_unmarked(&self) -> bool {
        matches!(self.made, Made::Clone(_))
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use crate::layout::{FORMAT, test_cell};

    /// A taking record says its format first: one of another format, newer or older, is refused,
    /// naming it, whatever follows, which this format doesn't read (TASK-141.2, TASK-165.3).
    #[test]
    fn heads_of_other_formats_are_refused() {
        let head = Head::of(Made::Own, 7);
        let record = crate::layout::Record::of(&head);
        let bytes = record.encode();
        assert_eq!(&bytes[..4], &FORMAT.current.to_le_bytes());
        assert_eq!(crate::layout::Record::decode(test_cell(3), &bytes), Ok(record));
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(matches!(
            crate::layout::Record::decode(test_cell(3), &trailing),
            Err(Error::Corrupt(_))
        ));
        let mut newer = (FORMAT.current + 1).to_le_bytes().to_vec();
        newer.extend_from_slice(b"what a later format holds");
        assert_eq!(
            crate::layout::Record::decode(test_cell(3), &newer),
            Err(Error::Format { cell: test_cell(3), format: FORMAT.current + 1 })
        );
        // Versions before 39 are refused (hotbed question 738).
        assert_eq!(FORMAT.oldest, 39);
        assert_eq!(FORMAT.current, 44);
        for format in 1u32..FORMAT.oldest {
            let mut older = bytes.clone();
            older[..4].copy_from_slice(&format.to_le_bytes());
            assert_eq!(
                crate::layout::Record::decode(test_cell(3), &older),
                Err(Error::Format { cell: test_cell(3), format })
            );
        }
        assert!(matches!(
            crate::layout::Record::decode(test_cell(3), &bytes[..3]),
            Err(Error::Corrupt(_))
        ));
    }

    #[test]
    fn pre_39_head_is_refused_by_all_readers_and_collector() {
        use crate::object_bucket::ObjectBucket;
        use futures::executor::block_on;
        use std::sync::Arc;

        block_on(async {
            let bucket = ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), "");
            crate::gates::ensure_formatted(&bucket).await.unwrap();
            let cell = test_cell(38);
            let mut old_head = crate::layout::Record::of(&Head::of(Made::Own, 7)).encode();
            old_head[..4].copy_from_slice(&38u32.to_le_bytes());
            crate::bucket::create(&bucket, &crate::layout::head(cell), old_head).await.unwrap();

            let expected = Error::Format { cell, format: 38 };
            assert_eq!(crate::head::get(&bucket, cell).await, Err(expected.clone()));
            assert_eq!(
                crate::head::read(&bucket, cell).await.unwrap().head(),
                Err(expected.clone())
            );
            assert_eq!(crate::head::paths(&bucket, cell).await, Err(expected.clone()));
            assert_eq!(crate::states::trusted(&bucket, cell).await, Err(expected.clone()));
            assert_eq!(crate::states::read_trusted(&bucket, cell).await.unwrap_err(), expected);
            assert_eq!(
                crate::lifecycle::delete(&bucket, cell, 1, 1).await,
                Err(Error::Format { cell, format: 38 })
            );
            assert_eq!(
                crate::collector::Collector::new().collect_cell(&bucket, cell, 1).await,
                Err(Error::Format { cell, format: 38 })
            );
        });
    }

    /// Unchanged immutable framed-object footers and checkpoint appendices written under layouts
    /// 31–38 stay readable after a metadata-only migration to layout 39+ (no data copy), while
    /// versions outside `31..=42` are still refused.
    #[test]
    fn immutable_data_footers_stay_readable_from_31_through_current() {
        let cell = test_cell(5);
        let seg = crate::layout::Footer {
            cell,
            segment: 1,
            epoch: 2,
            contents: crate::layout::Contents::default(),
        };
        let ext = extent_device::ExtentId::new(cell.id, 9);
        let cp_state = crate::recovery::State::new(cell);
        for version in 31u32..=FORMAT.current {
            assert_eq!(
                crate::layout::decode_segment_footer(&crate::layout::encode_segment_footer_as(
                    &seg, version,
                )),
                Ok(seg.clone())
            );
            assert_eq!(
                crate::layout::decode_own_extent_footer(&crate::layout::own_extent_footer_as(
                    ext, version,
                )),
                Ok(ext)
            );
            assert_eq!(
                crate::checkpoint::decode_appendix(&crate::checkpoint::encode_appendix_as(
                    &[(0, 1, 4096)],
                    version,
                )),
                Ok(vec![(0, 1, 4096)])
            );
            let (cp_bytes, _) = crate::checkpoint::encode_kept_as(
                &cp_state,
                crate::testing::encrypting(cell),
                version,
            );
            assert_eq!(
                crate::checkpoint::decode(&cp_bytes, crate::testing::paths()),
                Ok(cp_state.clone())
            );
            let footer = extent_frame::footer(&cp_bytes, &extent_frame::NoKeys).unwrap();
            assert!(crate::checkpoint::Table::decode(footer).is_ok());
        }
        for bad in [30u32, FORMAT.current + 1] {
            assert!(
                crate::layout::decode_segment_footer(&crate::layout::encode_segment_footer_as(
                    &seg, bad
                ),)
                .is_err()
            );
            assert_eq!(
                crate::layout::decode_own_extent_footer(&crate::layout::own_extent_footer_as(
                    ext, bad,
                )),
                Err(Error::BucketFormat(bad))
            );
            assert_eq!(
                crate::checkpoint::decode_appendix(&crate::checkpoint::encode_appendix_as(
                    &[(0, 1, 4096)],
                    bad,
                )),
                Err(Error::BucketFormat(bad))
            );
            let (cp_bytes, _) =
                crate::checkpoint::encode_kept_as(&cp_state, crate::testing::encrypting(cell), bad);
            assert!(crate::checkpoint::decode(&cp_bytes, crate::testing::paths()).is_err());
            let footer = extent_frame::footer(&cp_bytes, &extent_frame::NoKeys).unwrap();
            assert!(crate::checkpoint::Table::decode(footer).is_err());
        }
    }
}
