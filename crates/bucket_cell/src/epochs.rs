// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: listings of a cell's objects by their epochs' paths (doc-33, Keys): an epoch at or past
//! its cell's [`Paths::from`] keeps every object under `<C>e/<E>/`, and is listed only by prefixes
//! ending in `/`, `/` the only delimiter, in no order the bucket promises and with no StartAfter,
//! as S3 Express One Zone's and GCS Rapid's directory buckets list. What these return is sorted
//! here, never by the bucket: the cell's epochs from `<C>e/` by delimiter, then what each epoch's
//! path holds.

use crate::bucket::{self, Bucket, Meta, Refused};
use crate::layout::{self, CellId, Kind, Paths};

/// The epochs of `cell` with a path, `<C>e/<E>/`, ascending: listed by delimiter, the epochs
/// coming back as prefixes.
pub async fn of(bucket: &impl Bucket, cell: CellId) -> Result<Vec<u64>, Refused> {
    let path = Paths::epochs(cell);
    let listed = bucket::list_delimited(bucket, &path).await?;
    let mut epochs: Vec<u64> = (listed.prefixes.iter())
        .filter_map(|prefix| prefix.strip_prefix(&path)?.strip_suffix('/'))
        .filter_map(|epoch| base32_id::parse_padded(epoch))
        .collect();
    epochs.sort_unstable();
    epochs.dedup();
    Ok(epochs)
}

/// The objects of `cell`'s checkpoints, of both layouts its `paths` give its epochs: format 38's
/// flat `checkpoints/` for epochs before [`Paths::from`], and each later epoch's `ckpt/`; sorted by
/// their epochs, then their segments.
///
/// cladefs (board 16540): a checkpoint for an earlier epoch's segment may be written under a later
/// epoch (`epoch >= head.epoch_of(segment)`), so fallback recovery lists every per-epoch `ckpt/`
/// prefix; listing them concurrently avoids serial per-epoch RTTs (live forks bypass this path
/// entirely via `CheckpointHint::State`).
pub async fn checkpoints(
    bucket: &impl Bucket,
    cell: CellId,
    paths: Paths,
) -> Result<Vec<Meta>, Refused> {
    use futures::stream::{self, StreamExt as _, TryStreamExt as _};

    let mut listed = Vec::new();
    if paths.from > Paths::NEW.from {
        listed = bucket::list(bucket, &layout::flat::checkpoints(cell)).await?;
    }
    if paths != Paths::FLAT {
        let prefixes: Vec<String> = of(bucket, cell)
            .await?
            .into_iter()
            .filter(|&epoch| paths.per_epoch(epoch))
            .map(|epoch| format!("{}{}", Paths::epoch(cell, epoch), layout::CHECKPOINTS))
            .collect();
        let pages: Vec<Vec<Meta>> = stream::iter(prefixes)
            .map(|path| async move { bucket::list(bucket, &path).await })
            .buffer_unordered(16)
            .try_collect()
            .await?;
        for page in pages {
            listed.extend(page);
        }
    }
    Ok(sorted(listed, |kind| match kind {
        Kind::Checkpoint { cell: of, segment, epoch } if of == cell => Some((epoch, segment)),
        _ => None,
    }))
}

/// `listed`, those `place` places, sorted by their places: whatever order a bucket listed them in.
pub(crate) fn sorted(listed: Vec<Meta>, place: impl Fn(Kind) -> Option<(u64, u64)>) -> Vec<Meta> {
    let mut placed: Vec<_> = listed
        .into_iter()
        .filter_map(|meta| Some((place(layout::kind(&meta.key))?, meta)))
        .collect();
    placed.sort_by(|(a, _), (b, _)| a.cmp(b));
    placed.into_iter().map(|(_, meta)| meta).collect()
}
