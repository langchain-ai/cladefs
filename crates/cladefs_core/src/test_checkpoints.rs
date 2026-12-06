// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! What cladefs's tests share of waiting for a writer's checkpoints (TASK-339): a cell's uploader
//! writes a checkpoint every so many segments ([`local_cell::upload::CHECKPOINT_EVERY`]) once it
//! has uploaded them, after the commits that made them returned. A collector's pass that lists the
//! bucket before the checkpoint lands reads the cell's state from before it, and keeps what the
//! checkpoint frees: tests that collected at once raced it, and lost on a loaded host (main's macOS
//! CI).

use crate::OpenCell;
use bucket_cell::object_bucket::RoutedBucket;
use std::time::{Duration, Instant};

/// The newest checkpoint of `cell` that `bucket` lists, by its sequence number.
pub async fn newest(bucket: &RoutedBucket, cell: crate::CellId) -> Option<u64> {
    // Both layouts' checkpoints (doc-33, Keys): the cell's prefix listed, its kinds told apart.
    let listed = bucket_cell::Bucket::list(bucket, &cell.prefix()).await;
    (listed.unwrap().iter())
        .filter_map(|meta| match bucket_cell::layout::kind(&meta.key) {
            bucket_cell::layout::Kind::Checkpoint { segment, .. } => Some(segment),
            _ => None,
        })
        .max()
}

/// Runs `commits`, which commit `cell` into a checkpoint, and waits for its writer's checkpoint
/// past the newest before them to be in `bucket`, 60 s at most.
pub async fn after(cell: &OpenCell, bucket: &RoutedBucket, commits: impl AsyncFnOnce()) {
    let before = newest(bucket, cell.cell()).await;
    commits().await;
    let deadline = Instant::now() + Duration::from_secs(60);
    while newest(bucket, cell.cell()).await <= before {
        assert!(
            Instant::now() < deadline,
            "cell {}'s writer checkpointed nothing past {before:?} within 60 s",
            cell.cell()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Commits `cell` [`local_cell::upload::CHECKPOINT_EVERY`] times, a segment each, and waits for
/// the checkpoint they make to be in `bucket` ([`after`]).
pub async fn checkpointed(cell: &OpenCell, bucket: &RoutedBucket) {
    after(cell, bucket, async || {
        for _ in 0..local_cell::upload::CHECKPOINT_EVERY {
            cell.commit(None).await.unwrap();
        }
    })
    .await;
}
