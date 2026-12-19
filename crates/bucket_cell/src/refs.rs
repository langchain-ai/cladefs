// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Single owner of delimiter (`/`) listings of `<C>refs/` for a cell (boards 18874, 18881, 18894).
//!
//! Every keeper kind ([`layout::Keeper`]: fork reference, ephemeral reference, reader pin, mirror
//! hold, mirror pin) and any future unknown keeper under `<C>refs/<at>/` collapses into a single
//! `<C>refs/<at>/` common-prefix entry. Because handoffs (ephemeral migration, ephemeral promotion,
//! and mirror pin to fork reference transfer) write the new key under `<C>refs/<at>/` before
//! retiring the old key, `<C>refs/<at>/` stays non-empty throughout the handoff and never vanishes
//! across listing pages (`writerPrefixes` / `passPrefixes`), unlike a flat key-by-key listing of
//! `<C>refs/` or `<C>refs/<at>/`.

use crate::bucket::{self, Bucket, Listing, Page, Refused};
use crate::layout::{self, CellId};
use std::collections::BTreeSet;

/// Result of a delimiter (`/`) listing of `<C>refs/` for one cell.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListedRefs {
    /// Every valid origin segment `at` whose `<C>refs/<at>/` prefix is present.
    pub ats: BTreeSet<u64>,
    /// The first unrecognized object directly under `<C>refs/` or malformed prefix, if any.
    /// Callers deciding deletion or abandonment must fail closed when `Some`.
    pub unrecognized: Option<String>,
}

impl ListedRefs {
    /// Returns whether `<C>refs/` holds neither any `<at>/` prefix nor any unrecognized entry.
    pub fn is_empty(&self) -> bool {
        self.ats.is_empty() && self.unrecognized.is_none()
    }

    /// Returns whether `<C>refs/` may still hold origin `at` — failing closed on any unrecognized
    /// direct object or malformed prefix under `<C>refs/`.
    pub fn holds(&self, at: u64) -> bool {
        self.unrecognized.is_some() || self.ats.contains(&at)
    }

    fn extend(&mut self, page: Self) {
        self.ats.extend(page.ats);
        if self.unrecognized.is_none() {
            self.unrecognized = page.unrecognized;
        }
    }
}

/// Parses one delimiter listing page of `<C>refs/` for `cell`.
///
/// Every valid [`layout::Keeper`] and any future unknown key under `<C>refs/<at>/` produces a
/// `<C>refs/<at>/` common prefix whose `at` is kept. Any direct object under `<C>refs/` or any
/// prefix whose `<at>` segment is malformed is flagged as `unrecognized` so callers fail closed.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn parse_page(cell: CellId, listing: &Listing) -> ListedRefs {
    let mut parsed = ListedRefs::default();
    if let Some(first_obj) = listing.objects.first() {
        parsed.unrecognized = Some(first_obj.key.clone());
    }
    for prefix in &listing.prefixes {
        match layout::referenced_at(cell, prefix) {
            Some(at) => {
                parsed.ats.insert(at);
            }
            None => {
                if parsed.unrecognized.is_none() {
                    parsed.unrecognized = Some(prefix.clone());
                }
            }
        }
    }
    parsed
}

/// Lists `<C>refs/` by delimiter (`/`), retrying transient errors until complete.
pub async fn list(bucket: &impl Bucket, cell: CellId) -> Result<ListedRefs, Refused> {
    let prefix = layout::references(cell);
    let mut combined = ListedRefs::default();
    let mut after: Option<String> = None;
    loop {
        let page = Page { after: after.as_deref(), max: bucket::LIST_PAGE };
        let listing = bucket::list_delimited_page(bucket, &prefix, page).await?;
        combined.extend(parse_page(cell, &listing));
        match listing.next {
            Some(next) => after = Some(next),
            None => return Ok(combined),
        }
    }
}

/// Lists `<C>refs/` by delimiter (`/`), paginating with at most `max_attempts` per page so optional
/// background work (such as writer inline cleanup) fails fast during sustained outages.
#[cfg(feature = "full")]
pub async fn list_bounded(
    bucket: &impl Bucket,
    cell: CellId,
    max_attempts: u32,
) -> Result<ListedRefs, bucket::Error> {
    let prefix = layout::references(cell);
    let mut combined = ListedRefs::default();
    let mut after: Option<String> = None;
    loop {
        let listing =
            list_delimited_bounded(bucket, &prefix, after.as_deref(), max_attempts).await?;
        combined.extend(parse_page(cell, &listing));
        match listing.next {
            Some(next) => after = Some(next),
            None => return Ok(combined),
        }
    }
}

#[cfg(feature = "full")]
async fn list_delimited_bounded(
    bucket: &impl Bucket,
    prefix: &str,
    after: Option<&str>,
    max_attempts: u32,
) -> Result<Listing, bucket::Error> {
    let mut attempt = 0u32;
    loop {
        let page = Page { after, max: bucket::LIST_PAGE };
        match bucket.list_delimited(prefix, page).await {
            Ok(listing) => return Ok(listing),
            Err(err @ (bucket::Error::Refused(_) | bucket::Error::Unsupported)) => return Err(err),
            Err(err) => {
                attempt = attempt.saturating_add(1);
                if attempt >= max_attempts {
                    return Err(err);
                }
                bucket.pause(attempt).await;
            }
        }
    }
}

/// Returns whether `<C>refs/` holds any prefix or direct object, streaming delimited pages and
/// stopping at the first non-empty page while following `next` across empty cloud pages.
pub async fn has_any(bucket: &impl Bucket, cell: CellId) -> Result<bool, Refused> {
    let prefix = layout::references(cell);
    let mut after: Option<String> = None;
    loop {
        let page = Page { after: after.as_deref(), ..Page::FIRST };
        let listing = bucket::list_delimited_page(bucket, &prefix, page).await?;
        if !listing.objects.is_empty() || !listing.prefixes.is_empty() {
            return Ok(true);
        }
        let Some(next) = listing.next else { return Ok(false) };
        after = Some(next);
    }
}

/// Lists direct objects under `<parent>/refs/<at>/` in a single atomic delimiter page
/// (`Page::FIRST`), returning `Ok(None)` (fail closed) whenever the listing spans more than one
/// page (`listing.next.is_some()`) or reaches [`bucket::LIST_PAGE`] entries (guarding directory
/// buckets whose `list_delimited` folds multiple pages internally).
///
/// Because a non-truncated single-page listing has no continuation cursor across requests, an
/// ephemeral migration under `<parent>/refs/<at>/` (which writes the new `ephemeral.<inc>.<child>`
/// before retiring the old) cannot vanish between pages; callers that need to distinguish a staged
/// clone reference from a live migrating incarnation (such as `collector::abandon`) inspect the
/// returned direct objects when `Some` and fail closed when `None`.
pub async fn list_origin_single_page(
    bucket: &impl Bucket,
    parent: CellId,
    at: u64,
) -> Result<Option<Vec<bucket::Meta>>, Refused> {
    let prefix = layout::origin(parent, at);
    let listing = bucket::list_delimited_page(bucket, &prefix, Page::FIRST).await?;
    let total = listing.objects.len().saturating_add(listing.prefixes.len());
    if listing.next.is_some() || total >= bucket::LIST_PAGE {
        return Ok(None);
    }
    Ok(Some(listing.objects))
}

/// Lists everything under `<parent>/refs/<at>/` as [`list_origin_single_page`] does, `Ok(None)`
/// (fail closed) also where the origin holds anything but direct objects: a prefix of its own
/// (reader pins, mirror pins), whose keys the page does not show. `Some`, the objects returned are
/// all the origin held as the one request read it.
pub async fn list_origin_whole(
    bucket: &impl Bucket,
    parent: CellId,
    at: u64,
) -> Result<Option<Vec<bucket::Meta>>, Refused> {
    let prefix = layout::origin(parent, at);
    let listing = bucket::list_delimited_page(bucket, &prefix, Page::FIRST).await?;
    let whole = listing.next.is_none()
        && listing.prefixes.is_empty()
        && listing.objects.len() < bucket::LIST_PAGE;
    Ok(whole.then_some(listing.objects))
}
