// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Read-only explanations of one home cell's pass (board 17055). Only this diagnostic pays for
//! full extent maps. The ordinary pass, including the keyless Worker, still folds keys together.
//! Objects point to distinct recovered states, each of which lists all the roots that keep it.
//! Thus a popular version doesn't repeat every child's name on every segment.
//!
//! When board 17046 adds roots, teach the real survey first. A reference under refs/<at>/
//! already keeps that origin in both views. Give it a redacted label in Collector::references.
//! For a new independent root, include its source in Trace::recover and keep its paths when
//! removing a name. Exercise both protection and release against real passes in gc_explain.

use super::{Collector, DrySurvey, Pass, fenced, terminal};
use crate::bucket::{self, Bucket};
use crate::layout::{self, CellData, CellId, Keeper, Location, Role};
use crate::recovery::{self, Checkpoints, State};
use crate::{Error, passed, reader_pin};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Head,
    Origin(u64),
}

#[derive(Debug, Serialize)]
pub struct Recovered {
    pub source: Source,
    pub versions: Vec<String>,
    pub capacity_bytes: Option<u64>,
    pub logical_bytes: u64,
    pub inherited_logical_bytes: u64,
}

#[derive(Debug, Serialize)]
pub struct Reference {
    pub parent: String,
    pub at: u64,
    pub kind: &'static str,
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub child: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incarnation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mirror_bucket: Option<u16>,
}

#[derive(Debug, Default, Serialize)]
pub struct Paths {
    pub data: BTreeSet<Source>,
    pub recovery: BTreeSet<Source>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_for: Option<Source>,
    pub in_flight: bool,
}

#[derive(Debug, Serialize)]
pub struct Object {
    /// A recording by a different tenant never discloses its key.
    pub key: Option<String>,
    pub kind: &'static str,
    pub bytes: u64,
    #[serde(flatten)]
    pub paths: Paths,
    pub fate: Fate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Fate {
    AlreadyCollectible,
    Reclaimable,
    Retained,
    /// The drop publishes a replacement. Its size isn't known, so this isn't counted as savings.
    ReplacedState,
}

#[derive(Debug, Serialize)]
pub struct DropEstimate {
    pub origin_kept: bool,
    pub version: String,
    pub at: u64,
    pub logical_bytes: u64,
    pub shared_physical_bytes: u64,
    pub recovery_only_physical_bytes: u64,
    pub reclaimable_bytes: u64,
    pub compaction_logical_bytes: u64,
    pub recovery_only_logical_bytes: u64,
}

#[derive(Debug, Serialize)]
pub struct Explanation {
    pub cell: String,
    pub scope: &'static str,
    pub qualification: &'static str,
    pub observed_unix_ms: u64,
    pub parent: Option<String>,
    pub parent_at: Option<u64>,
    pub states: Vec<Recovered>,
    pub references: Vec<Reference>,
    pub objects: Vec<Object>,
    pub drop: Option<DropEstimate>,
}

fn add(total: &mut u64, bytes: u64) -> Result<(), Error> {
    *total =
        total.checked_add(bytes).ok_or_else(|| Error::Corrupt("byte total overflow".into()))?;
    Ok(())
}

#[derive(Default)]
struct Trace {
    states: Vec<Recovered>,
    objects: BTreeMap<String, Paths>,
    // Locations, not extent IDs: relocation can leave the same ID in two different objects.
    exclusive: BTreeSet<Location>,
}

impl Trace {
    fn record(
        &mut self,
        source: Source,
        state: &State,
        touched: BTreeSet<String>,
        versions: Vec<String>,
        exclusive: bool,
    ) -> Result<(), Error> {
        let mut logical_bytes = 0;
        let mut inherited_logical_bytes = 0;
        for location in state.extents.values() {
            let key = location.key.as_ref();
            add(&mut logical_bytes, location.len)?;
            if layout::cell_of(key) != Some(state.cell) {
                add(&mut inherited_logical_bytes, location.len)?;
            } else if exclusive {
                self.exclusive.insert(location.clone());
            } else {
                self.exclusive.remove(location);
            }
            if !self.objects.get(key).is_some_and(|p| p.data.contains(&source)) {
                self.objects.entry(key.to_owned()).or_default().data.insert(source);
            }
        }
        for key in touched {
            self.objects.entry(key).or_default().recovery.insert(source);
        }
        self.states.push(Recovered {
            source,
            versions,
            capacity_bytes: state.capacity,
            logical_bytes,
            inherited_logical_bytes,
        });
        Ok(())
    }

    /// Recover the selected origin first so all later states can cross shared locations off its
    /// list. Only the selected state needs an extent map beyond the end of its recovery.
    async fn recover(
        bucket: &impl Bucket,
        pass: &Pass,
        selected: Option<u64>,
    ) -> Result<Self, Error> {
        let mut trace = Self::default();
        let cell = pass.cell;
        let mut origins = BTreeMap::<u64, Vec<String>>::new();
        for &(_, at) in &pass.referenced {
            origins.entry(at).or_default();
        }
        let live = pass.record.as_ref().filter(|h| !terminal(h));
        if let Some(head) = live {
            for v in &head.versions {
                origins.entry(v.at).or_default().push(format!("{:x}", v.id));
            }
        }
        let checkpoints = Checkpoints::new(bucket, 0).listed(Some(&pass.objects));
        let mut origins: Vec<_> = origins.into_iter().collect();
        origins.sort_by_key(|(at, _)| Some(*at) != selected);
        for (at, names) in origins {
            let (state, touched) = recovery::recover_at(&checkpoints, cell, at).await?;
            trace.record(Source::Origin(at), &state, touched, names, selected == Some(at))?;
        }
        if let Some(head) = live {
            let recovered = recovery::recover_under_named(
                bucket,
                cell,
                head.origin(),
                Some(head.clone()),
                &crate::keys::Ring::keyless(),
            )
            .await?;
            trace.record(Source::Head, &recovered.state, recovered.touched, Vec::new(), false)?;
        }
        // Never attribute the real pass's decisions to a different recovery cut. In particular
        // an extent in a missing local object is a failed observation, never a zero-byte object.
        let mut named = 0;
        let mut read = 0;
        for (key, paths) in &trace.objects {
            if layout::cell_of(key) == Some(cell) && !pass.objects.contains_key(key) {
                return Err(Error::Lost(key.clone()));
            }
            if !paths.data.is_empty() {
                if !pass.named.contains(key) {
                    return Err(Error::Raced);
                }
                named += 1;
            }
            if !paths.recovery.is_empty() {
                if !pass.touched.contains(key) {
                    return Err(Error::Raced);
                }
                read += 1;
            }
        }
        if (named, read) != (pass.named.len(), pass.touched.len()) {
            return Err(Error::Raced);
        }
        Ok(trace)
    }

    /// Change only the named root. Keep the pass's reader-pin decisions, references, writer's
    /// end, checkpoint and epoch. Use the same predicate for evidence and for every data object.
    fn without(&mut self, pass: &mut Pass, id: u64, at: u64) -> Result<DropEstimate, Error> {
        let head = pass.record.take().ok_or(Error::NoCell)?.without(&BTreeSet::from([id]));
        let kept =
            head.versions.iter().any(|v| v.at == at) || pass.referenced.contains(&(pass.cell, at));
        pass.record = Some(head);
        if kept {
            self.exclusive.clear();
        } else {
            let removed = Source::Origin(at);
            for (key, paths) in &self.objects {
                if paths.data.iter().all(|s| *s == removed) {
                    pass.named.remove(key);
                }
                if paths.recovery.iter().all(|s| *s == removed) {
                    pass.touched.remove(key);
                }
            }
        }
        let logical_bytes = self
            .states
            .iter()
            .find(|s| s.source == Source::Origin(at))
            .ok_or(Error::Raced)?
            .logical_bytes;
        let mut estimate = DropEstimate {
            origin_kept: kept,
            version: format!("{id:x}"),
            at,
            logical_bytes,
            shared_physical_bytes: 0,
            recovery_only_physical_bytes: 0,
            reclaimable_bytes: 0,
            compaction_logical_bytes: 0,
            recovery_only_logical_bytes: 0,
        };
        for location in std::mem::take(&mut self.exclusive) {
            let key = location.key.as_ref();
            if pass.named.contains(key) {
                add(&mut estimate.compaction_logical_bytes, location.len)?;
            } else if pass.touched.contains(key) {
                add(&mut estimate.recovery_only_logical_bytes, location.len)?;
            }
        }
        Ok(estimate)
    }

    #[deny(clippy::wildcard_enum_match_arm)]
    fn objects(
        &mut self,
        pass: &Pass,
        now: u64,
        shredded: &BTreeSet<u64>,
        before: &BTreeSet<String>,
        estimate: &mut Option<DropEstimate>,
    ) -> Result<Vec<Object>, Error> {
        let after: BTreeSet<_> = pass.doomed(now, shredded)?.into_iter().map(|m| &m.key).collect();
        // A deleted cell can still have a head object and a writer state while its forks
        // retain origins. Only a recovered head is a source for metadata paths.
        let head = self.states.iter().map(|s| s.source).find(|s| *s == Source::Head);
        let mut objects = Vec::new();
        for (key, meta) in &pass.objects {
            let kind = layout::kind(key);
            let mut paths = self.objects.remove(key).unwrap_or_default();
            paths.in_flight = pass.ahead(kind);
            let mut replaced = false;
            let mut private = false;
            let name = match kind.role() {
                Role::CellData(CellData::Segment { .. }) => "segment",
                Role::CellData(CellData::Extent { .. }) => "extent",
                Role::CellData(CellData::Checkpoint { .. }) => "checkpoint",
                Role::Evidence { at, tenant, .. } => {
                    private = tenant != pass.cell.tenant;
                    if let Some(head) = head
                        && !before.contains(key)
                    {
                        paths.evidence_for = Some(if at == crate::evidence::CELL_BOOT_AT {
                            head
                        } else {
                            Source::Origin(at)
                        });
                    }
                    "evidence"
                }
                Role::CellData(CellData::State { epoch, n, .. }) => {
                    if pass.record.as_ref().and_then(|h| h.state) == Some((epoch, n)) {
                        paths.recovery.extend(head);
                        replaced = estimate.is_some();
                    } else {
                        paths.in_flight = !before.contains(key);
                    }
                    "state"
                }
                Role::Head { .. } => {
                    paths.recovery.extend(head);
                    "head"
                }
                Role::Keeper(_)
                | Role::Retired { .. }
                | Role::Mirror { .. }
                | Role::CollectorLease { .. }
                | Role::Former { .. }
                | Role::External
                | Role::Unknown => continue,
            };
            let fate = if before.contains(key) {
                Fate::AlreadyCollectible
            } else if after.contains(key) {
                Fate::Reclaimable
            } else if replaced {
                Fate::ReplacedState
            } else {
                Fate::Retained
            };
            if let Some(drop) = estimate.as_mut() {
                if fate == Fate::Reclaimable {
                    add(&mut drop.reclaimable_bytes, meta.size)?;
                } else if paths.data.contains(&Source::Origin(drop.at)) {
                    if pass.named.contains(key) {
                        add(&mut drop.shared_physical_bytes, meta.size)?;
                    } else {
                        add(&mut drop.recovery_only_physical_bytes, meta.size)?;
                    }
                }
            }
            objects.push(Object {
                key: (!private).then(|| key.clone()),
                kind: name,
                bytes: meta.size,
                paths,
                fate,
            });
        }
        Ok(objects)
    }
}

impl Collector {
    /// Predict one pass over an uploaded cell. No lease, probe, reader pin, or writer operation.
    /// A changing or incomplete survey returns an error before any estimate is published.
    pub async fn explain_cell(
        &self,
        bucket: &impl Bucket,
        cell: CellId,
        version: Option<u64>,
    ) -> Result<Explanation, Error> {
        let DrySurvey { epoch, listing, mut pass } =
            self.dry_survey(bucket, cell).await?.ok_or(Error::NoCell)?;
        if pass.is_mirrored_copy() {
            return Err(Error::NoCell);
        }
        if let Some(deferred) = pass.deferred() {
            return Err(Error::Read(deferred.to_string()));
        }
        let head = pass.record.as_ref().ok_or(Error::NoCell)?;
        if pass.taking()
            || head.forking().is_some()
            || head.promoting.is_some()
            || head.ephemeral_owner.is_some()
        {
            return Err(Error::Raced);
        }
        let parent = head.origin().map(|o| visible(cell, o.parent));
        let parent_at = head.origin().filter(|o| o.parent.tenant == cell.tenant).map(|o| o.at);
        let selected = match version {
            Some(id) if !terminal(head) => Some((id, head.version(id).ok_or(Error::NoCell)?.at)),
            Some(_) => return Err(Error::Deleted),
            None => None,
        };
        let (mut trace, qualification) = if super::keep_flat_history(
            pass.record.as_ref(),
            &pass.referenced,
        ) {
            (
                Trace::default(),
                "retaining all data while references remain because the migrated deleted base has no segment history",
            )
        } else {
            (
                Trace::recover(bucket, &pass, selected.map(|(_, at)| at)).await?,
                "estimate at observed roots, subject to concurrent changes",
            )
        };
        let references = self.references(bucket, &pass).await?;
        let now = bucket.now();
        let before: BTreeSet<_> =
            pass.doomed(now, &self.shredded)?.into_iter().map(|m| m.key.clone()).collect();
        let mut estimate = selected.map(|(id, at)| trace.without(&mut pass, id, at)).transpose()?;
        let objects = trace.objects(&pass, now, &self.shredded, &before, &mut estimate)?;
        check_cut(bucket, &pass, epoch, listing).await?;
        Ok(Explanation {
            cell: cell.to_string(),
            parent,
            parent_at,
            observed_unix_ms: now,
            scope: "home cell only, excluding inherited objects and mirror copies",
            qualification,
            states: trace.states,
            references,
            objects,
            drop: estimate,
        })
    }
}

fn visible(cell: CellId, other: CellId) -> String {
    if other.tenant == cell.tenant { other.to_string() } else { "other tenant".into() }
}

impl Collector {
    /// Only the first hop decides retention. Trace nested forks for context, stopping at the
    /// tenant boundary. A deleted intermediate can still have children and hold its own parent.
    #[deny(clippy::wildcard_enum_match_arm)]
    async fn references(&self, bucket: &impl Bucket, pass: &Pass) -> Result<Vec<Reference>, Error> {
        let mut result = Vec::new();
        let mut pending = BTreeSet::from([pass.cell]);
        let mut seen = BTreeSet::new();
        while let Some(parent) = pending.pop_first() {
            if !seen.insert(parent) {
                continue;
            }
            if seen.len() > 4096 {
                return Err(Error::Read("fork traversal exceeds 4096 cells".into()));
            }
            let prefix = layout::references(parent);
            // flat-refs-list: read-only diagnostic; for `pass.cell`, cross-checked against
            // `pass.referenced` (from delimiter listing) and `check_cut`; for nested forks
            // (`parent != pass.cell`), display-only context.
            let listed: BTreeMap<_, _> = bucket::list(bucket, &prefix)
                .await?
                .into_iter()
                .map(|meta| (meta.key.clone(), meta))
                .collect();
            let retiring: BTreeSet<_> = self
                .retired_ephemeral(bucket, parent, &listed, None)
                .await?
                .into_iter()
                .map(|(key, _)| key)
                .collect();
            let mut active = BTreeSet::new();
            for meta in listed.values() {
                let Some(at) = layout::referenced_at_key(&prefix, &meta.key) else { continue };
                let mut reference = Reference {
                    parent: parent.to_string(),
                    at,
                    kind: "reference",
                    status: "standing",
                    child: None,
                    incarnation: None,
                    mirror_bucket: None,
                };
                match layout::kind(&meta.key).role() {
                    Role::Keeper(Keeper::Fork { child, .. }) => {
                        reference.kind = "fork";
                        reference.child = Some(visible(parent, child));
                        if parent == pass.cell && pass.recording.stale.contains(&meta.key) {
                            reference.status = "retired, held until next pass";
                        } else if child.tenant == parent.tenant {
                            let head = crate::head::get(bucket, child).await?;
                            reference.status = match head {
                                None => "reference only",
                                Some(h) if h.deleted() => "deleted, reference still standing",
                                Some(h) if h.forking().is_some() => "being made",
                                Some(_) => "live",
                            };
                            pending.insert(child);
                        }
                    }
                    Role::Keeper(Keeper::Ephemeral { child, incarnation, .. }) => {
                        reference.kind = "ephemeral";
                        reference.child = Some(visible(parent, child));
                        if child.tenant == parent.tenant {
                            reference.incarnation = Some(base32_id::Short(incarnation).to_string());
                        }
                        if retiring.contains(meta.key.as_str()) {
                            reference.status = "retiring, host decommissioned or tenant shredded";
                        }
                    }
                    Role::Keeper(Keeper::MirrorHold { bucket, .. }) => {
                        reference.kind = "mirror_hold";
                        reference.mirror_bucket = Some(bucket);
                    }
                    Role::Keeper(Keeper::MirrorPin { .. }) => {
                        reference.kind = "mirror_pin";
                        if crate::mirror::stale(bucket, meta) {
                            reference.status = "stale, awaiting mirror recovery";
                        }
                    }
                    Role::Keeper(Keeper::ReaderPin { .. }) => {
                        reference.kind = "reader_pin";
                        let expired = reader_pin::stale(bucket, meta);
                        if parent == pass.cell
                            && expired != pass.reapable_reader_pins.contains(&meta.key)
                        {
                            return Err(Error::Raced);
                        }
                        if expired {
                            reference.status = "expired";
                        }
                    }
                    Role::Former { cell, format } => return Err(Error::Format { cell, format }),
                    Role::CellData(_)
                    | Role::Head { .. }
                    | Role::Evidence { .. }
                    | Role::Retired { .. }
                    | Role::Mirror { .. }
                    | Role::CollectorLease { .. }
                    | Role::External
                    | Role::Unknown => {}
                }
                active.insert((parent, at));
                result.push(reference);
            }
            if parent == pass.cell && active != pass.referenced {
                return Err(Error::Raced);
            }
        }
        Ok(result)
    }
}

/// The skip digest alone deliberately ignores reader refreshes, recordings and the lease.
/// Compare those too. Expiry can change the result even if no object changed.
#[deny(clippy::wildcard_enum_match_arm)]
async fn check_cut(
    bucket: &impl Bucket,
    pass: &Pass,
    epoch: u64,
    first: Option<[u8; 32]>,
) -> Result<(), Error> {
    let listed = passed::list(bucket, pass.cell).await?;
    if Some(listed.digest) != first
        || listed.objects != pass.objects
        || fenced(bucket, pass.cell, epoch).await?
        || listed.objects.values().any(|meta| match layout::kind(&meta.key).role() {
            Role::Keeper(Keeper::ReaderPin { .. }) => {
                reader_pin::stale(bucket, meta) != pass.reapable_reader_pins.contains(&meta.key)
            }
            Role::Keeper(
                Keeper::Fork { .. }
                | Keeper::Ephemeral { .. }
                | Keeper::MirrorHold { .. }
                | Keeper::MirrorPin { .. },
            )
            | Role::CellData(_)
            | Role::Head { .. }
            | Role::Evidence { .. }
            | Role::Retired { .. }
            | Role::Mirror { .. }
            | Role::CollectorLease { .. }
            | Role::Former { .. }
            | Role::External
            | Role::Unknown => false,
        })
    {
        return Err(Error::Raced);
    }
    Ok(())
}
