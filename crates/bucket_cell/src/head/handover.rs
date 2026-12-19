// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Publication of a group hand-over in the bucket. Before pausing, reserve
//! the source takings in increasing cell order. While reserved, only the
//! source can publish progress. After a durable peer decision, publish it
//! once on the first member and resolve that member LAST. This work can
//! outlive the pause. Recovery sees either the decision or a reservation
//! requiring the peer journal. Silence is never evidence of an abort.

use super::*;
use layout::{Decision, Transfer};

/// One currently held cell and the placement the receiver has reserved.
pub struct Member {
    pub cell: CellId,
    pub source: Held,
    pub holder: u64,
    pub token: u64,
    pub wal: Option<[u8; 16]>,
}

/// Reserve before cutover. The caller owns the source writers exclusively
/// across the CAS and replaces their held records with the returned ones.
/// Persist the unique group ID and first cell before calling. On an ambiguous
/// error, recover by that ID, never by preparing again against new ETags.
pub async fn prepare(
    bucket: &impl Bucket,
    group: [u8; 16],
    members: &[Member],
) -> Result<Vec<Held>, Error> {
    let first = members.first().ok_or(Error::Stale)?;
    if members.len() > 64 || !members.is_sorted_by(|a, b| a.cell.id < b.cell.id) {
        return Err(Error::Stale);
    }
    let roster: Vec<_> = members.iter().map(|m| (m.cell.id, m.source.head.swaps)).collect();
    let mut plans = Vec::with_capacity(members.len());
    // Preflight every home bucket. A mixed-ratchet group must change nothing.
    for member in members {
        let head = &member.source.head;
        if member.cell.tenant != first.cell.tenant || head.transfer.is_some() {
            return Err(Error::Stale);
        }
        let storage = bucket.storage_for(member.cell).await?;
        if storage < layout::STORAGE_TRANSFER {
            return Err(Error::FormatGated {
                family: "storage",
                needed: layout::STORAGE_TRANSFER,
                gated: storage,
            });
        }
        let plan = Transfer::new(group, roster.clone(), member.holder, member.token, member.wal);
        let next = Head { transfer: Some(plan), ..head.clone() };
        Record::of(&next).encode_for_storage(storage)?;
        plans.push(next);
    }
    let mut reserved = Vec::with_capacity(members.len());
    for (member, next) in members.iter().zip(plans) {
        bucket.rewritable(&layout::head(member.cell)).await;
        reserved.push(swap(bucket, member.cell, &member.source, next).await?);
    }
    Ok(reserved)
}

async fn held(bucket: &impl Bucket, cell: CellId) -> Result<Held, Error> {
    read(bucket, cell).await?.into_held()?.ok_or(Error::NoCell)
}

fn coordinator(head: &Head, first: CellId, group: [u8; 16]) -> Result<&Transfer, Error> {
    head.transfer
        .as_ref()
        .filter(|t| t.group() == group && t.members().first().is_some_and(|m| m.0 == first.id))
        .ok_or(Error::Stale)
}

/// Mirror the peer journal's **durable** outcome. Accept requires the source
/// to be quiescent and fenced locally, the target's WAL tail synced and its
/// journal committed. Abort requires proof the receiver cannot start. Only
/// the caller that owns that decision may publish it. Never decide on timeout.
pub async fn publish(
    bucket: &impl Bucket,
    first: CellId,
    group: [u8; 16],
    decision: Decision,
) -> Result<(), Error> {
    let source = held(bucket, first).await?;
    let plan = coordinator(&source.head, first, group)?;
    if let Some(previous) = plan.decision() {
        return if previous == decision { Ok(()) } else { Err(Error::Stale) };
    }
    if decision == Decision::Accept {
        for &(id, _) in plan.members().iter().skip(1) {
            let other = held(bucket, CellId { id, ..first }).await?;
            let transfer = other.head.transfer.as_ref().ok_or(Error::Stale)?;
            if transfer.group() != group || transfer.members() != plan.members() {
                return Err(Error::Stale);
            }
        }
    }
    let next = Head { transfer: Some(plan.decided(decision)), ..source.head.clone() };
    bucket.rewritable(&layout::head(first)).await;
    write_record(bucket, first, &source.read(), next, true).await.map_err(swap_error)?;
    Ok(())
}

/// Publish the chosen placements. A crash after any prefix leaves the
/// coordinator in place and every remaining member fenced. A caller finding
/// no matching reservation must check the actual placements against its
/// durable journal, never interpret disappearance as a particular outcome.
pub async fn recover(
    bucket: &impl Bucket,
    first: CellId,
    group: [u8; 16],
) -> Result<Decision, Error> {
    let anchor = held(bucket, first).await?;
    let plan = coordinator(&anchor.head, first, group)?;
    let decision = plan.decision().ok_or(Error::Stale)?;
    for &(id, before) in plan.members().iter().skip(1) {
        let cell = CellId { id, ..first };
        let old = held(bucket, cell).await?;
        match &old.head.transfer {
            Some(t) if t.group() == group && t.members() == plan.members() => {
                settle(bucket, cell, &old, t, decision).await?;
            }
            // Already settled, or the exact conditional prepare can no
            // longer land. Do not modify a later transfer of the same cell.
            _ if old.head.swaps > before => continue,
            None if decision == Decision::Abort && old.head.swaps == before => {
                // A prepare whose reply was lost could still land. Fence its
                // ETag before removing the decision on the coordinator.
                bucket.rewritable(&layout::head(cell)).await;
                swap(bucket, cell, &old, old.head.clone()).await?;
            }
            _ => return Err(Error::Stale),
        }
    }
    settle(bucket, first, &anchor, plan, decision).await?;
    Ok(decision)
}

async fn settle(
    bucket: &impl Bucket,
    cell: CellId,
    old: &Held,
    transfer: &Transfer,
    decision: Decision,
) -> Result<(), Error> {
    let mut next = Head { transfer: None, ..old.head.clone() };
    if decision == Decision::Accept {
        let (holder, token, wal) = transfer.target();
        next.epoch = next.epoch.checked_add(1).ok_or(Error::Stale)?;
        next.holder = holder;
        next.token = token;
        next.wal = wal;
        if next.state.is_some() {
            next.legacy = None;
        }
    }
    bucket.rewritable(&layout::head(cell)).await;
    write_record(bucket, cell, &old.read(), next, true).await.map_err(swap_error)?;
    Ok(())
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use crate::object_bucket::ObjectBucket;
    use std::sync::Arc;

    #[tokio::test]
    async fn one_decision_survives_each_prefix_of_publication() {
        for decision in [Decision::Abort, Decision::Accept] {
            for prefix in 0..=2 {
                let store = Arc::new(object_store::memory::InMemory::new());
                let open = || {
                    ObjectBucket::new(store.clone(), "")
                        .with_ratchet(Arc::new(formats::Ratchet::current()))
                };
                let bucket = open();
                let source_wal = layout::new_wal_uuid_v7();
                let target_wal = layout::new_wal_uuid_v7();
                let mut members = Vec::new();
                for (n, kind) in [(1, Kind::Disk), (2, Kind::Memory), (3, Kind::Sqlite)] {
                    let cell = layout::test_cell(n);
                    let durable = kind != Kind::Memory;
                    crate::lifecycle::create(&bucket, cell, 1).await.unwrap();
                    let mut source = take(
                        &bucket,
                        cell,
                        read(&bucket, cell).await.unwrap(),
                        &Taking {
                            holder: n,
                            token: 20,
                            kind: Some(kind),
                            level: Some(if durable {
                                layout::Fsync::Wal
                            } else {
                                layout::Fsync::Ordered
                            }),
                            wal: durable.then_some(source_wal),
                            ..Taking::default()
                        },
                    )
                    .await
                    .unwrap();
                    if durable {
                        let attached = Head { wal: Some(source_wal), ..source.head.clone() };
                        source = swap(&bucket, cell, &source, attached).await.unwrap();
                    }
                    members.push(Member {
                        cell,
                        source,
                        holder: 100 + n,
                        token: 21,
                        wal: durable.then_some(target_wal),
                    });
                }
                let group = [7; 16];
                let first = members[0].cell;
                let reserved = prepare(&bucket, group, &members).await.unwrap();
                assert!(matches!(recover(&bucket, first, group).await, Err(Error::Stale)));
                for member in &members {
                    let source = &member.source.head;
                    crate::states::count(&bucket, member.cell, (source.epoch, source.holder))
                        .await
                        .unwrap();
                }
                publish(&bucket, first, group, decision).await.unwrap();
                for member in &members {
                    let source = &member.source.head;
                    let counted =
                        crate::states::count(&bucket, member.cell, (source.epoch, source.holder))
                            .await;
                    match decision {
                        Decision::Accept => assert!(
                            matches!(counted, Err(Error::Fenced)),
                            "source still counts {}",
                            member.cell
                        ),
                        Decision::Abort => counted.unwrap(),
                    }
                }
                let contrary = match decision {
                    Decision::Accept => Decision::Abort,
                    Decision::Abort => Decision::Accept,
                };
                assert!(matches!(
                    publish(&bucket, first, group, contrary).await,
                    Err(Error::Stale)
                ));
                for (member, old) in members.iter().zip(&reserved).skip(1).take(prefix) {
                    settle(
                        &bucket,
                        member.cell,
                        old,
                        old.head.transfer.as_ref().unwrap(),
                        decision,
                    )
                    .await
                    .unwrap();
                }
                drop(reserved);
                drop(bucket);
                let restarted = open();
                assert_eq!(recover(&restarted, first, group).await.unwrap(), decision);
                for member in members {
                    let now = held(&restarted, member.cell).await.unwrap().head;
                    assert!(now.transfer.is_none());
                    let old = member.source.head;
                    let expected = match decision {
                        Decision::Accept => {
                            (old.epoch + 1, member.holder, member.token, member.wal)
                        }
                        Decision::Abort => (old.epoch, old.holder, old.token, old.wal),
                    };
                    assert_eq!((now.epoch, now.holder, now.token, now.wal), expected);
                    if decision == Decision::Accept {
                        assert!(matches!(
                            check_takeable_for(
                                member.cell,
                                &now,
                                old.token,
                                None,
                                false,
                                old.wal,
                                true
                            ),
                            Err(Error::Stale)
                        ));
                    }
                }
            }
        }
    }
}
