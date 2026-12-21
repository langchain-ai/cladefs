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
        let storage = bucket.ratchet().storage();
        layout::format_for_storage(storage)?;
        let needed = if head.wal_peer.is_some()
            || (head.level == Some(layout::Fsync::Wal)
                && head.wal.is_none()
                && member.wal.is_none())
        {
            layout::STORAGE_PEER_WAL
        } else if head.ephemeral_owner.is_some() || head.promoting.is_some() {
            layout::STORAGE_EPHEMERAL_HEAD
        } else {
            layout::STORAGE_TRANSFER
        };
        if storage < needed {
            return Err(Error::FormatGated { family: "storage", needed, gated: storage });
        }
        let plan = Transfer::new(group, roster.clone(), member.holder, member.token, member.wal);
        let next = Head { transfer: Some(plan), ..head.clone() };
        Record::of(&next).encode_for_storage(storage)?;
        plans.push(next);
    }
    let mut reserved = Vec::with_capacity(members.len());
    for (member, next) in members.iter().zip(plans) {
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
                swap(bucket, cell, &old, old.head.clone()).await?;
            }
            _ => return Err(Error::Stale),
        }
    }
    settle(bucket, first, &anchor, plan, decision).await?;
    Ok(decision)
}

/// Atomically decides and settles a single-member handover in one `<C>head` CAS:
/// - On `Decision::Accept`, moves `ephemeral_owner` or `promoting` to `target_incarnation` (or
///   advances persistent `(epoch, holder, token, wal)`) and clears `transfer = None`.
/// - On `Decision::Abort`, clears `transfer = None` while leaving ownership unchanged.
///
/// If a competing CAS already resolved the transfer, re-reads `<C>head` and reports the winning
/// outcome when unambiguous (e.g., if `Decision::Abort` raced with the target's `Decision::Accept`
/// and ownership moved to `expected_target_inc`, returns `Ok(Decision::Accept)`).
pub async fn resolve_single(
    bucket: &impl Bucket,
    cell: CellId,
    group: [u8; 16],
    decision: Decision,
    expected_source_inc: u64,
    expected_target_inc: u64,
) -> Result<Decision, Error> {
    let old = held(bucket, cell).await?;
    let Some(transfer) = old.head.transfer.as_ref() else {
        if old.head.ephemeral_owner == Some(expected_target_inc)
            || old.head.promoting == Some(expected_target_inc)
        {
            return Ok(Decision::Accept);
        }
        if old.head.ephemeral_owner == Some(expected_source_inc)
            || old.head.promoting == Some(expected_source_inc)
        {
            return Ok(Decision::Abort);
        }
        return Err(Error::Stale);
    };
    if transfer.group() != group
        || transfer.members().len() != 1
        || transfer.members()[0].0 != cell.id
    {
        return Err(Error::Stale);
    }
    if let Some(previous) = transfer.decision() {
        settle(bucket, cell, &old, transfer, previous).await?;
        return Ok(previous);
    }
    match settle(bucket, cell, &old, transfer, decision).await {
        Ok(()) => Ok(decision),
        Err(Error::Fenced) => {
            let now = held(bucket, cell).await?.head;
            if let Some(t) = now.transfer.as_ref().filter(|t| t.group() == group)
                && let Some(decided) = t.decision()
            {
                return Ok(decided);
            }
            if now.transfer.is_none() {
                if now.ephemeral_owner == Some(expected_target_inc)
                    || now.promoting == Some(expected_target_inc)
                {
                    return Ok(Decision::Accept);
                }
                if now.ephemeral_owner == Some(expected_source_inc)
                    || now.promoting == Some(expected_source_inc)
                {
                    return Ok(Decision::Abort);
                }
            }
            Err(Error::Fenced)
        }
        Err(err) => Err(err),
    }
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
        if next.ephemeral_owner.is_some() {
            next.ephemeral_owner = Some(transfer.target_incarnation());
        } else if next.promoting.is_some() {
            next.promoting = Some(transfer.target_incarnation());
            next.token = 0;
        } else {
            let (holder, token, wal) = transfer.target();
            next.epoch = next.epoch.checked_add(1).ok_or(Error::Stale)?;
            next.holder = holder;
            next.token = token;
            next.wal = wal;
            // Preserve `next.wal_peer` across handover Accept (review #1540 #6492) so the backup
            // peer continues protecting un-uploaded commits until the destination uploads and
            // clears `wal_peer` (`upload_before_clear`).
            if next.state.is_some() {
                next.legacy = None;
            }
        }
    }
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

    #[tokio::test]
    async fn ephemeral_and_promoting_handover_moves_incarnation_or_aborts() {
        for decision in [Decision::Abort, Decision::Accept] {
            for promoting in [false, true] {
                let store = Arc::new(object_store::memory::InMemory::new());
                let bucket = ObjectBucket::new(store, "")
                    .with_ratchet(Arc::new(formats::Ratchet::current()));
                let cell = layout::test_cell(9);
                crate::lifecycle::create_ephemeral(&bucket, cell, 7, Kind::Disk, 101, None)
                    .await
                    .unwrap();
                if promoting {
                    let keys = crate::lifecycle::PromoteKeys {
                        owner: 7,
                        kek: None,
                        deks: Vec::new(),
                        inherited: Vec::new(),
                    };
                    crate::lifecycle::promote_ephemeral(
                        &bucket,
                        cell,
                        Kind::Disk,
                        None,
                        101,
                        &keys,
                    )
                    .await
                    .unwrap();
                }
                let source = held(&bucket, cell).await.unwrap();
                let group = [0xab; 16];
                prepare(
                    &bucket,
                    group,
                    &[Member { cell, source, holder: 202, token: 0, wal: None }],
                )
                .await
                .unwrap();
                // Cannot promote or delete while handover is pending.
                assert!(matches!(
                    crate::lifecycle::delete_ephemeral(&bucket, cell, 101, 7).await,
                    Err(Error::Stale)
                ));
                let outcome =
                    resolve_single(&bucket, cell, group, decision, 101, 202).await.unwrap();
                assert_eq!(outcome, decision);
                let now = held(&bucket, cell).await.unwrap().head;
                assert!(now.transfer.is_none());
                let expected = match decision {
                    Decision::Accept => 202,
                    Decision::Abort => 101,
                };
                if promoting {
                    assert_eq!(now.promoting, Some(expected));
                    assert_eq!(now.ephemeral_owner, None);
                } else {
                    assert_eq!(now.ephemeral_owner, Some(expected));
                    assert_eq!(now.promoting, None);
                }
            }
        }
    }

    #[tokio::test]
    async fn peer_wal_handover_refuses_stale_storage_11_ratchet_without_corrupting_head() {
        use formats::gates::{CURRENT_REMOVED_FXFS, Gates};

        let store = Arc::new(object_store::memory::InMemory::new());
        let v12_bucket = ObjectBucket::new(store.clone(), "")
            .with_ratchet(Arc::new(formats::Ratchet::current()));
        let stale_v11_ratchet = Arc::new(
            formats::Ratchet::from_gates(Gates {
                storage: layout::STORAGE_EPHEMERAL_HEAD,
                removed_fxfs: CURRENT_REMOVED_FXFS,
            })
            .unwrap(),
        );
        let stale_v11_bucket = ObjectBucket::new(store.clone(), "").with_ratchet(stale_v11_ratchet);

        let cell = layout::test_cell(44);
        crate::lifecycle::create(&v12_bucket, cell, 10).await.unwrap();
        let found = read(&v12_bucket, cell).await.unwrap();
        let source = take(
            &v12_bucket,
            cell,
            found,
            &Taking {
                holder: 10,
                token: 1,
                kind: Some(Kind::Disk),
                level: Some(layout::Fsync::Wal),
                peer_wal_enabled: true,
                ..Taking::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(source.head.level, Some(layout::Fsync::Wal));
        assert!(source.head.wal.is_none());
        assert!(source.head.wal_peer.is_none());

        let group = [0x44; 16];
        // Direct encode_for_storage(11) must refuse rather than emitting a corrupt format-43 head.
        let plan = Transfer::new(group, vec![(cell.id, source.head.swaps)], 20, 2, None);
        let candidate = Head { transfer: Some(plan), ..source.head.clone() };
        assert!(matches!(
            Record::of(&candidate).encode_for_storage(layout::STORAGE_EPHEMERAL_HEAD),
            Err(Error::FormatGated {
                needed: layout::STORAGE_PEER_WAL,
                gated: layout::STORAGE_EPHEMERAL_HEAD,
                ..
            })
        ));

        // 1. Stale storage=11 host calling `prepare` must fail FormatGated and leave head intact.
        assert!(matches!(
            prepare(
                &stale_v11_bucket,
                group,
                &[Member { cell, source: source.clone(), holder: 20, token: 2, wal: None }],
            )
            .await,
            Err(Error::FormatGated {
                needed: layout::STORAGE_PEER_WAL,
                gated: layout::STORAGE_EPHEMERAL_HEAD,
                ..
            })
        ));
        assert!(held(&v12_bucket, cell).await.unwrap().head.transfer.is_none());

        // 2. A storage=12 host prepares the Peer WAL handover; a stale storage=11 host attempting
        //    `publish` must fail FormatGated instead of downgrading the pending head to format 43.
        prepare(&v12_bucket, group, &[Member { cell, source, holder: 20, token: 2, wal: None }])
            .await
            .unwrap();
        assert!(matches!(
            publish(&stale_v11_bucket, cell, group, Decision::Accept).await,
            Err(Error::FormatGated {
                needed: layout::STORAGE_PEER_WAL,
                gated: layout::STORAGE_EPHEMERAL_HEAD,
                ..
            })
        ));
        // Head remains readable and valid; storage=12 host can still publish and settle cleanly.
        publish(&v12_bucket, cell, group, Decision::Accept).await.unwrap();
        assert_eq!(recover(&v12_bucket, cell, group).await.unwrap(), Decision::Accept);
        let final_head = held(&v12_bucket, cell).await.unwrap().head;
        assert!(final_head.transfer.is_none());
        assert_eq!((final_head.holder, final_head.token), (20, 2));
    }
}
