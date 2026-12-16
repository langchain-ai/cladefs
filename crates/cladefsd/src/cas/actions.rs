// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Storing and retrieving action results.

use super::*;

impl Cas {
    /// `outputs`, each with where in the bucket it is, as the bucket says: where this host's index
    /// says now, of the output's length (review 509 finding 3225); or, the index saying nowhere,
    /// where `outputs` says, unless a read found it isn't there since (review 509 finding 3221,
    /// review 562 #3607, review 563 #3623, review 622 #3923).
    pub(super) fn outputs_known(&self, outputs: &[Output]) -> Vec<Output> {
        let index = self.index.lock().unwrap();
        let retired = self.retired.lock().unwrap();
        let retired_packs = self.retired_packs.lock().unwrap();
        let replaced_packs = self.replaced_packs.lock().unwrap();
        let pending_reconcile = self.pending_reconcile_packs.lock().unwrap();
        Self::outputs_known_in(
            &index,
            &retired,
            &retired_packs,
            &replaced_packs,
            &pending_reconcile,
            outputs,
        )
    }

    pub(super) fn outputs_known_in(
        index: &DigestIndex,
        retired: &Bounded<(Sha, Remote), RetireReason>,
        retired_packs: &RetiredPacks,
        replaced_packs: &ReplacedPacks,
        pending_reconcile: &HashSet<Arc<str>>,
        outputs: &[Output],
    ) -> Vec<Output> {
        let is_retired = |sha: &Sha, remote: &Remote| {
            retired.peek(&(*sha, remote.clone())).is_some()
                || retired_packs.peek(&remote.key).is_some()
                || replaced_packs.rejects(*sha, remote)
                || pending_reconcile.contains(&remote.key)
        };
        let at = |output: &Output| {
            let entry = index.peek(&output.sha);
            let remote =
                entry.filter(|entry| entry.remote_verified).and_then(|entry| entry.remote.as_ref());
            if let Some(remote) = remote
                .filter(|remote| remote.stored.raw_len == output.size)
                .filter(|remote| !is_retired(&output.sha, remote))
            {
                return Some((Arc::clone(&remote.key), remote.stored));
            }
            let (key, stored) = output.at.as_ref()?;
            let said = Remote { key: Arc::clone(key), stored: *stored };
            let retired_hit = entry.is_some_and(|entry| entry.is_retired_coord(&said))
                || is_retired(&output.sha, &said);
            (stored.raw_len == output.size && !retired_hit).then_some((said.key, said.stored))
        };
        outputs
            .iter()
            .map(|output| Output { sha: output.sha, size: output.size, at: at(output) })
            .collect()
    }

    /// Keeps the result of the action `action`: here, at its owner, and, once its outputs are, in
    /// the bucket. FAILED_PRECONDITION if an output is found nowhere.
    pub(crate) async fn put_action(
        self: &Arc<Self>,
        action: Sha,
        result: Vec<u8>,
        outputs: &[Digest],
    ) -> Result<(), Status> {
        let (admission, kept) = self.resolve_and_admit(outputs, result).await?;
        self.actions.lock().unwrap().insert(action, Arc::clone(&kept));
        if let Some(owner) = self.other_owner(&action)
            && let Some(mut guard) = self.admit_peer(&owner)
        {
            match self.ensure_peer_site(&owner, &mut guard).await {
                Ok(()) => {
                    match peer::put_action(self, &owner, guard.peer_gen(), &action, &kept).await {
                        Ok(()) => guard.succeeded(),
                        Err(err) => guard.failed(self, err),
                    }
                }
                Err(err) => guard.failed(self, err),
            }
        }
        admission.publish(action);
        Ok(())
    }

    /// Keeps the result of `action` a peer gave this host, its owner: where it says its outputs
    /// are in the bucket a peer's say-so.
    pub(crate) fn keep_action(&self, action: Sha, kept: ActionResult) {
        self.learn_outputs(&kept.outputs);
        self.actions.lock().unwrap().insert(action, Arc::new(kept));
    }

    /// Notes where in the bucket each of `outputs` says it lives as an unverified hint rather than
    /// an authoritative remote coordinate: `get_action`'s subsequent `find_missing(..., true)`
    /// checks already-indexed manifests with zero extra GETs and range-verifies any unindexed
    /// coordinate before promoting it, so an old action wrapper from before a pack replacement can
    /// never restore a stale coordinate after restart (board 16140, review 623 #3930).
    pub(super) fn learn_outputs(&self, outputs: &[Output]) {
        for output in outputs {
            if let Some((key, stored)) = &output.at {
                let remote = Remote { key: Arc::clone(key), stored: *stored };
                self.learn_hint(output.sha, remote);
            }
        }
    }

    /// The result of `action` this host holds, if any.
    pub(crate) fn held_action(&self, action: &Sha) -> Option<Arc<ActionResult>> {
        self.actions.lock().unwrap().get(action).cloned()
    }

    /// The result of `action`: this host's, its owner's, or the bucket's; none if none of them has
    /// one, or one of its outputs is found nowhere (a result whose outputs are lost is no result),
    /// those held by peers alone asked whether they hold them still.
    pub(crate) async fn get_action(
        self: &Arc<Self>,
        action: Sha,
    ) -> Result<Option<Arc<ActionResult>>, Status> {
        let mut found = self.held_action(&action);
        if found.is_none()
            && let Some(owner) = self.other_owner(&action)
            && let Some(mut guard) = self.admit_peer(&owner)
        {
            match self.ensure_peer_site(&owner, &mut guard).await {
                Ok(()) => match peer::get_action(self, &owner, guard.peer_gen(), &action).await {
                    Ok(kept) => {
                        guard.succeeded();
                        found = kept.map(Arc::new);
                    }
                    Err(err) => guard.failed(self, err),
                },
                Err(err) => guard.failed(self, err),
            }
        }
        if found.is_none() {
            found = remote::get_action(self, &action).await?.map(Arc::new);
        }
        let Some(found) = found else { return Ok(None) };
        self.learn_outputs(&found.outputs);
        let outputs: Vec<Digest> = found
            .outputs
            .iter()
            .map(|output| Digest { sha: output.sha, size: output.size })
            .collect();
        if !self.find_missing(&outputs, true).await?.is_empty() {
            return Ok(None);
        }
        self.actions.lock().unwrap().insert(action, Arc::clone(&found));
        Ok(Some(found))
    }
}
