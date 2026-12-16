// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Locating blobs and checking hints.

use super::*;
use futures::StreamExt as _;

impl Cas {
    /// What is known of where each of `shas` is: this host's index's, and, unless that says where
    /// in the bucket it is, its owner's, if another host: each blob asked of it once, its answer
    /// every place it is wanted's (review 501 finding 3163). In their order.
    pub(super) async fn locate(&self, shas: Vec<Sha>) -> Vec<Option<Located>> {
        let mut located: Vec<Option<Located>> =
            shas.iter().map(|sha| self.located_here(sha)).collect();
        let mut by_owner: HashMap<String, BTreeMap<Sha, Vec<usize>>> = HashMap::new();
        for (at, sha) in shas.iter().enumerate() {
            if located[at].as_ref().is_some_and(|here| here.remote.is_some()) {
                continue;
            }
            if let Some(owner) = self.other_owner(sha) {
                by_owner.entry(owner).or_default().entry(*sha).or_default().push(at);
            }
        }
        let asked = by_owner.into_iter().map(|(owner, wanted)| async move {
            let Some(mut guard) = self.admit_peer(&owner) else {
                return (wanted, Vec::new());
            };
            if let Err(err) = self.ensure_peer_site(&owner, &mut guard).await {
                guard.failed(self, err);
                return (wanted, Vec::new());
            }
            let shas: Vec<Sha> = wanted.keys().copied().collect();
            let mut answers = Vec::new();
            for chunk in shas.chunks(MOST_PEER_DIGESTS) {
                match peer::locate(self, &owner, guard.peer_gen(), chunk).await {
                    Ok((found, verified_inc)) => {
                        if verified_inc.is_some() {
                            guard.mark_site_verified(verified_inc);
                        }
                        answers.extend(found);
                    }
                    Err(err) => {
                        guard.failed(self, err);
                        return (wanted, answers);
                    }
                }
            }
            guard.succeeded();
            (wanted, answers)
        });
        for (wanted, answers) in futures::future::join_all(asked).await {
            for (sha, location) in answers {
                // An answer of a blob not asked is none.
                let Some(ats) = wanted.get(&sha) else { continue };
                // Drop peer-returned coordinates already retired locally (either per-blob or via
                // `retired_packs`) BEFORE both hint caching and returning `Located`, so
                // unconfirmed `FindMissingBlobs` never suppresses a repair upload on a peer's
                // stale pack coordinate (board 16054 / review 565 #3633).
                let live_remote = location.remote.filter(|remote| !self.is_retired(&sha, remote));
                if let Some(remote) = &live_remote {
                    self.learn_hint(sha, remote.clone());
                }
                for at in ats {
                    let known = located[*at].get_or_insert_with(|| Located {
                        size: location.size,
                        ..Located::default()
                    });
                    known.data = known.data.take().or_else(|| location.data.clone());
                    known.remote = known.remote.take().or_else(|| live_remote.clone());
                    add_holders(&mut known.holders, &location.holders);
                }
            }
        }
        located
    }

    /// What this host's index says of where `sha` is, if anywhere (excluding retired packs;
    /// review 564 #3628).
    pub(super) fn located_here(&self, sha: &Sha) -> Option<Located> {
        let index = self.index.lock().unwrap();
        let retired_packs = self.retired_packs.lock().unwrap();
        let entry = index.peek(sha).filter(|entry| entry.live_anywhere(&retired_packs))?;
        Some(Located {
            size: entry.size,
            data: None,
            remote: entry.live_in_bucket(&retired_packs).cloned(),
            holders: entry.holders.clone(),
        })
    }

    /// Reads, and checks, each of `wanted` the bucket holds as a peer says alone: the place it was
    /// read at counts as the bucket's say-so then, and one it isn't at is forgotten
    /// ([`remote::read`]).
    pub(super) async fn check_hints(&self, wanted: &[Digest]) {
        let hinted: Vec<(Digest, Remote)> = {
            let index = self.index.lock().unwrap();
            let retired_packs = self.retired_packs.lock().unwrap();
            let hinted = wanted.iter().filter_map(|digest| {
                let entry = index
                    .peek(&digest.sha)
                    .filter(|entry| entry.live_remote(&retired_packs).is_none())?;
                Some((*digest, entry.live_hinted(&retired_packs).cloned()?))
            });
            hinted.collect()
        };
        let mut reading = Vec::with_capacity(hinted.len());
        for (digest, remote) in hinted {
            reading.push(async move {
                // Verified, it is noted (without materializing multi-GiB raw blobs; review 861
                // #5042); not there, forgotten; the bucket out of reach, checked again next time.
                if let Err(err) = remote::verify(self, &digest, &remote).await {
                    log::warn!("cladefsd: CAS: checking where a peer says a blob is: {err}");
                }
            });
        }
        futures::stream::iter(reading).buffer_unordered(HINTS_AT_ONCE).collect::<Vec<()>>().await;
    }
}
