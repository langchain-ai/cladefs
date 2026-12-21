// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Checks for conditional writes and reads when opening a bucket.

use super::*;

/// Checks that `bucket` honours the conditional writes cells rely on, with an object of its
/// own at `probe/<nonce>`, which it removes: a create where an object is fails, so does an update
/// of a version that is not the object's, and one of the object's version succeeds. cladefs: and
/// that its clock is its backend's ([`Bucket::now`], board 8467): within [`crate::clock::SKEW`] of
/// the date the backend gave the object as it was updated, as a read of it says, so that no window
/// measured against the backend's dates closes early by more ([`crate::clock::checked`]). A step
/// failing as a bucket out of reach does, `Unavailable`, says nothing of what the backend honours:
/// the probe retries on a fresh probe key (as a conditional write that failed so may or may not
/// have landed), carrying forward any Wave-2 checks already proven on earlier attempts (each
/// checks a property of the store or clock rather than a specific probe object) and backing off
/// via [`Bucket::pause`] as the bucket's requests do (TASK-699). A refusal fails it
/// at once, so that a bucket's opening and a tool's do, rather than hanging; credentials expired,
/// it goes again once a cheap request refreshed them, and fails if that one finds them expired
/// still (board 5736).
pub async fn probe(bucket: &impl Bucket, nonce: u64) -> Result<(), String> {
    probe_inner(bucket, nonce, false).await.map(|_| ())
}

/// Like [`probe`], verifying conditional writes and host clock skew in 3 serial RTTs (running the
/// clock-skew `HEAD` concurrently with the two negative CAS checks) and returning the probe object
/// key so daemon boot can delete it asynchronously off the startup critical path (board 16876).
pub async fn probe_defer_delete(bucket: &impl Bucket, nonce: u64) -> Result<String, String> {
    probe_inner(bucket, nonce, true).await
}

/// Single retry loop shared by [`probe`] and [`probe_defer_delete`]: a monotonic `attempt`
/// counter ensures retries never collide on an earlier attempt's probe key, while `failures`
/// drives [`Bucket::pause`] exponential backoff. Already-proven Wave-2 checks are preserved in
/// [`Proved`] across transient retries so flaky backends (such as zonal GCS with per-object
/// mutation cooldowns under packet loss) never discard completed checks when a single sibling
/// fails transiently. When an outage (`!progressed`, Wave 1 `Create` unreachable) ends and a
/// subsequent attempt reaches the store (`progressed`), or when an attempt proves at least one
/// previously unproven Wave-2 check (`newly_proved`), `failures` resets to `1` (50 ms); consecutive
/// attempts making no new progress (e.g. sustained `SlowDown` throttling) continue to ramp
/// `failures` so the probe still backs off under load.
pub(super) async fn probe_inner(
    bucket: &impl Bucket,
    nonce: u64,
    defer_delete: bool,
) -> Result<String, String> {
    let mut proved = Proved::default();
    let mut attempt = 0u64;
    let mut failures = 0u32;
    let mut was_unreachable = false;
    loop {
        let before = proved;
        match probe_once(bucket, nonce.wrapping_add(attempt), defer_delete, &mut proved).await {
            Probed::Answered(answer) => return answer,
            Probed::Expired(key) => {
                attempt = attempt.wrapping_add(1);
                match bucket.head(&key).await {
                    Err(error @ (Error::Expired | Error::Refused(_))) => {
                        return Err(format!("probing conditional writes at {key}: {error}"));
                    }
                    Ok(_) | Err(Error::NotFound) => {
                        failures = 0;
                        was_unreachable = false;
                        log::info!("object storage: probing: credentials expired, again");
                    }
                    // Transient error (e.g. `Unavailable`) during credential refresh HEAD: leave
                    // the backoff counter unreset and retry the probe with a fresh key.
                    Err(_) => log::info!("object storage: probing: credentials expired, again"),
                }
            }
            Probed::Unavailable { key, progressed } => {
                attempt = attempt.wrapping_add(1);
                let newly_proved = proved != before;
                if newly_proved || (progressed && was_unreachable) {
                    failures = 1;
                    was_unreachable = false;
                } else {
                    if !progressed {
                        was_unreachable = true;
                    }
                    failures = failures.saturating_add(1);
                }
                log::info!("object storage: probing conditional writes: out of reach, again");
                // Best effort: what is left of a probe is its own object, which no cell names, and
                // `cladefs-gc` deletes (`bucket::reap_probes`, board 14544).
                let _ = bucket.delete(&key).await;
                bucket.pause(failures).await;
            }
        }
    }
}

/// Which of Wave 2's four independent conditional-write / clock-skew checks have already been
/// proven on this bucket across retries of [`probe_inner`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Proved {
    again: bool,
    stale: bool,
    clock: bool,
    updated: bool,
}

enum Check {
    Passed,
    Retry(Probed),
}

/// What a probe of conditional writes found ([`probe_inner`]): a conclusive answer (probe
/// key on success, or permanent error), or the bucket out of reach at a step (`progressed` is
/// `true` once Wave 1 `Create` succeeded, proving the store is reachable again), or its
/// credentials expired, its object's key.
pub(super) enum Probed {
    Answered(Result<String, String>),
    Unavailable { key: String, progressed: bool },
    Expired(String),
}

/// A probe of conditional writes, once, as [`probe_inner`] makes it:
/// - Wave 1: `PUT probe Create`
/// - Wave 2 (unproven checks only): `PUT again Create` || `PUT stale Update(other)` || `HEAD probe`
///   || `PUT updated Update(version)`
/// - Wave 3 (when `!defer_delete`): `DELETE probe`
pub(super) async fn probe_once(
    bucket: &impl Bucket,
    nonce: u64,
    defer_delete: bool,
    proved: &mut Proved,
) -> Probed {
    let key = format!("{}{}", crate::bucket::PROBES, base32_id::Padded(nonce));
    let refused = |what: &str, result: &dyn std::fmt::Debug| {
        Probed::Answered(Err(format!(
            "the store does not honour conditional writes: {what} gave {result:?}"
        )))
    };
    // A step failing, as the store answered nothing of what it honours.
    let failed = |result: &Result<Version, Error>| match result {
        Err(Error::Unavailable) => {
            Some(Probed::Unavailable { key: key.clone(), progressed: false })
        }
        Err(Error::Expired) => Some(Probed::Expired(key.clone())),
        Err(error @ Error::Refused(_)) => {
            let refused = format!("probing conditional writes at {key}: {error}");
            Some(Probed::Answered(Err(refused)))
        }
        _ => None,
    };
    let started = std::time::Instant::now();
    let created = bucket.put(&key, bytes::Bytes::from_static(b"probe"), PutMode::Create).await;
    if let Some(failed) = failed(&created) {
        return failed;
    }
    let version = match created {
        Ok(version) => version,
        Err(error) => return Probed::Answered(Err(format!("creating {key}: {error}"))),
    };
    // No backend makes this ETag; GCS's generation 0 is no object's.
    let other =
        Version { e_tag: Some("\"cladefs-probe\"".to_owned()), version: Some("0".to_owned()) };
    // Run all remaining unproven conditional-write checks and the host-clock `HEAD` concurrently
    // in Wave 2 (2 serial RTTs total with `defer_delete`). Classify each result immediately inside
    // `try_join4` so a conclusive violation, clock skew, or refusal short-circuits even if a
    // sibling stalls or returns `Unavailable` (review 840 #4933).
    let check_again = async {
        if proved.again {
            return Ok(Check::Passed);
        }
        let res = bucket.put(&key, bytes::Bytes::from_static(b"again"), PutMode::Create).await;
        match res {
            Err(Error::AlreadyExists) => Ok(Check::Passed),
            Err(Error::Unavailable) => {
                Ok(Check::Retry(Probed::Unavailable { key: key.clone(), progressed: true }))
            }
            Err(Error::Expired) => Ok(Check::Retry(Probed::Expired(key.clone()))),
            Err(error @ Error::Refused(_)) => {
                Err(Probed::Answered(Err(format!("probing conditional writes at {key}: {error}"))))
            }
            other => Err(refused("a create where an object is", &other)),
        }
    };
    let check_stale = async {
        if proved.stale {
            return Ok(Check::Passed);
        }
        let res =
            bucket.put(&key, bytes::Bytes::from_static(b"stale"), PutMode::Update(other)).await;
        match res {
            Err(Error::Precondition) => Ok(Check::Passed),
            Err(Error::Unavailable) => {
                Ok(Check::Retry(Probed::Unavailable { key: key.clone(), progressed: true }))
            }
            Err(Error::Expired) => Ok(Check::Retry(Probed::Expired(key.clone()))),
            Err(error @ Error::Refused(_)) => {
                Err(Probed::Answered(Err(format!("probing conditional writes at {key}: {error}"))))
            }
            other => Err(refused("an update of another version", &other)),
        }
    };
    let check_clock = async {
        if proved.clock {
            return Ok(Check::Passed);
        }
        // cladefs: its clock, against the date its backend gave what it just wrote (board 8467).
        match bucket.head(&key).await {
            Ok(meta) => match crate::clock::checked(meta.modified, bucket.now(), started.elapsed())
            {
                Ok(()) => Ok(Check::Passed),
                Err(off) => Err(Probed::Answered(Err(format!("{key}: {off}")))),
            },
            Err(Error::Unavailable) => {
                Ok(Check::Retry(Probed::Unavailable { key: key.clone(), progressed: true }))
            }
            Err(Error::Expired) => Ok(Check::Retry(Probed::Expired(key.clone()))),
            Err(error) => Err(Probed::Answered(Err(format!("reading {key}: {error}")))),
        }
    };
    let check_updated = async {
        if proved.updated {
            return Ok(Check::Passed);
        }
        let res =
            bucket.put(&key, bytes::Bytes::from_static(b"updated"), PutMode::Update(version)).await;
        match res {
            Ok(_) => Ok(Check::Passed),
            Err(Error::Unavailable) => {
                Ok(Check::Retry(Probed::Unavailable { key: key.clone(), progressed: true }))
            }
            Err(Error::Expired) => Ok(Check::Retry(Probed::Expired(key.clone()))),
            Err(error @ Error::Refused(_)) => {
                Err(Probed::Answered(Err(format!("probing conditional writes at {key}: {error}"))))
            }
            other => Err(refused("an update of the object's version", &other)),
        }
    };
    match futures::future::try_join4(check_again, check_stale, check_clock, check_updated).await {
        Err(conclusive) => return conclusive,
        Ok((again, stale, clock, updated)) => {
            proved.again |= matches!(again, Check::Passed);
            proved.stale |= matches!(stale, Check::Passed);
            proved.clock |= matches!(clock, Check::Passed);
            proved.updated |= matches!(updated, Check::Passed);
            let mut unavailable = None;
            for result in [again, stale, clock, updated] {
                if let Check::Retry(retry) = result {
                    match retry {
                        expired @ Probed::Expired(_) => return expired,
                        other => {
                            if unavailable.is_none() {
                                unavailable = Some(other);
                            }
                        }
                    }
                }
            }
            if let Some(retry) = unavailable {
                return retry;
            }
        }
    }
    if defer_delete {
        return Probed::Answered(Ok(key));
    }
    match bucket.delete(&key).await {
        Ok(()) => Probed::Answered(Ok(key)),
        Err(Error::Unavailable) => {
            // Conditional writes and clock skew are already proven; probe objects are
            // self-contained and reaped by `cladefs-gc` (`bucket::reap_probes`, board 14544),
            // matching `probe_defer_delete` and `probe_inner`'s best-effort cleanup on retry.
            log::info!(
                "object storage: probing conditional writes: leaving {key} to gc after transient \
                 delete failure"
            );
            Probed::Answered(Ok(key))
        }
        Err(Error::Expired) => match bucket.head(&key).await {
            Err(error @ (Error::Expired | Error::Refused(_))) => {
                Probed::Answered(Err(format!("probing conditional writes at {key}: {error}")))
            }
            // Credentials refreshed (or transient error on refresh HEAD): conditional writes and
            // clock skew are already proven; try deleting once best-effort and leave any leftover
            // to `cladefs-gc` (`bucket::reap_probes`, board 14544) rather than restarting.
            _ => {
                // Best-effort cleanup after refresh; `cladefs-gc` reaps leftover probe objects.
                let _ = bucket.delete(&key).await;
                Probed::Answered(Ok(key))
            }
        },
        Err(error) => Probed::Answered(Err(format!("removing {key}: {error}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bucket::{ByteRange, Listing, Object, Page, Refusal};
    use std::collections::VecDeque;
    use std::sync::Mutex;

    struct ScriptedProbeBucket {
        inner: ObjectBucket,
        put_faults: Mutex<VecDeque<Option<Result<Version, Error>>>>,
        head_faults: Mutex<VecDeque<Option<Error>>>,
        delete_faults: Mutex<VecDeque<Option<Error>>>,
        pauses: Mutex<Vec<u32>>,
        creates: Mutex<Vec<String>>,
        puts: Mutex<usize>,
        heads: Mutex<usize>,
        deletes: Mutex<Vec<String>>,
    }

    impl ScriptedProbeBucket {
        fn new(
            put_faults: Vec<Option<Error>>,
            head_faults: Vec<Option<Error>>,
            delete_faults: Vec<Option<Error>>,
        ) -> Self {
            Self::with_put_outcomes(
                put_faults.into_iter().map(|fault| fault.map(Err)).collect(),
                head_faults,
                delete_faults,
            )
        }

        fn with_put_outcomes(
            put_faults: Vec<Option<Result<Version, Error>>>,
            head_faults: Vec<Option<Error>>,
            delete_faults: Vec<Option<Error>>,
        ) -> Self {
            Self {
                inner: ObjectBucket::new(Arc::new(object_store::memory::InMemory::new()), ""),
                put_faults: Mutex::new(put_faults.into()),
                head_faults: Mutex::new(head_faults.into()),
                delete_faults: Mutex::new(delete_faults.into()),
                pauses: Mutex::new(Vec::new()),
                creates: Mutex::new(Vec::new()),
                puts: Mutex::new(0),
                heads: Mutex::new(0),
                deletes: Mutex::new(Vec::new()),
            }
        }
    }

    impl Bucket for ScriptedProbeBucket {
        fn get(&self, key: &str) -> impl Future<Output = Result<Object, Error>> + Send {
            self.inner.get(key)
        }

        fn get_range(
            &self,
            key: &str,
            range: ByteRange,
        ) -> impl Future<Output = Result<Vec<u8>, Error>> + Send {
            self.inner.get_range(key, range)
        }

        fn head(&self, key: &str) -> impl Future<Output = Result<Meta, Error>> + Send {
            *self.heads.lock().unwrap() += 1;
            let fault = self.head_faults.lock().unwrap().pop_front().flatten();
            let key = key.to_owned();
            async move {
                if let Some(err) = fault {
                    return Err(err);
                }
                self.inner.head(&key).await
            }
        }

        fn list(&self, prefix: &str) -> impl Future<Output = Result<Vec<Meta>, Error>> + Send {
            self.inner.list(prefix)
        }

        fn list_delimited(
            &self,
            prefix: &str,
            page: Page<'_>,
        ) -> impl Future<Output = Result<Listing, Error>> + Send {
            self.inner.list_delimited(prefix, page)
        }

        fn put(
            &self,
            key: &str,
            bytes: crate::Bytes,
            mode: PutMode,
        ) -> impl Future<Output = Result<Version, Error>> + Send {
            *self.puts.lock().unwrap() += 1;
            let outcome = self.put_faults.lock().unwrap().pop_front().flatten();
            if matches!(mode, PutMode::Create) && bytes.as_ref() == b"probe" {
                self.creates.lock().unwrap().push(key.to_owned());
            }
            let key = key.to_owned();
            async move {
                if let Some(outcome) = outcome {
                    return outcome;
                }
                self.inner.put(&key, bytes, mode).await
            }
        }

        fn delete(&self, key: &str) -> impl Future<Output = Result<(), Error>> + Send {
            let fault = self.delete_faults.lock().unwrap().pop_front().flatten();
            self.deletes.lock().unwrap().push(key.to_owned());
            let key = key.to_owned();
            async move {
                if let Some(err) = fault {
                    return Err(err);
                }
                self.inner.delete(&key).await
            }
        }

        fn now(&self) -> u64 {
            self.inner.now()
        }

        fn pause(&self, failures: u32) -> impl Future<Output = ()> + Send {
            self.pauses.lock().unwrap().push(failures);
            std::future::ready(())
        }

        fn stopping(&self) -> impl Future<Output = ()> + Send {
            self.inner.stopping()
        }

        fn ratchet(&self) -> &formats::Ratchet {
            self.inner.ratchet()
        }

        fn ratchet_shared(&self) -> std::sync::Arc<formats::Ratchet> {
            self.inner.ratchet_shared()
        }
    }

    #[tokio::test]
    async fn probe_does_not_restart_on_transient_delete_unavailable() {
        let bucket = ScriptedProbeBucket::new(vec![], vec![], vec![Some(Error::Unavailable)]);
        probe(&bucket, 42).await.expect("transient delete failure must not discard proven probe");
        assert_eq!(bucket.creates.lock().unwrap().len(), 1, "must not re-run probe after Wave 2");
        assert!(bucket.pauses.lock().unwrap().is_empty(), "must not back off after proven probe");

        // Permanent refusal on delete (e.g. missing DeleteObject permission) still fails fast.
        let refused =
            ScriptedProbeBucket::new(vec![], vec![], vec![Some(Error::Refused(Refusal::Denied))]);
        let err = probe(&refused, 42).await.unwrap_err();
        assert!(err.contains("removing "), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn probe_handles_wave3_delete_expired_without_restarting() {
        // Wave 3 delete gets Expired, refresh HEAD succeeds, best-effort delete cleans up and the
        // proven probe succeeds without re-running Wave 1/2.
        let refreshed = ScriptedProbeBucket::new(vec![], vec![], vec![Some(Error::Expired), None]);
        probe(&refreshed, 77).await.expect("refreshed Wave 3 delete must accept proven probe");
        assert_eq!(refreshed.creates.lock().unwrap().len(), 1);
        assert_eq!(refreshed.deletes.lock().unwrap().len(), 2);
        assert!(refreshed.pauses.lock().unwrap().is_empty());
        assert!(
            refreshed.inner.list(crate::bucket::PROBES).await.unwrap().is_empty(),
            "best-effort delete after refresh should clean up probe object"
        );

        // Wave 3 delete gets Expired and refresh HEAD still returns Expired -> fails fast.
        let still_expired = ScriptedProbeBucket::new(
            vec![],
            vec![None, Some(Error::Expired)], // Wave 2 HEAD ok, Wave 3 refresh HEAD Expired
            vec![Some(Error::Expired)],
        );
        let err = probe(&still_expired, 77).await.unwrap_err();
        assert!(err.contains("probing conditional writes at"), "unexpected error: {err}");
        assert_eq!(still_expired.creates.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn probe_resets_backoff_after_outage_and_ramps_under_partial_failure() {
        // 8 consecutive Wave-1 Create outages ramp backoff to the 5 s ceiling (1..=8).
        // Attempt 9 reaches the store (Wave-1 Create succeeds), proves check_stale / check_clock /
        // check_updated, and hits Unavailable on check_again -> backoff resets to 1 (50 ms).
        // Attempts 10 & 11 re-run only the unproven check_again and fail with no new progress
        // (sustained partial failure / SlowDown) -> backoff ramps 2, 3 instead of pinning at 50 ms.
        // Attempt 12 fails Wave-1 Create -> backoff ramps to 4, then attempt 13 succeeds.
        let mut put_faults: Vec<Option<Error>> = vec![Some(Error::Unavailable); 8];
        // Attempt 9: Create ok, check_again fails, check_stale & check_updated pass and are kept.
        put_faults.extend([None, Some(Error::Unavailable), None, None]);
        // Attempts 10 & 11: Create ok, only unproven check_again runs and fails.
        for _ in 0..2 {
            put_faults.extend([None, Some(Error::Unavailable)]);
        }
        put_faults.push(Some(Error::Unavailable)); // Attempt 12 Wave-1 Create fails

        let bucket = ScriptedProbeBucket::new(put_faults, vec![], vec![]);
        probe(&bucket, 100).await.expect("probe succeeds on attempt 13");

        let pauses = bucket.pauses.lock().unwrap().clone();
        assert_eq!(
            pauses,
            vec![1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4],
            "backoff must reset once after outage recovery and ramp under sustained partial failure"
        );
        // Every retry must use a distinct probe key.
        let creates = bucket.creates.lock().unwrap().clone();
        let unique: std::collections::BTreeSet<&String> = creates.iter().collect();
        assert_eq!(creates.len(), 13);
        assert_eq!(unique.len(), 13);
        // Wave-2 HEAD ran only once (proven on attempt 9, skipped on attempts 10, 11, 13).
        assert_eq!(*bucket.heads.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn probe_preserves_proven_wave2_checks_across_retries() {
        // Each attempt proves one Wave-2 check while remaining checks fail transiently:
        // - Attempt 1: Create ok; again=Unavail, stale=Unavail, clock=Unavail, updated=ok (proved!)
        // - Attempt 2: Create ok; again=Unavail, stale=Unavail, clock=ok (proved!); updated skipped
        // - Attempt 3: Create ok; again=Unavail, stale=ok (proved!); clock & updated skipped
        // - Attempt 4: Create ok; again=Unavail (no new progress -> backoff ramps to 2)
        // - Attempt 5: Create ok; again=ok -> done!
        let put_faults = vec![
            // Attempt 1: Create, again, stale, updated
            None,
            Some(Error::Unavailable),
            Some(Error::Unavailable),
            None,
            // Attempt 2: Create, again, stale (updated skipped)
            None,
            Some(Error::Unavailable),
            Some(Error::Unavailable),
            // Attempt 3: Create, again, stale (clock & updated skipped)
            None,
            Some(Error::Unavailable),
            None,
            // Attempt 4: Create, again (stale, clock, updated skipped)
            None,
            Some(Error::Unavailable),
            // Attempt 5: Create, again
            None,
            None,
        ];
        let head_faults = vec![Some(Error::Unavailable), None];
        let bucket = ScriptedProbeBucket::new(put_faults, head_faults, vec![]);
        probe(&bucket, 300).await.expect("probe must complete by preserving proven Wave-2 checks");

        assert_eq!(bucket.creates.lock().unwrap().len(), 5);
        assert_eq!(
            *bucket.puts.lock().unwrap(),
            14,
            "already-proven Wave-2 PUTs must be skipped on subsequent retries"
        );
        assert_eq!(
            *bucket.heads.lock().unwrap(),
            2,
            "already-proven Wave-2 HEAD must be skipped on subsequent retries"
        );
        assert_eq!(
            *bucket.pauses.lock().unwrap(),
            vec![1, 1, 1, 2],
            "strict forward progress resets backoff to 1; stagnant retry ramps to 2"
        );
    }

    #[tokio::test]
    async fn probe_rejects_broken_store_on_remaining_check_after_partial_progress() {
        // Attempt 1 proves stale, clock, and updated while check_again hits Unavailable.
        // Attempt 2 runs only check_again and the broken store accepts PutMode::Create over an
        // existing key -> probe must still fail conclusively.
        let put_faults = vec![
            // Attempt 1: Create ok, check_again Unavailable, check_stale ok, check_updated ok
            None,
            Some(Err(Error::Unavailable)),
            None,
            None,
            // Attempt 2: Create ok, check_again wrongly succeeds (Ok(Version))
            None,
            Some(Ok(Version::default())),
        ];
        let bucket = ScriptedProbeBucket::with_put_outcomes(put_faults, vec![], vec![]);
        let err = probe(&bucket, 400).await.unwrap_err();
        assert!(
            err.contains(
                "the store does not honour conditional writes: a create where an object is"
            ),
            "unexpected error: {err}"
        );
        assert_eq!(bucket.creates.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn probe_expired_refresh_head_resets_backoff_only_on_answer() {
        // 3 Wave-1 Unavailable failures (pauses 1, 2, 3), then Wave-1 Expired whose refresh HEAD
        // returns Unavailable (leaves failures=3 unreset), then Wave-1 Unavailable (pause 4),
        // then Wave-1 Expired whose refresh HEAD returns NotFound (resets failures=0), then
        // Wave-1 Unavailable (pause 1), then success.
        let put_faults = vec![
            Some(Error::Unavailable),
            Some(Error::Unavailable),
            Some(Error::Unavailable),
            Some(Error::Expired),
            Some(Error::Unavailable),
            Some(Error::Expired),
            Some(Error::Unavailable),
        ];
        let head_faults = vec![Some(Error::Unavailable), None];
        let bucket = ScriptedProbeBucket::new(put_faults, head_faults, vec![]);
        probe(&bucket, 200).await.expect("probe succeeds after credential refresh");

        let pauses = bucket.pauses.lock().unwrap().clone();
        assert_eq!(pauses, vec![1, 2, 3, 4, 1]);
    }
}
