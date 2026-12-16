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
/// the probe begins again, with an object of its own anew, as a conditional write that failed so
/// may or may not have landed, backing off as the bucket's requests do (TASK-699). A refusal fails it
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

/// Single retry loop shared by [`probe`] and [`probe_defer_delete`] with one monotonic `failures`
/// counter so retries across create, conditional checks, update, and delete never collide on an
/// earlier attempt's probe key.
pub(super) async fn probe_inner(
    bucket: &impl Bucket,
    nonce: u64,
    defer_delete: bool,
) -> Result<String, String> {
    let mut failures = 0u32;
    loop {
        match probe_once(bucket, nonce.wrapping_add(failures.into()), defer_delete).await {
            Probed::Answered(answer) => return answer,
            Probed::Expired(key) => {
                failures = failures.saturating_add(1);
                match bucket.head(&key).await {
                    Err(error @ (Error::Expired | Error::Refused(_))) => {
                        return Err(format!("probing conditional writes at {key}: {error}"));
                    }
                    _ => log::info!("object storage: probing: credentials expired, again"),
                }
            }
            Probed::Unavailable(key) => {
                failures = failures.saturating_add(1);
                log::info!("object storage: probing conditional writes: out of reach, again");
                // Best effort: what is left of a probe is its own object, which no cell names, and
                // `cladefs-gc` deletes (`bucket::reap_probes`, board 14544).
                let _ = bucket.delete(&key).await;
                tokio::time::sleep(backoff(failures)).await;
            }
        }
    }
}

/// What a probe of conditional writes found ([`probe_inner`]): a conclusive answer (probe
/// key on success, or permanent error), or the bucket out of reach at a step, or its
/// credentials expired, its object's key.
pub(super) enum Probed {
    Answered(Result<String, String>),
    Unavailable(String),
    Expired(String),
}

/// A probe of conditional writes, once, as [`probe_inner`] makes it:
/// - Wave 1: `PUT probe Create`
/// - Wave 2: `PUT again Create` || `PUT stale Update(other)` || `HEAD probe` || `PUT updated Update(version)`
/// - Wave 3 (when `!defer_delete`): `DELETE probe`
pub(super) async fn probe_once(bucket: &impl Bucket, nonce: u64, defer_delete: bool) -> Probed {
    let key = format!("{}{}", crate::bucket::PROBES, base32_id::Padded(nonce));
    let refused = |what: &str, result: &dyn std::fmt::Debug| {
        Probed::Answered(Err(format!(
            "the store does not honour conditional writes: {what} gave {result:?}"
        )))
    };
    // A step failing, as the store answered nothing of what it honours.
    let failed = |result: &Result<Version, Error>| match result {
        Err(Error::Unavailable) => Some(Probed::Unavailable(key.clone())),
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
    // On backends without per-key rewrite pacing (S3, R2, Azure, File, Memory), run all three
    // conditional-write checks and the host-clock `HEAD` concurrently in Wave 2 (2 serial RTTs
    // total with `defer_delete`). On rewrite-paced buckets (GCS's 1 write/s per key), `Rewrites`
    // serializes same-key PUTs anyway, so keep `check_updated` after Wave 2 to avoid wasting an
    // extra 1s write slot when a negative check hits a transient failure. Classify each result
    // immediately inside `try_join*` so a conclusive violation, clock skew, or refusal
    // short-circuits even if a sibling stalls or returns `Unavailable` (review 840 #4933).
    let check_again = async {
        let res = bucket.put(&key, bytes::Bytes::from_static(b"again"), PutMode::Create).await;
        match res {
            Err(Error::AlreadyExists) => Ok(None),
            Err(Error::Unavailable) => Ok(Some(Probed::Unavailable(key.clone()))),
            Err(Error::Expired) => Ok(Some(Probed::Expired(key.clone()))),
            Err(error @ Error::Refused(_)) => {
                Err(Probed::Answered(Err(format!("probing conditional writes at {key}: {error}"))))
            }
            other => Err(refused("a create where an object is", &other)),
        }
    };
    let check_stale = async {
        let res =
            bucket.put(&key, bytes::Bytes::from_static(b"stale"), PutMode::Update(other)).await;
        match res {
            Err(Error::Precondition) => Ok(None),
            Err(Error::Unavailable) => Ok(Some(Probed::Unavailable(key.clone()))),
            Err(Error::Expired) => Ok(Some(Probed::Expired(key.clone()))),
            Err(error @ Error::Refused(_)) => {
                Err(Probed::Answered(Err(format!("probing conditional writes at {key}: {error}"))))
            }
            other => Err(refused("an update of another version", &other)),
        }
    };
    let check_clock = async {
        // cladefs: its clock, against the date its backend gave what it just wrote (board 8467).
        match bucket.head(&key).await {
            Ok(meta) => match crate::clock::checked(meta.modified, bucket.now(), started.elapsed())
            {
                Ok(()) => Ok(None),
                Err(off) => Err(Probed::Answered(Err(format!("{key}: {off}")))),
            },
            Err(Error::Unavailable) => Ok(Some(Probed::Unavailable(key.clone()))),
            Err(Error::Expired) => Ok(Some(Probed::Expired(key.clone()))),
            Err(error) => Err(Probed::Answered(Err(format!("reading {key}: {error}")))),
        }
    };
    let check_updated = async {
        let res =
            bucket.put(&key, bytes::Bytes::from_static(b"updated"), PutMode::Update(version)).await;
        match res {
            Ok(_) => Ok(None),
            Err(Error::Unavailable) => Ok(Some(Probed::Unavailable(key.clone()))),
            Err(Error::Expired) => Ok(Some(Probed::Expired(key.clone()))),
            Err(error @ Error::Refused(_)) => {
                Err(Probed::Answered(Err(format!("probing conditional writes at {key}: {error}"))))
            }
            other => Err(refused("an update of the object's version", &other)),
        }
    };
    if bucket.rewrites_spaced() {
        match futures::future::try_join3(check_again, check_stale, check_clock).await {
            Err(conclusive) => return conclusive,
            Ok((Some(retry), _, _)) | Ok((_, Some(retry), _)) | Ok((_, _, Some(retry))) => {
                return retry;
            }
            Ok((None, None, None)) => {}
        }
        match check_updated.await {
            Err(conclusive) => return conclusive,
            Ok(Some(retry)) => return retry,
            Ok(None) => {}
        }
    } else {
        match futures::future::try_join4(check_again, check_stale, check_clock, check_updated).await
        {
            Err(conclusive) => return conclusive,
            Ok((Some(retry), _, _, _))
            | Ok((_, Some(retry), _, _))
            | Ok((_, _, Some(retry), _))
            | Ok((_, _, _, Some(retry))) => {
                return retry;
            }
            Ok((None, None, None, None)) => {}
        }
    }
    if defer_delete {
        return Probed::Answered(Ok(key));
    }
    match bucket.delete(&key).await {
        Err(Error::Unavailable | Error::Expired) => Probed::Unavailable(key),
        Ok(()) => Probed::Answered(Ok(key)),
        Err(error) => Probed::Answered(Err(format!("removing {key}: {error}"))),
    }
}
