// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: writes of a `gs://` bucket's objects (doc-34), all through `BidiWriteObject`: an
//! object written whole ([`put`]), staged and moved atomically in a zonal bucket whose objects
//! are appendable.
//!
//! A write a frontend redirects (`ABORTED`, with a `BidiWriteObjectRedirectedError`) is made
//! again with the routing token it names, a few times at most.

use super::{Gcs, Layout, MAX_WRITE_CHUNK, STORE, failed, generation_of, v2};
use bytes::Bytes;
use futures::StreamExt as _;
use object_store::path::Path;
use object_store::{PutMode, PutPayload};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// How many times a write a frontend redirects is made again.
const REDIRECTS: usize = 3;

/// A write's precondition, as Cloud Storage takes it: on the object's generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Whatever is there.
    Overwrite,
    /// No object: generation 0.
    Create,
    /// The object of this generation.
    Update(i64),
}

impl Mode {
    /// `mode` as Cloud Storage takes it. An update of a version naming no generation is of no
    /// object's, refused at once as a failed precondition.
    pub(crate) fn of(mode: &PutMode) -> object_store::Result<Self> {
        Ok(match mode {
            PutMode::Overwrite => Mode::Overwrite,
            PutMode::Create => Mode::Create,
            PutMode::Update(version) => {
                let generation = generation_of(version.version.as_deref())
                    .or_else(|| generation_of(version.e_tag.as_deref()));
                // Generation 0 is no object's: a write on its condition would create one, which an
                // update must never (review 784 #4679).
                match generation.filter(|&generation| generation != 0) {
                    Some(generation) => Mode::Update(generation),
                    None => {
                        return Err(object_store::Error::Precondition {
                            path: String::new(),
                            source: format!(
                                "an update of {version:?}, which names no object's generation"
                            )
                            .into(),
                        });
                    }
                }
            }
        })
    }

    fn generation_match(self) -> Option<i64> {
        match self {
            Mode::Overwrite => None,
            Mode::Create => Some(0),
            Mode::Update(generation) => Some(generation),
        }
    }

    /// What a write of this mode failing with `status` means: an object there, refusing a
    /// create; another version, or none, refusing an update.
    fn failed(self, status: tonic::Status, path: &Path) -> object_store::Error {
        use tonic::Code;
        let source: Box<dyn std::error::Error + Send + Sync> = Box::new(status.clone());
        match (self, status.code()) {
            (Mode::Create, Code::FailedPrecondition | Code::AlreadyExists) => {
                object_store::Error::AlreadyExists { path: path.to_string(), source }
            }
            (Mode::Update(_), Code::FailedPrecondition | Code::NotFound) => {
                object_store::Error::Precondition { path: path.to_string(), source }
            }
            _ => failed(status, path),
        }
    }
}

/// The CRC32C of `bytes`, as Cloud Storage checks what it is sent.
fn crc32c(bytes: &[u8]) -> u32 {
    crc_fast::checksum(crc_fast::CrcAlgorithm::Crc32Iscsi, bytes) as u32
}

/// `bytes` as the data messages of a write from `offset`, each of [`MAX_WRITE_CHUNK`] bytes at
/// most, each checksummed: one message of no data for none.
fn chunks(offset: i64, payload: &[Bytes]) -> Vec<(i64, v2::ChecksummedData)> {
    let mut chunks = Vec::new();
    let mut at = offset;
    for part in payload {
        let mut start = 0;
        while start < part.len() {
            let end = part.len().min(start + MAX_WRITE_CHUNK);
            let content = part.slice(start..end);
            let data = v2::ChecksummedData { crc32c: Some(crc32c(&content)), content };
            chunks.push((at, data));
            at += (end - start) as i64;
            start = end;
        }
    }
    if chunks.is_empty() {
        chunks.push((
            offset,
            v2::ChecksummedData { content: Bytes::new(), crc32c: Some(crc32c(&[])) },
        ));
    }
    chunks
}

/// When a write last moved: a message taken by its connection, or an answer heard.
struct Progress {
    start: tokio::time::Instant,
    /// Milliseconds after `start`.
    last: AtomicU64,
}

impl Progress {
    fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self { start: tokio::time::Instant::now(), last: AtomicU64::new(0) })
    }

    fn moved(&self) {
        let since = self.start.elapsed().as_millis();
        self.last.fetch_max(u64::try_from(since).unwrap_or(u64::MAX), Ordering::Relaxed);
    }

    fn still(&self) -> Duration {
        let last = Duration::from_millis(self.last.load(Ordering::Relaxed));
        self.start.elapsed().saturating_sub(last)
    }
}

/// What `call` answers, as long as `progress` says the write moves: one still for `stall`
/// fails, as a request of `object_store`'s whose bytes stop moving does ([`crate::client`]).
async fn watched<T>(
    stall: Duration,
    progress: &Progress,
    call: impl Future<Output = T>,
) -> object_store::Result<T> {
    tokio::pin!(call);
    loop {
        let still = progress.still();
        if still >= stall {
            return Err(object_store::Error::Generic {
                store: STORE,
                source: Box::new(crate::client::Stalled(stall)),
            });
        }
        tokio::select! {
            answered = &mut call => return Ok(answered),
            () = tokio::time::sleep(stall - still) => {}
        }
    }
}

/// The redirect of a write `status` says, if it is one.
fn redirected(status: &tonic::Status) -> Option<v2::BidiWriteObjectRedirectedError> {
    if status.code() != tonic::Code::Aborted {
        return None;
    }
    super::detail(status, "google.storage.v2.BidiWriteObjectRedirectedError")
}

/// What a write stream answers once its messages are sent: the object, once a message says it,
/// or the length persisted, at least `persisted`; or its failure.
enum Written {
    Object(v2::Object),
    Persisted,
}

/// Opens a `BidiWriteObject` of `messages`, routed by `routing_token` if a redirect named one,
/// and reads its answers until one says what `done` looks for, or the stream ends.
async fn stream(
    gcs: &Gcs,
    messages: Vec<v2::BidiWriteObjectRequest>,
    appendable: bool,
    routing_token: Option<&str>,
    done: impl Fn(&Written) -> bool,
) -> Result<Written, Failure> {
    stream_requests(gcs, futures::stream::iter(messages), appendable, routing_token, done).await
}

async fn stream_requests<S>(
    gcs: &Gcs,
    messages: S,
    appendable: bool,
    routing_token: Option<&str>,
    done: impl Fn(&Written) -> bool,
) -> Result<Written, Failure>
where
    S: futures::Stream<Item = v2::BidiWriteObjectRequest> + Send + 'static,
{
    let progress = Progress::new();
    let stall = gcs.inner.stall;
    let taken = progress.clone();
    let requests = messages.inspect(move |_| taken.moved());
    let mut request = gcs.request(requests, appendable).await.map_err(Failure::Store)?;
    gcs.routed(&mut request, appendable, routing_token).map_err(Failure::Store)?;
    let answer = watched(stall, &progress, gcs.client().bidi_write_object(request))
        .await
        .map_err(Failure::Store)?;
    let answer = answer.map_err(Failure::Status)?;
    gcs.hear(answer.metadata());
    let mut answers = answer.into_inner();
    let mut last = None;
    loop {
        let next = watched(stall, &progress, answers.message()).await.map_err(Failure::Store)?;
        match next.map_err(Failure::Status)? {
            None => break,
            Some(answer) => {
                progress.moved();
                let written = match answer.write_status {
                    Some(v2::bidi_write_object_response::WriteStatus::Resource(object)) => {
                        gcs.hear_written(&object);
                        Written::Object(object)
                    }
                    Some(v2::bidi_write_object_response::WriteStatus::PersistedSize(_)) => {
                        Written::Persisted
                    }
                    None => continue,
                };
                if done(&written) {
                    return Ok(written);
                }
                last = Some(written);
            }
        }
    }
    last.ok_or_else(|| {
        Failure::Store(object_store::Error::Generic {
            store: STORE,
            source: "a write's stream ended unanswered".into(),
        })
    })
}

/// How a write stream failed: a call's status, which the write's kind says the meaning of; or
/// already said.
enum Failure {
    Status(tonic::Status),
    Store(object_store::Error),
}

/// Where a zonal bucket's writes of whole objects are staged before they are moved to their keys
/// ([`put`]): at the bucket's root, outside every key of a bucket's prefix.
pub(crate) const STAGING: &str = ".cladefs-staging";

/// Writes `payload` whole at `path`, on `mode`'s condition: the object written.
///
/// A regional bucket's is one stream, which lands whole as it finishes. A zonal bucket's objects
/// are appendable, there from a stream's first message and growing as it goes: a write that
/// failed midway would leave part of an object, which a create taken for done, or a reader,
/// would find. So a zonal bucket's is written whole to a staging object of its own
/// ([`STAGING`]), finished, then moved to `path` on `mode`'s condition (`MoveObject`, "an atomic
/// transaction"): `path` holds the whole object or none of it. A staging object a failed move
/// leaves is deleted; one a host's death leaves, a bucket's lifecycle rule deletes
/// (operating-a-host.md).
pub(super) async fn put(
    gcs: &Gcs,
    path: &Path,
    payload: PutPayload,
    mode: Mode,
) -> object_store::Result<v2::Object> {
    let parts: Vec<Bytes> = payload.into_iter().collect();
    let zonal = gcs.layout().await? == Layout::Zonal;
    let mut routing_token = None::<String>;
    for _ in 0..=REDIRECTS {
        if !zonal {
            // One stream, which lands whole as it finishes: one a redirect stopped landed
            // nothing, and is made again where it names.
            match written(gcs, path, &parts, mode, false, routing_token.as_deref()).await {
                Ok(object) => return Ok(object),
                Err(Attempt::Redirected(token)) => routing_token = Some(token),
                Err(Attempt::Failed(error)) => return Err(error),
            }
            continue;
        }
        let nonce = staging_nonce();
        let staged = Path::from(format!("{STAGING}/{nonce:016x}"));
        let object =
            match written(gcs, &staged, &parts, Mode::Create, true, routing_token.as_deref()).await
            {
                Ok(object) => object,
                // Redirected, the staging object perhaps made in part: let go, the write staged anew
                // where the redirect names (review 792 #4731).
                Err(Attempt::Redirected(token)) => {
                    abandon(gcs, &staged).await;
                    routing_token = Some(token);
                    continue;
                }
                // A refusal of the staging object's create (a collision of nonces) is none of
                // `path`'s: the write again, as the bucket's helpers make it, stages anew (review
                // 784 #4676).
                Err(Attempt::Failed(
                    object_store::Error::AlreadyExists { source, .. }
                    | object_store::Error::Precondition { source, .. },
                )) => {
                    return Err(object_store::Error::Generic {
                        store: STORE,
                        source: format!("staging {staged}: {source}").into(),
                    });
                }
                Err(Attempt::Failed(error)) => return Err(error),
            };
        let moved = moved(gcs, &staged, object.generation, path, mode).await;
        if moved.is_err() {
            // Not moved, or moved and its answer lost: the staging object is garbage either way.
            abandon(gcs, &staged).await;
        }
        return moved;
    }
    Err(object_store::Error::Generic {
        store: STORE,
        source: format!("{path}: redirected {REDIRECTS} times").into(),
    })
}

/// Streams `size` bytes from `file` to `path` with atomic create-if-absent (`Mode::Create`) in
/// bounded `MAX_WRITE_CHUNK` (2 MiB) slices over `BidiWriteObject`, verifying `expected_sha256`
/// before finalizing so large CAS packs never buffer whole in memory and corrupt reads never land
/// in GCS (board 15908, review 861 #5034/#5035/#5037).
pub(super) async fn put_file_create(
    gcs: &Gcs,
    path: &Path,
    file: std::sync::Arc<host_fs::File>,
    size: u64,
    expected_sha256: [u8; 32],
) -> object_store::Result<v2::Object> {
    let zonal = gcs.layout().await? == Layout::Zonal;
    let mut routing_token = None::<String>;
    for _ in 0..=REDIRECTS {
        if !zonal {
            match written_file(
                gcs,
                path,
                std::sync::Arc::clone(&file),
                size,
                expected_sha256,
                Mode::Create,
                false,
                routing_token.as_deref(),
            )
            .await
            {
                Ok(object) => return Ok(object),
                Err(Attempt::Redirected(token)) => routing_token = Some(token),
                Err(Attempt::Failed(error)) => return Err(error),
            }
            continue;
        }
        let nonce = staging_nonce();
        let staged = Path::from(format!("{STAGING}/{nonce:016x}"));
        let object = match written_file(
            gcs,
            &staged,
            std::sync::Arc::clone(&file),
            size,
            expected_sha256,
            Mode::Create,
            true,
            routing_token.as_deref(),
        )
        .await
        {
            Ok(object) => object,
            Err(Attempt::Redirected(token)) => {
                abandon(gcs, &staged).await;
                routing_token = Some(token);
                continue;
            }
            Err(Attempt::Failed(
                object_store::Error::AlreadyExists { source, .. }
                | object_store::Error::Precondition { source, .. },
            )) => {
                // Create collision means another upload owns `staged`: never delete it (review 865
                // #5087); return a retryable error so the next attempt picks a fresh nonce.
                return Err(object_store::Error::Generic {
                    store: STORE,
                    source: format!("staging {staged}: {source}").into(),
                });
            }
            Err(Attempt::Failed(error)) => {
                abandon(gcs, &staged).await;
                return Err(error);
            }
        };
        let moved = moved(gcs, &staged, object.generation, path, Mode::Create).await;
        if moved.is_err() {
            if let Err(error) =
                gcs.delete_one_with_gen(staged.clone(), Some(object.generation)).await
            {
                log::debug!("cladefs: deleting staged {staged}@{}: {error}", object.generation);
            }
        }
        return moved;
    }
    Err(object_store::Error::Generic {
        store: STORE,
        source: format!("{path}: redirected {REDIRECTS} times").into(),
    })
}

async fn written_file(
    gcs: &Gcs,
    path: &Path,
    file: std::sync::Arc<host_fs::File>,
    size: u64,
    expected_sha256: [u8; 32],
    mode: Mode,
    appendable: bool,
    routing_token: Option<&str>,
) -> Result<v2::Object, Attempt> {
    use sha2::Digest as _;
    let size_i64 = i64::try_from(size).map_err(|_| {
        Attempt::Failed(object_store::Error::Generic {
            store: STORE,
            source: format!("{path}: object size {size} exceeds i64").into(),
        })
    })?;
    let spec = v2::WriteObjectSpec {
        resource: Some(v2::Object {
            name: path.as_ref().to_owned(),
            bucket: gcs.inner.bucket.clone(),
            ..Default::default()
        }),
        if_generation_match: mode.generation_match(),
        object_size: (!appendable).then_some(size_i64),
        appendable: appendable.then_some(true),
        ..Default::default()
    };
    let (tx, rx) = tokio::sync::mpsc::channel::<v2::BidiWriteObjectRequest>(2);
    let producer_err = std::sync::Arc::new(std::sync::Mutex::new(None::<object_store::Error>));
    let producer_err_task = std::sync::Arc::clone(&producer_err);
    let path_str = path.to_string();
    let producer = tokio::spawn(async move {
        let mut crc = crc_fast::Digest::new(crc_fast::CrcAlgorithm::Crc32Iscsi);
        let mut sha = sha2::Sha256::new();
        if size == 0 {
            let actual: [u8; 32] = sha.finalize().into();
            if actual != expected_sha256 {
                *producer_err_task.lock().unwrap() = Some(object_store::Error::Generic {
                    store: STORE,
                    source: Box::new(crate::object_bucket::IntegrityMismatch(format!(
                        "pack content changed on disk before upload of {path_str}"
                    ))),
                });
                return;
            }
            let whole = crc.finalize() as u32;
            // Receiver dropped: `stream_requests` already ended with its own error.
            let _ = tx
                .send(v2::BidiWriteObjectRequest {
                    first_message: Some(
                        v2::bidi_write_object_request::FirstMessage::WriteObjectSpec(spec),
                    ),
                    write_offset: 0,
                    data: Some(v2::bidi_write_object_request::Data::ChecksummedData(
                        v2::ChecksummedData { content: Bytes::new(), crc32c: Some(crc32c(&[])) },
                    )),
                    object_checksums: Some(v2::ObjectChecksums {
                        crc32c: Some(whole),
                        ..Default::default()
                    }),
                    finish_write: true,
                    flush: appendable,
                    ..Default::default()
                })
                .await;
            return;
        }
        let mut offset = 0u64;
        let mut first = Some(spec);
        while offset < size {
            let take = (size - offset).min(MAX_WRITE_CHUNK as u64) as usize;
            let file_ref = std::sync::Arc::clone(&file);
            let read_off = offset;
            #[cfg(madsim)]
            let read_res: Result<std::io::Result<Vec<u8>>, std::io::Error> =
                Ok(host_fs::may_block(|| {
                    let mut buf = vec![0u8; take];
                    crate::direct::read_at(&file_ref, &mut buf, read_off)?;
                    Ok(buf)
                }));
            #[cfg(not(madsim))]
            let read_res = tokio::task::spawn_blocking(move || {
                host_fs::may_block(|| {
                    let mut buf = vec![0u8; take];
                    crate::direct::read_at(&file_ref, &mut buf, read_off)?;
                    Ok::<_, std::io::Error>(buf)
                })
            })
            .await;
            let buf = match read_res {
                Ok(Ok(buf)) => buf,
                Ok(Err(err)) => {
                    *producer_err_task.lock().unwrap() =
                        Some(object_store::Error::Generic { store: STORE, source: Box::new(err) });
                    return;
                }
                Err(err) => {
                    *producer_err_task.lock().unwrap() =
                        Some(object_store::Error::Generic { store: STORE, source: Box::new(err) });
                    return;
                }
            };
            crc.update(&buf);
            sha.update(&buf);
            let is_last = offset + (take as u64) == size;
            let object_checksums = if is_last {
                let actual: [u8; 32] = sha.clone().finalize().into();
                if actual != expected_sha256 {
                    *producer_err_task.lock().unwrap() = Some(object_store::Error::Generic {
                        store: STORE,
                        source: Box::new(crate::object_bucket::IntegrityMismatch(format!(
                            "pack content changed on disk before upload of {path_str}"
                        ))),
                    });
                    return;
                }
                Some(v2::ObjectChecksums {
                    crc32c: Some(crc.clone().finalize() as u32),
                    ..Default::default()
                })
            } else {
                None
            };
            let chunk_crc = crc32c(&buf);
            let msg = v2::BidiWriteObjectRequest {
                first_message: first
                    .take()
                    .map(v2::bidi_write_object_request::FirstMessage::WriteObjectSpec),
                write_offset: offset as i64,
                data: Some(v2::bidi_write_object_request::Data::ChecksummedData(
                    v2::ChecksummedData { content: Bytes::from(buf), crc32c: Some(chunk_crc) },
                )),
                object_checksums,
                finish_write: is_last,
                flush: appendable && is_last,
                ..Default::default()
            };
            if tx.send(msg).await.is_err() {
                return;
            }
            offset += take as u64;
        }
    });
    let messages =
        futures::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|msg| (msg, rx)) });
    let done = |written: &Written| matches!(written, Written::Object(object) if object.finalize_time.is_some() || !appendable);
    let result = stream_requests(gcs, messages, appendable, routing_token, done).await;
    producer.abort();
    match producer.await {
        Ok(()) => {}
        #[cfg(not(madsim))]
        Err(err) if err.is_panic() => std::panic::resume_unwind(err.into_panic()),
        #[cfg(madsim)]
        Err(err) if err.is_panic() => panic!("GCS file upload producer panicked: {err}"),
        // Expected cancellation from `producer.abort()` above.
        Err(_) => {}
    }
    if let Some(err) = producer_err.lock().unwrap().take() {
        return Err(Attempt::Failed(err));
    }
    match result {
        Ok(Written::Object(object)) => Ok(object),
        Ok(Written::Persisted) => Err(Attempt::Failed(object_store::Error::Generic {
            store: STORE,
            source: format!("{path}: a write finished unanswered by its object").into(),
        })),
        Err(Failure::Status(status)) => {
            match redirected(&status).and_then(|redirect| redirect.routing_token) {
                Some(token) => Err(Attempt::Redirected(token)),
                None => Err(Attempt::Failed(mode.failed(status, path))),
            }
        }
        Err(Failure::Store(error)) => Err(Attempt::Failed(error)),
    }
}

/// Draws a staging object nonce: madsim's seeded RNG inside the simulation, process RNG outside.
fn staging_nonce() -> u64 {
    // madsim's seeded draw inside the simulation; the process's RNG outside the simulation.
    node_local::sim_random_u64().unwrap_or_else(rand::random)
}

/// Deletes the staging object at `staged`, if it is still there; a failure to, the bucket's
/// lifecycle rule's to mend (operating-a-host.md).
async fn abandon(gcs: &Gcs, staged: &Path) {
    if let Err(error) = gcs.delete_one(staged.clone()).await {
        log::debug!("cladefs: deleting the staged {staged}: {error}");
    }
}

/// How a write's stream ended unwritten: redirected, with the routing token to write again by;
/// or failed.
enum Attempt {
    Redirected(String),
    Failed(object_store::Error),
}

/// Moves the staged object at `staged`, of `generation`, to `path`, on `mode`'s condition.
async fn moved(
    gcs: &Gcs,
    staged: &Path,
    generation: i64,
    path: &Path,
    mode: Mode,
) -> object_store::Result<v2::Object> {
    let request = v2::MoveObjectRequest {
        bucket: gcs.inner.bucket.clone(),
        source_object: staged.as_ref().to_owned(),
        destination_object: path.as_ref().to_owned(),
        if_source_generation_match: Some(generation),
        if_generation_match: mode.generation_match(),
        ..Default::default()
    };
    let request = gcs.request(request, false).await?;
    let answer = gcs.moving(gcs.client().move_object(request)).await?;
    let answer = answer.map_err(|status| mode.failed(status, path))?;
    gcs.hear(answer.metadata());
    let object = answer.into_inner();
    gcs.hear_written(&object);
    Ok(object)
}

/// Writes `parts` whole at `path` in one stream, appendable or not, on `mode`'s condition,
/// routed by `routing_token` if a redirect named one: the object written.
async fn written(
    gcs: &Gcs,
    path: &Path,
    parts: &[Bytes],
    mode: Mode,
    appendable: bool,
    routing_token: Option<&str>,
) -> Result<v2::Object, Attempt> {
    let size: usize = parts.iter().map(Bytes::len).sum();
    let whole = {
        let mut digest = crc_fast::Digest::new(crc_fast::CrcAlgorithm::Crc32Iscsi);
        parts.iter().for_each(|part| digest.update(part));
        digest.finalize() as u32
    };
    let spec = v2::WriteObjectSpec {
        resource: Some(v2::Object {
            name: path.as_ref().to_owned(),
            bucket: gcs.inner.bucket.clone(),
            ..Default::default()
        }),
        if_generation_match: mode.generation_match(),
        // An appendable object's length is what is appended to it: none said ahead.
        object_size: (!appendable).then(|| size as i64),
        appendable: appendable.then_some(true),
        ..Default::default()
    };
    let chunks = chunks(0, parts);
    let last = chunks.len() - 1;
    let messages = chunks
        .into_iter()
        .enumerate()
        .map(|(at, (offset, data))| v2::BidiWriteObjectRequest {
            first_message: (at == 0).then(|| {
                v2::bidi_write_object_request::FirstMessage::WriteObjectSpec(spec.clone())
            }),
            write_offset: offset,
            data: Some(v2::bidi_write_object_request::Data::ChecksummedData(data)),
            object_checksums: (at == last)
                .then_some(v2::ObjectChecksums { crc32c: Some(whole), ..Default::default() }),
            finish_write: at == last,
            flush: appendable && at == last,
            ..Default::default()
        })
        .collect();
    let done = |written: &Written| matches!(written, Written::Object(object) if object.finalize_time.is_some() || !appendable);
    match stream(gcs, messages, appendable, routing_token, done).await {
        Ok(Written::Object(object)) => Ok(object),
        Ok(Written::Persisted) => Err(Attempt::Failed(object_store::Error::Generic {
            store: STORE,
            source: format!("{path}: a write finished unanswered by its object").into(),
        })),
        Err(Failure::Status(status)) => {
            match redirected(&status).and_then(|redirect| redirect.routing_token) {
                Some(token) => Err(Attempt::Redirected(token)),
                None => Err(Attempt::Failed(mode.failed(status, path))),
            }
        }
        Err(Failure::Store(error)) => Err(Attempt::Failed(error)),
    }
}
