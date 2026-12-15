// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: reads of a `gs://` bucket's objects (doc-34): `ReadObject` of a regional bucket's,
//! `BidiReadObject` of a zonal one's, whose objects not yet finalized may grow as they are read
//! and whose size `GetObject` may not say ([`super`]).
//!
//! A read's answer says the range it holds and the object's length (its first message); what
//! follows is checked against them, and a read cut short fails, rather than an object or a range
//! read short taken for whole.

use super::{Gcs, STORE, failed, generation_of, meta, v2};
use bytes::Bytes;
use futures::StreamExt as _;
use object_store::path::Path;
use object_store::{Attributes, GetOptions, GetRange, GetResult, GetResultPayload};
use std::ops::Range;
use std::sync::{Arc, Mutex};

/// The preconditions of a read, as Cloud Storage takes them: on generations.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Conditions {
    pub generation_match: Option<i64>,
    pub generation_not_match: Option<i64>,
    /// A generation to read, not the live one.
    pub generation: Option<i64>,
}

impl Conditions {
    /// `options`' conditions: their entity tags generations ([`super::meta`]). A tag naming no
    /// generation matches no object, which the read is refused for at once; a time is no condition
    /// cells set, and refused.
    pub fn of(options: &GetOptions) -> object_store::Result<Self> {
        if options.if_modified_since.is_some() || options.if_unmodified_since.is_some() {
            return Err(object_store::Error::NotSupported {
                source: "a read on a condition of time: cells read on generations".into(),
            });
        }
        let generation_match = match options.if_match.as_deref() {
            None => None,
            Some(tag) => {
                Some(generation_of(Some(tag)).ok_or_else(|| object_store::Error::Precondition {
                    path: String::new(),
                    source: format!("an entity tag {tag:?} naming no generation").into(),
                })?)
            }
        };
        // A tag naming no generation names no object's: every object differs from it.
        let generation_not_match =
            options.if_none_match.as_deref().and_then(|tag| generation_of(Some(tag)));
        // A version to read naming no generation is no version of Cloud Storage's: refused, never
        // taken for the live object (review 784 #4680).
        let generation = match options.version.as_deref() {
            None => None,
            // Generation 0 is no object's: a read of it is refused (review 792 #4733).
            Some(version) => {
                let generation = generation_of(Some(version)).filter(|&generation| generation != 0);
                Some(generation.ok_or_else(|| object_store::Error::Generic {
                    store: STORE,
                    source: format!("a version {version:?} naming no generation").into(),
                })?)
            }
        };
        Ok(Self { generation_match, generation_not_match, generation })
    }

    /// What a read on these conditions failing with `status` means: an object unchanged since its
    /// version, if it was read on a condition of its being changed (`304` in the JSON API, which
    /// gRPC says as a failed precondition, or an abort); else as any call's failure.
    /// A redirect's abort is none: it says nothing of the object (review 784 #4675).
    pub fn failed(&self, status: tonic::Status, path: &Path) -> object_store::Error {
        let unchanged = self.generation_not_match.is_some()
            && self.generation_match.is_none()
            && matches!(status.code(), tonic::Code::FailedPrecondition | tonic::Code::Aborted)
            && redirected(&status).is_none();
        match unchanged {
            true => object_store::Error::NotModified {
                path: path.to_string(),
                source: Box::new(status),
            },
            false => failed(status, path),
        }
    }
}

/// The offset and limit of `range` as Cloud Storage's reads take them: a negative offset counts
/// back from the object's end; a limit of 0 reads to it.
fn offsets(range: Option<&GetRange>) -> object_store::Result<(i64, i64)> {
    let int = |n: u64| {
        i64::try_from(n).map_err(|_| object_store::Error::Generic {
            store: STORE,
            source: format!("an offset of {n}, past what Cloud Storage reads").into(),
        })
    };
    Ok(match range {
        None => (0, 0),
        Some(GetRange::Bounded(range)) if range.end <= range.start => {
            return Err(object_store::Error::Generic {
                store: STORE,
                source: format!("an empty range {range:?}").into(),
            });
        }
        Some(GetRange::Bounded(range)) => (int(range.start)?, int(range.end - range.start)?),
        Some(GetRange::Offset(start)) => (int(*start)?, 0),
        // 0 bytes from the end would be the whole object: none, at its end, asked as a bounded
        // read of nothing is, refused above.
        Some(GetRange::Suffix(0)) => {
            return Err(object_store::Error::Generic {
                store: STORE,
                source: "an empty suffix".into(),
            });
        }
        Some(GetRange::Suffix(len)) => (-int(*len)?, 0),
    })
}

/// The object at `path`, read as `options` says.
pub(super) async fn get(
    gcs: &Gcs,
    path: &Path,
    options: GetOptions,
) -> object_store::Result<GetResult> {
    if options.head {
        let object = gcs.head(path, &options).await?;
        let meta = meta(&object)?;
        let payload = GetResultPayload::Stream(futures::stream::empty().boxed());
        return Ok(GetResult {
            payload,
            range: 0..meta.size,
            meta,
            attributes: Attributes::new(),
            extensions: Default::default(),
        });
    }
    match gcs.layout().await? {
        super::Layout::Regional => read_object(gcs, path, &options).await,
        super::Layout::Zonal => bidi_read(gcs, path, &options).await,
    }
}

/// The range of an object of `size` bytes a read from `read_offset` of `read_length` bytes
/// holds, as Cloud Storage reads it: a negative offset counts back from the end, a length of 0
/// reads to it, an offset past the end is refused.
fn held_range(
    size: u64,
    read_offset: i64,
    read_length: i64,
    path: &Path,
) -> object_store::Result<Range<u64>> {
    let start = match read_offset {
        offset if offset < 0 => size.saturating_sub(offset.unsigned_abs()),
        offset => offset.unsigned_abs(),
    };
    if start > size {
        return Err(object_store::Error::Generic {
            store: STORE,
            source: format!("{path}: a read from {start} of an object of {size} bytes").into(),
        });
    }
    let end = match read_length {
        0 => size,
        length => start.saturating_add(length.unsigned_abs()).min(size),
    };
    Ok(start..end)
}

/// What a regional read's first answer says: the object, and the range of it the read holds,
/// which must be the range asked of an object of the length it says (review 792 #4735).
fn answered(
    object: &v2::Object,
    range: Option<&v2::ContentRange>,
    asked: (i64, i64),
    path: &Path,
) -> object_store::Result<(object_store::ObjectMeta, Range<u64>)> {
    let meta = meta(object)?;
    // A read of a range says the range it holds; one of all of the object may not (review 811
    // #4800).
    let Some(range) = range else {
        if asked != (0, 0) {
            return Err(object_store::Error::Generic {
                store: STORE,
                source: format!("{path}: a read of {asked:?} answered with no range").into(),
            });
        }
        let size = meta.size;
        return Ok((meta, 0..size));
    };
    let bad = || object_store::Error::Generic {
        store: STORE,
        source: format!("{path}: an answer of the range {range:?} to a read of {asked:?}").into(),
    };
    let start = u64::try_from(range.start).map_err(|_| bad())?;
    let end = u64::try_from(range.end).map_err(|_| bad())?;
    let length = u64::try_from(range.complete_length).map_err(|_| bad())?;
    // Of the object its metadata says, a regional bucket's being finalized whole.
    if length != meta.size || held_range(length, asked.0, asked.1, path)? != (start..end) {
        return Err(bad());
    }
    Ok((meta, start..end))
}

/// The whole object's CRC32C a read of `range` checks its bytes against: an object's own, if
/// the read is of all of it and Cloud Storage said it; else none.
fn whole_crc(
    range: &Range<u64>,
    size: u64,
    said: [Option<&v2::ObjectChecksums>; 2],
) -> Option<u32> {
    if *range != (0..size) {
        return None;
    }
    said.into_iter().flatten().find_map(|sums| sums.crc32c)
}

/// A whole object's CRC32C as a read's answers say it, by the time its last is read: said in its
/// first answer, or one after (review 811 #4801); of a read of all of the object alone.
#[derive(Clone, Default)]
struct Said(Arc<Mutex<Option<u32>>>);

impl Said {
    fn of(crc: Option<u32>) -> Self {
        Self(Arc::new(Mutex::new(crc)))
    }

    fn get(&self) -> Option<u32> {
        *self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Hears `sums`, if a read of all of the object's answer says them.
    fn hear(&self, whole: bool, sums: Option<&v2::ObjectChecksums>) {
        if let Some(crc) = sums.and_then(|sums| sums.crc32c).filter(|_| whole) {
            *self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(crc);
        }
    }
}

/// The bytes of a read, `first` then `rest`'s, which must come to `range`'s length, and to the
/// whole object's CRC32C, `crc`, if the read is of all of it (review 792 #4738): a read answering
/// more fails at once, one ending short or otherwise fails at its end.
fn checked(
    path: &Path,
    range: Range<u64>,
    crc: Said,
    first: Bytes,
    rest: futures::stream::BoxStream<'static, object_store::Result<Bytes>>,
) -> futures::stream::BoxStream<'static, object_store::Result<Bytes>> {
    let (path, expected) = (path.to_string(), range.end - range.start);
    let all = futures::stream::once(async move { Ok(first) }).chain(rest).boxed();
    let wrong = move |path: &str, why: String| object_store::Error::Generic {
        store: STORE,
        source: format!("{path}: a read of {expected} bytes {why}").into(),
    };
    let digest = crc_fast::Digest::new(crc_fast::CrcAlgorithm::Crc32Iscsi);
    futures::stream::unfold(Some((all, 0u64, digest)), move |state| {
        let (path, crc) = (path.clone(), crc.clone());
        async move {
            let (mut all, seen, mut digest) = state?;
            match all.next().await {
                Some(Ok(chunk)) => match seen.checked_add(chunk.len() as u64) {
                    Some(seen) if seen <= expected => {
                        digest.update(&chunk);
                        Some((Ok(chunk), Some((all, seen, digest))))
                    }
                    _ => Some((Err(wrong(&path, "answered with more".to_owned())), None)),
                },
                Some(Err(error)) => Some((Err(error), None)),
                None if seen != expected => {
                    Some((Err(wrong(&path, format!("cut short at {seen}"))), None))
                }
                None => match (crc.get(), digest.finalize() as u32) {
                    (Some(crc), computed) if crc != computed => Some((
                        Err(wrong(&path, format!("whose CRC32C is {computed:#x}, said {crc:#x}"))),
                        None,
                    )),
                    _ => None,
                },
            }
        }
    })
    .boxed()
}

/// A regional bucket's object at `path`, read by `ReadObject`.
async fn read_object(
    gcs: &Gcs,
    path: &Path,
    options: &GetOptions,
) -> object_store::Result<GetResult> {
    let conditions = Conditions::of(options)?;
    let (read_offset, read_limit) = offsets(options.range.as_ref())?;
    let request = v2::ReadObjectRequest {
        bucket: gcs.inner.bucket.clone(),
        object: path.as_ref().to_owned(),
        generation: conditions.generation.unwrap_or(0),
        read_offset,
        read_limit,
        if_generation_match: conditions.generation_match,
        if_generation_not_match: conditions.generation_not_match,
        ..Default::default()
    };
    let request = gcs.request(request, false).await?;
    let answer = gcs.moving(gcs.client().read_object(request)).await?;
    let answer = answer.map_err(|status| conditions.failed(status, path))?;
    gcs.hear(answer.metadata());
    let mut messages = answer.into_inner();
    let first =
        gcs.moving(messages.message()).await?.map_err(|status| conditions.failed(status, path))?;
    let first = first.ok_or_else(|| object_store::Error::Generic {
        store: STORE,
        source: format!("{path}: a read answered with nothing").into(),
    })?;
    let object = first.metadata.as_ref().ok_or_else(|| object_store::Error::Generic {
        store: STORE,
        source: format!("{path}: a read's first answer without the object").into(),
    })?;
    let (meta, range) =
        answered(object, first.content_range.as_ref(), (read_offset, read_limit), path)?;
    let whole = range == (0..meta.size);
    let sums = [first.object_checksums.as_ref(), object.checksums.as_ref()];
    let crc = Said::of(whole_crc(&range, meta.size, sums));
    let said = crc.clone();
    let bytes = verified(first.checksummed_data, path)?;
    let (stall, at) = (gcs.inner.stall, path.clone());
    // The bucket held as long as its read is: its runtime drives the read's stream (`super::Io`).
    let held = Some((messages, gcs.inner.clone()));
    let rest = futures::stream::unfold(held, move |held| {
        let (at, said) = (at.clone(), said.clone());
        async move {
            let (mut messages, bucket) = held?;
            let next = match tokio::time::timeout(stall, messages.message()).await {
                Err(_) => Err(stalled(stall)),
                Ok(Err(status)) => Err(failed(status, &at)),
                Ok(Ok(None)) => return None,
                Ok(Ok(Some(message))) => {
                    said.hear(whole, message.object_checksums.as_ref());
                    verified(message.checksummed_data, &at)
                }
            };
            let more = next.is_ok().then_some((messages, bucket));
            Some((next, more))
        }
    })
    .boxed();
    let payload = GetResultPayload::Stream(checked(path, range.clone(), crc, bytes, rest));
    Ok(GetResult {
        payload,
        meta,
        range,
        attributes: Attributes::new(),
        extensions: Default::default(),
    })
}

/// The redirect of a read `status` says, if it is one.
fn redirected(status: &tonic::Status) -> Option<v2::BidiReadObjectRedirectedError> {
    if status.code() != tonic::Code::Aborted {
        return None;
    }
    super::detail(status, "google.storage.v2.BidiReadObjectRedirectedError")
}

/// The bytes of `data`, checked against the CRC32C it carries, if it carries one: data that
/// came changed is a failed read, made again (review 784 #4681).
fn verified(data: Option<v2::ChecksummedData>, path: &Path) -> object_store::Result<Bytes> {
    let Some(data) = data else { return Ok(Bytes::new()) };
    if let Some(crc) = data.crc32c {
        let computed = crc_fast::checksum(crc_fast::CrcAlgorithm::Crc32Iscsi, &data.content) as u32;
        if computed != crc {
            return Err(object_store::Error::Generic {
                store: STORE,
                source: format!("{path}: read data whose CRC32C is {computed:#x}, said {crc:#x}")
                    .into(),
            });
        }
    }
    Ok(data.content)
}

fn stalled(stall: std::time::Duration) -> object_store::Error {
    object_store::Error::Generic { store: STORE, source: Box::new(crate::client::Stalled(stall)) }
}

/// A `BidiReadObject` of the object at `path`, of `ranges`, routed by `routing_token` if a
/// redirect named one: its first answer, and its stream. A redirect at its opening opens it again
/// where it names, [`REDIRECTS`] times at most.
async fn bidi_open(
    gcs: &Gcs,
    path: &Path,
    conditions: &Conditions,
    ranges: Vec<v2::ReadRange>,
    mut routing_token: Option<String>,
) -> object_store::Result<(v2::BidiReadObjectResponse, Bidi)> {
    for _ in 0..=REDIRECTS {
        let spec = v2::BidiReadObjectSpec {
            bucket: gcs.inner.bucket.clone(),
            object: path.as_ref().to_owned(),
            generation: conditions.generation.unwrap_or(0),
            if_generation_match: conditions.generation_match,
            if_generation_not_match: conditions.generation_not_match,
            routing_token: routing_token.clone(),
            ..Default::default()
        };
        let (mut sending, requests) = futures::channel::mpsc::channel(1);
        let first =
            v2::BidiReadObjectRequest { read_object_spec: Some(spec), read_ranges: ranges.clone() };
        sending.try_send(first).map_err(|err| object_store::Error::Generic {
            store: STORE,
            source: format!("{path}: queueing a read: {err}").into(),
        })?;
        let mut request = gcs.request(requests, false).await?;
        gcs.routed(&mut request, false, routing_token.as_deref())?;
        let opened = async {
            let answer = gcs.moving(gcs.client().bidi_read_object(request)).await.map_err(Ok)?;
            let answer = answer.map_err(Err)?;
            gcs.hear(answer.metadata());
            let mut answers = answer.into_inner();
            let first = gcs.moving(answers.message()).await.map_err(Ok)?.map_err(Err)?;
            Ok::<_, Result<object_store::Error, tonic::Status>>((first, answers))
        };
        // A redirect, the call made again where it names: a failure of the store's, or the
        // call's, said as it is.
        let failure = match opened.await {
            Ok((Some(first), answers)) => return Ok((first, Bidi { answers, _sending: sending })),
            Ok((None, _)) => {
                return Err(object_store::Error::Generic {
                    store: STORE,
                    source: format!("{path}: a read answered with nothing").into(),
                });
            }
            Err(failure) => failure,
        };
        // The store's own failure (a stall), said as it is; the call's status, a redirect or not.
        let status = match failure {
            Ok(error) => return Err(error),
            Err(status) => status,
        };
        match redirected(&status) {
            Some(redirect) if redirect.routing_token.is_some() => {
                routing_token = redirect.routing_token
            }
            _ => return Err(conditions.failed(status, path)),
        }
    }
    Err(object_store::Error::Generic {
        store: STORE,
        source: format!("{path}: a read redirected {REDIRECTS} times").into(),
    })
}

/// How many times a read a frontend redirects is made again.
const REDIRECTS: usize = 3;

/// An open `BidiReadObject`: its answers, and what its requests are sent by, held so that the
/// stream stays open while its answers come.
struct Bidi {
    answers: tonic::Streaming<v2::BidiReadObjectResponse>,
    _sending: futures::channel::mpsc::Sender<v2::BidiReadObjectRequest>,
}

/// A zonal bucket's object's metadata, by a `BidiReadObject` of no range: what it says of an
/// object still appended to is its length as of now.
pub(super) async fn bidi_head(
    gcs: &Gcs,
    path: &Path,
    options: &GetOptions,
) -> object_store::Result<v2::Object> {
    let conditions = Conditions::of(options)?;
    let (first, _open) = bidi_open(gcs, path, &conditions, Vec::new(), None).await?;
    first.metadata.ok_or_else(|| object_store::Error::Generic {
        store: STORE,
        source: format!("{path}: a read's first answer without the object").into(),
    })
}

/// The read of one range: its identifier.
const READ_ID: i64 = 1;

/// A zonal bucket's object at `path`, read by `BidiReadObject`. A redirect of its range after
/// its stream opened opens it again where the redirect names, of the generation it read and the
/// rest of its range, [`REDIRECTS`] times at most (review 792 #4732).
async fn bidi_read(
    gcs: &Gcs,
    path: &Path,
    options: &GetOptions,
) -> object_store::Result<GetResult> {
    let conditions = Conditions::of(options)?;
    let (read_offset, read_length) = offsets(options.range.as_ref())?;
    let range = v2::ReadRange { read_offset, read_length, read_id: READ_ID };
    let (first, open) = bidi_open(gcs, path, &conditions, vec![range], None).await?;
    let object = first.metadata.as_ref().ok_or_else(|| object_store::Error::Generic {
        store: STORE,
        source: format!("{path}: a read's first answer without the object").into(),
    })?;
    let meta = meta(object)?;
    // The range it holds, as the object is as of the read: what its first answer's metadata
    // says it is.
    let held = held_range(meta.size, read_offset, read_length, path)?;
    // The whole object's CRC32C, of a finalized object's, which grows no more.
    let crc = object
        .finalize_time
        .is_some()
        .then(|| whole_crc(&held, meta.size, [object.checksums.as_ref(), None]))
        .flatten();
    // Its reopenings, if a redirect has them: of this generation, as read; none of an object whose
    // generation went unsaid (review 811 #4802).
    let pinned = Conditions {
        generation: Some(object.generation).filter(|&generation| generation != 0),
        ..Conditions::default()
    };
    let mut offset = held.start;
    let (data, ended) = ranged(&first, path, &mut offset)?;
    let reading = Reading {
        gcs: Gcs { inner: gcs.inner.clone() },
        path: path.clone(),
        pinned,
        open,
        offset,
        end: held.end,
        redirects: REDIRECTS,
    };
    let rest = futures::stream::unfold((Some(reading), ended), |(reading, ended)| async move {
        if ended {
            return None;
        }
        let mut reading = reading?;
        match reading.next().await {
            Ok((data, ended)) => Some((Ok(data), (Some(reading), ended))),
            Err(error) => Some((Err(error), (None, true))),
        }
    })
    .boxed();
    let payload = GetResultPayload::Stream(checked(path, held.clone(), Said::of(crc), data, rest));
    Ok(GetResult {
        payload,
        meta,
        range: held,
        attributes: Attributes::new(),
        extensions: Default::default(),
    })
}

/// A `BidiReadObject` of one range, as its data comes.
struct Reading {
    gcs: Gcs,
    path: Path,
    /// Its reopening's conditions: the generation it read.
    pinned: Conditions,
    open: Bidi,
    /// Where its data goes on from, and ends.
    offset: u64,
    end: u64,
    /// How many more redirects it may follow.
    redirects: usize,
}

impl Reading {
    /// Its next answer's data, and whether it was its last.
    async fn next(&mut self) -> object_store::Result<(Bytes, bool)> {
        let stall = self.gcs.inner.stall;
        loop {
            let status = match tokio::time::timeout(stall, self.open.answers.message()).await {
                Err(_) => return Err(stalled(stall)),
                Ok(Ok(None)) => {
                    return Err(object_store::Error::Generic {
                        store: STORE,
                        source: format!("{}: a read's stream ended before its range", self.path)
                            .into(),
                    });
                }
                Ok(Ok(Some(answer))) => return ranged(&answer, &self.path, &mut self.offset),
                Ok(Err(status)) => status,
            };
            let redirect = redirected(&status).and_then(|redirect| redirect.routing_token);
            let resumable = self.redirects > 0 && self.pinned.generation.is_some();
            let Some(token) = redirect.filter(|_| resumable) else {
                return Err(failed(status, &self.path));
            };
            self.redirects -= 1;
            // All its data come, its last answer not: none more to read.
            if self.offset == self.end {
                return Ok((Bytes::new(), true));
            }
            let length = i64::try_from(self.end - self.offset).unwrap_or(i64::MAX);
            let offset = i64::try_from(self.offset).unwrap_or(i64::MAX);
            let range =
                v2::ReadRange { read_offset: offset, read_length: length, read_id: READ_ID };
            let (first, open) =
                bidi_open(&self.gcs, &self.path, &self.pinned, vec![range], Some(token)).await?;
            // Of the generation it pinned, or not its read's.
            let generation = first.metadata.as_ref().map(|object| object.generation);
            if generation.is_some_and(|generation| Some(generation) != self.pinned.generation) {
                return Err(object_store::Error::Generic {
                    store: STORE,
                    source: format!("{}: a read reopened on generation {generation:?}", self.path)
                        .into(),
                });
            }
            self.open = open;
            let (data, ended) = ranged(&first, &self.path, &mut self.offset)?;
            if !data.is_empty() || ended {
                return Ok((data, ended));
            }
        }
    }
}

/// The data an answer of a `BidiReadObject` holds of its one range, from `at`, the offset its
/// data must go on from, which it moves past it; and whether it is the last. Data of another
/// offset, of no range said, or changed (its CRC32C), fails the read (reviews 784 #4681, 792
/// #4735).
fn ranged(
    answer: &v2::BidiReadObjectResponse,
    path: &Path,
    at: &mut u64,
) -> object_store::Result<(Bytes, bool)> {
    let mut data = bytes::BytesMut::new();
    let mut ended = false;
    for range in &answer.object_data_ranges {
        let Some(said) = range.read_range.as_ref() else {
            return Err(object_store::Error::Generic {
                store: STORE,
                source: format!("{path}: read data of no range").into(),
            });
        };
        if said.read_id != READ_ID {
            return Err(object_store::Error::Generic {
                store: STORE,
                source: format!("{path}: an answer of a read {} never asked", said.read_id).into(),
            });
        }
        // A negative offset is no offset of the read's: refused as another one is.
        if u64::try_from(said.read_offset).ok() != Some(*at) {
            return Err(object_store::Error::Generic {
                store: STORE,
                source: format!("{path}: read data at {}, its read at {at}", said.read_offset)
                    .into(),
            });
        }
        let chunk = verified(range.checksummed_data.clone(), path)?;
        *at += chunk.len() as u64;
        data.extend_from_slice(&chunk);
        ended |= range.range_end;
    }
    Ok((data.freeze(), ended))
}
