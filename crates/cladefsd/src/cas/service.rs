// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: `cladefs.cas.v1.Cas` on the daemon's control socket (board 15894): each call's
//! arguments checked as the .proto says, then done by the daemon's [`Cas`].

use super::format::{self, MAX_RESULT};
use super::proto::{self, cas_server};
use super::{Cas, Digest, MOST_BYTES, MOST_DIGESTS, sha_of};
use std::pin::Pin;
use std::sync::Arc;
use tonic::{Request, Response, Status};

/// Server-side stream returned by `Cas.GetBlob` (board 15908, hotbed question 710).
pub(crate) type GetBlobStream =
    Pin<Box<dyn futures::Stream<Item = Result<proto::GetBlobResponse, Status>> + Send + 'static>>;

/// The control API's CAS service, of the daemon's [`Cas`].
pub(crate) struct Service {
    cas: Arc<Cas>,
}

impl Service {
    pub(crate) fn new(cas: Arc<Cas>) -> Self {
        Self { cas }
    }
}

/// What became of a blob of a batch, as its status says.
fn status_of(digest: proto::Digest, answer: Result<(), &Status>) -> proto::BlobStatus {
    match answer {
        Ok(()) => proto::BlobStatus { digest: Some(digest), code: 0, message: String::new() },
        Err(status) => proto::BlobStatus {
            digest: Some(digest),
            code: status.code() as i32,
            message: status.message().to_owned(),
        },
    }
}

/// OUT_OF_RANGE if `bytes` of blobs are more than one call carries.
fn carried(bytes: u64) -> Result<(), Status> {
    match bytes > MOST_BYTES {
        true => Err(Status::out_of_range(format!(
            "{bytes} bytes of blobs, past the most one call carries, {MOST_BYTES}"
        ))),
        false => Ok(()),
    }
}

/// INVALID_ARGUMENT past `most` of what `what` names.
fn at_most(what: &str, count: usize, most: usize) -> Result<(), Status> {
    match count > most {
        true => Err(Status::invalid_argument(format!("{count} {what}, past {most}"))),
        false => Ok(()),
    }
}

#[tonic::async_trait]
impl cas_server::Cas for Service {
    type GetBlobStream = GetBlobStream;

    async fn put_blob(
        &self,
        request: Request<tonic::Streaming<proto::PutBlobRequest>>,
    ) -> Result<Response<proto::PutBlobResponse>, Status> {
        self.cas.put_stream(request.into_inner()).await?;
        Ok(Response::new(proto::PutBlobResponse {}))
    }

    async fn batch_put_blobs(
        &self,
        request: Request<proto::BatchPutBlobsRequest>,
    ) -> Result<Response<proto::BatchPutBlobsResponse>, Status> {
        let blobs = request.into_inner().blobs;
        // As many as one call reads, before any is looked at (review 501 finding 3171).
        at_most("blobs", blobs.len(), MOST_DIGESTS)?;
        carried(blobs.iter().map(|blob| blob.data.len() as u64).sum())?;
        let mut statuses: Vec<Option<proto::BlobStatus>> = Vec::with_capacity(blobs.len());
        let mut putting = Vec::new();
        let mut at = Vec::new();
        for blob in blobs {
            let named = blob.digest.clone().unwrap_or_default();
            if blob.offset != 0 {
                let status = Status::invalid_argument("BatchPutBlobs requires offset == 0");
                statuses.push(Some(status_of(named, Err(&status))));
                continue;
            }
            match Digest::of(blob.digest.as_ref()) {
                Ok(digest) if digest.size <= MOST_BYTES => {
                    at.push(statuses.len());
                    statuses.push(None);
                    putting.push((digest, blob.data));
                }
                Ok(digest) => {
                    let status = Status::out_of_range(format!(
                        "{}: {} bytes, past unary batch limit {MOST_BYTES}",
                        format::hex(&digest.sha),
                        digest.size
                    ));
                    statuses.push(Some(status_of(named, Err(&status))));
                }
                Err(status) => statuses.push(Some(status_of(named, Err(&status)))),
            }
        }
        let digests: Vec<Digest> = putting.iter().map(|(digest, _)| *digest).collect();
        let answers = self.cas.put(putting).await;
        for ((at, digest), answer) in at.into_iter().zip(digests).zip(answers) {
            statuses[at] = Some(status_of(digest.proto(), answer.as_ref().map(|_| ())));
        }
        let statuses = statuses.into_iter().map(Option::unwrap_or_default).collect();
        Ok(Response::new(proto::BatchPutBlobsResponse { statuses }))
    }

    async fn get_blob(
        &self,
        request: Request<proto::GetBlobRequest>,
    ) -> Result<Response<Self::GetBlobStream>, Status> {
        let request = request.into_inner();
        let digest = Digest::of(request.digest.as_ref())?;
        let stream =
            self.cas.get_stream(digest, request.hint_peer, request.offset, request.limit).await?;
        Ok(Response::new(stream))
    }

    async fn batch_get_blobs(
        &self,
        request: Request<proto::BatchGetBlobsRequest>,
    ) -> Result<Response<proto::BatchGetBlobsResponse>, Status> {
        let request = request.into_inner();
        at_most("digests", request.digests.len(), MOST_DIGESTS)?;
        let mut blobs: Vec<Option<proto::BlobData>> = Vec::with_capacity(request.digests.len());
        let mut wanted = Vec::new();
        let mut at = Vec::new();
        for named in request.digests {
            match Digest::of(Some(&named)) {
                Ok(digest) => {
                    at.push(blobs.len());
                    blobs.push(None);
                    wanted.push(digest);
                }
                Err(status) => blobs.push(Some(proto::BlobData {
                    status: Some(status_of(named, Err(&status))),
                    data: Vec::new(),
                })),
            }
        }
        carried(wanted.iter().map(|digest| digest.size).sum())?;
        let found = self.cas.get(&wanted, &request.hint_peer).await;
        for ((at, digest), blob) in at.into_iter().zip(&wanted).zip(found) {
            blobs[at] = Some(match blob {
                Ok(blob) => proto::BlobData {
                    status: Some(status_of(digest.proto(), Ok(()))),
                    data: blob.to_vec(),
                },
                Err(status) => proto::BlobData {
                    status: Some(status_of(digest.proto(), Err(&status))),
                    data: Vec::new(),
                },
            });
        }
        let blobs = blobs.into_iter().map(Option::unwrap_or_default).collect();
        Ok(Response::new(proto::BatchGetBlobsResponse { blobs }))
    }

    async fn find_missing_blobs(
        &self,
        request: Request<proto::FindMissingBlobsRequest>,
    ) -> Result<Response<proto::FindMissingBlobsResponse>, Status> {
        let request = request.into_inner();
        at_most("digests", request.digests.len(), MOST_DIGESTS)?;
        let wanted: Vec<Digest> = request
            .digests
            .iter()
            .map(|digest| Digest::of(Some(digest)))
            .collect::<Result<_, _>>()?;
        let missing = self.cas.find_missing(&wanted, false).await?;
        let missing = missing.into_iter().map(Digest::proto).collect();
        Ok(Response::new(proto::FindMissingBlobsResponse { missing }))
    }

    async fn get_action_result(
        &self,
        request: Request<proto::GetActionResultRequest>,
    ) -> Result<Response<proto::GetActionResultResponse>, Status> {
        let action = sha_of(&request.into_inner().action)?;
        let Some(kept) = self.cas.get_action(action).await? else {
            return Err(Status::not_found(format!("{}: no result", format::hex(&action))));
        };
        let outputs = kept
            .outputs
            .iter()
            .map(|output| Digest { sha: output.sha, size: output.size }.proto())
            .collect();
        Ok(Response::new(proto::GetActionResultResponse { result: kept.result.clone(), outputs }))
    }

    async fn put_action_result(
        &self,
        request: Request<proto::PutActionResultRequest>,
    ) -> Result<Response<proto::PutActionResultResponse>, Status> {
        let request = request.into_inner();
        let action = sha_of(&request.action)?;
        if request.result.len() as u64 > MAX_RESULT {
            return Err(Status::out_of_range(format!(
                "a result of {} bytes, past {MAX_RESULT}",
                request.result.len()
            )));
        }
        at_most("outputs", request.outputs.len(), format::MAX_OUTPUTS as usize)?;
        let outputs: Vec<Digest> = request
            .outputs
            .iter()
            .map(|digest| Digest::of(Some(digest)))
            .collect::<Result<_, _>>()?;
        self.cas.put_action(action, request.result, &outputs).await?;
        Ok(Response::new(proto::PutActionResultResponse {}))
    }

    async fn flush(
        &self,
        _: Request<proto::FlushRequest>,
    ) -> Result<Response<proto::FlushResponse>, Status> {
        self.cas.flush().await?;
        Ok(Response::new(proto::FlushResponse {}))
    }
}
