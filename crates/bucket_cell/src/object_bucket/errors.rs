// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Classification of object store errors and refusals.

use super::*;

/// What a request's failure means to cells. Failures other than the ones the protocol answers
/// are retried: the backend may be unreachable for a while, and cells wait (doc-7, decision 3).
pub(super) fn error(error: &object_store::Error) -> Error {
    match error {
        object_store::Error::NotFound { .. } => Error::NotFound,
        object_store::Error::AlreadyExists { .. } => Error::AlreadyExists,
        object_store::Error::Precondition { .. } | object_store::Error::NotModified { .. } => {
            Error::Precondition
        }
        // cladefs: an answer, not a failure to answer (TASK-699).
        object_store::Error::NotImplemented { .. } | object_store::Error::NotSupported { .. } => {
            Error::Unsupported
        }
        // cladefs: refusals no retry changes (board 5861): the credentials, or the request; a
        // probe fails on one at once (board 5736).
        object_store::Error::PermissionDenied { .. }
        | object_store::Error::Unauthenticated { .. } => Error::Refused(Refusal::Denied),
        object_store::Error::InvalidPath { .. } => Error::Refused(Refusal::Request),
        object_store::Error::Generic { source, .. } => failure_of(source.as_ref()),
        _ => Error::Unavailable,
    }
}

/// cladefs: what a generic failure of `object_store`'s, `source`, says (board 5736, 5861): the
/// store's credentials expired, which a cheap request refreshes, [`Error::Expired`]; a refusal no
/// retry changes ([`refusal_of`]); anything else, the backend out of reach or failing,
/// [`Error::Unavailable`].
pub(super) fn failure_of(source: &(dyn std::error::Error + 'static)) -> Error {
    let expired = ["ExpiredToken", "TokenRefreshRequired", "RequestExpired"];
    let mut cause = Some(source);
    while let Some(error) = cause {
        let said = error.to_string();
        if expired.iter().any(|code| said.contains(code)) {
            return Error::Expired;
        }
        cause = error.source();
    }
    refusal_of(source).map_or(Error::Unavailable, Error::Refused)
}

/// cladefs: the refusal `source`, a failed request's cause, is, if it is one no retry changes:
/// a client error of HTTP's (4xx) but those that go away, a timeout's, a throttle's and a conflict's
/// (408, 429, 409), and a range past an object's end (416), which [`crate::bucket::get_range`]
/// tells by the object's size; or a file bucket's file system refusing it, its permissions or a name too long
/// (board 5861). A server's error, a network's, anything else, is the bucket out of reach.
pub(super) fn refusal_of(source: &(dyn std::error::Error + 'static)) -> Option<Refusal> {
    let mut cause = Some(source);
    while let Some(error) = cause {
        if let Some(err) = error.downcast_ref::<S3HttpError>() {
            if err.retryable {
                return None;
            }
            let passes = [408, 409, 416, 429].contains(&err.status);
            return match err.status {
                401 | 403 => Some(Refusal::Denied),
                400..=499 if !passes => Some(Refusal::Request),
                _ => None,
            };
        }
        if let Some(status) = http_status(error) {
            let passes = [408, 409, 416, 429].contains(&status);
            return match status {
                401 | 403 => Some(Refusal::Denied),
                400..=499 if !passes => Some(Refusal::Request),
                _ => None,
            };
        }
        // cladefs: a gRPC call's status (doc-34): its argument refused, as HTTP's 400 is
        // (review 784 #4682), or its credentials.
        if let Some(status) = error.downcast_ref::<tonic::Status>() {
            return match status.code() {
                tonic::Code::InvalidArgument => Some(Refusal::Request),
                tonic::Code::PermissionDenied | tonic::Code::Unauthenticated => {
                    Some(Refusal::Denied)
                }
                _ => None,
            };
        }
        if let Some(io) = error.downcast_ref::<std::io::Error>() {
            return match io.kind() {
                std::io::ErrorKind::PermissionDenied => Some(Refusal::Denied),
                std::io::ErrorKind::InvalidFilename | std::io::ErrorKind::InvalidInput => {
                    Some(Refusal::Request)
                }
                _ => None,
            };
        }
        cause = error.source();
    }
    None
}

/// cladefs: whether `err` is a backend rate-limit error (HTTP `429 Too Many Requests` or gRPC
/// `ResourceExhausted`), which triggers reactive per-key write cooldown in [`Rewrites`].
pub(super) fn is_rate_limited(err: &object_store::Error) -> bool {
    let mut cause: Option<&(dyn std::error::Error + 'static)> = match err {
        object_store::Error::Generic { source, .. } => Some(source.as_ref()),
        _ => std::error::Error::source(err),
    };
    while let Some(error) = cause {
        if let Some(s3) = error.downcast_ref::<S3HttpError>() {
            return s3.status == 429;
        }
        if http_status(error) == Some(429) {
            return true;
        }
        if let Some(status) = error.downcast_ref::<tonic::Status>() {
            return status.code() == tonic::Code::ResourceExhausted;
        }
        if error.to_string().contains("429 Too Many Requests") {
            return true;
        }
        cause = error.source();
    }
    false
}

/// cladefs: the HTTP status `error` says a response had, if it is object_store's error of one: its
/// `RequestError::Status`, whose type is private to object_store, which says it as `Server returned
/// non-2xx status code: 400 Bad Request: ...` (object_store 0.14, client/retry.rs). Pinned by
/// `refusals_are_told_from_failures` against a server of its own.
pub(super) fn http_status(error: &(dyn std::error::Error + 'static)) -> Option<u16> {
    let text = error.to_string();
    let status = text.strip_prefix("Server returned non-2xx status code: ")?;
    // No status, or not a number: not an HTTP answer.
    status.get(..3)?.parse().ok()
}
