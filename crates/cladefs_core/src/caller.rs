// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: a call's caller, and whether it still waits for the call's answer (board 5599).
//!
//! The extent daemon runs each call of its control API to its end, whether or not its caller waits
//! for the answer ([`detached`]): a call stopped at whatever await its caller gave up in would
//! leave what it began half done (a directory claimed, a hold let go of while its work goes on, a
//! fork's child made and never recorded). What should end with its caller asks for that by name:
//! a wait that changes nothing, which only its caller would read the end of, also waits for
//! [`gone`], and stops there.

use futures::FutureExt;
use futures::channel::oneshot;
use futures::future::Shared;
use std::future::Future;

tokio::task_local! {
    /// Of the call the task runs: `Some` completes once its caller gives up on its answer; `None`
    /// inside [`finish_to_end`] so a committed mutation runs to completion (board 5599, board
    /// 14867).
    static GONE: Option<Shared<oneshot::Receiver<()>>>;
}

/// Both spawn paths exercise early disconnects while still observing the
/// detached task's result, including control calls on the daemon runtime.
fn disconnect() -> (Option<oneshot::Sender<()>>, oneshot::Receiver<()>) {
    let (waits, gone) = oneshot::channel();
    let waits =
        (!bucket_cell::buggify_fault!("caller::detached_disconnect", 0.05)).then_some(waits);
    (waits, gone)
}

/// Runs `work`, a call's, to its end, in a task of its own, its caller's giving up, which drops
/// what this returns, stopping nothing but what waits for [`gone`]: `Err` if the task ended
/// otherwise than by finishing `work`, as when the runtime shuts down; a panic of `work` is this
/// one's.
pub fn detached<F>(work: F) -> impl Future<Output = Result<F::Output, Unfinished>> + Send + 'static
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    // Held by what awaits the answer: dropped with it, which `gone` hears.
    let (waits, gone) = disconnect();
    let task = tokio::spawn(GONE.scope(Some(gone.shared()), work));
    async move {
        let answered = task.await;
        drop(waits);
        match answered {
            Ok(answer) => Ok(answer),
            #[cfg(not(madsim))]
            Err(err) if err.is_panic() => std::panic::resume_unwind(err.into_panic()),
            Err(err) => Err(Unfinished(err.to_string())),
        }
    }
}

/// Like [`detached`], spawning `work` onto `runtime` rather than the caller's ambient runtime so
/// an embedder serving `cladefsd`'s control routes on its own runtime does not run daemon control
/// tasks or their blocking work on the embedder's runtime (board 14083).
#[cfg(not(madsim))]
pub fn detached_on<F>(
    runtime: &tokio::runtime::Handle,
    work: F,
) -> impl Future<Output = Result<F::Output, Unfinished>> + Send + 'static
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    let (waits, gone) = disconnect();
    let task = runtime.spawn(GONE.scope(Some(gone.shared()), work));
    async move {
        let answered = task.await;
        drop(waits);
        match answered {
            Ok(answer) => Ok(answer),
            Err(err) if err.is_panic() => std::panic::resume_unwind(err.into_panic()),
            Err(err) => Err(Unfinished(err.to_string())),
        }
    }
}

/// Runs `work` without cancelling on [`gone`] / [`until_gone`] / [`cancelled`]: used once a
/// control call has committed to a mutation (such as importing an image or finishing a newly
/// allocated cell) that must run to completion even if its caller gives up (board 5599, board
/// 14867). No async fn, as [`inherit`] (board 16360): one would keep `work` twice, as its argument
/// and in the scope it awaits, which every future up its chain would then hold.
pub fn finish_to_end<F: Future>(work: F) -> impl Future<Output = F::Output> {
    GONE.scope(None, work)
}

/// Captures the current task's caller-cancellation scope synchronously and applies it to `work` so
/// a spawned subtask still observes [`gone`] / [`until_gone`] / [`cancelled`] (board 15620).
pub fn inherit<F: Future>(work: F) -> impl Future<Output = F::Output> {
    // Outside a caller scope there is no cancellation to observe.
    let scope = GONE.try_with(Clone::clone).ok().flatten();
    GONE.scope(scope, work)
}

/// Runs `work` under an explicit cancellation signal `gone` (used by background daemon tasks such
/// as the startup WAL drainer so foreground opens or `SIGTERM` can cancel in-flight bucket/KMS
/// recovery waits via [`until_gone`]; Medium #18).
pub fn with_cancel<F: Future>(
    gone: oneshot::Receiver<()>,
    work: F,
) -> impl Future<Output = F::Output> {
    GONE.scope(Some(gone.shared()), work)
}

/// A call's task that ended without its work's answer ([`detached`]).
#[derive(Debug, thiserror::Error)]
#[error("the call's task ended unfinished: {0}")]
pub struct Unfinished(String);

/// Completes once the caller of the call this runs in gives up on its answer ([`detached`]); run
/// in no call's task, as a VM process's requests, or inside [`finish_to_end`], never.
pub async fn gone() {
    // Outside a caller scope there is no cancellation to observe.
    match GONE.try_with(Clone::clone).ok().flatten() {
        // Its sender dropped, never sent on: what the answer's awaiter held.
        Some(gone) => {
            // Sender dropped also means the caller is gone.
            let _ = gone.await;
        }
        // Outside an answer's task or inside `finish_to_end`: never gone.
        None => std::future::pending().await,
    }
}

/// Returns a `'static` future that resolves once the current control call's caller gives up
/// ([`detached`]), or `None` outside a control call or inside [`finish_to_end`]. Suitable for
/// forwarding to tasks spawned on another runtime (such as the bucket uploader runtime, board
/// 14867).
pub fn cancelled() -> Option<futures::future::BoxFuture<'static, ()>> {
    // Outside a caller scope there is no cancellation to observe.
    GONE.try_with(Clone::clone).ok().flatten().map(|gone| {
        async move {
            // Its sender dropped, never sent on: what the answer's awaiter held.
            let _ = gone.await;
        }
        .boxed()
    })
}

/// Awaits `work`, returning `None` if the current control call's caller gives up first. Outside
/// [`detached`], awaits `work` directly with no cancellation overhead (board 14867).
pub async fn until_gone<F: Future>(work: F) -> Option<F::Output> {
    let Some(cancel) = cancelled() else {
        return Some(work.await);
    };
    let work = std::pin::pin!(work);
    match futures::future::select(work, cancel).await {
        futures::future::Either::Left((output, _)) => Some(output),
        futures::future::Either::Right(((), _)) => None,
    }
}
