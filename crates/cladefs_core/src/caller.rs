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
    let (waits, gone) = oneshot::channel::<()>();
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
    let (waits, gone) = oneshot::channel::<()>();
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
    let scope = GONE.try_with(Clone::clone).ok().flatten();
    GONE.scope(scope, work)
}

/// A call's task that ended without its work's answer ([`detached`]).
#[derive(Debug, thiserror::Error)]
#[error("the call's task ended unfinished: {0}")]
pub struct Unfinished(String);

/// Completes once the caller of the call this runs in gives up on its answer ([`detached`]); run
/// in no call's task, as a VM process's requests, or inside [`finish_to_end`], never.
pub async fn gone() {
    match GONE.try_with(Clone::clone).ok().flatten() {
        // Its sender dropped, never sent on: what the answer's awaiter held.
        Some(gone) => {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A call whose caller gives up runs to its end, hearing that it was given up on; one whose
    /// caller waits hears nothing of the kind.
    #[tokio::test]
    async fn calls_given_up_on_run_to_their_end() {
        let (ended, end) = oneshot::channel();
        let call = detached(async move {
            gone().await;
            ended.send("heard its caller gone").unwrap();
        });
        drop(call);
        assert_eq!(end.await, Ok("heard its caller gone"));

        let (open, opened) = oneshot::channel::<()>();
        let call = detached(async move {
            tokio::select! {
                () = gone() => "heard its caller gone",
                _ = opened => "answered",
            }
        });
        open.send(()).unwrap();
        assert_eq!(call.await.unwrap(), "answered");
    }

    /// `until_gone` aborts a pending wait once its caller drops, and returns `Some` when the work
    /// finishes first or runs outside `detached`.
    #[tokio::test]
    async fn until_gone_cancels_when_caller_drops() {
        assert_eq!(until_gone(async { 7u32 }).await, Some(7));
        assert!(cancelled().is_none());

        let (ended, end) = oneshot::channel();
        let call = detached(async move {
            let outcome = until_gone(std::future::pending::<()>()).await;
            ended.send(outcome).unwrap();
        });
        drop(call);
        assert_eq!(end.await, Ok(None));
    }

    /// Outside a call, nothing gives up.
    #[test]
    fn nothing_is_gone_outside_a_call() {
        assert_eq!(gone().now_or_never(), None);
    }

    /// A call's panic is its awaiter's.
    #[tokio::test]
    #[should_panic(expected = "the call's own")]
    async fn panics_of_calls_are_their_callers() {
        let _ = detached(async { panic!("the call's own") }).await;
    }
}
