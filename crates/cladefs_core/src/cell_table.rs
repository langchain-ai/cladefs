// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The extent daemon's cells (`crate::cladefsd`), by the keys that name them
//! (`cladefsd::cells::cell_dir_key`): one table, whose entry for a key says all there is of its
//! cell (TASK-160.8). Who holds it: a connection writing it, or the daemon working on it. And what
//! is open of it for others: the cell its writer's connection has open, which the daemon's work
//! through it shares, or a kept cell the daemon keeps open for forks. Five owners said so before,
//! kept in step by hand, which TASK-79.34, 150.5, 54, 79.84, 79.95, 92.5, 79.103 and 79.36 came of.
//!
//! A cell has one holder at a time, whose hold ([`Hold`]) is a value that lets the cell go as it
//! is dropped: a connection's, from its `OPEN` until it is gone and its cell closed; the daemon's,
//! while it forks, syncs or resizes a cell no connection writes. A connection whose VM process is
//! gone, still holding its cell, lets it go to the next that asks, as a VM restored from a
//! snapshot at once opens its VM's cell (TASK-39.1). What is open of a cell outlives its holder:
//! a cell others share, as long as one has it (none is made since shared volumes went, board 14527;
//! board 14535 removes the rest), which no writer, nor the mount, holds meanwhile (`EBUSY`), as one
//! cell is open once at a time, and writes go to no
//! cell others read; a writer's that went, which the daemon's work through it has still, closing,
//! which writers and the mount wait for to close ([`CellTable::closed`]), the daemon working
//! through it meanwhile; a kept
//! cell kept open for forks, until a writer holds the cell, which closes it first (TASK-92.5). A
//! connection holds no kept cell: its entry ([`Entry::Writer`]) has no room for one.
//!
//! Generic over its connections, cells and kept cells, so that its tests run it with models of
//! them: under Shuttle (awslabs/shuttle), with the `shuttle` feature, whose scheduler chooses every
//! interleaving of the threads writing, sharing and keeping kept cells of a cell as its writer's VM
//! process goes (TASK-44.6).

use crate::Errno;
use event_listener::{Event, EventListener};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Duration;
#[cfg(any(test, feature = "testing"))]
use std::time::Instant;

#[cfg(feature = "shuttle")]
use shuttle::sync::Mutex;
#[cfg(not(feature = "shuttle"))]
use std::sync::Mutex;

/// The rules the table relies on, each of which its Shuttle tests show to be needed by turning it
/// off.
#[derive(Clone, Copy, Debug)]
pub struct Rules {
    /// A cell held by a holder that isn't going holds no other.
    pub one_holder: bool,
    /// Letting a cell go wakes those waiting to hold it.
    pub release_wakes: bool,
    /// What is open of a cell, the cell others share or a cell kept, stays as its holder lets the
    /// cell go.
    pub open_outlives_holders: bool,
    /// A writer holds no cell others have open: it fails with `EBUSY` while they do.
    pub writers_refuse_shared: bool,
    /// A writer waits for the cell a writer that went left open, closing, to close.
    pub writers_wait_for_closing: bool,
    /// A shrink waits for the guest to agree.
    pub guest_agrees: bool,
    /// A connection's resizes of its cell run one at a time (TASK-79.41).
    pub resizes_one_at_a_time: bool,
    /// A resize goes through the cell's open writer or holds its path (TASK-79.34).
    pub through_holder: bool,
    /// A fork goes through the cell's open writer or holds its path (TASK-44.6).
    pub fork_through_holder: bool,
    /// A fork of a closed cell holds its path until the cell is closed (TASK-44.6).
    pub forks_hold_their_paths: bool,
}

impl Rules {
    pub const ALL: Self = Self {
        one_holder: true,
        release_wakes: true,
        open_outlives_holders: true,
        writers_refuse_shared: true,
        writers_wait_for_closing: true,
        guest_agrees: true,
        resizes_one_at_a_time: true,
        through_holder: true,
        fork_through_holder: true,
        forks_hold_their_paths: true,
    };
}

#[cfg(not(feature = "shuttle"))]
fn rules() -> Rules {
    Rules::ALL
}

#[cfg(feature = "shuttle")]
static RULES: std::sync::Mutex<Rules> = std::sync::Mutex::new(Rules::ALL);

#[cfg(feature = "shuttle")]
fn rules() -> Rules {
    *RULES.lock().unwrap()
}

/// Sets the rules, for the Shuttle tests of what uses the table.
#[cfg(all(test, feature = "shuttle"))]
pub fn set_rules(rules: Rules) {
    *RULES.lock().unwrap() = rules;
}

/// `future`'s output, unless `wait` passes first (`None`). Under Shuttle, where time doesn't
/// pass, it waits for ever: what never wakes it is a deadlock, which Shuttle reports.
pub async fn within<F: std::future::Future>(wait: Duration, future: F) -> Option<F::Output> {
    #[cfg(feature = "shuttle")]
    {
        let _ = wait;
        Some(future.await)
    }
    #[cfg(not(feature = "shuttle"))]
    {
        // Timed out: none, as its callers ask.
        tokio::time::timeout(wait, future).await.ok()
    }
}

/// Awaits `listener` without a deadline while periodically logging what is still holding `key`
/// so an unexpected `CLOSE_WAIT` stall surfaces in daemon logs instead of hanging silently
/// (board 18707).
#[cfg(not(feature = "shuttle"))]
async fn wait_unbounded(
    listener: EventListener,
    key: &Path,
    what: &str,
    mut describe: impl FnMut() -> String,
) -> Option<()> {
    const INITIAL_WARN: Duration = Duration::from_secs(30);
    const MAX_WARN: Duration = Duration::from_secs(300);
    let started = tokio::time::Instant::now();
    let mut interval = INITIAL_WARN;
    tokio::pin!(listener);
    loop {
        match crate::caller::until_gone(within(interval, &mut listener)).await {
            None => return None,
            Some(Some(())) => return Some(()),
            Some(None) => {
                log::warn!(
                    "cladefs: {what} still waiting on {} after {:?} ({})",
                    key.display(),
                    started.elapsed(),
                    describe()
                );
                interval = interval.saturating_mul(2).min(MAX_WARN);
            }
        }
    }
}

/// Waits for `released`, on this thread, until `deadline` (for ever, if none): whether it came.
/// Under Shuttle, where time doesn't pass, it waits for ever, as [`within`] does, the scheduler's
/// thread blocked on Shuttle's terms. cladefs: the table's tests' claims alone, on their threads
/// ([`CellTable::hold`]); the daemon's and the FUSE mount's await theirs ([`within`], board 2946).
#[cfg(any(test, feature = "testing"))]
fn wait_blocking(released: EventListener, deadline: Option<Instant>) -> bool {
    #[cfg(feature = "shuttle")]
    {
        let _ = deadline;
        shuttle::future::block_on(released);
        true
    }
    #[cfg(not(feature = "shuttle"))]
    {
        use event_listener::Listener as _;
        local_cell::blocks!("a hold of a cell, waiting for its holder on this thread");
        match deadline {
            None => {
                released.wait();
                true
            }
            Some(deadline) => released.wait_deadline(deadline).is_some(),
        }
    }
}

/// What a cell the table has a writer's of says as it closes ([`Hold::open`]): so that a writer's
/// cell its connection let go of is closing until its close ends, whatever holds it meanwhile, its
/// last reference taken out to close it included (`open_cell::release`'s `Arc::into_inner`; board
/// 14748).
pub trait SaysClosed {
    /// Has `closed` called once it is closed: dropped, its close done or not.
    fn when_closed(&self, closed: Box<dyn FnOnce() + Send>);
}

/// A connection writing a cell.
pub trait Writer: Send + Sync {
    /// Whether it is going: its VM process gone, it lets its cell go to the next that asks.
    fn going(&self) -> bool;
}

/// The cells, by their keys: an entry each, while anything holds a cell or has it open.
pub struct CellTable<C: ?Sized, S, P> {
    inner: Arc<Mutex<Inner<C, S, P>>>,
}

impl<C: ?Sized, S, P> Clone for CellTable<C, S, P> {
    fn clone(&self) -> Self {
        Self { inner: Arc::clone(&self.inner) }
    }
}

struct Inner<C: ?Sized, S, P> {
    entries: HashMap<PathBuf, Entry<C, S, P>>,
    /// What says a cell is let go, to those waiting to hold it, on threads or not, by its key:
    /// woken as its holder lets it go, and none of another's, as every cell's were, at each
    /// cell's letting go (TASK-92.5). From the first that waits until then.
    waiting: HashMap<PathBuf, Event>,
    /// Under Shuttle: live [`Hold`]s per key and whether any key ever had two at once (board
    /// 10956). Counted under `inner`'s lock where holds are issued and released: counting outside
    /// it lets a releasing holder decrement before `Hold::drop` takes the lock, or a claim passing
    /// a going connection drop that connection (and its hold) before returning the new hold.
    #[cfg(all(test, feature = "shuttle"))]
    live_holds: HashMap<PathBuf, usize>,
    #[cfg(all(test, feature = "shuttle"))]
    two_holders: bool,
}

/// A key's entry: who holds its cell, and what is open of it meanwhile.
enum Entry<C: ?Sized, S, P> {
    /// A connection writes it, from its `OPEN` on: its cell, once open, which the daemon's work
    /// through it may share; and what to call as a
    /// writer waits for it, going ([`Hold::when_wanted`]).
    Writer { connection: Weak<C>, cell: Weak<S>, wanted: Option<HurryClose> },
    /// The daemon holds it, to work on it, over what is open of it, which stays.
    Daemon(Open<S, P>),
    /// None holds it: what is open of it, never [`Open::Nothing`].
    Unheld(Open<S, P>),
    /// cladefs: the daemon's FUSE mount has it attached, a cell it shows (TASK-475.3):
    /// nothing else holds it, nor waits for it, until the mount lets it go, as it detaches the
    /// cell. Nothing else is open of it.
    Mounted,
}

/// What is open of a cell, for others than its holder.
enum Open<S, P> {
    Nothing,
    /// The cell others have open, while one has it, which no writer holds meanwhile (`EBUSY`): none
    /// is made since shared volumes went (board 14527, board 14535).
    Shared(Weak<S>),
    /// A writer's cell its connection let go of, which the daemon's work through it, a fork's or
    /// a sync's, has still, or whose close runs: closing, which writers wait for to close, until
    /// the cell says so ([`SaysClosed`]), whatever its strong count, which the close's taking its
    /// last reference makes 0 before it begins (board 14748); with the writer's hurry callback
    /// (`wanted`, board 11530) preserved so a hurrying claim can still cut its uploader short.
    Closing(Weak<S>, Option<HurryClose>),
    /// A cell kept open for forks (TASK-92.5).
    Kept(P),
}

/// What a connection holding a cell has done as a writer waits for it to let the cell go, its
/// VM process gone (TASK-216): a callback of its own, which outlives the connection, as letting
/// the cell go comes after its last reference does.
pub type Wanted = Arc<dyn Fn() + Send + Sync>;

pub use local_cell::upload::CloseRequest;
/// A closing writer can skip different work depending on who wants its path.
pub type HurryClose = Arc<dyn Fn(CloseRequest) + Send + Sync>;

/// Who asks to hold a cell.
enum Claim<C: ?Sized> {
    /// The daemon, to work on it.
    Daemon,
    /// DeleteCell can skip the departing writer's final checkpoint.
    Delete,
    /// The daemon, unless a connection not going writes it, which the daemon then works through.
    DaemonOrWriter,
    /// A connection, to write it.
    Writer(Weak<C>),
    /// cladefs: the daemon's FUSE mount, to attach it (TASK-475.3).
    #[cfg_attr(madsim, allow(dead_code))]
    Mount,
}

/// What a claim got: the cell held, with the cell kept open of it that a writer's claim took
/// out, to close, and, past [`Rules::one_holder`], the connection holding it, which it passed:
/// dropped once the table's lock is, as a [`Refused`]'s; or the connection writing it.
enum Claimed<C: ?Sized, P> {
    Held { kept: Option<P>, _passed: Option<Arc<C>> },
    Writer(Arc<C>),
}

/// Why a claim failed, with the connection holding the cell, if one does: dropped once the
/// table's lock is, as a connection, dropped last, lets its cell go, which takes the lock.
enum Refused<C: ?Sized> {
    /// A connection not going writes it: `EBUSY`.
    Busy(Arc<C>),
    /// A connection going holds it, or the daemon, which lets it go soon; and what a going
    /// connection has called as a writer waits for it, if anything.
    Wait(Option<Arc<C>>, Option<HurryClose>),
    /// cladefs: the mount has it attached, which it lets go only as asked to (TASK-475.3); or, to a
    /// writer or the mount, others have it open: `EBUSY`, at once.
    Now,
}

/// A cell held, by a connection writing it or by the daemon working on it, which nothing else
/// holds until it is dropped: it lets the cell go then, and those waiting to hold it may. What is
/// open of the cell stays ([`Rules::open_outlives_holders`]): the cell its connection had open,
/// if others have it still.
#[must_use = "a cell held is let go as its hold is dropped"]
pub struct Hold<C: ?Sized, S, P> {
    table: CellTable<C, S, P>,
    key: PathBuf,
    close_request: CloseRequest,
}

/// An exclusive daemon hold. A writer's last close has finished and no
/// shared cell remains. Consume the proof before opening under the same hold.
#[must_use]
pub struct AloneHold<C: ?Sized, S, P>(Hold<C, S, P>);

impl<C: ?Sized, S, P> AloneHold<C, S, P> {
    pub fn into_hold(self) -> Hold<C, S, P> {
        self.0
    }
}

/// A cell held, with the cell kept open of it that the claim took out, to close, if one was:
/// what a writer's claim, and the mount's, get.
pub type HeldTaking<C, S, P> = (Hold<C, S, P>, Option<P>);

/// A cell a connection writes, or held by the daemon ([`CellTable::writer_or_hold`]).
pub enum Holding<C: ?Sized, S, P> {
    Writer(Arc<C>),
    Held(Hold<C, S, P>),
}

impl<S, P> Open<S, P> {
    /// As it is, but a cell others had open that none has any more, which is nothing: a closing
    /// cell is closing until it says it closed ([`Open::Closing`]).
    fn live(self) -> Self {
        match self {
            Open::Shared(cell) if cell.strong_count() == 0 => Open::Nothing,
            open => open,
        }
    }

    fn is_nothing(&self) -> bool {
        matches!(self, Open::Nothing)
    }

    /// Whether nothing is open: nothing, or a cell others had open that none has any more; a
    /// closing cell is not, until it says so.
    fn is_closed(&self) -> bool {
        match self {
            Open::Nothing => true,
            Open::Shared(cell) => cell.strong_count() == 0,
            Open::Closing(..) | Open::Kept(_) => false,
        }
    }

    /// Whether the daemon, holding the cell, may open it or keep one open here: nothing is open,
    /// or a closing cell no one has any more, whose close the opening's claim of its directory
    /// waits for (`local_cell`'s, board 11340). Writers and the mount wait for it to say it closed
    /// ([`Open::Closing`]); the daemon's work never waits for closing cells.
    fn is_closed_for_the_daemon(&self) -> bool {
        match self {
            Open::Closing(cell, _) => cell.strong_count() == 0,
            open => open.is_closed(),
        }
    }

    /// The cell open, others' or closing, if one is or was.
    fn cell(&self) -> Option<&Weak<S>> {
        match self {
            Open::Shared(cell) | Open::Closing(cell, _) => Some(cell),
            Open::Nothing | Open::Kept(_) => None,
        }
    }
}

impl<C: Writer + ?Sized, S, P> Entry<C, S, P> {
    /// What a claim of the cell meets, if anything holds it: a connection not going, or a
    /// connection going, or the daemon, which let it go soon.
    fn holder(&self) -> Option<Refused<C>> {
        match self {
            Entry::Writer { connection, wanted, .. } => Some(match connection.upgrade() {
                Some(writer) if !writer.going() => Refused::Busy(writer),
                going => Refused::Wait(going, wanted.clone()),
            }),
            // Preserve a closing writer's hurry callback while the daemon holds the entry waiting
            // for `Open::Closing` to finish so a reconnecting guest can still cut a stalled close
            // uploader short (review 702 #4355, TASK-216).
            Entry::Daemon(Open::Closing(_, wanted)) => Some(Refused::Wait(None, wanted.clone())),
            Entry::Daemon(_) => Some(Refused::Wait(None, None)),
            Entry::Unheld(_) => None,
            Entry::Mounted => Some(Refused::Now),
        }
    }
}

impl<C: ?Sized, S, P> Entry<C, S, P> {
    /// What is open of the cell, its holder gone: the cell a writer had open, closing now, unless
    /// it opened none or it closed already ([`CellTable::closed_cell`]).
    fn into_open(self) -> Open<S, P> {
        match self {
            Entry::Writer { cell, .. } if Weak::ptr_eq(&cell, &Weak::new()) => Open::Nothing,
            Entry::Writer { cell, wanted, .. } => Open::Closing(cell, wanted),
            Entry::Daemon(open) | Entry::Unheld(open) => open.live(),
            Entry::Mounted => Open::Nothing,
        }
    }

    /// The cell open of it, its writer's or others', if one is.
    fn instance(&self) -> Option<&Weak<S>> {
        match self {
            Entry::Writer { cell, .. } => Some(cell),
            Entry::Daemon(open) | Entry::Unheld(open) => open.cell(),
            Entry::Mounted => None,
        }
    }

    /// The cell kept open of the cell, if one is.
    fn kept(&mut self) -> Option<&mut P> {
        match self {
            Entry::Daemon(Open::Kept(kept)) | Entry::Unheld(Open::Kept(kept)) => Some(kept),
            _ => None,
        }
    }

    /// Whether it is others' cell, none having it any more: a stale entry.
    fn is_stale(&self) -> bool {
        matches!(self, Entry::Unheld(open) if open.cell().is_some() && open.is_closed())
    }
}

impl<C: ?Sized, S, P> Inner<C, S, P> {
    /// Drops the stale entries, an `Unheld` closing's closed among them, and wakes those waiting
    /// to hold the cell `key` names.
    fn wake(&mut self, key: &Path) {
        self.entries
            .retain(|_, entry| !entry.is_stale() && !matches!(entry, Entry::Unheld(Open::Nothing)));
        if let Some(released) = self.waiting.remove(key) {
            released.notify(usize::MAX);
        }
    }
}

impl<C: Writer + ?Sized, S, P> Inner<C, S, P> {
    /// Holds the cell `key` names for `claim`, if it may now: unless a connection not going
    /// writes it, which fails, or a connection going holds it, or the daemon, which is waited for;
    /// or, to a writer or the mount, others have it open, which fails, or it is closing, which is
    /// waited for. A writer takes the cell kept open, to close.
    fn claim(&mut self, key: &Path, claim: &Claim<C>) -> Result<Claimed<C, P>, Refused<C>> {
        let passed = match (self.entries.get(key).and_then(Entry::holder), claim) {
            (Some(Refused::Busy(writer)), Claim::DaemonOrWriter) => {
                return Ok(Claimed::Writer(writer));
            }
            (Some(Refused::Busy(writer)), _) if !rules().one_holder => Some(writer),
            (Some(Refused::Wait(going, _)), _) if !rules().one_holder => going,
            (Some(refused), _) => return Err(refused),
            (None, _) => None,
        };
        // A writer, and the mount, open a cell of their own, where others have none open, nor a
        // writer's closing.
        let (refuses_shared, waits_for_closing) = match claim {
            Claim::Writer(_) => (rules().writers_refuse_shared, rules().writers_wait_for_closing),
            Claim::Mount => (true, true),
            Claim::Daemon | Claim::Delete | Claim::DaemonOrWriter => (false, false),
        };
        let open = match self.entries.get(key) {
            Some(Entry::Daemon(open) | Entry::Unheld(open)) if !open.is_closed() => Some(open),
            _ => None,
        };
        match open {
            Some(Open::Shared(_)) if refuses_shared => return Err(Refused::Now),
            Some(Open::Closing(_, wanted)) if waits_for_closing => {
                return Err(Refused::Wait(None, wanted.clone()));
            }
            _ => {}
        }
        let open = self.entries.remove(key).map_or(Open::Nothing, Entry::into_open);
        let (entry, evicted) = match claim {
            Claim::Writer(connection) => {
                let (cell, evicted) = match open {
                    // Past the rules alone: a cell others have open, or closing.
                    Open::Shared(cell) | Open::Closing(cell, _) => (cell, None),
                    Open::Kept(kept) => (Weak::new(), Some(kept)),
                    Open::Nothing => (Weak::new(), None),
                };
                (Entry::Writer { connection: connection.clone(), cell, wanted: None }, evicted)
            }
            Claim::Daemon | Claim::Delete | Claim::DaemonOrWriter => (Entry::Daemon(open), None),
            Claim::Mount => match open {
                Open::Kept(kept) => (Entry::Mounted, Some(kept)),
                Open::Nothing | Open::Shared(_) | Open::Closing(_, _) => (Entry::Mounted, None),
            },
        };
        self.entries.insert(key.to_owned(), entry);
        #[cfg(all(test, feature = "shuttle"))]
        {
            let count = self.live_holds.entry(key.to_owned()).or_default();
            *count += 1;
            if *count > 1 {
                self.two_holders = true;
            }
        }
        Ok(Claimed::Held { kept: evicted, _passed: passed })
    }
}

impl<C: ?Sized, S, P> CellTable<C, S, P> {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                entries: HashMap::new(),
                waiting: HashMap::new(),
                #[cfg(all(test, feature = "shuttle"))]
                live_holds: HashMap::new(),
                #[cfg(all(test, feature = "shuttle"))]
                two_holders: false,
            })),
        }
    }

    /// The connection writing the cell `key` names, if one does, going or not.
    pub fn writer(&self, key: &Path) -> Option<Arc<C>> {
        match self.inner.lock().unwrap().entries.get(key)? {
            Entry::Writer { connection, .. } => connection.upgrade(),
            _ => None,
        }
    }

    /// The cell open at `key`, its writer's or others', if one is.
    pub fn instance(&self, key: &Path) -> Option<Arc<S>> {
        self.inner.lock().unwrap().entries.get(key)?.instance()?.upgrade()
    }

    /// `f`'s of the cell kept open at `key`, if one is: under the table's lock, which `f` takes
    /// for no longer than to look at it.
    pub fn kept<R>(&self, key: &Path, f: impl FnOnce(&mut P) -> R) -> Option<R> {
        self.inner.lock().unwrap().entries.get_mut(key)?.kept().map(f)
    }

    /// The cells open, writers' and others', by their keys.
    pub fn instances(&self) -> Vec<(PathBuf, Arc<S>)> {
        let inner = self.inner.lock().unwrap();
        let mut out: Vec<_> = (inner.entries.iter())
            .filter_map(|(key, entry)| Some((key.clone(), entry.instance()?.upgrade()?)))
            .collect();
        // Deterministic order across runs regardless of `HashMap`'s random hasher (madsim).
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// cladefs: the cells connections write, open, by their keys, their connections not gone: what
    /// a test opens again on a daemon started on what this one's left durable (board 15001).
    #[cfg(madsim)]
    pub fn written(&self) -> Vec<(PathBuf, Arc<S>)> {
        let inner = self.inner.lock().unwrap();
        let mut out: Vec<_> = (inner.entries.iter())
            .filter_map(|(key, entry)| match entry {
                Entry::Writer { connection, cell, .. } if connection.strong_count() > 0 => {
                    Some((key.clone(), cell.upgrade()?))
                }
                _ => None,
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// cladefs: the keys of the cells a kept cell is kept open of (TASK-141.4).
    pub fn kept_keys(&self) -> Vec<PathBuf> {
        let mut inner = self.inner.lock().unwrap();
        let mut kept: Vec<_> = inner
            .entries
            .iter_mut()
            .filter_map(|(key, entry)| entry.kept().map(|_| key.clone()))
            .collect();
        // Deterministic order for `close_all_kept` during drain (`MADSIM_TEST_CHECK_DETERMINISM`).
        kept.sort();
        kept
    }

    /// How many cells connections write.
    pub fn writers(&self) -> usize {
        let inner = self.inner.lock().unwrap();
        (inner.entries.values())
            .filter(|entry| matches!(entry, Entry::Writer { connection, .. } if connection.strong_count() > 0))
            .count()
    }

    /// Whether something waits to hold the cell `key` names.
    #[cfg(any(test, feature = "testing"))]
    pub fn is_waited_for(&self, key: &Path) -> bool {
        self.inner.lock().unwrap().waiting.contains_key(key)
    }

    /// Whether nothing holds a cell, nor has one open.
    #[cfg(any(test, feature = "testing"))]
    pub fn is_empty(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.entries.values().all(Entry::is_stale)
    }

    /// Whether two [`Hold`]s for any key ever overlapped under `inner`'s lock (board 10956).
    #[cfg(all(test, feature = "shuttle"))]
    pub fn two_holders(&self) -> bool {
        self.inner.lock().unwrap().two_holders
    }

    /// cladefs: the cell closing at `key`, whichever it is, is closed: those waiting for it may
    /// claim it ([`Open::Closing`]). The tests' say so of cells that say nothing themselves.
    #[cfg(test)]
    pub fn closed(&self, key: &Path) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(Entry::Daemon(open) | Entry::Unheld(open)) = inner.entries.get_mut(key)
            && matches!(open, Open::Closing(..))
        {
            *open = Open::Nothing;
        }
        inner.wake(key);
    }

    /// cladefs: `cell`, a writer's opened at `key`, is closed, as it says ([`SaysClosed`]): its
    /// writer's entry has it open no more, or, closing, nothing is, and those waiting for it may
    /// claim it. Another cell opened there since is left as it is.
    fn closed_cell(&self, key: &Path, cell: &Weak<S>) {
        let mut inner = self.inner.lock().unwrap();
        let is_it = |open: &Weak<S>| Weak::ptr_eq(open, cell);
        let unheld = match inner.entries.get_mut(key) {
            Some(Entry::Writer { cell: open, .. }) if is_it(open) => {
                *open = Weak::new();
                false
            }
            Some(Entry::Daemon(open)) if matches!(&*open, Open::Closing(closing, _) if is_it(closing)) =>
            {
                *open = Open::Nothing;
                false
            }
            Some(Entry::Unheld(Open::Closing(closing, _))) => is_it(closing),
            _ => false,
        };
        if unheld {
            inner.entries.remove(key);
        }
        inner.wake(key);
    }

    /// Lets the cell `key` names go, its hold dropped: what is open of it stays, but a cell none
    /// has open any more; those waiting for it alone are woken.
    fn release(&self, key: &Path) {
        let mut inner = self.inner.lock().unwrap();
        #[cfg(all(test, feature = "shuttle"))]
        if let Some(count) = inner.live_holds.get_mut(key) {
            *count -= 1;
            if *count == 0 {
                inner.live_holds.remove(key);
            }
        }
        let left = inner.entries.remove(key).map_or(Open::Nothing, Entry::into_open);
        let discarded = match rules().open_outlives_holders {
            true if !left.is_nothing() => {
                inner.entries.insert(key.to_owned(), Entry::Unheld(left));
                None
            }
            _ => Some(left),
        };
        if rules().release_wakes
            && let Some(released) = inner.waiting.remove(key)
        {
            released.notify(usize::MAX);
        }
        drop(inner);
        // Without the lock: a kept cell closes as it is dropped.
        drop(discarded);
    }
}

impl<C: Writer + ?Sized, S, P> CellTable<C, S, P> {
    /// Holds the cell `key` names, for the daemon: once its holder, if it has one, lets it go,
    /// if that holder is going, or is the daemon, waiting at most `wait` (for ever, if none);
    /// unless a connection not going writes it, which fails with `EBUSY`. What is open of it stays.
    /// It blocks: the table's tests', whose threads the models schedule; the daemon holds no thread
    /// as it waits ([`CellTable::hold_async`], doc-24).
    #[cfg(any(test, feature = "testing"))]
    pub fn hold(&self, key: &Path, wait: Option<Duration>) -> Result<Hold<C, S, P>, Errno> {
        let deadline = wait.map(|wait| Instant::now() + wait);
        match self.claim_blocking(key, &Claim::Daemon, deadline)? {
            Claimed::Held { .. } => Ok(self.held(key)),
            Claimed::Writer(_) => unreachable!("the daemon's claim got a writer"),
        }
    }

    /// Holds the cell `key` names, for the daemon, as [`CellTable::hold`] does, waiting at most
    /// `wait`: a future, which holds no thread while it waits (TASK-43.6).
    pub async fn hold_async(&self, key: &Path, wait: Duration) -> Result<Hold<C, S, P>, Errno> {
        self.daemon_hold(key, Claim::Daemon, wait).await
    }

    /// Like [`Self::hold_async`], but hurry a going writer even while it still
    /// holds the path. Connection::drop can await the entire upload before
    /// releasing that hold, too early for [`Hold::alone`] to hurry it.
    pub async fn hold_for_delete(
        &self,
        key: &Path,
        wait: Duration,
    ) -> Result<Hold<C, S, P>, Errno> {
        let mut hold = self.daemon_hold(key, Claim::Delete, wait).await?;
        // A clone may outlive the connection. Preserve the request through Hold::alone.
        hold.close_request = CloseRequest::Delete;
        Ok(hold)
    }

    async fn daemon_hold(
        &self,
        key: &Path,
        claim: Claim<C>,
        wait: Duration,
    ) -> Result<Hold<C, S, P>, Errno> {
        match self.claim_async(key, claim, wait).await? {
            Claimed::Held { .. } => Ok(self.held(key)),
            Claimed::Writer(_) => unreachable!("the daemon's claim got a writer"),
        }
    }

    /// Attempts to hold the cell `key` names for the daemon without waiting; returns `None` if
    /// another holder currently claims it.
    pub fn try_hold(&self, key: &Path) -> Option<Hold<C, S, P>> {
        match self.try_claim(key, &Claim::Daemon, false) {
            Ok(Ok(Claimed::Held { .. })) => Some(self.held(key)),
            Ok(Ok(Claimed::Writer(_))) => unreachable!("the daemon's claim got a writer"),
            // A failed or timed-out claim grants no hold.
            Ok(Err(_)) | Err(_) => None,
        }
    }

    /// Holds the cell `key` names, for `connection` to write it, as [`CellTable::hold_async`]
    /// does; with the cell kept open of it, if one was, which the connection closes before it
    /// opens the cell. `EBUSY` at once while others have the cell open.
    pub async fn hold_to_write(
        &self,
        key: &Path,
        connection: Weak<C>,
        wait: Duration,
    ) -> Result<HeldTaking<C, S, P>, Errno> {
        match self.claim_async(key, Claim::Writer(connection), wait).await? {
            Claimed::Held { kept, .. } => Ok((self.held(key), kept)),
            Claimed::Writer(_) => unreachable!("a writer's claim got a writer"),
        }
    }

    /// The connection writing the cell `key` names, if one does that isn't going; or, if none
    /// does, the cell held for the daemon. `EBUSY` if a connection going holds it, or the
    /// daemon: one going would carry out no request of its guest's, which is gone (TASK-79.34).
    pub fn writer_or_hold(&self, key: &Path) -> Result<Holding<C, S, P>, Errno> {
        match self.try_claim(key, &Claim::DaemonOrWriter, false)? {
            Ok(claimed) => Ok(self.holding(key, claimed)),
            Err(_) => Err(Errno::EBUSY),
        }
    }

    /// The connection writing the cell `key` names, if one does that isn't going; or, if none
    /// does, the cell held for the daemon: once a connection going, or the daemon, lets it go,
    /// waiting at most `wait` (`EBUSY`), holding no thread meanwhile.
    pub async fn writer_or_hold_async(
        &self,
        key: &Path,
        wait: Duration,
    ) -> Result<Holding<C, S, P>, Errno> {
        let claimed = self.claim_async(key, Claim::DaemonOrWriter, wait).await?;
        Ok(self.holding(key, claimed))
    }

    /// Resizes the cell at `key` to `new_capacity` bytes: through its open writer if a connection
    /// writes it, else holding its path while `open_closed` opens it (taking ownership of the
    /// hold so cancellation still closes before releasing it), `capacity` checks that a closed
    /// cell is not shrunk (`EBUSY`), `set` updates its capacity, and `close` closes it before
    /// letting the hold go (TASK-44.6, TASK-79.34).
    pub async fn resize_cell<H, FutW, FutO, FutC>(
        &self,
        key: &Path,
        new_capacity: u64,
        resize_writer: impl FnOnce(Arc<C>, u64) -> FutW,
        open_closed: impl FnOnce(Option<Hold<C, S, P>>) -> FutO,
        capacity: impl FnOnce(&H) -> Result<(u64, u64), Errno>,
        set: impl AsyncFnOnce(&H, u64) -> Result<(), Errno>,
        close: impl FnOnce(H) -> FutC,
    ) -> Result<(), Errno>
    where
        C: Writer,
        FutW: std::future::Future<Output = Result<(), Errno>>,
        FutO: std::future::Future<Output = Result<H, Errno>>,
        FutC: std::future::Future<Output = ()>,
    {
        let hold = match rules().through_holder {
            true => match self.writer_or_hold(key)? {
                Holding::Writer(writer) => return resize_writer(writer, new_capacity).await,
                Holding::Held(hold) => Some(hold),
            },
            false => None,
        };
        let handle = open_closed(hold).await?;
        let set_result = match capacity(&handle) {
            Ok((current, _)) if new_capacity < current => Err(Errno::EBUSY),
            Ok(_) => set(&handle, new_capacity).await,
            Err(errno) => Err(errno),
        };
        close(handle).await;
        set_result
    }

    /// Acquires a handle to fork the cell at `key`: through its open writer if a connection writes
    /// it, else holding its path via [`Self::writer_or_hold_async`] and handing the hold to
    /// `from_hold` so the handle (or kept entry) releases it only after close (TASK-44.6).
    pub async fn fork_cell<H, FutW, FutH>(
        &self,
        key: &Path,
        wait: Duration,
        from_writer: impl FnOnce(Arc<C>) -> FutW,
        from_hold: impl FnOnce(Option<Hold<C, S, P>>) -> FutH,
    ) -> Result<H, Errno>
    where
        C: Writer,
        FutW: std::future::Future<Output = Result<H, Errno>>,
        FutH: std::future::Future<Output = Result<H, Errno>>,
    {
        let hold = match rules().fork_through_holder {
            true => match self.writer_or_hold_async(key, wait).await? {
                Holding::Writer(writer) => return from_writer(writer).await,
                Holding::Held(hold) => Some(hold),
            },
            false => None,
        };
        let hold = if rules().forks_hold_their_paths { hold } else { None };
        from_hold(hold).await
    }

    /// cladefs: holds the cell `key` names for the daemon's FUSE mount, to attach it (TASK-475.3),
    /// as [`CellTable::hold`] holds it for the daemon, waiting at most `wait`: `EBUSY` at once if a
    /// connection not going writes it, others have it open, or the mount has it already. With
    /// the cell kept open of it, if one was, to close. Until the hold is dropped, every claim of
    /// it fails with `EBUSY` at once, waiting for nothing: the mount lets it go only as it
    /// detaches its cell. Awaited, holding no thread (board 2946).
    #[cfg_attr(madsim, allow(dead_code))]
    pub async fn hold_mounted(
        &self,
        key: &Path,
        wait: Duration,
    ) -> Result<HeldTaking<C, S, P>, Errno> {
        match self.claim_async(key, Claim::Mount, wait).await? {
            Claimed::Held { kept, .. } => Ok((self.held(key), kept)),
            Claimed::Writer(_) => unreachable!("the mount's claim got a writer"),
        }
    }

    fn held(&self, key: &Path) -> Hold<C, S, P> {
        Hold { table: self.clone(), key: key.to_owned(), close_request: CloseRequest::Reopen }
    }

    fn holding(&self, key: &Path, claimed: Claimed<C, P>) -> Holding<C, S, P> {
        match claimed {
            Claimed::Held { .. } => Holding::Held(self.held(key)),
            Claimed::Writer(writer) => Holding::Writer(writer),
        }
    }

    /// Claims the cell `key` names for `claim` now; or, if its holder lets it go soon and
    /// `can_wait` is true, says what tells it did: `EBUSY` if `can_wait` is false or a connection
    /// not going writes it.
    fn try_claim(
        &self,
        key: &Path,
        claim: &Claim<C>,
        can_wait: bool,
    ) -> Result<Result<Claimed<C, P>, EventListener>, Errno> {
        let mut inner = self.inner.lock().unwrap();
        let (tried, refused, wanted) = match inner.claim(key, claim) {
            Ok(claimed) => (Ok(Ok(claimed)), None, None),
            Err(Refused::Wait(going, wanted)) if can_wait => {
                let released = inner.waiting.entry(key.to_owned()).or_default().listen();
                (Ok(Err(released)), going, wanted)
            }
            Err(Refused::Wait(going, _)) => (Err(Errno::EBUSY), going, None),
            Err(Refused::Busy(writer)) => (Err(Errno::EBUSY), Some(writer), None),
            Err(Refused::Now) => (Err(Errno::EBUSY), None, None),
        };
        drop(inner);
        drop(refused);
        // Reopening and deleting can hurry a going connection (TASK-216,
        // board 18749). The callback may itself take the table lock.
        match (wanted, claim) {
            (Some(hurry), Claim::Writer(_)) => hurry(CloseRequest::Reopen),
            (Some(hurry), Claim::Delete) => hurry(CloseRequest::Delete),
            _ => {}
        }
        tried
    }

    /// Claims the cell `key` names, waiting on this thread, until `deadline` at most (for ever,
    /// if none): `EBUSY` then. The tests' ([`CellTable::hold`]).
    #[cfg(any(test, feature = "testing"))]
    fn claim_blocking(
        &self,
        key: &Path,
        claim: &Claim<C>,
        deadline: Option<Instant>,
    ) -> Result<Claimed<C, P>, Errno> {
        loop {
            let can_wait = deadline.is_none_or(|deadline| Instant::now() < deadline);
            let released = match self.try_claim(key, claim, can_wait)? {
                Ok(claimed) => return Ok(claimed),
                Err(released) => released,
            };
            if !wait_blocking(released, deadline) {
                return Err(Errno::EBUSY);
            }
        }
    }

    /// Human-readable description of whatever currently occupies `key`, for periodic stall logs.
    #[cfg(not(feature = "shuttle"))]
    fn describe_blocker(&self, key: &Path) -> String {
        let (label, writer, cell_refs) = {
            let inner = self.inner.lock().unwrap();
            match inner.entries.get(key) {
                None => ("no entry", None, 0),
                Some(Entry::Writer { connection, cell, .. }) => {
                    ("writer", Some(connection.upgrade()), cell.strong_count())
                }
                Some(Entry::Daemon(Open::Nothing)) => ("daemon hold", None, 0),
                Some(Entry::Daemon(Open::Shared(cell))) => {
                    ("daemon hold (shared)", None, cell.strong_count())
                }
                Some(Entry::Daemon(Open::Closing(cell, _))) => {
                    ("daemon hold (closing)", None, cell.strong_count())
                }
                Some(Entry::Daemon(Open::Kept(_))) => ("daemon hold (kept)", None, 0),
                Some(Entry::Unheld(Open::Nothing)) => ("unheld", None, 0),
                Some(Entry::Unheld(Open::Shared(cell))) => {
                    ("unheld (shared)", None, cell.strong_count())
                }
                Some(Entry::Unheld(Open::Closing(cell, _))) => {
                    ("unheld (closing)", None, cell.strong_count())
                }
                Some(Entry::Unheld(Open::Kept(_))) => ("unheld (kept)", None, 0),
                Some(Entry::Mounted) => ("mounted", None, 0),
            }
        };
        match writer {
            Some(Some(w)) => {
                let going = w.going();
                drop(w);
                format!("{label}, going={going}, cell_refs={cell_refs}")
            }
            Some(None) => format!("{label} (dropped), cell_refs={cell_refs}"),
            None if cell_refs > 0 => format!("{label}, cell_refs={cell_refs}"),
            None => label.to_owned(),
        }
    }

    /// Claims the cell `key` names, waiting at most `wait` (`EBUSY` then) or until its control
    /// call's caller gives up (`ECONNABORTED`, [`crate::caller::until_gone`], board 14867),
    /// holding no thread meanwhile. Uses Tokio's clock (`tokio::time::Instant`) so simulated time
    /// under madsim / paused-time tests never leaks real wall-clock jitter into deadlines
    /// (board 16200).
    async fn claim_async(
        &self,
        key: &Path,
        claim: Claim<C>,
        wait: Duration,
    ) -> Result<Claimed<C, P>, Errno> {
        #[cfg(not(feature = "shuttle"))]
        let mut deadline: Option<Option<tokio::time::Instant>> = None;
        loop {
            #[cfg(not(feature = "shuttle"))]
            let can_wait = match deadline {
                None => !wait.is_zero(),
                Some(None) => true,
                Some(Some(d)) => tokio::time::Instant::now() < d,
            };
            #[cfg(feature = "shuttle")]
            let can_wait = !wait.is_zero();
            let released = match self.try_claim(key, &claim, can_wait)? {
                Ok(claimed) => return Ok(claimed),
                Err(released) => released,
            };
            #[cfg(not(feature = "shuttle"))]
            let waited = {
                let d =
                    *deadline.get_or_insert_with(|| tokio::time::Instant::now().checked_add(wait));
                match d {
                    None => wait_unbounded(released, key, "cell_table claim", || {
                        self.describe_blocker(key)
                    })
                    .await
                    .map(|()| Some(())),
                    Some(d) => {
                        let left = d.saturating_duration_since(tokio::time::Instant::now());
                        crate::caller::until_gone(within(left, released)).await
                    }
                }
            };
            #[cfg(feature = "shuttle")]
            let waited = crate::caller::until_gone(within(wait, released)).await;
            match waited {
                None => return Err(Errno::ECONNABORTED),
                Some(None) => return Err(Errno::EBUSY),
                Some(Some(())) => {}
            }
        }
    }
}

impl<C: ?Sized, S, P> Hold<C, S, P> {
    /// The key of the cell it holds.
    pub fn key(&self) -> &Path {
        &self.key
    }

    /// The cell open at its key, if one is: its writer's, or others'.
    pub fn instance(&self) -> Option<Arc<S>> {
        self.table.instance(&self.key)
    }

    /// `cell` is the cell open at its key from now on, while one has it: the writer's holding it,
    /// or, held by the daemon, others' to share. `EBUSY`, and nothing changed, if a cell is open
    /// there, or a cell kept: what holds the cell opens it only where it found nothing open, or
    /// works on what it found ([`Hold::instance`]).
    ///
    /// Its methods change its entry only if it is its holder's, which nothing but a claim past
    /// [`Rules::one_holder`] takes from it, and only as they say, refusing otherwise: none panics,
    /// which, under the table's lock, would poison every cell's entry, as under Shuttle it would
    /// abort the run (TASK-55).
    ///
    /// A writer's cell says as it closes ([`SaysClosed`]): closing until then, once its writer
    /// lets it go (board 14748).
    pub fn open(&self, cell: &Arc<S>) -> Result<(), Errno>
    where
        S: SaysClosed + Send + Sync + 'static,
        C: Send + Sync + 'static,
        P: Send + 'static,
    {
        let opened = Arc::downgrade(cell);
        {
            let mut inner = self.table.inner.lock().unwrap();
            inner.entries.retain(|_, entry| !entry.is_stale());
            match inner.entries.get_mut(&self.key) {
                Some(Entry::Writer { cell, .. }) if cell.strong_count() == 0 => {
                    *cell = opened.clone();
                }
                Some(Entry::Daemon(open)) if open.is_closed_for_the_daemon() => {
                    *open = Open::Shared(opened);
                    return Ok(());
                }
                _ => return Err(Errno::EBUSY),
            }
        }
        let (table, key) = (self.table.clone(), self.key.clone());
        cell.when_closed(Box::new(move || table.closed_cell(&key, &opened)));
        Ok(())
    }

    /// Has `wanted` called as a writer or deletion waits for its going connection
    /// (TASK-216): a writer's hold alone, whose connection's cell, closing, may take as long as
    /// its bucket. Nothing for the daemon's.
    pub fn when_wanted(&self, wanted: HurryClose) {
        let mut inner = self.table.inner.lock().unwrap();
        if let Some(Entry::Writer { wanted: slot, .. }) = inner.entries.get_mut(&self.key) {
            *slot = Some(wanted);
        }
    }

    /// Keeps `kept` open at its key for forks, after its hold too: the daemon's, which found
    /// nothing open there. Refused, `kept` given back, if a cell is open there or a cell kept
    /// already, or a writer holds it.
    pub fn keep(&self, kept: P) -> Result<(), P> {
        let mut inner = self.table.inner.lock().unwrap();
        match inner.entries.get_mut(&self.key) {
            Some(Entry::Daemon(open)) if open.is_closed_for_the_daemon() => {
                *open = Open::Kept(kept);
                Ok(())
            }
            // Dropped without the lock: a kept cell closes as it is dropped.
            _ => Err(kept),
        }
    }

    /// Takes the cell kept open at its key, if one is, to close it.
    pub fn take_kept(&self) -> Option<P> {
        self.take_kept_if(|_| true)
    }

    /// cladefs: takes the cell kept open at its key, if one is and `take` says to of it, to close
    /// it: `take` asked under the table's lock, so that nothing changes what it looked at before it
    /// is taken (hotbed review 500 #3138).
    pub fn take_kept_if(&self, take: impl FnOnce(&mut P) -> bool) -> Option<P> {
        let mut inner = self.table.inner.lock().unwrap();
        let Some(Entry::Daemon(open)) = inner.entries.get_mut(&self.key) else { return None };
        let Open::Kept(kept) = open else { return None };
        if !take(kept) {
            return None;
        }
        match std::mem::replace(open, Open::Nothing) {
            Open::Kept(kept) => Some(kept),
            other => {
                *open = other;
                None
            }
        }
    }

    /// Transfers this writer hold in-place to an exclusive daemon hold without releasing the path
    /// in the cell table (review 541 #3502). Any open cell under the writer transitions into
    /// `Open::Closing` until its `SaysClosed` callback fires, while competing openers continue to
    /// see the path as held throughout.
    pub fn to_daemon(&self) -> Result<(), Errno> {
        let mut inner = self.table.inner.lock().unwrap();
        let entry = inner.entries.get_mut(&self.key).ok_or(Errno::EIO)?;
        match std::mem::replace(entry, Entry::Daemon(Open::Nothing)) {
            writer @ Entry::Writer { .. } => {
                *entry = Entry::Daemon(writer.into_open());
                Ok(())
            }
            Entry::Daemon(open) => {
                *entry = Entry::Daemon(open);
                Ok(())
            }
            other => {
                *entry = other;
                Err(Errno::EBUSY)
            }
        }
    }

    /// Claim exclusive use without acquiring another reference to a closing
    /// cell (board 17165). A live shared cell has no closing notification.
    pub async fn alone(self, wait: Duration) -> Result<AloneHold<C, S, P>, Errno> {
        let wanted = {
            let inner = self.table.inner.lock().unwrap();
            match inner.entries.get(&self.key) {
                Some(Entry::Daemon(Open::Closing(_, wanted))) => wanted.clone(),
                Some(Entry::Daemon(open)) if open.is_closed() => None,
                Some(Entry::Daemon(_)) => return Err(Errno::EBUSY),
                _ => return Err(Errno::EIO),
            }
        };
        // A hurry callback may itself close the cell and re-enter the table.
        if let Some(hurry) = wanted {
            hurry(self.close_request);
        }
        self.wait_closed_async(wait).await?;
        Ok(AloneHold(self))
    }

    #[cfg(not(feature = "shuttle"))]
    fn describe_closing(&self) -> String {
        let inner = self.table.inner.lock().unwrap();
        match inner.entries.get(&self.key) {
            Some(Entry::Daemon(Open::Closing(cell, _))) => {
                format!("closing cell, cell_refs={}", cell.strong_count())
            }
            Some(Entry::Daemon(Open::Shared(cell))) => {
                format!("shared cell, cell_refs={}", cell.strong_count())
            }
            Some(Entry::Daemon(Open::Kept(_))) => "kept cell".to_owned(),
            Some(Entry::Daemon(Open::Nothing)) => "closed".to_owned(),
            _ => "unexpected entry".to_owned(),
        }
    }

    /// Waits for any closing cell under this daemon hold to finish closing (`Open::Nothing`)
    /// without releasing the hold (review 541 #3502, board 16200).
    pub async fn wait_closed_async(&self, wait: Duration) -> Result<(), Errno> {
        #[cfg(not(feature = "shuttle"))]
        let mut deadline: Option<Option<tokio::time::Instant>> = None;
        loop {
            let listener = {
                let mut inner = self.table.inner.lock().unwrap();
                match inner.entries.get(&self.key) {
                    Some(Entry::Daemon(open)) if open.is_closed() => return Ok(()),
                    Some(Entry::Daemon(_)) => {
                        #[cfg(not(feature = "shuttle"))]
                        let expired = match deadline {
                            None => wait.is_zero(),
                            Some(None) => false,
                            Some(Some(d)) => tokio::time::Instant::now() >= d,
                        };
                        #[cfg(feature = "shuttle")]
                        let expired = wait.is_zero();
                        if expired {
                            return Err(Errno::EBUSY);
                        }
                        inner.waiting.entry(self.key.clone()).or_default().listen()
                    }
                    _ => return Err(Errno::EIO),
                }
            };
            #[cfg(not(feature = "shuttle"))]
            let waited = {
                let d =
                    *deadline.get_or_insert_with(|| tokio::time::Instant::now().checked_add(wait));
                match d {
                    None => wait_unbounded(listener, &self.key, "cell_table close", || {
                        self.describe_closing()
                    })
                    .await
                    .map(|()| Some(())),
                    Some(d) => {
                        let left = d.saturating_duration_since(tokio::time::Instant::now());
                        crate::caller::until_gone(within(left, listener)).await
                    }
                }
            };
            #[cfg(feature = "shuttle")]
            let waited = crate::caller::until_gone(within(wait, listener)).await;
            match waited {
                None => return Err(Errno::ECONNABORTED),
                Some(None) => return Err(Errno::EBUSY),
                Some(Some(())) => {}
            }
        }
    }

    /// Transfers this exclusive daemon hold in-place back to a writer hold for `connection`
    /// without releasing the path in the cell table (review 541 #3502). Refused with `EBUSY` if
    /// something is still open under the hold.
    pub fn to_writer(&self, connection: Weak<C>) -> Result<(), Errno> {
        let mut inner = self.table.inner.lock().unwrap();
        let entry = inner.entries.get_mut(&self.key).ok_or(Errno::EIO)?;
        match entry {
            Entry::Daemon(open) if open.is_closed() => {
                *entry = Entry::Writer { connection, cell: Weak::new(), wanted: None };
                Ok(())
            }
            _ => Err(Errno::EBUSY),
        }
    }

    /// Wakes tasks waiting on this key (e.g. a concurrent `ForkCell` waiting on an
    /// `Entry::Daemon` hold after it transitioned in-place to an `Entry::Writer` and installed its
    /// `OpenCell`; review 550 #3559).
    pub fn wake_waiters(&self) {
        self.table.inner.lock().unwrap().wake(&self.key);
    }
}

impl<C: ?Sized, S, P> Drop for Hold<C, S, P> {
    fn drop(&mut self) {
        // Those waiting to hold it may.
        self.table.release(&self.key);
    }
}

/// The shrink a connection's guest was asked to take, and where its answer goes; and the resize of
/// its cell under way, which the next waits for ([`Shrinking::resize`], TASK-79.41).
pub struct Shrinking {
    asked: Mutex<Option<(u64, futures::channel::oneshot::Sender<bool>)>>,
    resizing: futures::lock::Mutex<()>,
}

impl Shrinking {
    pub fn new() -> Self {
        Self { asked: Mutex::new(None), resizing: futures::lock::Mutex::new(()) }
    }

    /// The guest's answer to the shrink to `capacity`: whether it took it. An answer to a shrink
    /// no longer waited for goes nowhere.
    pub fn answered(&self, capacity: u64, took: bool) {
        let mut shrinking = self.asked.lock().unwrap();
        if shrinking.as_ref().is_some_and(|(asked, _)| *asked == capacity) {
            let (_, answer) = shrinking.take().unwrap();
            // Its asker gone: nothing to tell.
            let _ = answer.send(took);
        }
    }

    /// Stops waiting for the guest's answer, its connection gone: the shrink fails as unanswered
    /// (TASK-79.34).
    pub fn stop(&self) {
        let stopped = self.asked.lock().unwrap().take();
        drop(stopped);
    }

    /// Whether a shrink waits for the guest's answer.
    #[cfg(any(test, feature = "testing"))]
    pub fn awaited(&self) -> bool {
        self.asked.lock().unwrap().is_some()
    }

    /// Sets a held cell's capacity to `capacity` bytes: grows it and tells the guest via `tell`;
    /// or asks the guest to shrink, waiting `wait` at most for its answer (`ETIMEDOUT`) or until
    /// its call's caller gives up (`ECONNABORTED`, [`crate::caller::gone`]), holding no thread
    /// meanwhile. Never below what the cell holds (`ENOSPC`). Serialized per connection so a grow
    /// cannot race between a shrink's answer and its commit (TASK-79.41).
    pub async fn resize<F>(
        &self,
        capacity: u64,
        wait: Duration,
        current: impl FnOnce() -> Result<(u64, u64), Errno>,
        set: impl FnOnce(u64) -> F,
        tell: impl Fn(u64, bool) -> Result<(), Errno>,
    ) -> Result<(), Errno>
    where
        F: std::future::Future<Output = Result<(), Errno>>,
    {
        let _resizing = match rules().resizes_one_at_a_time {
            true => Some(self.resizing.lock().await),
            false => None,
        };
        let (now, held) = current()?;
        if capacity < held {
            return Err(Errno::ENOSPC);
        }
        if capacity >= now || !rules().guest_agrees {
            set(capacity).await?;
            return tell(capacity, false);
        }
        let mut asked = Asked { tell: &tell, kept: now, settled: false };
        let mut waiting = Waiting::new(self, capacity);
        tell(capacity, true)?;
        // cladefs: a wait that changes nothing, which ends with its call's caller, whose call runs
        // to its end otherwise (board 5599): a shrink its caller gave up on stops waiting
        // (TASK-43.6), the guest told the capacity kept as `asked` goes.
        let took = {
            let answered = std::pin::pin!(within(wait, &mut waiting.answered));
            match futures::future::select(answered, std::pin::pin!(crate::caller::gone())).await {
                futures::future::Either::Left((took, _)) => Some(took),
                futures::future::Either::Right(((), _)) => None,
            }
        };
        drop(waiting);
        let Some(took) = took else {
            return Err(Errno::ECONNABORTED);
        };
        match took {
            Some(Ok(true)) => {
                set(capacity).await?;
                asked.settled = true;
                Ok(())
            }
            Some(Ok(false)) => {
                asked.settled = true;
                Err(Errno::ENOSPC)
            }
            // No answer in time, or its VM process gone without one.
            Some(Err(_)) | None => {
                log::warn!("cladefsd: no answer from the guest to a shrink to {capacity} bytes");
                Err(Errno::ETIMEDOUT)
            }
        }
    }
}

/// A shrink waiting for the guest's answer, in its connection's [`Shrinking`] until it stops
/// waiting, however it stops: answered, timed out, or its call dropped (TASK-43.6).
struct Waiting<'a> {
    shrinking: &'a Shrinking,
    answered: futures::channel::oneshot::Receiver<bool>,
}

impl<'a> Waiting<'a> {
    fn new(shrinking: &'a Shrinking, capacity: u64) -> Self {
        let (answer, answered) = futures::channel::oneshot::channel();
        *shrinking.asked.lock().unwrap() = Some((capacity, answer));
        Self { shrinking, answered }
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        let mut shrinking = self.shrinking.asked.lock().unwrap();
        // Unless a later shrink took its place.
        if shrinking.as_ref().is_some_and(|(_, answer)| answer.is_connected_to(&self.answered)) {
            shrinking.take();
        }
    }
}

/// A shrink the guest was asked to take, which, unless the cell took it or the guest refused it,
/// tells the guest the capacity the cell keeps as it is dropped, however it ends: unanswered in
/// time, its call dropped, or the cell's new capacity failing; so that the guest, having taken it
/// late, grows back (TASK-79.41).
struct Asked<'a, T: Fn(u64, bool) -> Result<(), Errno>> {
    tell: &'a T,
    kept: u64,
    settled: bool,
}

impl<T: Fn(u64, bool) -> Result<(), Errno>> Drop for Asked<'_, T> {
    fn drop(&mut self) {
        if !self.settled {
            // Which fails, logged, once the guest is gone.
            let _ = (self.tell)(self.kept, false);
        }
    }
}

/// The table under Shuttle: a VM's connection writing a cell, whose VM process goes; as it goes,
/// the VM restored from its snapshot opening the cell to write it; a cell attaching the cell as a
/// base, sharing what is open of it, before and after its writer went; and a fork of the cell at any
/// kept cell, which keeps it open as a kept cell if nothing has it open. Every interleaving of them
/// Shuttle's scheduler chooses (TASK-160.8). Waits are unbounded, so that a holder that never
/// wakes those waiting is a deadlock, which Shuttle reports, rather than a wait of `CLOSING_WAIT`.
/// Invariants: one holder at a time; the cell open once at a time, as a writer's, a base's or a
/// kept cell; no writer writing a cell others have open. Each rule turned off fails.
#[cfg(all(test, feature = "shuttle"))]
mod shuttle_tests {
    use super::*;
    use crate::shuttle_testing::{config, fails_with, runs};
    use shuttle::future::block_on;
    use shuttle::scheduler::{PctScheduler, RandomScheduler};
    use shuttle::sync::atomic::{AtomicBool, Ordering};
    use shuttle::sync::mpsc;
    use shuttle::{Runner, thread};

    const KEY: &str = "/cell";

    /// A connection: going once its VM process is; and, if it writes the cell, the cell and its
    /// hold of it, let go as the last of the connection is dropped, the cell first, as
    /// `cladefsd::server::Connection`'s are: wherever that is, but under the table's lock, which
    /// letting the hold go takes.
    struct Conn {
        going: AtomicBool,
        writing: std::sync::Mutex<Option<Writing>>,
    }

    impl Conn {
        fn new() -> Arc<Self> {
            Arc::new(Conn { going: AtomicBool::new(false), writing: Default::default() })
        }
    }

    impl Writer for Conn {
        fn going(&self) -> bool {
            self.going.load(Ordering::SeqCst)
        }
    }

    impl Drop for Conn {
        fn drop(&mut self) {
            let writing = self.writing.get_mut().unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(Writing { cell, hold }) = writing.take() else { return };
            // Closing, as its connection's is: those waiting for it told once its last
            // reference goes ([`SaysClosed`]), a base's that shares it perhaps.
            drop(cell);
            // Gone, its hold not let go yet: what claims the cell meets a writer whose
            // connection is gone, and waits.
            if hold.hold().table.is_waited_for(Path::new(KEY)) {
                reached("a claim waited for a writer gone");
            }
            drop(hold);
        }
    }

    /// What a run counts: the cell's openings open at once, and the most at once; its holders at
    /// once, and whether ever two; whether a writer ever wrote a cell others had open. Checked once
    /// the run is done: a task panicking unwinds through the holds it has, whose drops take
    /// Shuttle's locks, which fail in a failed run with panics that abort (TASK-55). Not Shuttle's
    /// atomics, whose every access the scheduler may switch threads at: a cell's closing is counted
    /// as its last holder drops it, rather than after another thread found it gone and opened it
    /// anew, which the table doesn't order: the cell's own lock of its files does
    /// (`OpenCell::open`).
    #[derive(Default)]
    struct Counts {
        open: std::sync::atomic::AtomicUsize,
        most_open: std::sync::atomic::AtomicUsize,
        holders: std::sync::atomic::AtomicUsize,
        two_holders: std::sync::atomic::AtomicBool,
        wrote_shared: std::sync::atomic::AtomicBool,
    }

    /// The cell, opened: counted open until it is dropped, closed, which it then says, if told to.
    /// A kept cell's says it is closed, dropping what does.
    struct ModelCell {
        counts: Arc<Counts>,
        _closing: Option<mpsc::Sender<()>>,
        on_close: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl ModelCell {
        fn open(counts: &Arc<Counts>) -> Arc<Self> {
            Self::opened(counts, None)
        }

        fn opened(counts: &Arc<Counts>, closing: Option<mpsc::Sender<()>>) -> Arc<Self> {
            let others = counts.open.fetch_add(1, Ordering::SeqCst);
            counts.most_open.fetch_max(others + 1, Ordering::SeqCst);
            let on_close = std::sync::Mutex::new(None);
            Arc::new(ModelCell { counts: counts.clone(), _closing: closing, on_close })
        }
    }

    /// A writer's cell says it closed as it is dropped, as an open cell does (`OpenCell::on_close`).
    impl SaysClosed for ModelCell {
        fn when_closed(&self, closed: Box<dyn FnOnce() + Send>) {
            *self.on_close.lock().unwrap() = Some(closed);
        }
    }

    impl Drop for ModelCell {
        fn drop(&mut self) {
            self.counts.open.fetch_sub(1, Ordering::SeqCst);
            if let Some(closed) = self.on_close.get_mut().unwrap().take() {
                closed();
            }
        }
    }

    /// A cell kept open, as `cladefsd::cells::Kept` is: the cell opened, which each fork of it
    /// holds while it forks it, and what says it is closed, once the last lets it go.
    struct Kept {
        cell: Arc<ModelCell>,
        closed: mpsc::Receiver<()>,
    }

    impl Kept {
        fn open(counts: &Arc<Counts>) -> Self {
            let (closing, closed) = mpsc::channel();
            Kept { cell: ModelCell::opened(counts, Some(closing)), closed }
        }
    }

    /// Closes `kept`, if given, and returns once it is closed: once the forks forking it are
    /// done, as `cladefsd::cells::close_kept` does.
    fn close(kept: Option<Kept>) {
        let Some(Kept { cell, closed }) = kept else { return };
        drop(cell);
        if closed.try_recv() == Err(mpsc::TryRecvError::Empty) {
            reached("a kept closed waited for a fork of it");
        }
        let _ = closed.recv();
    }

    type Table = CellTable<Conn, ModelCell, Kept>;

    /// What the runs reached, of the ways through the table a test is to take
    /// ([`reaching`]): across runs, outside Shuttle's.
    static REACHED: std::sync::Mutex<std::collections::BTreeSet<&'static str>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());

    fn reached(what: &'static str) {
        REACHED.lock().unwrap().insert(what);
    }

    /// Runs `runs`, checking they reached each of `ways`: schedules that never reach them would
    /// pass, testing nothing.
    fn reaching(ways: &[&'static str], runs: impl Fn()) {
        runs();
        let reached = REACHED.lock().unwrap();
        let missed: Vec<_> = ways.iter().filter(|way| !reached.contains(*way)).collect();
        assert!(missed.is_empty(), "no run reached {missed:?}, only {reached:?}");
    }

    /// A hold counted among the cell's holders, which none other may be, until dropped.
    struct Counted {
        counts: Arc<Counts>,
        _hold: Hold<Conn, ModelCell, Kept>,
    }

    impl Counted {
        fn new(counts: &Arc<Counts>, hold: Hold<Conn, ModelCell, Kept>) -> Self {
            if counts.holders.fetch_add(1, Ordering::SeqCst) > 0 {
                counts.two_holders.store(true, Ordering::SeqCst);
            }
            Self { counts: counts.clone(), _hold: hold }
        }

        fn hold(&self) -> &Hold<Conn, ModelCell, Kept> {
            &self._hold
        }

        /// Opens `cell` where it holds, as [`Hold::open`] does, which refuses (`EBUSY`) what holds
        /// a cell found with nothing open only if another holder took it from under it: a claim
        /// past [`Rules::one_holder`], and nothing else, does. Counted as two holders as it shows,
        /// rather than left to the refusal, which the holder meets first and the run would report
        /// in its place, as a schedule may have it before its check of the holders.
        fn open(&self, cell: &Arc<ModelCell>) -> Result<(), Errno> {
            let opened = self._hold.open(cell);
            if opened.is_err() {
                self.counts.two_holders.store(true, Ordering::SeqCst);
            }
            opened
        }
    }

    impl Drop for Counted {
        fn drop(&mut self) {
            self.counts.holders.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// What a connection writing the cell has: its cell, closed before its hold lets it go
    /// ([`Conn`]).
    struct Writing {
        cell: Arc<ModelCell>,
        hold: Counted,
    }

    /// Opens the cell for `conn` to write, as a connection does (`cladefsd::server`): holding it,
    /// closing the cell kept of it, and opening it: `EBUSY` while others have it open. The
    /// connection has it from then on. A cell found open, which only a claim past
    /// [`Rules::writers_refuse_shared`] finds, is counted as written while shared.
    fn write(table: &'static Table, counts: &Arc<Counts>, conn: &Arc<Conn>) -> Result<(), Errno> {
        let held =
            block_on(table.hold_to_write(Path::new(KEY), Arc::downgrade(conn), Duration::MAX));
        let (hold, kept) =
            held.inspect_err(|_| reached("a writer found the cell open for others"))?;
        let hold = Counted::new(counts, hold);
        if kept.is_some() {
            reached("a writer closed a cell kept");
        }
        close(kept);
        let cell = match hold.hold().instance() {
            Some(cell) => {
                counts.wrote_shared.store(true, Ordering::SeqCst);
                cell
            }
            None => {
                let cell = ModelCell::open(counts);
                hold.open(&cell)?;
                cell
            }
        };
        *conn.writing.lock().unwrap() = Some(Writing { cell, hold });
        Ok(())
    }

    /// Attaches the cell as a base, as the daemon does (`cladefsd::cells::base`): the cell open,
    /// its writer's or others', shared; or, held by the daemon, its kept cell closed, the cell
    /// opened, for others to share.
    fn attach(table: &Table, counts: &Arc<Counts>) -> Result<Arc<ModelCell>, Errno> {
        if let Some(cell) = table.instance(Path::new(KEY)) {
            reached("a base shared the cell open");
            return Ok(cell);
        }
        let hold = Counted::new(counts, table.hold(Path::new(KEY), None)?);
        close(hold.hold().take_kept());
        if let Some(cell) = hold.hold().instance() {
            return Ok(cell);
        }
        reached("a base opened the cell");
        let cell = ModelCell::open(counts);
        hold.open(&cell)?;
        Ok(cell)
    }

    /// Forks as `cladefsd::cells::acquire_for_fork` does, through its writer, or the
    /// cell others have open, live; or the cell kept, or else the cell opened, kept open as a kept
    /// cell, which it holds while it forks it, as a restore's fork does, its hold let go.
    fn fork(table: &Table, counts: &Arc<Counts>) -> Result<(), Errno> {
        let kept = |kept: &mut Kept| kept.cell.clone();
        let forking = match table.kept(Path::new(KEY), kept) {
            Some(forking) => forking,
            None => {
                let hold =
                    match block_on(table.writer_or_hold_async(Path::new(KEY), Duration::MAX))? {
                        Holding::Writer(_) => return Ok(()),
                        Holding::Held(hold) => Counted::new(counts, hold),
                    };
                if hold.hold().instance().is_some() {
                    return Ok(());
                }
                match table.kept(Path::new(KEY), kept) {
                    Some(forking) => forking,
                    None => {
                        reached("a fork kept a kept");
                        let kept = Kept::open(counts);
                        let forking = kept.cell.clone();
                        // Refused only past one holder, which the run then fails for.
                        let _ = hold.hold().keep(kept);
                        forking
                    }
                }
            }
        };
        thread::yield_now();
        drop(forking);
        Ok(())
    }

    /// The run.
    fn run() {
        let table: &'static Table = Box::leak(Box::new(CellTable::new()));
        let counts = Arc::new(Counts::default());
        let (wrote_tx, wrote) = mpsc::channel::<()>();
        let (going_tx, going) = mpsc::channel::<()>();
        // That the first went, to the base.
        let (gone_tx, gone) = mpsc::channel::<()>();

        // The VM's connection, whose VM process goes while it writes the cell.
        let first = {
            let counts = counts.clone();
            thread::spawn(move || {
                let conn = Conn::new();
                // Refused only if another holder took the cell from under it, which the run's
                // check of the holders reports.
                if let Err(refused) = write(table, &counts, &conn) {
                    let two = counts.two_holders.load(Ordering::SeqCst) || table.two_holders();
                    assert!(two, "the first writer was refused: {refused:?}");
                }
                wrote_tx.send(()).unwrap();
                conn.going.store(true, Ordering::SeqCst);
                going_tx.send(()).unwrap();
                // The last of it, unless a claim of the cell has it as it meets it: it lets the
                // cell go then, outside the table's lock.
                drop(conn);
                // Unheard by a base that attached nothing.
                let _ = gone_tx.send(());
            })
        };
        // The VM restored from its snapshot, opening the cell as the first goes: it gets it
        // once the first lets it go, unless a base has the cell open.
        let second = {
            let counts = counts.clone();
            thread::spawn(move || {
                going.recv().unwrap();
                let conn = Conn::new();
                if write(table, &counts, &conn).is_ok() {
                    thread::yield_now();
                }
                drop(conn);
            })
        };
        // A cell attaching the cell as a base, once the first wrote it, until the first went.
        let base = {
            let counts = counts.clone();
            thread::spawn(move || {
                wrote.recv().unwrap();
                if let Ok(cell) = attach(table, &counts) {
                    let _ = gone.recv();
                    drop(cell);
                }
            })
        };
        // A fork of the cell, at any kept cell.
        let forking = {
            let counts = counts.clone();
            thread::spawn(move || fork(table, &counts).unwrap())
        };
        for thread in [first, second, base, forking] {
            thread.join().unwrap();
        }
        // The kept cell a fork kept, closed, as it is once no fork forks it.
        let hold = table.hold(Path::new(KEY), None).unwrap();
        close(hold.take_kept());
        drop(hold);
        let two = counts.two_holders.load(Ordering::SeqCst) || table.two_holders();
        assert!(!two, "two holders hold the cell at once");
        let most = counts.most_open.load(Ordering::SeqCst);
        assert!(most <= 1, "the cell is open twice at once: {most} at most");
        let shared = counts.wrote_shared.load(Ordering::SeqCst);
        assert!(!shared, "a writer wrote a cell others have open");
        assert!(table.is_empty(), "the cell is held or open once all let it go");
    }

    /// A control request retains a writer's cell across Connection::drop.
    /// Only the hurry callback lets its last clone go, so failing to ask or
    /// waiting while retaining our own clone deadlocks under Shuttle.
    #[test]
    fn exclusive_claim_waits_for_writer_clone() {
        set_rules(Rules::ALL);
        Runner::new(RandomScheduler::new(runs(100)), config()).run(|| {
            let table: &'static Table = Box::leak(Box::new(CellTable::new()));
            let counts = Arc::new(Counts::default());
            let conn = Conn::new();
            write(table, &counts, &conn).unwrap();
            let key = Path::new(KEY);
            let (hurry, wanted) = mpsc::channel();
            let clone = {
                let Holding::Writer(writer) = table.writer_or_hold(key).unwrap() else {
                    unreachable!()
                };
                let writing = writer.writing.lock().unwrap();
                let writing = writing.as_ref().unwrap();
                writing.hold.hold().when_wanted(Arc::new(move |_| hurry.send(()).unwrap()));
                writing.cell.clone()
            };
            conn.going.store(true, Ordering::SeqCst);
            let dropping = thread::spawn(move || drop(conn));
            let rpc = thread::spawn(move || {
                wanted.recv().unwrap();
                drop(clone);
            });
            let hold = block_on(table.hold_async(key, Duration::MAX)).unwrap();
            let alone = block_on(hold.alone(Duration::MAX)).unwrap();
            assert_eq!(counts.open.load(Ordering::SeqCst), 0);
            assert!(table.try_hold(key).is_none());
            drop(alone);
            dropping.join().unwrap();
            rpc.join().unwrap();
            let shared = attach(table, &counts).unwrap();
            let hold = block_on(table.hold_async(key, Duration::MAX)).unwrap();
            assert!(matches!(block_on(hold.alone(Duration::MAX)), Err(Errno::EBUSY)));
            drop(shared);
        });
    }

    fn randomly() {
        Runner::new(RandomScheduler::new(runs(3000)), config()).run(run);
    }

    fn by_pct() {
        Runner::new(PctScheduler::new(3, runs(3000)), config()).run(run);
    }

    /// What runs reach: a cell shared by a base, a writer refused it, kept cells kept and closed.
    const WAYS: &[&str] = &[
        "a writer found the cell open for others",
        "a writer closed a cell kept",
        "a kept closed waited for a fork of it",
        "a claim waited for a writer gone",
        "a base shared the cell open",
        "a base opened the cell",
        "a fork kept a kept",
    ];

    #[test]
    fn writers_going_randomly() {
        set_rules(Rules::ALL);
        reaching(WAYS, randomly);
    }

    #[test]
    fn writers_going_by_pct() {
        set_rules(Rules::ALL);
        reaching(WAYS, by_pct);
    }

    /// Runs the schedules with `rules`, expecting one to fail with a panic saying `expected`.
    fn fails_without(rules: Rules, expected: &str) {
        set_rules(rules);
        fails_with(expected, randomly);
    }

    #[test]
    fn needs_one_holder() {
        fails_without(Rules { one_holder: false, ..Rules::ALL }, "two holders hold the cell");
    }

    /// The resize that let the cell go without waking those waiting for it (fixed by having it
    /// release through `release`): they waited `CLOSING_WAIT` out.
    #[test]
    fn needs_releases_to_wake() {
        fails_without(Rules { release_wakes: false, ..Rules::ALL }, "deadlock!");
    }

    /// A writer's cell a base shares, forgotten as its writer goes, is opened anew by the next.
    #[test]
    fn needs_what_is_open_to_outlive_its_holders() {
        let rules = Rules { open_outlives_holders: false, ..Rules::ALL };
        fails_without(rules, "open twice at once");
    }

    /// A writer that holds the cell a base shares writes what the base reads.
    #[test]
    fn needs_writers_to_refuse_cells_open_for_others() {
        let rules = Rules { writers_refuse_shared: false, ..Rules::ALL };
        fails_without(rules, "a writer wrote a cell others have open");
    }

    /// A writer that holds the cell its writer that went left to a base sharing it writes what
    /// the base reads.
    #[test]
    fn needs_writers_to_wait_for_cells_closing() {
        let rules = Rules { writers_wait_for_closing: false, ..Rules::ALL };
        fails_without(rules, "a writer wrote a cell others have open");
    }

    /// Resize and fork request interleavings migrated from `cell_requests.rs` (TASK-44.6,
    /// TASK-79.34, TASK-79.41, board 11701), exercising `CellTable::resize_cell`,
    /// `CellTable::fork_cell`, and `Shrinking::resize` directly without wrapper traits.
    mod requests {
        use super::super::*;
        use crate::shuttle_testing::{config, fails_with, runs};
        use shuttle::future::block_on;
        use shuttle::scheduler::{PctScheduler, RandomScheduler};
        use shuttle::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
        use shuttle::sync::mpsc;
        use shuttle::{Runner, thread};
        use std::sync::Arc;

        const KEY: &str = "/cell";
        const CAPACITY: u64 = 8;
        const GUEST_HOLDS: u64 = 4;

        struct Model {
            capacity: AtomicU64,
            ordered: AtomicU64,
            durable: AtomicU64,
            open: AtomicUsize,
            most_open: AtomicUsize,
        }

        impl Model {
            fn new() -> Arc<Self> {
                Arc::new(Model {
                    capacity: CAPACITY.into(),
                    ordered: 0.into(),
                    durable: 0.into(),
                    open: 0.into(),
                    most_open: 0.into(),
                })
            }

            fn open(&self) {
                let others = self.open.fetch_add(1, Ordering::SeqCst);
                self.most_open.fetch_max(others + 1, Ordering::SeqCst);
            }

            fn opened_once_at_a_time(&self) {
                let most = self.most_open.load(Ordering::SeqCst);
                assert!(most <= 1, "the cell is open twice at once: {most} at most");
            }

            fn close(&self) {
                self.open.fetch_sub(1, Ordering::SeqCst);
            }
        }

        type Table = CellTable<Conn, (), ()>;

        impl SaysClosed for () {
            fn when_closed(&self, _: Box<dyn FnOnce() + Send>) {}
        }
        type ModelHold = Hold<Conn, (), ()>;

        enum View {
            Live(Arc<Model>),
            Here(Arc<Model>, Option<ModelHold>),
        }

        impl View {
            fn forked(&self) -> u64 {
                match self {
                    View::Live(model) => model.ordered.load(Ordering::SeqCst),
                    View::Here(model, _) => model.durable.load(Ordering::SeqCst),
                }
            }

            fn close(self) {
                if let View::Here(model, held) = self {
                    model.close();
                    drop(held);
                }
            }
        }

        struct ModelGuest {
            view: AtomicU64,
            asks: std::sync::Mutex<Option<mpsc::Sender<u64>>>,
        }

        impl ModelGuest {
            fn tell(&self, capacity: u64, ask: bool) -> Result<(), Errno> {
                if ask {
                    let asks = self.asks.lock().unwrap();
                    asks.as_ref().ok_or(Errno::EIO)?.send(capacity).map_err(|_| Errno::EIO)?;
                    return Ok(());
                }
                assert!(capacity >= GUEST_HOLDS, "the guest was shrunk without agreeing");
                self.view.store(capacity, Ordering::SeqCst);
                Ok(())
            }
        }

        struct Conn {
            model: Arc<Model>,
            guest: ModelGuest,
            shrinking: Shrinking,
            going: AtomicBool,
        }

        impl Conn {
            fn new(model: Arc<Model>, asks: Option<mpsc::Sender<u64>>) -> Arc<Self> {
                Arc::new(Conn {
                    model,
                    guest: ModelGuest { view: CAPACITY.into(), asks: asks.into() },
                    shrinking: Shrinking::new(),
                    going: false.into(),
                })
            }

            async fn resize(&self, capacity: u64) -> Result<(), Errno> {
                let model = &self.model;
                self.shrinking
                    .resize(
                        capacity,
                        Duration::MAX,
                        || Ok((model.capacity.load(Ordering::SeqCst), 1)),
                        |cap| async move {
                            thread::yield_now();
                            model.capacity.store(cap, Ordering::SeqCst);
                            Ok(())
                        },
                        |cap, ask| self.guest.tell(cap, ask),
                    )
                    .await
            }
        }

        impl Writer for Conn {
            fn going(&self) -> bool {
                self.going.load(Ordering::SeqCst)
            }
        }

        fn write(table: &Table, conn: &Arc<Conn>) -> ModelHold {
            let held = table.hold_to_write(Path::new(KEY), Arc::downgrade(conn), Duration::MAX);
            block_on(held).unwrap().0
        }

        fn answer(conn: Arc<Conn>, asks: mpsc::Receiver<u64>) {
            while let Ok(capacity) = asks.recv() {
                let took = capacity >= GUEST_HOLDS;
                if took {
                    conn.guest.view.store(capacity, Ordering::SeqCst);
                }
                conn.shrinking.answered(capacity, took);
            }
        }

        async fn resize_through_table(
            table: &Table,
            key: &Path,
            capacity: u64,
            model: &Arc<Model>,
        ) -> Result<(), Errno> {
            table
                .resize_cell(
                    key,
                    capacity,
                    |writer, cap| async move { writer.resize(cap).await },
                    |hold| {
                        let model = Arc::clone(model);
                        async move {
                            model.open();
                            Ok((model, hold))
                        }
                    },
                    |(model, _)| Ok((model.capacity.load(Ordering::SeqCst), 1)),
                    async |(model, _), cap| {
                        thread::yield_now();
                        model.capacity.store(cap, Ordering::SeqCst);
                        Ok(())
                    },
                    |(model, hold)| async move {
                        model.close();
                        drop(hold);
                    },
                )
                .await
        }

        async fn fork_through_table(
            table: &Table,
            key: &Path,
            model: &Arc<Model>,
        ) -> Result<View, Errno> {
            table
                .fork_cell(
                    key,
                    Duration::MAX,
                    |writer| async move { Ok(View::Live(writer.model.clone())) },
                    |hold| {
                        let model = Arc::clone(model);
                        async move {
                            model.open();
                            Ok(View::Here(model, hold))
                        }
                    },
                )
                .await
        }

        fn run_with() {
            let key = Path::new(KEY);
            let table: &'static Table = Box::leak(Box::new(CellTable::new()));
            let model = Model::new();
            let committed = Arc::new(AtomicU64::new(0));
            let (opened_tx, opened) = mpsc::channel::<()>();
            let (resized_tx, resized) = mpsc::channel::<()>();
            let (going_tx, going) = mpsc::channel::<()>();

            let first = {
                let (model, committed) = (model.clone(), committed.clone());
                thread::spawn(move || {
                    let (asks_tx, asks) = mpsc::channel();
                    let conn = Conn::new(model.clone(), Some(asks_tx));
                    let held = write(table, &conn);
                    model.open();
                    let guest = {
                        let conn = conn.clone();
                        thread::spawn(move || answer(conn, asks))
                    };
                    opened_tx.send(()).unwrap();
                    for _ in 0..2 {
                        let epoch = model.ordered.fetch_add(1, Ordering::SeqCst) + 1;
                        committed.store(epoch, Ordering::SeqCst);
                        thread::yield_now();
                    }
                    resized.recv().unwrap();
                    model.opened_once_at_a_time();
                    let capacity = model.capacity.load(Ordering::SeqCst);
                    let view = conn.guest.view.load(Ordering::SeqCst);
                    assert_eq!(capacity, view, "the cell's capacity and its guest's view differ");
                    conn.going.store(true, Ordering::SeqCst);
                    going_tx.send(()).unwrap();
                    model.durable.store(model.ordered.load(Ordering::SeqCst), Ordering::SeqCst);
                    conn.guest.asks.lock().unwrap().take();
                    guest.join().unwrap();
                    model.close();
                    drop(held);
                })
            };

            let resizer = {
                let model = model.clone();
                thread::spawn(move || {
                    opened.recv().unwrap();
                    for (capacity, expected) in [(12, Ok(())), (6, Ok(())), (3, Err(Errno::ENOSPC))]
                    {
                        let resized = block_on(resize_through_table(table, key, capacity, &model));
                        model.opened_once_at_a_time();
                        assert_eq!(resized, expected, "resizing to {capacity}");
                    }
                    resized_tx.send(()).unwrap();
                })
            };

            let fork = {
                let (model, committed) = (model.clone(), committed.clone());
                thread::spawn(move || {
                    let before = committed.load(Ordering::SeqCst);
                    let forking = block_on(fork_through_table(table, key, &model)).unwrap();
                    let forked = forking.forked();
                    forking.close();
                    model.opened_once_at_a_time();
                    assert!(forked >= before, "the fork misses a commit made before it");
                })
            };

            let second = {
                let model = model.clone();
                thread::spawn(move || {
                    going.recv().unwrap();
                    let conn = Conn::new(model.clone(), None);
                    let held = write(table, &conn);
                    model.open();
                    model.close();
                    drop(held);
                })
            };
            for thread in [first, resizer, fork, second] {
                thread.join().unwrap();
            }
            model.opened_once_at_a_time();
            assert!(table.is_empty(), "the cell is held once all let it go");
        }

        struct ClosedBehind(Option<(Arc<Model>, Option<ModelHold>)>);

        impl Drop for ClosedBehind {
            fn drop(&mut self) {
                if let Some((model, held)) = self.0.take() {
                    thread::spawn(move || {
                        model.close();
                        drop(held);
                    });
                }
            }
        }

        fn cancelled_fork() {
            let key = Path::new(KEY);
            let table: &'static Table = Box::leak(Box::new(CellTable::new()));
            let model = Model::new();
            let (forked_tx, forked) = mpsc::channel::<()>();
            let fork = {
                let model = model.clone();
                thread::spawn(move || {
                    let forking = block_on(table.fork_cell(
                        key,
                        Duration::MAX,
                        |_| async { unreachable!() },
                        |hold| {
                            let model = Arc::clone(&model);
                            async move {
                                model.open();
                                Ok(ClosedBehind(Some((model, hold))))
                            }
                        },
                    ))
                    .unwrap();
                    forked_tx.send(()).unwrap();
                    drop(forking);
                })
            };
            let opening = {
                let model = model.clone();
                thread::spawn(move || {
                    forked.recv().unwrap();
                    let conn = Conn::new(model.clone(), None);
                    let held = write(table, &conn);
                    model.open();
                    model.close();
                    drop(held);
                })
            };
            fork.join().unwrap();
            opening.join().unwrap();
            model.opened_once_at_a_time();
        }

        #[test]
        fn cancelled_forks_let_their_paths_go_once_closed_randomly() {
            *RULES.lock().unwrap() = Rules::ALL;
            Runner::new(RandomScheduler::new(runs(2000)), config()).run(cancelled_fork);
        }

        #[test]
        fn cancelled_forks_let_their_paths_go_once_closed_by_pct() {
            *RULES.lock().unwrap() = Rules::ALL;
            Runner::new(PctScheduler::new(3, runs(2000)), config()).run(cancelled_fork);
        }

        #[test]
        fn needs_forks_to_hold_their_paths() {
            *RULES.lock().unwrap() = Rules { forks_hold_their_paths: false, ..Rules::ALL };
            fails_with("open twice at once", || {
                Runner::new(RandomScheduler::new(runs(2000)), config()).run(cancelled_fork);
            });
        }

        fn resizes_at_once() {
            let key = Path::new(KEY);
            let table: &'static Table = Box::leak(Box::new(CellTable::new()));
            let model = Model::new();
            let (asks_tx, asks) = mpsc::channel();
            let conn = Conn::new(model.clone(), Some(asks_tx));
            let held = write(table, &conn);
            let guest = {
                let conn = conn.clone();
                thread::spawn(move || answer(conn, asks))
            };
            let resizers: Vec<_> = [12, 6]
                .into_iter()
                .map(|capacity| {
                    let model = model.clone();
                    thread::spawn(move || {
                        block_on(resize_through_table(table, key, capacity, &model))
                    })
                })
                .collect();
            for resizer in resizers {
                assert_eq!(resizer.join().unwrap(), Ok(()));
            }
            conn.guest.asks.lock().unwrap().take();
            guest.join().unwrap();
            let capacity = model.capacity.load(Ordering::SeqCst);
            let view = conn.guest.view.load(Ordering::SeqCst);
            assert_eq!(capacity, view, "the cell's capacity and its guest's view differ");
            drop(held);
        }

        #[test]
        fn resizes_at_once_agree_randomly() {
            *RULES.lock().unwrap() = Rules::ALL;
            Runner::new(RandomScheduler::new(runs(2000)), config()).run(resizes_at_once);
        }

        #[test]
        fn resizes_at_once_agree_by_pct() {
            *RULES.lock().unwrap() = Rules::ALL;
            Runner::new(PctScheduler::new(3, runs(2000)), config()).run(resizes_at_once);
        }

        #[test]
        fn needs_resizes_one_at_a_time() {
            *RULES.lock().unwrap() = Rules { resizes_one_at_a_time: false, ..Rules::ALL };
            fails_with("the cell's capacity and its guest's view differ", || {
                Runner::new(RandomScheduler::new(runs(2000)), config()).run(resizes_at_once);
            });
        }

        #[test]
        fn requests_race_opens_and_closes_randomly() {
            *RULES.lock().unwrap() = Rules::ALL;
            Runner::new(RandomScheduler::new(runs(2000)), config()).run(run_with);
        }

        #[test]
        fn requests_race_opens_and_closes_by_pct() {
            *RULES.lock().unwrap() = Rules::ALL;
            Runner::new(PctScheduler::new(3, runs(2000)), config()).run(run_with);
        }

        #[test]
        fn needs_resizes_through_the_holder() {
            *RULES.lock().unwrap() = Rules { through_holder: false, ..Rules::ALL };
            fails_with("open twice at once", || {
                Runner::new(RandomScheduler::new(runs(2000)), config()).run(run_with);
            });
        }

        #[test]
        fn needs_the_guest_to_agree() {
            *RULES.lock().unwrap() = Rules { guest_agrees: false, ..Rules::ALL };
            fails_with("shrunk without agreeing", || {
                Runner::new(RandomScheduler::new(runs(2000)), config()).run(run_with);
            });
        }

        #[test]
        fn needs_forks_through_the_holder() {
            *RULES.lock().unwrap() = Rules { fork_through_holder: false, ..Rules::ALL };
            fails_with("open twice at once", || {
                Runner::new(RandomScheduler::new(runs(2000)), config()).run(run_with);
            });
        }

        #[test]
        fn needs_one_holder() {
            *RULES.lock().unwrap() = Rules { one_holder: false, ..Rules::ALL };
            fails_with("open twice at once", || {
                Runner::new(RandomScheduler::new(runs(2000)), config()).run(run_with);
            });
        }
    }
}

#[cfg(all(test, not(feature = "shuttle")))]
mod tests {
    use super::*;
    use futures::executor::block_on;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Connection(AtomicBool);

    impl Writer for Connection {
        fn going(&self) -> bool {
            self.0.load(Ordering::Relaxed)
        }
    }

    fn connection(going: bool) -> Arc<Connection> {
        Arc::new(Connection(AtomicBool::new(going)))
    }

    /// A cell, and a cell kept open, each named.
    type Table = CellTable<Connection, &'static str, &'static str>;

    /// The tests' cells, which say nothing as they close: the tests say it ([`CellTable::closed`]).
    impl SaysClosed for &'static str {
        fn when_closed(&self, _: Box<dyn FnOnce() + Send>) {}
    }

    /// Holds `key` for `connection` to write it, at once.
    fn write(
        table: &Table,
        key: &Path,
        connection: &Arc<Connection>,
    ) -> Result<HeldTaking<Connection, &'static str, &'static str>, Errno> {
        block_on(table.hold_to_write(key, Arc::downgrade(connection), Duration::ZERO))
    }

    /// Connection::drop keeps the writer hold until the uploader stops. Deletion
    /// must hurry it before acquiring that hold, while still waiting for release.
    #[test]
    fn deletion_hurries_close_under_writer_hold() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        runtime.block_on(async {
            let table = Table::new();
            let key = Path::new("cell");
            let writer = connection(false);
            let (held, _) =
                table.hold_to_write(key, Arc::downgrade(&writer), Duration::ZERO).await.unwrap();
            let cell = Arc::new("closing");
            held.open(&cell).unwrap();
            let hurried = Arc::new(AtomicBool::new(false));
            let signal = hurried.clone();
            held.when_wanted(Arc::new(move |request| {
                assert_eq!(request, CloseRequest::Delete);
                signal.store(true, Ordering::Relaxed);
            }));
            assert_eq!(table.hold_for_delete(key, Duration::MAX).await.err(), Some(Errno::EBUSY));
            drop((writer, cell));
            let mut ordinary = Box::pin(table.hold_async(key, Duration::MAX));
            assert!(futures::poll!(&mut ordinary).is_pending());
            drop(ordinary);
            assert!(!hurried.load(Ordering::Relaxed));
            let mut deletion = Box::pin(table.hold_for_delete(key, Duration::MAX));
            assert!(futures::poll!(&mut deletion).is_pending());
            assert!(hurried.load(Ordering::Relaxed));
            drop(held);
            let hold = deletion.await.unwrap();
            let mut alone = Box::pin(hold.alone(Duration::MAX));
            assert!(futures::poll!(&mut alone).is_pending());
            table.closed(key);
            drop(alone.await.unwrap());
            assert!(table.is_empty());
        });
    }

    /// One waiting for a cell a going holder never lets go gives up once its wait is over.
    #[test]
    fn waits_for_cells_never_let_go_end() {
        let table = Table::new();
        let (going, next) = (connection(true), connection(false));
        let key = Path::new("cell");
        let _held = write(&table, key, &going).unwrap();
        let wait = Duration::from_millis(10);
        let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        let held = runtime.block_on(table.hold_to_write(key, Arc::downgrade(&next), wait));
        assert_eq!(held.err(), Some(Errno::EBUSY));
        let held = runtime.block_on(table.writer_or_hold_async(key, wait));
        assert_eq!(held.err(), Some(Errno::EBUSY));
        assert_eq!(table.hold(key, Some(wait)).err(), Some(Errno::EBUSY));
    }

    /// Board 16200, review 702 #4355/#4362: async holds and close waits must track deadlines with
    /// Tokio's clock so simulated time advances them deterministically without resetting on
    /// spurious wakes, and `Entry::Daemon(Open::Closing)` must preserve a closing writer's hurry
    /// callback for reconnecting writers.
    #[cfg(not(madsim))]
    #[test]
    fn async_waits_follow_tokio_time_across_spurious_wakes() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            let table = Table::new();
            let going = connection(true);
            let key = Path::new("cell");
            let held =
                table.hold_to_write(key, Arc::downgrade(&going), Duration::ZERO).await.unwrap();
            let wait = Duration::from_secs(10);
            let start = tokio::time::Instant::now();
            let waiter_table = table.clone();
            let waiting = tokio::spawn(async move { waiter_table.hold_async(key, wait).await });
            tokio::task::yield_now().await;
            // Advance 6 simulated seconds and send a spurious wake; remaining budget must be 4s,
            // NOT reset to 10s by a real-wall-clock Instant.
            tokio::time::advance(Duration::from_secs(6)).await;
            held.0.wake_waiters();
            tokio::task::yield_now().await;
            assert!(!waiting.is_finished(), "must still wait with 4s simulated budget left");
            tokio::time::advance(Duration::from_secs(4) + Duration::from_millis(1)).await;
            tokio::task::yield_now().await;
            assert!(
                waiting.is_finished(),
                "must time out at 10s simulated time rather than resetting to 16s"
            );
            assert_eq!(waiting.await.unwrap().err(), Some(Errno::EBUSY));
            assert!(
                start.elapsed() < Duration::from_secs(11),
                "elapsed simulated time {:?} exceeded 10s deadline",
                start.elapsed()
            );

            // Also verify `wait_closed_async` respects Tokio simulated time across spurious wakes
            // AND preserves a closing writer's `wanted` hurry callback (review 702 #4355).
            let cut_short = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let cut_short_cb = Arc::clone(&cut_short);
            let cell = Arc::new("closing");
            held.0.open(&cell).unwrap();
            held.0.when_wanted(Arc::new(move |_| {
                cut_short_cb.store(true, std::sync::atomic::Ordering::SeqCst);
            }));
            drop(held);
            let daemon_hold = table.hold_async(key, Duration::ZERO).await.unwrap();
            let next = connection(false);
            assert_eq!(
                table.hold_to_write(key, Arc::downgrade(&next), Duration::from_millis(1)).await.err(),
                Some(Errno::EBUSY)
            );
            assert!(
                cut_short.load(std::sync::atomic::Ordering::SeqCst),
                "waiting writer must invoke saved wanted callback even under Entry::Daemon(Open::Closing)"
            );
            let close_start = tokio::time::Instant::now();
            let daemon_hold = Arc::new(daemon_hold);
            let wait_hold = Arc::clone(&daemon_hold);
            let wait_closed =
                tokio::spawn(async move { wait_hold.wait_closed_async(wait).await });
            tokio::task::yield_now().await;
            tokio::time::advance(Duration::from_secs(6)).await;
            daemon_hold.wake_waiters();
            tokio::task::yield_now().await;
            assert!(!wait_closed.is_finished());
            tokio::time::advance(Duration::from_secs(4) + Duration::from_millis(1)).await;
            tokio::task::yield_now().await;
            assert!(
                wait_closed.is_finished(),
                "wait_closed_async must time out at 10s simulated time"
            );
            assert_eq!(wait_closed.await.unwrap(), Err(Errno::EBUSY));
            assert!(close_start.elapsed() < Duration::from_secs(11));
            drop(daemon_hold);
            drop(cell);
        });
    }

    /// TASK-79.34: a cell whose holder is going, its VM process gone, is the daemon's neither to
    /// work on through its holder, nor here, until it lets it go: `EBUSY`.
    #[test]
    fn cells_of_going_holders_are_busy() {
        let table = Table::new();
        let going = connection(true);
        let key = Path::new("cell");
        let held = write(&table, key, &going).unwrap();
        assert_eq!(table.writer_or_hold(key).err(), Some(Errno::EBUSY));
        drop(held);
        assert!(matches!(table.writer_or_hold(key), Ok(Holding::Held(_))));
    }

    /// A cell a connection not going writes is its: the daemon works through it, and no other
    /// holds it, but fails at once with `EBUSY`.
    #[test]
    fn cells_writers_write_are_theirs() {
        let table = Table::new();
        let (writer, next) = (connection(false), connection(false));
        let key = Path::new("cell");
        let _held = write(&table, key, &writer).unwrap();
        let through = table.writer_or_hold(key);
        assert!(matches!(through, Ok(Holding::Writer(found)) if Arc::ptr_eq(&found, &writer)));
        assert_eq!(write(&table, key, &next).err(), Some(Errno::EBUSY));
        assert_eq!(table.hold(key, None).err(), Some(Errno::EBUSY));
    }

    /// TASK-92.5: a cell let go wakes those waiting to hold it, whose wait goes with it: those
    /// waiting for another cell wait on.
    #[test]
    fn releases_wake_those_waiting_for_their_cell() {
        let table = Table::new();
        let going = connection(true);
        let (first, second) = (Path::new("first"), Path::new("second"));
        let first_held = write(&table, first, &going).unwrap();
        let _second_held = write(&table, second, &going).unwrap();
        let (ours, theirs) = (connection(false), connection(false));
        let wait = Duration::from_secs(60);
        let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        let ours_held = runtime.block_on(async {
            let mut holding_first =
                std::pin::pin!(table.hold_to_write(first, Arc::downgrade(&ours), wait));
            let mut holding_second =
                std::pin::pin!(table.hold_to_write(second, Arc::downgrade(&theirs), wait));
            assert!(futures::poll!(&mut holding_first).is_pending());
            assert!(futures::poll!(&mut holding_second).is_pending());
            assert_eq!(table.inner.lock().unwrap().waiting.len(), 2);
            drop(first_held);
            assert_eq!(table.inner.lock().unwrap().waiting.len(), 1);
            let (held, _) = holding_first.await.unwrap();
            assert!(futures::poll!(&mut holding_second).is_pending());
            held
        });
        assert!(Arc::ptr_eq(&table.writer(first).unwrap(), &ours));
        drop(ours_held);
    }

    /// The cells connections write are counted, not the daemon's, nor those of connections gone.
    #[test]
    fn cells_writers_write_are_counted() {
        let table = Table::new();
        let (first, second) = (connection(false), connection(false));
        let _first = write(&table, Path::new("first"), &first).unwrap();
        let _second = write(&table, Path::new("second"), &second).unwrap();
        let _daemons = table.hold(Path::new("daemon's"), None).unwrap();
        assert_eq!(table.writers(), 2);
        drop(second);
        assert_eq!(table.writers(), 1);
    }

    /// A writer's cell outlives its writer while the daemon's work has it: closing, which the
    /// daemon works through, and which the next writer, and the mount, wait for, woken as it
    /// closes ([`CellTable::closed`]); gone, it is nothing, and the next opens its own.
    /// A writer waits for a cell its departed connection left closing until the close ends
    /// (`table.closed`), hurrying it (`wanted`, a cut short); but `Open::Closing` is taken for
    /// closed once its `Weak`'s strong count is 0 (`is_closed`, `live`), which `open_cell::release`
    /// makes so (`Arc::into_inner`) before `close().await` even begins, uploads, checkpoint and
    /// acknowledgement still to come: a writer is given the cell at once, nothing hurried, and opens it
    /// beside the close in flight (and `hold_mounted`, `place`'s `hold_alone` likewise).
    #[test]
    fn writers_wait_for_a_close_in_flight_past_its_last_arc() {
        let table = Table::new();
        let key = Path::new("cell");
        let (writer, next) = (connection(false), connection(false));
        let (held, _) = write(&table, key, &writer).unwrap();
        let cell = Arc::new("writer's");
        held.open(&cell).unwrap();
        let hurried = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hurries = hurried.clone();
        held.when_wanted(Arc::new(move |_| {
            hurries.fetch_add(1, Ordering::Relaxed);
        }));
        let working = table.instance(key).unwrap();
        writer.0.store(true, Ordering::Relaxed);
        drop((held, cell));
        // `open_cell::release`: the last Arc taken out, its close still to run.
        let _closing = Arc::into_inner(working).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        let short = Duration::from_millis(10);
        let refused = runtime.block_on(table.hold_to_write(key, Arc::downgrade(&next), short));
        assert_eq!(
            (refused.err(), hurried.load(Ordering::Relaxed)),
            (Some(Errno::EBUSY), 1),
            "a writer given a cell whose close is in flight"
        );
    }

    #[test]
    fn cells_closing_are_waited_for_by_writers() {
        let table = Table::new();
        let key = Path::new("cell");
        let (writer, next) = (connection(false), connection(false));
        let (held, _) = write(&table, key, &writer).unwrap();
        let cell = Arc::new("writer's");
        held.open(&cell).unwrap();
        let working = table.instance(key).unwrap();
        writer.0.store(true, Ordering::Relaxed);
        drop((held, cell));
        let held = table.hold(key, None).unwrap();
        assert_eq!(held.instance().map(|cell| *cell), Some("writer's"));
        drop(held);
        let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        let short = Duration::from_millis(10);
        let refused = runtime.block_on(table.hold_to_write(key, Arc::downgrade(&next), short));
        assert_eq!(refused.err(), Some(Errno::EBUSY));
        assert_eq!(runtime.block_on(table.hold_mounted(key, short)).err(), Some(Errno::EBUSY));
        let held = runtime.block_on(async {
            let wait = Duration::from_secs(60);
            let mut holding = std::pin::pin!(table.hold_to_write(key, Arc::downgrade(&next), wait));
            assert!(futures::poll!(&mut holding).is_pending());
            drop(working);
            table.closed(key);
            holding.await.unwrap()
        });
        assert_eq!(held.0.instance(), None);
        drop(held);
        assert!(table.is_empty());
    }

    /// A cell the daemon opened for others to share, a base attached to cells, outlives its hold
    /// while one has it, which writers and the mount are refused at once (`EBUSY`); gone, the next
    /// writer opens its own.
    #[test]
    fn cells_shared_are_refused_to_writers() {
        let table = Table::new();
        let key = Path::new("base");
        let held = table.hold(key, None).unwrap();
        let cell = Arc::new("base");
        held.open(&cell).unwrap();
        drop(held);
        let writer = connection(false);
        let wait = Duration::from_secs(60);
        let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        let started = Instant::now();
        let refused = runtime.block_on(table.hold_to_write(key, Arc::downgrade(&writer), wait));
        assert_eq!(refused.err(), Some(Errno::EBUSY));
        assert_eq!(runtime.block_on(table.hold_mounted(key, wait)).err(), Some(Errno::EBUSY));
        assert!(started.elapsed() < Duration::from_secs(5), "waited {:?}", started.elapsed());
        drop(cell);
        assert!(table.is_empty());
        let (held, _) = write(&table, key, &writer).unwrap();
        assert_eq!(held.instance(), None);
    }

    /// A cell kept open outlives the daemon's hold, which forks see; the daemon's next holds keep
    /// it, unless they take it; a writer's takes it, to close.
    #[test]
    fn copies_kept_go_to_writers() {
        let table = Table::new();
        let key = Path::new("kept");
        let held = table.hold(key, None).unwrap();
        held.keep("kept").unwrap();
        drop(held);
        assert_eq!(table.kept(key, |kept| *kept), Some("kept"));
        let held = table.hold(key, None).unwrap();
        assert_eq!(table.kept(key, |kept| *kept), Some("kept"));
        drop(held);
        let (held, evicted) = write(&table, key, &connection(false)).unwrap();
        assert_eq!(evicted, Some("kept"));
        assert_eq!(table.kept(key, |kept| *kept), None);
        drop(held);
        assert!(table.is_empty());
        let held = table.hold(key, None).unwrap();
        held.keep("again").unwrap();
        assert_eq!(held.take_kept(), Some("again"));
        drop(held);
        assert!(table.is_empty());
    }

    /// A cell opened where one is open, or a cell kept, is refused, and changes nothing: its
    /// holder works on what it found, rather than open it twice.
    #[test]
    fn cells_opened_where_something_is_open_are_refused() {
        let table = Table::new();
        let key = Path::new("cell");
        let (held, _) = write(&table, key, &connection(false)).unwrap();
        let (first, second) = (Arc::new("first"), Arc::new("second"));
        held.open(&first).unwrap();
        assert_eq!(held.open(&second), Err(Errno::EBUSY));
        drop(held);
        let held = table.hold(key, None).unwrap();
        assert_eq!(held.open(&second), Err(Errno::EBUSY));
        assert!(Arc::ptr_eq(&held.instance().unwrap(), &first));
        drop((held, first));
        let held = table.hold(key, None).unwrap();
        held.keep("kept").unwrap();
        assert_eq!(held.open(&second), Err(Errno::EBUSY));
        assert_eq!(held.instance(), None);
        assert_eq!(held.take_kept(), Some("kept"));
        held.open(&second).unwrap();
        assert!(Arc::ptr_eq(&held.instance().unwrap(), &second));
    }

    /// A cell kept where one is kept already, or a cell is open, or by a writer, is refused,
    /// given back, and changes nothing.
    #[test]
    fn copies_kept_where_something_is_open_are_refused() {
        let table = Table::new();
        let key = Path::new("kept");
        let held = table.hold(key, None).unwrap();
        held.keep("first").unwrap();
        assert_eq!(held.keep("second"), Err("second"));
        assert_eq!(table.kept(key, |kept| *kept), Some("first"));
        assert_eq!(held.take_kept(), Some("first"));
        let cell = Arc::new("cell");
        held.open(&cell).unwrap();
        assert_eq!(held.keep("second"), Err("second"));
        drop((held, cell));
        let (held, _) = write(&table, key, &connection(false)).unwrap();
        assert_eq!(held.keep("second"), Err("second"));
        assert_eq!(table.kept(key, |kept| *kept), None);
    }

    /// TASK-475.3: a cell the mount has attached is its alone: a writer, the daemon, and the
    /// daemon working through a writer each fail at once with `EBUSY`, however long they would
    /// wait; let go, a writer holds it.
    #[test]
    fn cells_mounted_are_the_mounts_alone() {
        let table = Table::new();
        let key = Path::new("cell");
        let (held, kept) = block_on(table.hold_mounted(key, Duration::ZERO)).unwrap();
        assert_eq!(kept, None);
        let writer = connection(false);
        let wait = Duration::from_secs(60);
        let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        let started = Instant::now();
        let written = runtime.block_on(table.hold_to_write(key, Arc::downgrade(&writer), wait));
        assert_eq!(written.err(), Some(Errno::EBUSY));
        assert_eq!(table.hold(key, Some(wait)).err(), Some(Errno::EBUSY));
        assert_eq!(table.writer_or_hold(key).err(), Some(Errno::EBUSY));
        assert_eq!(runtime.block_on(table.hold_mounted(key, wait)).err(), Some(Errno::EBUSY));
        assert!(started.elapsed() < Duration::from_secs(5), "waited {:?}", started.elapsed());
        drop(held);
        assert!(write(&table, key, &writer).is_ok());
    }

    /// TASK-475.3: the mount attaches no cell a writer writes, nor one followers have open; it
    /// takes the cell kept open of a cell, to close, as a writer does.
    #[test]
    fn the_mount_attaches_cells_nothing_else_has() {
        let table = Table::new();
        let key = Path::new("cell");
        let writer = connection(false);
        let written = write(&table, key, &writer).unwrap().0;
        assert_eq!(block_on(table.hold_mounted(key, Duration::ZERO)).err(), Some(Errno::EBUSY));
        let cell = Arc::new("cell");
        written.open(&cell).unwrap();
        drop(written);
        assert_eq!(block_on(table.hold_mounted(key, Duration::ZERO)).err(), Some(Errno::EBUSY));
        drop(cell);
        // Its close done, as an open cell says it ([`SaysClosed`]); the tests' cells say nothing.
        table.closed(key);
        let other = Path::new("other");
        let held = table.hold(other, None).unwrap();
        held.keep("kept").unwrap();
        drop(held);
        let (_mounted, kept) = block_on(table.hold_mounted(other, Duration::ZERO)).unwrap();
        assert_eq!(kept, Some("kept"));
        assert!(block_on(table.hold_mounted(key, Duration::ZERO)).is_ok());
    }

    /// TASK-79.41: a shrink its guest leaves unanswered tells the guest the cell's capacity as it
    /// stays, as an answer coming after, the guest having taken the shrink, shrinks nothing.
    #[test]
    fn shrinks_unanswered_tell_the_guest_the_capacity_kept() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        let told = std::sync::Mutex::new(Vec::new());
        let shrinking = Shrinking::new();
        let wait = Duration::from_millis(10);
        let resized = runtime.block_on(shrinking.resize(
            6,
            wait,
            || Ok((8, 1)),
            |_| async { panic!("the guest never took the shrink") },
            |capacity, ask| {
                told.lock().unwrap().push((capacity, ask));
                Ok(())
            },
        ));
        assert_eq!(resized, Err(Errno::ETIMEDOUT));
        assert_eq!(*told.lock().unwrap(), [(6, true), (8, false)]);
    }

    /// board 14867: a control call waiting in `hold_async` (including unbounded `VERSION_WAIT`)
    /// stops waiting with `ECONNABORTED` as soon as its caller gives up instead of parking forever.
    #[test]
    fn hold_async_cancels_when_caller_gives_up() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        let table = Table::new();
        let key = Path::new("cell");
        let _held = table.hold(key, None).unwrap();
        let (done_tx, done_rx) = futures::channel::oneshot::channel();
        runtime.block_on(async {
            let waiting = table.clone();
            let call = crate::caller::detached(async move {
                let res = waiting.hold_async(key, Duration::MAX).await.map(|_| ());
                let _ = done_tx.send(res);
            });
            tokio::task::yield_now().await;
            drop(call);
            let outcome = tokio::time::timeout(Duration::from_secs(2), done_rx)
                .await
                .expect("hold_async did not cancel after caller dropped")
                .unwrap();
            assert_eq!(outcome, Err(Errno::ECONNABORTED));
        });
    }

    /// review 541 #3502: transferring a writer hold in-place via `to_daemon` ->
    /// `wait_closed_async` -> `to_writer` keeps the path continuously held with zero gap for
    /// competing openers.
    #[test]
    fn hold_transfer_to_daemon_and_back_to_writer_leaves_zero_gap() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        let table = Table::new();
        let key = Path::new("cell");
        let w1 = connection(false);
        let (hold, _) = write(&table, key, &w1).unwrap();
        let cell = Arc::new("open-cell");
        hold.open(&cell).unwrap();

        // Transfer writer hold -> daemon hold in-place while `cell` is still closing.
        hold.to_daemon().unwrap();
        let w2 = connection(false);
        assert_eq!(
            runtime.block_on(table.hold_to_write(key, Arc::downgrade(&w2), Duration::ZERO)).err(),
            Some(Errno::EBUSY),
            "competing writer must observe EBUSY while daemon hold is active"
        );
        assert!(table.try_hold(key).is_none(), "competing daemon hold must fail");
        assert_eq!(
            hold.to_writer(Arc::downgrade(&w2)),
            Err(Errno::EBUSY),
            "to_writer must wait until the closing cell reports closed"
        );

        // Once the closing cell reports closed, `wait_closed_async` and `to_writer` succeed while
        // competing openers still cannot steal the path.
        table.closed(key);
        runtime.block_on(hold.wait_closed_async(Duration::from_secs(1))).unwrap();
        assert_eq!(
            runtime.block_on(table.hold_to_write(key, Arc::downgrade(&w2), Duration::ZERO)).err(),
            Some(Errno::EBUSY)
        );
        let w3 = connection(false);
        hold.to_writer(Arc::downgrade(&w3)).unwrap();
        assert_eq!(
            runtime.block_on(table.hold_to_write(key, Arc::downgrade(&w2), Duration::ZERO)).err(),
            Some(Errno::EBUSY)
        );
        drop(cell);
        drop(hold);
        assert!(write(&table, key, &w2).is_ok());
    }

    /// review 550 #3559: a concurrent `writer_or_hold_async` (e.g. `ForkCell`) waiting on an
    /// `Entry::Daemon` hold wakes immediately once the hold transitions in-place to `Entry::Writer`,
    /// installs its `OpenCell`, and calls `wake_waiters`.
    #[test]
    fn hold_to_writer_wake_waiters_unblocks_fork_immediately() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        runtime.block_on(async {
            let table = Arc::new(Table::new());
            let key = PathBuf::from("cell");
            let w1 = connection(false);
            let (hold, _) = write(&table, &key, &w1).unwrap();
            let cell1 = Arc::new("open-cell-1");
            hold.open(&cell1).unwrap();
            hold.to_daemon().unwrap();
            table.closed(&key);
            hold.wait_closed_async(Duration::from_secs(1)).await.unwrap();

            let waiter_table = Arc::clone(&table);
            let waiter_key = key.clone();
            let waiter = tokio::spawn(async move {
                waiter_table.writer_or_hold_async(&waiter_key, Duration::from_secs(30)).await
            });
            tokio::task::yield_now().await;

            let w2 = connection(false);
            let cell2 = Arc::new("open-cell-2");
            hold.to_writer(Arc::downgrade(&w2)).unwrap();
            hold.open(&cell2).unwrap();
            hold.wake_waiters();

            let got = tokio::time::timeout(Duration::from_secs(2), waiter)
                .await
                .expect("writer_or_hold_async must wake immediately after wake_waiters")
                .unwrap()
                .unwrap();
            match got {
                Holding::Writer(writer) => assert!(Arc::ptr_eq(&writer, &w2)),
                Holding::Held(_) => panic!("expected Holding::Writer after to_writer"),
            }
            drop(cell1);
            drop(cell2);
            drop(hold);
        });
    }
}
