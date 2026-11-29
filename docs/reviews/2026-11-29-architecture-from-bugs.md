# Architecture from bugs, 2026-11-29

Read-only design review of `main` at `78575ddaf`. Input: the 2026-11-28/29 bug hunt's tasks on the
board (`type=bug`, after 14600, about 60), their ignored reproducers, the 2026-11-23 first-principles
reviews (`9ca326a6f:docs/reviews/2026-11-23-first-principles{,-bugs}.md`), `CONTEXT.md` and
`AGENTS.md`. Every code claim below was checked against `main` with `rg` and by reading the code;
snippets are quoted so they can be found again.

The question: which architectural changes delete the most bug classes at once, ranked by classes
removed per unit of cost.

## The diagnosis, checked

The hunt's working diagnosis was "a wrong state left after a failure that never heals", in three
kinds. The code supports it, with one sharpening: **in most of these bugs the layer below already
heals, and a layer above turns the failure into a permanent state.**

- `local_cell::pages` keeps a failed write-back's pages dirty, counts them `stuck`, and clears that
  when a later write-back works (`note_failing`, the `(None, true)` arm). The open cell above it
  fails for good on the same error (`State::failing`, `Standing::Failed`), so board 15015.
- `run::accepting` retries EMFILE/ENFILE accepts for peers, the control API and metrics (board 8573,
  board 9760). `server::stream::Connection::accept_streams` has its own list and shuts the listener
  on anything else, so board 14983.
- `open_cell::errno` maps a host `ENOSPC` to `ENOSPC` (`full_disk`). `cladefs_core::Error::errno`,
  the other errno mapper, doesn't, so `cladefsd::cells::errno_of` answers `EIO` (board 15016).

The same shape shows up across the other bugs: a check or classification is written once per call
site, the copies drift, and one copy is wrong.

| Repeated fact | Copies on main | Bugs from a missing or wrong copy |
|---|---|---|
| "is this OS error one the host gets over?" | `run::for_good`, `server.rs` `once_made`, `stream.rs` `accept_streams`, `open_cell::full_disk` | TASK-79.35, board 8573, board 9760, 14983, 15016 |
| "is this KMS answer transient / a revocation?" | `http::Unread::transient`, each backend's `refusal`, `CachingKms::fill`'s last error | 14812, 14811, board 8473 |
| "was the tenant or cell forgotten while I awaited?" | `told_epoch` (14810), `is_shredded` in `ring`'s `finish`, `forget_kept`'s count (board 6026), `Ledger` revocation epochs, cladefs_fuse's opening-slot notes (14794) | board 10555, 14744, 14810, 14794 |
| "may this parent's version be forked?" | `lifecycle.rs` shredded checks at four sites | 14739 (`fork_ephemeral` lacks it) |
| "is this byte from a guest/disk/bucket bounded?" | per decoder, by convention (AGENTS.md "Trust boundaries") | 14713, 14716, 14727, 14728, 14735, 14777–14780 |
| "is this page dirty?" (guest DAX) | dax.c's dirty set vs the mapping's tags and errseq | 14996, 14997, 14800 |

Each change below makes one of these facts live in one place, or makes it checkable by a type or an
audit.

### Existing work this builds on

- **"State recomputed from storage, never patched in memory on error paths"** is worked in the T3
  thread "Durable state across errors and restarts" (branch `t3/durable-state-resume-error-fixes`).
  Its fixes for 14755, 14767, 14773, 14744, 14794, 14810, 14725 and 14733 are on main. Board 15001
  (claimed) builds its oracle: a fresh daemon on a copy of the stored state must compute the live
  daemon's logical state. **I agree with the principle and don't redo it.** Changes 4 and 5 below
  extend it to two places it doesn't reach: bookkeeping that exists only in memory, which a fresh
  daemon rebuilds empty and so can't be compared, and the open cell's own failure state.
- **Board 15000** (claimed) builds the transient-fault layer: seccomp user-notification windows that
  fail syscalls, plus a bucket fault proxy. It is the proof harness for changes 1 and 5. It doesn't
  restructure anything, so nothing here duplicates it.
- **Board 14982** (claimed) settled the Fxfs side of "ENOSPC, then EIO". The user chose "reserve
  before each transaction": the host admits a ceiling (doc-4 v6 `RESERVE`), and Fxfs budgets against
  it. That is the right fix for that class and isn't repeated here. One glossary point: `CONTEXT.md`
  already defines **Grant** as a tenant's VM socket. The plan's "grant" (a disk ceiling) needs
  another word, e.g. **allowance asked**, before it lands.

## Ranked changes

| # | Change | Bugs it would have prevented | Classes removed | Cost | Format change |
|---|---|---|---|---|---|
| 1 | One fault classifier at the host's I/O seams | 14983, 15016, 14812, 14811; with 5: 15015 | transient taken for permanent; ENOSPC/EMFILE reaching guests as EIO | S | none |
| 2 | One forget authority: holds registered before the first await; fork preconditions as a type | 14744, 14810, 14794, 14739; board 10555, board 6026 before | forget/shred racing an open, fork, attach or KEK fetch; one fork path missing a check | M | none |
| 3 | Untrusted input bounded by types at its two seams: libmachine's `DeviceQueue` and frame decoders | 14777, 14778, 14779, 14780, 14716, 14713, 14727, 14728, 14735 | per-request unbounded host memory; panics/wraps on crafted lengths | S–M | none written; decoders refuse more (see 3) |
| 4 | Audits of derived bookkeeping in `cladefs_core` (slabs, extent cache, governor) | 14819, 14820, 14750 (14813 partly) | in-memory bookkeeping drifting from what it summarises | S | none |
| 5 | A flush is leased, not taken: an open cell's commit retries a host fault instead of failing for good | 15015, the cladefs half of 14868 | one moment of host trouble ending a VM's disk | L (load-bearing) | none |
| 6 | Guest DAX: one dirty truth the VFS can see | 14996, 14997, 14800 | VFS paths that consult mapping tags or errseq missing dax.c's dirty set | M (dax.c) | none |

The ranking is by classes removed per unit of cost. By severity alone, 5 would come first: it is the
change that keeps "one moment of trouble ends a VM's disk" from recurring in the extent store.

---

## 1. One fault classifier at the host's I/O seams

**What's wrong now.** Each call site decides for itself whether an `io::Error` is one the host gets
over:

- `cladefsd/src/run.rs` `for_good`: `EBADF | EINVAL | ENOTSOCK | EOPNOTSUPP | EFAULT` end the
  stream; everything else retries every `ACCEPT_AGAIN`.
- `cladefsd/src/server.rs` `StopAccepting::once_made`: only `EMFILE | ENFILE` retry.
- `cladefsd/src/server/stream.rs` `accept_streams`: `EINTR | EAGAIN | ECONNABORTED | EPROTO`
  continue, and `_ =>` shuts the listener (`libc::shutdown(listener..., SHUT_RDWR)`). That is board
  14983. It is the fourth time this bug has been fixed at a separate site: TASK-79.35, board 8573,
  board 9760.
- Two errno mappers: `cladefs_core/src/open_cell.rs` `errno` (has `full_disk`) and
  `cladefs_core/src/error.rs` `Error::errno` (doesn't: only `Errno`, `Format`, `Unmade`, `DiskFull`).
  So 15016.
- KMS (`extent_keys/src/kms/http.rs`): `Unread::transient` is `matches!(self, Unread::Transport(_))`,
  and the backends read the body before the status, so a long 503 page is a refusal (14812).
  `CachingKms::fill` keeps only the last error of a `join_all` batch, so a `Revoked` followed by an
  `Io` is lost (14811).

**What changes.**

- `host_fs` (the seam every daemon file call already goes through, per its module doc) gets
  `enum Fault { Exhausted /* EMFILE ENFILE ENOBUFS ENOMEM */, Full /* ENOSPC EDQUOT */,
  Interrupted /* EINTR EAGAIN ECONNABORTED EPROTO */, Broken /* EIO, unknown */, Misuse /* EBADF
  EINVAL ENOTSOCK EOPNOTSUPP EFAULT */ }` with `Fault::of(&io::Error)` and `Fault::errno()`.
  `Exhausted` and `Full` keep their own errno and never become `EIO`.
- One accept loop. `run::accepting` becomes the only one, generic over a blocking or async accept.
  `stream.rs` and `server.rs` call it, and `for_good` / `once_made` are deleted.
- One errno mapper. `cladefs_core::Error::errno` and `open_cell::errno` merge into one function
  over the error chain that ends in `Fault::errno` for an `io::Error`. `cladefsd::cells::errno_of`
  shrinks to its `EBUSY` and logging.
- KMS: one `Verdict` lattice in `extent_keys::kms`, `Refused(Revoked|Destroyed|NoSuchTenant) >
  Transient > Other`. The status is classified before the body, and the body is read only up to
  the limit and only for a 2xx/4xx. A batch folds with `max`, not with last-wins.

**Classes.** Impossible by construction: an accept loop that dies on a transient error, and ENOSPC
or EMFILE from the host told to a VM as EIO. Easy to test: one table test of `Fault::of` and one of
`Verdict::fold`. Less likely only: 14869, the bucket client wedge, whose cause is unknown. Its
client already has a connect timeout (`bucket_cell/src/client.rs` `Client::DEFAULT`), so this
change doesn't claim it.

**Cost and risk.** Small: four call sites, two mappers, three KMS backends. Nothing load-bearing.
No format change.

**Proof.** Board 15000's `tests::transient` (`cells_work_again_once_descriptors_free`,
`vm_processes_are_told_enospc_while_the_disk_is_full`) and the ignored reproducers
`tests::stream::streams_are_accepted_again_once_descriptors_free` (14983),
`kms::gcp::tests::failures_of_the_service_with_long_bodies_are_tried_again` (14812) and
`keys::tests::refills_hearing_a_revocation_amid_failures_drop_the_pool` (14811) all go green. For
the class, a `scripts/rust-rules.py` rule refuses `raw_os_error()` matches outside `host_fs::Fault`.

## 2. One forget authority, and fork preconditions as a type

**What's wrong now.** `cladefs_core/src/bucket.rs` `forget_on` fans out to six registries in turn:
`halt_cells_on`, `invoke_forget_cells` (FUSE slots), `host.cache().forget`, `keys().forget`,
`forget_kept`, and the pooled KMS's `forget`. Each registry sees only what is registered **at that
moment**. Work that started before the forget and registers after it escapes, and each such escape
was fixed with its own counter or note:

- 14810: `ring` now samples `told_epoch` before its first await and compares it in `finish`
  (`055a70d13`).
- 14794: a FUSE slot is `cell: None, State::Opening` until `attach`. The fix notes forgets on
  opening slots (`forget_scope`).
- 14744: `Inheriting::spend` didn't look at revocation. It now reads `state.revoked` under the
  ring's lock.
- board 10555 (the 2026-11-23 review): `BucketKms::held` reinserted a KEK fetched across a
  `destroy()`.
- board 6026: `forget_kept`'s count exists so that no concurrent read reinserts plaintext.

Fork preconditions repeat the same way. `bucket_cell/src/lifecycle.rs` refuses a shredded parent
at four sites (`parent.shredded`, `found.shredded`, twice `head.shredded`). `fork_ephemeral` has
none of them, so 14739.

**What changes.**

- `bucket_cell::keys` gets a `Forgets` authority, one per `Host`. It replaces the counters above.
  It holds a forget count per tenant and per cell, and a registry of live `Hold`s by `CellId`.
- `Forgets::hold(cell) -> Hold` registers **before the first await** of any work that will hold
  plaintext keys or serve a cell: `ring`, `Inheriting`, `HostRing::hold`, a FUSE slot reserve, a
  `BucketKms` fetch.
- `Hold::publish(value) -> Result<Published<T>, Forgotten>` checks and registers the result for
  revocation in **one locked step**. `Ring`, `Inheriting` and a FUSE `Slot` become constructible
  only through it, which the type system enforces.
- `forget_on` becomes one call: bump the count, mark every `Hold` in scope, revoke every
  `Published` in scope, then run the six teardowns. A late `publish` fails `Forgotten`. A `Hold`
  dropped unpublished leaves nothing behind.
- Deleted: `told_epoch`, the `is_shredded` check in `finish`, `forget_kept`'s separate count,
  cladefs_fuse's opening-slot forget notes, and `BucketKms::held`'s own guard.
- Forks: `lifecycle` gets `ForkableVersion`, built only by `ForkableVersion::check(head, version,
  child_tenant)`. That one function holds the shredded, decommissioned, shared/`NotShared` and
  version-named checks. Every fork function (`fork_ephemeral`, `fork_version`,
  `fork_version_keyed`, `finish_fork`) takes it, and the four inline checks are deleted. The same
  type serves `cladefsd::cells::opened_version`, whose check-before-making is the 14767 fix.

**Classes.** Impossible by construction: key material or a served cell escaping a forget that
raced its setup, and a fork path that skips a parent check. Easy to test: one BUGGIFY site in
`Hold::publish` (a pause between check and await), plus a madsim oracle that after every
`forget_on` no `Published` in scope is unrevoked.

**Cost and risk.** Medium: `bucket_cell::keys` (3,411 lines, of which `ring`/`CachingKms` are
touched), `cladefs_core::bucket::forget_on`, `cladefs_fuse::server`'s slots, and four fork
functions. In-memory only. No format change. Risk: a lock-order slip between `Forgets` and the
ring's `RwLock`. Keep `Forgets`' lock a leaf: never held across an await, never calling out.

**Proof.** The reproducers of 14744, 14810 and 14794 (on main, now passing) run against the new
types unchanged. 14739's `collector::tests::ephemeral_forks_of_a_shredded_cells_versions_are_refused`
goes green. The class test is the madsim forget oracle, with `Hold::publish`'s BUGGIFY site,
shown red on the tree before `055a70d13` (the 14810 fix).

## 3. Untrusted input bounded by types at its two seams

AGENTS.md already says "decode once, at the boundary, into values that mean something" and "bound
the work an input can ask for". The bugs are where that is a convention and not a type.

**3a. libmachine's virtqueues.** `devices/virtio/queue.rs`'s `DeviceQueue` is already a deep module
that deleted one class: buffers handed back to the ring (boards 13097, 13149, quoted in its module
doc). Every device still reads chains on its own:

- `balloon.rs` `page_numbers` does `vec![0u8; (desc.len() as usize) & !3]` per descriptor and
  gathers the whole chain into one `Vec<u32>` (14778).
- `Held::hold` keeps any pfn (14777).
- `vsock` pushes onto `held` without a bound (14779).
- `WritableBuffer::restore` sums `d.u64()? as usize` lengths unchecked (14780).

Changes:

- `DeviceQueue::pop` returns a `Chain` whose readers are bounded. `Chain::read_words::<u32>(max)`
  streams in fixed buffers, `max` set by the protocol (Linux's 256 pfns a buffer), and stops past
  it.
- `DeviceQueue` owns held buffers: `hold(WritableBuffer)` refuses past `size()` and refuses a head
  already held. `vsock`'s `held` and `net`'s `place` bound move into it.
- `WritableBuffer::restore` validates against guest memory and `u32` lengths, with checked sums.
- Balloon pfns pass `GuestMemoryMmap::address_in_range` before `Held::hold`.
- `virtio_extent::Device::restoring` runs `Config::validate`, which is 14716 for the extent device.

**3b. Frame decoders.**

- `extent_frame/src/segment.rs` `Footer::decode` is version check plus bincode
  (`reject_trailing_bytes`). Its runs and sequences are trusted downstream: `Fetcher::located`
  overflows (14713), and replaying a free of `u64::MAX` panics in `Spent::insert` (14727).
- `local_cell/src/framed.rs` `read_frame` reads a tail as long as the trailer says, before any
  CRC (14728).
- `fxfs-posix` `attr_of` adds `2 + sub_dirs` unchecked (14735).

Changes:

- `Footer::decode` returns a `CheckedFooter`. Its constructor refuses runs ending past a u64,
  extents of the last sequence (`local_cell::LastSequence`'s rule) and segment `u64::MAX`.
  `recovery::State::apply_contents` and `Fetcher::located` take `CheckedFooter` only.
- `read_frame` bounds the tail by `extent_frame`'s largest footer before allocating.
- `fxfs-posix` decodes `ObjectKind::Directory` into a bounded count.
- Each such decoder carries `#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]`.
  On main only `virtio_extent/src/persist.rs` and `libmachine/src/vsock_unix.rs` do among the
  crates touched here.

**Classes.** Impossible by construction: a guest chain or snapshot making the VMM hold host memory
past a constant per queue, and a crafted footer reaching recovery's arithmetic. Easy to test: the
reproducers are already in `hostile_tests` modules.

**Cost and risk.** Small for 3a: one module, four devices, macOS-local tests per AGENTS.md's
libmachine exception. Medium for 3b, which touches `extent_frame` and recovery. **Format:** no
encoder changes, but the decoders of frozen families (extent frames, cell records) would refuse
values that no build ever wrote. Every case in `formats/` must still decode. Run each family's
corpus test, and flag this to the user as a reader-side tightening of a frozen format before
landing; it isn't a new version.

**Proof.** The nine ignored reproducers named in the table go green. For the class: extend
`libmachine`'s test driver with a generator of hostile chains (same-memory descriptors, max-length
indirect tables, reused heads, out-of-RAM pfns) asserting `ru_maxrss` growth and held counts stay
under constants, and a proptest over `Footer` bytes whose oracle is "`decode` refuses or
`apply_contents` doesn't panic", with `u64::MAX` neighbours drawn often, as AGENTS.md asks.

## 4. Audits of derived bookkeeping in `cladefs_core`

**What's wrong now.** `local_cell` audits its derived counts each time its state lock is let go,
in test builds (`state.rs` `audited`, TASK-160.16, `AUDITED_EXTENTS`), and that has caught drift
for months. `cladefs_core`'s slabs, extent cache and placement, and `cladefsd`'s governor have no
audit (`rg 'fn audit' crates/cladefs_core crates/cladefsd crates/bucket_cell` finds none). There
the hunt found bookkeeping that disagrees with what it summarises:

- 14819: `PartSlab::is_staged` is `!staged.is_empty()`. Gone VM processes are pruned only inside
  `stage_to`, so a slab staged once to a dead VM counts as staged for good. The glossary's
  **Staged** says "until each VM process … acknowledged … or died".
- 14820: `Arena::free` and `ArenaState::free` clear `relief.exhausted` and backoff
  (`slabs.rs` `state.relief.exhausted = false`, `slabs/arena.rs` likewise) for runs freed
  unpopulated.
- 14750: `ExtentCache::cache_now`'s `find_map` takes one tenant arena's copy and leaves the others.
- 14813: the governor's `deficit()` counts quarantined runs still populated as in use, so a look
  past `PARKED_WAIT` evicts batch after batch.

These are the in-memory half of the 15001 principle. A fresh daemon rebuilds them empty, so 15001's
compare-with-a-fresh-daemon oracle can't see them. Recomputing them from their own primary facts can.

**What changes.**

- An `audit` feature on `cladefs_core` and `cladefsd`, on in tests and madsim, as on `local_cell`.
- `HostSlabs::audit` recomputes each arena's populated bytes, `exhausted` (only true while no
  populated byte was freed since the verdict) and each slab's staged set ∩ `CONNECTED`.
- `ExtentCache::audit` checks that an extent is cached in at most one arena once promoted, and
  that `held_key` points at the copy that exists.
- The governor's look asserts `evicted_this_look ≤ held + target`.
- Each audit runs where its lock is released, as `local_cell`'s does.
- Where an audit shows a field is derivable, the field is deleted and computed instead. That is the
  15001 rule applied in memory. `is_staged` becomes `staged ∩ CONNECTED ≠ ∅`, and `exhausted`
  becomes a verdict stamped with the arena's free count.

**Classes.** Easy to test, not impossible: madsim seeds and the unit suites then fail at the first
drifted step instead of when a symptom shows.

**Cost and risk.** Small: test-only code plus two field deletions. Nothing load-bearing. No format
change.

**Proof.** Run the audits over the existing madsim swarm and `cladefs_core` tests on
`78575ddaf`. They should fire on the scenarios of 14819, 14820 and 14750, whose reproducers are
`cache::placement::placed_parts_staged_to_vm_processes_gone_keep_their_homes`,
`slabs::tests::placed_runs_freed_unpopulated_leave_relief_as_it_was` and
`open_cell::tests::public_bases_extents_move_every_tenants_copy`. A mutant per audited field (a
reset dropped, a prune dropped) must turn a seed red.

## 5. A flush is leased, not taken: an open cell retries a host fault

**What's wrong now.** An open cell's commit and flush fail it for good on any error:

- `local_cell/src/cell.rs` `commit_locked`: `state.failing(|state| self.commit_in(state, root))`.
  `State::failing` "changes the state ahead of the files it writes: failing part way, it leaves the
  state other than the files say, and fails the cell".
- `flush`: `let batch = self.durability.with(Mutex::lock).take()`. `Durability::take` drains the
  queue (`self.queue.drain(..)`). Then `make_durable` fails and `self.lock().fail(&error)` runs.
  The commits have left the queue, so failing is the only consistent move.
- `Standing::whole` then answers every request with `anyhow!("the extent store failed: {cause}")`.
  That is an untyped string, so the `ENOSPC` in it is lost too and the guest sees `EIO` (15015).

Yet the cell's page cache below keeps the bytes and heals (`pages.rs` `note_failing`). The cell
throws away a state it could have kept.

**What changes.** Two moves, both inside `local_cell`:

1. **Lease the flush.** `Durability::take` becomes `lease() -> Lease<'_>`. The due commits stay
   queued until `Lease::finish(last)`. A failed `make_durable` drops the lease, the commits stay
   ordered, and the next flush retries them. Each log append (`log.append`, `ensure_logs`)
   becomes a write at the record's known offset, so a retry rewrites the same bytes and appending
   is idempotent. **A retry rewrites from the cell's page cache and syncs again. It never re-runs
   `fsync` alone**, because after a failed fsync Linux may have dropped dirty pages ("fsyncgate").
   Under `O_DIRECT` and `local_cell::pages`, the cell's own memory holds the truth.
2. **Prepare, then apply, in commit.** `commit_in` splits into a fallible `prepare(&State) ->
   CommitPlan` and an infallible `apply(&mut State, CommitPlan)`. `prepare` does sealing copies
   into raw files and record encoding. `apply` does `uncommitted.take()`, `kept.freed_by`,
   `trim_kept`, `segments.record`'s window folds and `queue_flush`. `State::failing` shrinks to
   errors in `apply`, which can't fail by its type, plus a proven divergence.

**What `Standing::Failed` becomes.** It stays only for a fault classified `Broken` (change 1) on
data the cell can't rewrite, or a failed audit, and it carries a typed `Fault` rather than a
string, so its errno survives. `Exhausted` and `Full` return their errno to the commit's caller
and leave the cell open. Whether a disk's transient `EIO` may fail a cell is 15015's AC #3, the
user's call. This review's recommendation: retry `EIO` a bounded number of times through the page
cache's `stuck` path, then `Broken`.

**Why not "reopen in place from the files".** I considered it: drop `State` on error and re-run
recovery, which is the purest form of "recomputed from storage". I don't recommend it as the
mechanism. Commits that are ordered but not yet local would be lost on a fault that changed
nothing, which is worse than retrying. Recovery stays the oracle (15001), not the error path.

**Classes.** Impossible by construction: a transient host fault failing an open cell for good, and
ENOSPC turned into EIO by `Standing::whole`. With board 14982's reservation plan, ENOSPC on a
guest's journal write ends neither the cell nor the guest's journal.

**Cost and risk.** Large. This touches the extent store's commit and flush paths, which AGENTS.md
lists as load-bearing: two reviews (`verifying-reviewer` plus Codex), the crash rounds and the
Shuttle tests. Re-check `local_cell/tests/cell.rs`'s `fail_after` test against the spec: it pins
"the file system crashed", which is right for a crash and wrong for a refusal. Fast WAL's
`stage_fast_wal` failure takes the same lease. No format change: offsets and records are the same
bytes.

**Proof.** Before: board 15000's `tests::transient::a_cell_commits_again_once_its_disk_has_room`
and `a_cell_commits_again_once_descriptors_free` fail. After: they pass, and the existing
crash-prefix tests (`local_cell` shuttle `crash::crashes_recover_prefixes_of_their_commits_*`, minus
the known board 14753) and the madsim swarm with disk faults stay green. A new madsim fault: a disk
that refuses writes for a window, then recovers. Its oracle: every commit acknowledged before or
after the window survives, and no request after the window fails.

## 6. Guest DAX: one dirty truth the VFS can see

**What's wrong now.** `guest/linux/fs/cladefs/dax.c`'s header says: "The kernel's DAX entries'
dirty tags and locks decide none of it: they are cleaned for the kernel's sake alone
(cladefs_dax_clean_entries)." The dirty set lives in `file->ranges` (`xa_set_mark(...,
XA_MARK_0)`) plus `__mark_inode_dirty(I_DIRTY_PAGES)`. VFS paths that consult the mapping itself
miss it:

- `sync_file_range` reaches `filemap_fdatawrite_wbc`, which returns at once for a mapping not
  tagged `PAGECACHE_TAG_DIRTY`. A `write(2)` dirties no entry (14996).
- `cladefs_vfs_getattr` writes back only `!IS_DAX(inode) && ... mapping_tagged(..., DIRTY)`
  (14997).
- `cladefs_vfs_fsync` samples errseq in `file_write_and_wait_range` before
  `cladefs_dax_write_back` waits on `wb_lock` for the budget worker's writeback, whose
  `mapping_set_error` comes after (14800).

**What changes.** dax.c's dirty set becomes the truth the mapping reports.

- `cladefs_dax_dirty` and the fault path tag the mapping (`PAGECACHE_TAG_DIRTY` on the page's
  entry; for a `write(2)`, an entry inserted or tagged as the write fault's would be), so every
  `filemap_*` entry point reaches `cladefs_vfs_writepages`.
- `cladefs_dax_clean_entries` stops cleaning tags the dirty set still holds.
- `cladefs_vfs_fsync` takes `wb_lock` (or waits for the writeback set) before sampling errseq.
- getattr drops `!IS_DAX`.

Whether tagging needs a change to the fs/dax.c patches (`0010`–`0013`) or can stay in dax.c is
for the implementer to settle first. The constraint (`no-virtio-pmem`: DAX through virtio-extent,
never pmem.c) holds either way.

**Classes.** Impossible by construction: a VFS writeback, sync or size path diverging between DAX
and page-cache files. Easy to test: see below.

**Cost and risk.** Medium. dax.c is load-bearing (two reviews), and reclaim's inode shrinker
depends on mapping tags (dax.c's own note: a mapping tagged dirty keeps its inode off the LRU), so
tags must be cleaned when the dirty set drains. No format change.

**Proof.** The guest checks `cow_sync_file_range_writes_back`, `cow_blocks_follow_writes` and
`cow_fdatasync_reports_a_writeback_it_waited_for` (suite `Known`) pass. For the class: one parity
check in `test_fxfs_guest_checks` runs the same program (write, `sync_file_range`, `fdatasync`
with an injected commit failure, `fsync`, `statx` blocks, `SEEK_DATA`, `FIEMAP`) on a page-cache
file and a DAX file, and asserts identical observations.

---

## Bugs not covered, and why

- **14799** (madsim rule search finds no seed): a coverage gap in the forks workload's BUGGIFY
  hold, not an architectural one. The task's probe gives the fix.
- **14805**, **14749**, **14993**, **14796**: single-site semantics (capacity on restore, scratch
  versions in `keep_last`, checkpoint reserve, unforked child heads). For 14796 the user already
  ruled it minor (2026-11-29), and an exact fix needs a format change.
- **14792**, **14793**, **14736** (host FUSE permission semantics): the shared cause is that
  `cladefs_fuse::Server` re-implements Linux's ownership and privilege rules per op. One
  `Credentials::may(op, inode)` mirroring `setattr_prepare` and `xattr` handlers would hold them,
  but host FUSE's future is itself product-gated (2026-11-23 review, item 10), so I don't rank it.
- **14754** (refusal log per request): falls under 3's rule "bound the work an input can ask for".
  The fix is `Answer::reply` using the `count <= 1000 || count.is_power_of_two()` limiter the
  faults path already has. It's too small to be its own architectural change.
- **14867**, **14869** / **14862** (daemon wedge, bucket client stuck): causes unproven.
  coherent-rabbit noted that the control server doesn't cancel calls whose client deadline passed.
  `control.rs` serves through a bare `tonic::transport::Server::builder()`: no call timeout, no
  HTTP/2 keepalive, no `max_concurrent_streams`, where `peers.rs`'s `router` sets the last two. A
  per-call deadline and a stream limit on the control server are cheap and bound the pile-up of
  686 calls, but they aren't shown to be the cause. Board 15000's bucket proxy
  is the way to reproduce it.
- **14855**, **14769** (16 KiB host pages): one fact, "the map unit is the host page", computed in
  several places (`map_unit()`, `node_bytes`). Real, but specific to 16 KiB-page hosts and
  already scoped in `docs/research/guest-ram-mapping-list.md`.

## Order of work

1, 3a and 4 are small, independent and can land this week. They also make 15000's and 15001's
oracles sharper: 1 gives them a typed error to assert on, and 4 gives them in-memory state to
compare. 2 next. 5 after 1, since it needs the `Fault` type, and with the two load-bearing reviews.
6 is independent and can run in parallel with 5 in the guest.
