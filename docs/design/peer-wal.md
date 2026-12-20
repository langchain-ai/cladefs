# Peer WAL: Process-Scoped NVMe Primary-Backup Durability

`Fsync::Wal` commits durably (surviving single-host failure and controlled shutdowns) without
blocking guest `fsync` on object-storage writes and without requiring StatefulSets or persistent
attached cloud disks (EBS / Hyperdisk / CSI PVCs).

This replaces the attached-volume `WalVolume` (`Record::wal`, boards 16717 / 17271 / 17308).

## Requirements and Assumptions

1. **Stateless compute nodes.** Hosts use ordinary local ephemeral NVMe/SSD (`[[disks]]`). No
   StatefulSets, PVCs, or cloud-specific zonal object stores (S3 Express / GCS Rapid) are required.
2. **Object storage is available, just slow.** Per [bucket-outage-not-a-goal], committing while
   object storage is unreachable is not a goal. `<C>head` conditional writes (`If-Match` /
   generation) remain the sole authority for ownership, fencing, and backup attachment; cold
   uploads drain asynchronously via `EpochState` + `GET <C>head` (doc-33).
3. **Asymmetry between controlled shutdown and node loss.**
   - **Controlled shutdown** (rolling deploys, scale-down, node drain): **zero pause and zero
     slowdown** on the `fsync` hot path.
   - **Uncontrolled node loss** (power cut, kernel panic, spot preemption): rare; brief pauses
     and ~100 ms S3-latency fallbacks are acceptable.
4. **`f = 1` primary-backup.** Each open `Fsync::Wal` cell replicates to **one** remote peer
   backup (`Writer + 1 Backup` = 2 independent failure domains).

## Process-Scoped NVMe on the Backup Peer

Each `cladefsd` process generates a fresh random RFC 9562 UUIDv7 `incarnation: [u8; 16]` in memory
at startup and wipes `<disk>/peer-wal/` across its managed disks.

Treating local NVMe as process-scoped scratch (unlike `part-cache`, which persists across restarts
to stay warm) gives the simplicity of RAM with the capacity of NVMe:

- **No frozen on-disk replica format.** Because `<disk>/peer-wal/` never survives a daemon restart,
  it requires no cross-version decoder, golden corpus, or persisted promise file.
- **No `fdatasync` on the hot path.** A restarted backup gets a new `incarnation` and automatically
  rejects stale writers/takers. Appends write via `host_fs::Fs` + `O_DIRECT` (4 KiB sector-aligned,
  bypassing the OS page cache per the single-memory-budget rule) with **no `fdatasync`**, giving
  ~50–150 µs NVMe write latency, ~0 host RAM held per peer cell, and no `fdatasync` barrier stalls
  from other VMs on the backup host.
- **O(1) trimming.** Each active `(cell, epoch)` stores segment-aligned append files under
  `<disk>/peer-wal/<cell>/<epoch>/<seg>.log` (and own-extent files). When the writer piggybacks
  `trim_through(seg)` after S3 acknowledges segments, the backup unlinks acknowledged files in O(1).
- **Zero DEK/KMS exposure.** Writers ship already-encrypted, MAC-authenticated `LogRecord` payloads
  (`Runs::Held` + own-extent bytes). Backups never hold cell keys.

## Bucket Format (`storage` v12 / `bucket layout` v44)

`Record` (`<C>head`) adds:

```rust
pub struct WalPeer {
    /// Writer epoch that attached this backup peer.
    pub epoch: u64,
    /// Stable logical peer identifier (if configured) or peer address.
    pub peer_id: String,
    /// Peer gRPC endpoint (`host:port`) for direct recovery contact.
    pub addr: String,
    /// Backup daemon's per-process random RFC 9562 UUIDv7 incarnation.
    pub incarnation: [u8; 16],
}
```

- `Record::wal_peer: Option<WalPeer>` (layout v44, gated on `STORAGE_PEER_WAL = 12`).
- Legacy `Record::wal: Option<[u8; 16]>` stays readable in frozen layout v40–43 decoders (`doc-28`),
  and taking an un-detached legacy head with `Record::wal = Some(uuid)` fails hard unless declared
  lost via `lost-wal-volumes/<uuid>`.
- Double-node loss (both writer and its `WalPeer` die simultaneously before S3 upload) reuses the
  same immutable `lost-wal-volumes/<uuid>` operator declaration (`cladefsctl declare-wal-lost`)
  keyed by the lost peer's `incarnation` UUIDv7, refusing silent data-loss takeover otherwise.

## Protocol

### 1. Steady State (`Fsync::Wal` Fast Path)

1. On `Take` (or first durable commit), writer `W` picks a healthy, non-draining peer `B1` from
   `SetPeers` (preferring a distinct `zone` / failure domain when configured), opens a bidirectional
   mTLS gRPC stream (`PeerWalOpen`), and CASes `<C>head.wal_peer = Some((E, B1, I1))` **before**
   acknowledging any commit relying on `B1` (`cas_before_ack`). On `PeerWalOpen(cell, E)`, `B1`
   refuses if `E < promised_epoch[cell]` or an un-dropped replica of another epoch already exists
   for `cell`, and raises `promised_epoch[cell] = max(..., E)` (`open_checks_epoch`) so a zombie
   writer from an older epoch can never overwrite or clobber a newer epoch's replica log.
2. On guest `fsync`, `W` captures the commit locally into `local_cell::pages` / cell directory and
   sends the encrypted `LogRecord` on `B1`'s stream.
3. `B1` verifies `self.incarnation == I1` (`check_incarnation`) and `E >= promised_epoch[cell]`
   (`enforce_promise`), writes via `O_DIRECT` (no `fdatasync`), and replies `Ack(commit)`.
4. `W` replies to the guest as soon as `B1` ACKs `commit` **or** S3 `Uploaded` acknowledges
   `commit`.
5. Background uploads continue via `EpochState` + `GET <C>head`. As S3 acknowledges segments, `W`
   sends `Trim(seg)` on the stream so `B1` unlinks them.

### 2. Controlled Backup Shutdown (Zero-Pause Make-Before-Break Handoff)

When backup `B1` receives `SIGTERM`:

1. `B1` sets `draining = true` (refusing new `PeerWalOpen` calls) while continuing to serve all
   active streams at full speed, and pushes `DrainRequested` on every active stream.
2. Each writer `W` selects a fresh non-draining peer `B2` (`I2`), opens a stream to `B2`, and
   records watermark `T = next_commit`:
   - `W` **tees** every commit `>= T` to **both** `B1` and `B2`, waiting for both ACKs
     (`dual_ack_during_handoff`, latency `max(RTT_B1, RTT_B2)` ≈ 0.5–1.5 ms — zero pause).
   - `W` urges its background `Uploader` to upload everything `< T` to S3 (~100 ms off the hot
     path).
   - Only once S3 acknowledges `cold >= T - 1` (`handoff_waits_cold_watermark`)—guaranteeing `B2`
     holds 100% of the un-uploaded tail without copying old logs from `W`—`W` issues a single
     background CAS on `<C>head` swapping `wal_peer: B1 -> B2`, continuing to dual-ack `B1 & B2`
     while the CAS is in flight (`dual_ack_until_cas_done`).
   - Once the CAS succeeds, `W` stops sending to `B1` and sends `Drop(cell, E)` (`drop_after_cas`).
   - If `B2` fails *before* the CAS is issued, `W` may abort handoff and pick another `B2'`; once
     the CAS is issued, `W` never aborts (`abort_only_before_cas`).
3. Once all active streams drop (typically 150–400 ms), `B1` exits cleanly.

### 3. Controlled Writer Shutdown

`W` either live-migrates VMs off the host or closes its open cells, uploads the remaining tail to
S3 (`cold >= committed`), CASes `<C>head.wal_peer = None` once no commits are in flight
(`detach_waits_in_flight`), sends `Drop` to `B1`, and exits cleanly.

### 4. Uncontrolled Backup Loss (Brief S3 Fallback)

1. `W`'s stream to `B1` breaks (TCP reset, keepalive timeout, or `wrong incarnation`).
2. `W` marks `B1` failed, urges immediate S3 upload, and lets waiting `fsync`s complete via S3
   `Uploaded` (~50–150 ms).
3. Once S3 acknowledges `cold >= max_acked_on_B1` (`failover_waits_cold_ack`), `W` opens a fresh
   peer `B2`, CASes `<C>head.wal_peer: B1 -> B2` (not acknowledging any new commit via `B2` until
   the CAS succeeds), and resumes sub-ms peer `fsync`.

### 5. Uncontrolled Writer Loss (S3-Assisted Recovery)

1. Replacement host `T` reads `<C>head` and, if `wal_peer = Some((E, B1, I1))`, **verifies/fences
   `B1` (`inc == I1`) before bumping `<C>head.epoch`** (`check_peer_before_take`). If `B1` is
   unreachable or has a different incarnation (and is not declared lost), `T` refuses the take
   without touching `<C>head`—preventing a spurious takeover from fencing a live writer `W` that
   still holds the only surviving copy of commits after a backup crash.
2. `T` executes `Take` on `<C>head`: `epoch: E -> E+1`, **preserving**
   `wal_peer = Some((E, B1, I1))` (`preserve_peer_on_take`).
3. `T` calls `PeerWalFenceAndRead(cell, new_epoch = E+1, expected_incarnation = I1)` on `B1`.
4. `B1` checks `self.incarnation == I1`, sets `promised_epoch[cell] = max(..., E+1)` **before**
   reading (`fence_before_read`), and streams back all records past `cold`.
5. `T` validates MACs/CRCs and **uploads the recovered tail to S3** (`EpochState` in epoch `E+1` +
   `GET <C>head`, `upload_before_clear`).
6. Only after S3 acknowledges the recovered tail does `T` CAS `<C>head.wal_peer` to its own fresh
   backup (or `None`) and send `Drop(cell, E)` to `B1`.

### 6. Orphan Self-Drain on `B1`

If `W` dies and no host takes the cell (or `B1` later receives `SIGTERM` while holding an orphaned
tail), `B1` waits a short grace period after `W`'s stream disconnects (giving a live `W` experiencing
a transient network blip time to swap away via S3), then checks `<C>head`:
- If `head.wal_peer != Some((E, B1, I1))`: `B1` deletes the local replica files.
- If `head.wal_peer == Some((E, B1, I1))`: `B1` performs the standard `Take -> Fence(self) ->
  Upload -> Clear(None) -> Drop(self)` recovery in the background, freeing its disk space and
  closing the single-copy vulnerability window within seconds.

## Formal Verification

The full protocol—takes, zombie writers, `O_DIRECT` appends, zero-pause `B1 -> B2` handoff,
backup crashes, writer crashes, daemon restarts (new incarnations), orphan self-drain, and operator
loss declarations—is model-checked by `spec_models::peer_wal`
(`bazel test //crates/spec_models:peer_wal_spec_test`), with a reachability witness and a failing
rule-removal mutation for every protocol rule listed above.
