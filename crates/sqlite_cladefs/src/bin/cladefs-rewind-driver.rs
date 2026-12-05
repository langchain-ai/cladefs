// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Deterministic workload and verification driver for RewindVM Tier 1 cladefs simulation tests.
//!
//! Runs inside a RewindVM Linux guest against unmodified `cladefsd`, `cladefsctl`, `cladefs-gc`,
//! and `rustfs`. Provides deterministic, checksum-verified extent workloads (`Ordered` / `Uploaded`
//! commits, rolling frees for GC & disk-governor pressure), SQLite-over-cladefs (`sqlite_cladefs`)
//! workloads with `PRAGMA integrity_check`, and a dependency-free S3 SigV4 bucket initializer.

#![deny(clippy::undocumented_unsafe_blocks)]

#[cfg(all(target_os = "linux", not(madsim)))]
fn main() {
    if let Err(err) = linux_main::run() {
        eprintln!("DRIVER_FATAL: {err:#}");
        std::process::exit(1);
    }
}

#[cfg(not(all(target_os = "linux", not(madsim))))]
fn main() {
    eprintln!("cladefs-rewind-driver requires Linux (non-madsim)");
    std::process::exit(2);
}

#[cfg(all(target_os = "linux", not(madsim)))]
mod linux_main {
    use anyhow::{Context as _, Result, anyhow, bail, ensure};
    use cladefs::{CellClient, CellId, ExtentId, VolatileSlice, VolatileSliceMut};
    use rusqlite::{Connection, OpenFlags, params};
    use sqlite_cladefs::{Database, Options, daemon, register};
    use std::collections::VecDeque;
    use std::fs::OpenOptions;
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
    use storage_device::DeviceHolder;

    const BLOCK_SIZE: usize = 4096;
    const MAGIC: &[u8; 8] = b"CLDFSIM1";

    pub fn run() -> Result<()> {
        let mut args = std::env::args().skip(1);
        let cmd = args.next().ok_or_else(|| anyhow!(usage()))?;
        let rest: Vec<String> = args.collect();
        match cmd.as_str() {
            "s3-init" => cmd_s3_init(&rest),
            "extent-write" => cmd_extent_write(&rest),
            "extent-verify" => cmd_extent_verify(&rest),
            "extent-pressure" => cmd_extent_pressure(&rest),
            "extent-session" => cmd_extent_session(&rest),
            "sqlite-write" => cmd_sqlite_write(&rest),
            "sqlite-verify" => cmd_sqlite_verify(&rest),
            "sqlite-session" => cmd_sqlite_session(&rest),
            "block-op" => cmd_block_op(&rest),
            "stream-fuzz" => cmd_stream_fuzz(&rest),
            "import-gen" => cmd_import_gen(&rest),
            "shred-oracle" => cmd_shred_oracle(&rest),
            "emfile-flood" => cmd_emfile_flood(&rest),
            "stalled-client" => cmd_stalled_client(&rest),
            "tamper-file" => cmd_tamper_file(&rest),
            "s3-tamper" => cmd_s3_tamper(&rest),
            "fast-wal-server" => cmd_fast_wal_server(&rest),
            "chaos-agent" => cmd_chaos_agent(&rest),
            "chaos-oracle" => cmd_chaos_oracle(&rest),
            _ => bail!("unknown subcommand {cmd:?}\n{}", usage()),
        }
    }

    fn usage() -> &'static str {
        "usage:\n  \
         cladefs-rewind-driver s3-init HOST:PORT BUCKET ACCESS_KEY SECRET_KEY [REGION]\n  \
         cladefs-rewind-driver extent-write SOCK CELL --count N --blocks B --mode uploaded|ordered|mixed --seed S --tag T [--delay-ms M]\n  \
         cladefs-rewind-driver extent-verify SOCK CELL [--min-commits N] [--max-commits N] [--expect-tag T] [--forbid-tag T]\n  \
         cladefs-rewind-driver extent-pressure SOCK CELL --target-commits N --blocks B --free-window W --seed S --tag T [--upload-every U] [--max-enospc R] [--retry-sleep-ms M]\n  \
         cladefs-rewind-driver extent-session SOCK CELL FIFO_PATH\n  \
         cladefs-rewind-driver sqlite-write SOCK CELL --start N --count C --tag T [--sync-after] [--unmapped]\n  \
         cladefs-rewind-driver sqlite-verify SOCK CELL --min-rows N [--expect-tag T] [--unmapped]\n  \
         cladefs-rewind-driver sqlite-session SOCK CELL FIFO_PATH [--unmapped]\n  \
         cladefs-rewind-driver block-op SOCK CELL <write|stage-commit|stage-abort|discard|resize|read-hash> ...\n  \
         cladefs-rewind-driver stream-fuzz SOCK CELL --seed S [--rounds N]\n  \
         cladefs-rewind-driver import-gen OUT_PATH --kind KIND --seed S\n  \
         cladefs-rewind-driver chaos-agent LISTEN_ADDR\n  \
         cladefs-rewind-driver chaos-oracle HOST_A_ADDR HOST_B_ADDR --ops N [--suite mixed|ephemeral|memory|fencing|deep|multibucket|stream_block|import_fuzz|storage_chaos|uffd_memory]"
    }

    // -------------------------------------------------------------------------
    // Manifest stored in the cell's atomic root record.
    // Format: v1|commits=<N>|runs=<start>-<end>:<owner_cell>:<blocks>:<seed>:<tag>;...
    // -------------------------------------------------------------------------

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct ExtentRun {
        start: u64,
        end: u64,
        owner_cell: u64,
        blocks: u64,
        seed: u64,
        tag: String,
    }

    #[derive(Clone, Debug, Default)]
    struct Manifest {
        commits: u64,
        runs: Vec<ExtentRun>,
    }

    impl Manifest {
        fn parse(bytes: &[u8], default_owner_cell: u64) -> Result<Self> {
            if bytes.is_empty() {
                return Ok(Self::default());
            }
            let text = std::str::from_utf8(bytes)
                .with_context(|| format!("root is not valid UTF-8 ({} bytes)", bytes.len()))?;
            let mut parts = text.split('|');
            let ver = parts.next().ok_or_else(|| anyhow!("empty root"))?;
            ensure!(ver == "v1", "unexpected root version {ver:?} in {text:?}");
            let commits_part = parts
                .next()
                .ok_or_else(|| anyhow!("missing commits in root {text:?}"))?
                .strip_prefix("commits=")
                .ok_or_else(|| anyhow!("bad commits prefix in root {text:?}"))?;
            let commits: u64 =
                commits_part.parse().with_context(|| format!("bad commits {commits_part:?}"))?;
            let runs_part = parts
                .next()
                .ok_or_else(|| anyhow!("missing runs in root {text:?}"))?
                .strip_prefix("runs=")
                .ok_or_else(|| anyhow!("bad runs prefix in root {text:?}"))?;
            let mut runs = Vec::new();
            if !runs_part.is_empty() {
                for item in runs_part.split(';') {
                    let fields: Vec<&str> = item.split(':').collect();
                    ensure!(
                        fields.len() == 4 || fields.len() == 5,
                        "malformed run entry {item:?} in root {text:?}"
                    );
                    let (start_s, end_s) = fields[0].split_once('-').ok_or_else(|| {
                        anyhow!("malformed run range {:?} in {text:?}", fields[0])
                    })?;
                    let start: u64 = start_s.parse()?;
                    let end: u64 = end_s.parse()?;
                    ensure!(start <= end, "inverted run range {start}-{end}");
                    let (owner_cell, blocks, seed, tag) = if fields.len() == 5 {
                        (
                            fields[1].parse()?,
                            fields[2].parse()?,
                            fields[3].parse()?,
                            fields[4].to_owned(),
                        )
                    } else {
                        (
                            default_owner_cell,
                            fields[1].parse()?,
                            fields[2].parse()?,
                            fields[3].to_owned(),
                        )
                    };
                    runs.push(ExtentRun { start, end, owner_cell, blocks, seed, tag });
                }
            }
            Ok(Self { commits, runs })
        }

        fn encode(&self) -> String {
            let runs_str: Vec<String> = self
                .runs
                .iter()
                .map(|r| {
                    format!(
                        "{}-{}:{}:{}:{}:{}",
                        r.start, r.end, r.owner_cell, r.blocks, r.seed, r.tag
                    )
                })
                .collect();
            format!("v1|commits={}|runs={}", self.commits, runs_str.join(";"))
        }

        fn append_extent(&mut self, owner_cell: u64, seq: u64, blocks: u64, seed: u64, tag: &str) {
            self.commits += 1;
            if let Some(last) = self.runs.last_mut()
                && last.owner_cell == owner_cell
                && last.end + 1 == seq
                && last.blocks == blocks
                && last.seed == seed
                && last.tag == tag
            {
                last.end = seq;
                return;
            }
            self.runs.push(ExtentRun {
                start: seq,
                end: seq,
                owner_cell,
                blocks,
                seed,
                tag: tag.to_owned(),
            });
        }

        fn live_count(&self) -> u64 {
            self.runs.iter().map(|r| r.end - r.start + 1).sum()
        }

        /// Removes and returns the oldest live `(owner_cell, seq)` from the manifest.
        fn pop_oldest(&mut self) -> Option<(u64, u64)> {
            let first = self.runs.first_mut()?;
            let out = (first.owner_cell, first.start);
            if first.start == first.end {
                self.runs.remove(0);
            } else {
                first.start += 1;
            }
            Some(out)
        }

        fn next_own_seq(&self, owner_cell: u64, floor: u64) -> u64 {
            let max_own = self
                .runs
                .iter()
                .filter(|r| r.owner_cell == owner_cell)
                .map(|r| r.end + 1)
                .max()
                .unwrap_or(1);
            floor.max(max_own).max(1)
        }
    }

    // -------------------------------------------------------------------------
    // Deterministic checksummed extent payload generation & verification
    // -------------------------------------------------------------------------

    fn build_extent_payload(seed: u64, cell_id: u64, seq: u64, blocks: u64) -> Vec<u8> {
        let total = usize::try_from(blocks).expect("blocks fits usize") * BLOCK_SIZE;
        let mut buf = vec![0u8; total];
        for b in 0..blocks {
            let off = usize::try_from(b).expect("b fits usize") * BLOCK_SIZE;
            let block = &mut buf[off..off + BLOCK_SIZE];
            block[0..8].copy_from_slice(MAGIC);
            block[8..16].copy_from_slice(&seed.to_le_bytes());
            block[16..24].copy_from_slice(&cell_id.to_le_bytes());
            block[24..32].copy_from_slice(&seq.to_le_bytes());
            block[32..40].copy_from_slice(&b.to_le_bytes());
            let mut st = seed
                ^ cell_id.rotate_left(17)
                ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15)
                ^ b.wrapping_mul(0xbf58_476d_1ce4_e5b9);
            for chunk in block[40..4064].chunks_exact_mut(8) {
                st = splitmix64(st);
                chunk.copy_from_slice(&st.to_le_bytes());
            }
            let digest = sha256(&block[0..4064]);
            block[4064..4096].copy_from_slice(&digest);
        }
        buf
    }

    fn verify_extent_payload(
        buf: &[u8],
        seed: u64,
        cell_id: u64,
        seq: u64,
        blocks: u64,
    ) -> Result<()> {
        let expected = build_extent_payload(seed, cell_id, seq, blocks);
        ensure!(
            buf.len() == expected.len(),
            "extent ({cell_id}, {seq}) length mismatch: got {} expected {}",
            buf.len(),
            expected.len()
        );
        for b in 0..blocks {
            let off = usize::try_from(b)? * BLOCK_SIZE;
            let got = &buf[off..off + BLOCK_SIZE];
            let exp = &expected[off..off + BLOCK_SIZE];
            if got != exp {
                let got_digest = sha256(&got[0..4064]);
                let stored_digest = &got[4064..4096];
                bail!(
                    "CORRUPT extent ({cell_id}, {seq}) block {b}: magic={:?} digest_match={} \
                     got_hdr={:02x?} exp_hdr={:02x?}",
                    &got[0..8],
                    got_digest.as_slice() == stored_digest,
                    &got[0..40],
                    &exp[0..40]
                );
            }
        }
        Ok(())
    }

    fn splitmix64(mut x: u64) -> u64 {
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    // -------------------------------------------------------------------------
    // Argument parsing helper
    // -------------------------------------------------------------------------

    fn parse_cell_id(s: &str) -> Result<CellId> {
        s.parse().map_err(|e: String| anyhow!("parsing CELL {s:?}: {e}"))
    }

    fn flag_val<'a>(args: &'a [String], name: &str) -> Result<Option<&'a str>> {
        let mut i = 0;
        while i < args.len() {
            if args[i] == name {
                let v = args.get(i + 1).ok_or_else(|| anyhow!("missing value for {name}"))?;
                return Ok(Some(v.as_str()));
            }
            i += 1;
        }
        Ok(None)
    }

    fn req_flag<'a>(args: &'a [String], name: &str) -> Result<&'a str> {
        flag_val(args, name)?.ok_or_else(|| anyhow!("missing required flag {name}"))
    }

    fn has_flag(args: &[String], name: &str) -> bool {
        args.iter().any(|a| a == name)
    }

    // -------------------------------------------------------------------------
    // Subcommand: extent-write
    // -------------------------------------------------------------------------

    fn cmd_extent_write(args: &[String]) -> Result<()> {
        ensure!(args.len() >= 2, "{}", usage());
        let sock = PathBuf::from(&args[0]);
        let cell_id: CellId = parse_cell_id(&args[1])?;
        let flags = &args[2..];
        let count: u64 = req_flag(flags, "--count")?.parse()?;
        let blocks: u64 = req_flag(flags, "--blocks")?.parse()?;
        let mode = req_flag(flags, "--mode")?;
        let seed: u64 = req_flag(flags, "--seed")?.parse()?;
        let tag = req_flag(flags, "--tag")?;
        let delay_ms: u64 = flag_val(flags, "--delay-ms")?.unwrap_or("0").parse()?;
        let upload_every: u64 = flag_val(flags, "--upload-every")?.unwrap_or("4").parse()?;

        let cell = CellClient::connect_cell(&sock, cell_id)
            .with_context(|| format!("connecting to cell {cell_id} on {}", sock.display()))?;
        let info = cell.info().context("reading cell info")?;
        let mut manifest =
            Manifest::parse(&cell.root().context("reading cell root")?, cell.cell())?;
        let next_seq =
            manifest.next_own_seq(cell.cell(), info.next_sequence.max(info.sequence_floor));

        let mut stdout = std::io::stdout().lock();
        for i in 0..count {
            let seq = next_seq + i;
            let payload = build_extent_payload(seed, cell.cell(), seq, blocks);
            if let Err(err) = cell.write(
                ExtentId { cell: cell.cell(), sequence: seq },
                0,
                &[VolatileSlice::from(payload.as_slice())],
            ) {
                writeln!(stdout, "WRITE_ERR phase=write seq={seq} err={err:?}")?;
                stdout.flush()?;
                bail!("write failed at seq {seq}: {err:?}");
            }

            let mut next_manifest = manifest.clone();
            next_manifest.append_extent(cell.cell(), seq, blocks, seed, tag);
            let encoded = next_manifest.encode();

            let commit_level = match mode {
                "uploaded" => "uploaded",
                "ordered" => "ordered",
                "mixed" => {
                    if (i + 1) % upload_every == 0 {
                        "uploaded"
                    } else {
                        "ordered"
                    }
                }
                other => bail!("invalid --mode {other:?}"),
            };

            let commit_res = if commit_level == "uploaded" {
                cell.commit(Some(encoded.as_bytes()))
            } else {
                cell.commit_ordered(Some(encoded.as_bytes()))
            };

            if let Err(err) = commit_res {
                writeln!(
                    stdout,
                    "WRITE_ERR phase=commit mode={commit_level} seq={seq} err={err:?}"
                )?;
                stdout.flush()?;
                bail!("commit ({commit_level}) failed at seq {seq}: {err:?}");
            }
            manifest = next_manifest;
            writeln!(
                stdout,
                "COMMIT_ACK commits={} seq={seq} mode={commit_level} tag={tag}",
                manifest.commits
            )?;
            stdout.flush()?;

            if delay_ms > 0 {
                std::thread::sleep(Duration::from_millis(delay_ms));
            }
        }

        writeln!(
            stdout,
            "EXTENT_WRITE_OK cell={cell_id} commits={} live={}",
            manifest.commits,
            manifest.live_count()
        )?;
        stdout.flush()?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Subcommand: extent-verify
    // -------------------------------------------------------------------------

    fn cmd_extent_verify(args: &[String]) -> Result<()> {
        ensure!(args.len() >= 2, "{}", usage());
        let sock = PathBuf::from(&args[0]);
        let cell_id: CellId = parse_cell_id(&args[1])?;
        let flags = &args[2..];
        let min_commits: u64 = flag_val(flags, "--min-commits")?.unwrap_or("0").parse()?;
        let max_commits: Option<u64> =
            flag_val(flags, "--max-commits")?.map(str::parse).transpose()?;
        let expect_tag = flag_val(flags, "--expect-tag")?;
        let forbid_tag = flag_val(flags, "--forbid-tag")?;

        let cell = CellClient::connect_cell(&sock, cell_id)
            .with_context(|| format!("connecting to cell {cell_id} on {}", sock.display()))?;
        let root_bytes = cell.root().context("reading cell root")?;
        let manifest = Manifest::parse(&root_bytes, cell.cell())?;

        ensure!(
            manifest.commits >= min_commits,
            "recovered commits {} < min_commits {min_commits} (root={})",
            manifest.commits,
            manifest.encode()
        );
        if let Some(max_c) = max_commits {
            ensure!(
                manifest.commits <= max_c,
                "recovered commits {} > max_commits {max_c}",
                manifest.commits
            );
        }
        if let Some(req_tag) = expect_tag {
            ensure!(
                manifest.runs.iter().any(|r| r.tag == req_tag),
                "expected tag {req_tag:?} not found in recovered runs: {:?}",
                manifest.runs
            );
        }
        if let Some(bad_tag) = forbid_tag {
            ensure!(
                !manifest.runs.iter().any(|r| r.tag == bad_tag),
                "forbidden tag {bad_tag:?} appeared in recovered runs: {:?}",
                manifest.runs
            );
        }

        let mut verified = 0u64;
        for run in &manifest.runs {
            let len = usize::try_from(run.blocks)? * BLOCK_SIZE;
            let mut buf = vec![0u8; len];
            for seq in run.start..=run.end {
                buf.fill(0);
                cell.read(
                    ExtentId { cell: run.owner_cell, sequence: seq },
                    0,
                    &mut [VolatileSliceMut::from(buf.as_mut_slice())],
                )
                .map_err(|err| {
                    anyhow!(
                        "missing/unreadable live extent ({}, {seq}) in tag {:?}: {err:?}",
                        run.owner_cell,
                        run.tag
                    )
                })?;
                verify_extent_payload(&buf, run.seed, run.owner_cell, seq, run.blocks)?;
                verified += 1;
            }
        }

        println!(
            "VERIFY_OK cell={cell_id} commits={} verified_extents={verified} runs={} root={}",
            manifest.commits,
            manifest.runs.len(),
            manifest.encode()
        );
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Subcommand: extent-pressure (rolling writes + frees + ENOSPC handling)
    // -------------------------------------------------------------------------

    fn cmd_extent_pressure(args: &[String]) -> Result<()> {
        ensure!(args.len() >= 2, "{}", usage());
        let sock = PathBuf::from(&args[0]);
        let cell_id: CellId = parse_cell_id(&args[1])?;
        let flags = &args[2..];
        let target_commits: u64 = req_flag(flags, "--target-commits")?.parse()?;
        let blocks: u64 = req_flag(flags, "--blocks")?.parse()?;
        let free_window: u64 = req_flag(flags, "--free-window")?.parse()?;
        let seed: u64 = req_flag(flags, "--seed")?.parse()?;
        let tag = req_flag(flags, "--tag")?;
        let upload_every: u64 = flag_val(flags, "--upload-every")?.unwrap_or("8").parse()?;
        let max_enospc: u64 = flag_val(flags, "--max-enospc")?.unwrap_or("200").parse()?;
        let retry_sleep_ms: u64 = flag_val(flags, "--retry-sleep-ms")?.unwrap_or("50").parse()?;

        let cell = CellClient::connect_cell(&sock, cell_id)
            .with_context(|| format!("connecting to cell {cell_id} on {}", sock.display()))?;
        let info = cell.info().context("reading cell info")?;
        let mut manifest =
            Manifest::parse(&cell.root().context("reading cell root")?, cell.cell())?;
        let mut next_seq =
            manifest.next_own_seq(cell.cell(), info.next_sequence.max(info.sequence_floor));

        let mut enospc_hits = 0u64;
        let mut done = 0u64;
        let mut stdout = std::io::stdout().lock();

        while done < target_commits {
            let seq = next_seq;
            let payload = build_extent_payload(seed, cell.cell(), seq, blocks);
            match cell.write(
                ExtentId { cell: cell.cell(), sequence: seq },
                0,
                &[VolatileSlice::from(payload.as_slice())],
            ) {
                Ok(()) => {}
                Err(err) if err == cladefs::Errno::ENOSPC => {
                    enospc_hits += 1;
                    writeln!(
                        stdout,
                        "PRESSURE_ENOSPC hit={enospc_hits} done={done} seq={seq} live={}",
                        manifest.live_count()
                    )?;
                    stdout.flush()?;
                    if enospc_hits > max_enospc {
                        bail!("exceeded --max-enospc ({max_enospc}) at done={done}");
                    }
                    // Free oldest excess extents (if any) and push an Uploaded commit so the
                    // uploader drains WAL segments and releases host disk space.
                    let mut next_manifest = manifest.clone();
                    let mut freed = Vec::new();
                    while next_manifest.live_count() > free_window {
                        if let Some((owner, old_seq)) = next_manifest.pop_oldest() {
                            freed.push(ExtentId { cell: owner, sequence: old_seq });
                        }
                    }
                    if !freed.is_empty() {
                        cell.free_many(&freed)
                            .map_err(|e| anyhow!("free_many during ENOSPC recovery: {e:?}"))?;
                    }
                    let encoded = next_manifest.encode();
                    cell.commit(Some(encoded.as_bytes()))
                        .map_err(|e| anyhow!("uploaded commit during ENOSPC recovery: {e:?}"))?;
                    manifest = next_manifest;
                    std::thread::sleep(Duration::from_millis(retry_sleep_ms));
                    // Advance seq in case the failed open extent reserved seq or left partial state.
                    next_seq += 1;
                    continue;
                }
                Err(err) => {
                    writeln!(stdout, "PRESSURE_ERR phase=write seq={seq} err={err:?}")?;
                    stdout.flush()?;
                    bail!("unexpected write error at seq {seq}: {err:?}");
                }
            }

            let mut next_manifest = manifest.clone();
            next_manifest.append_extent(cell.cell(), seq, blocks, seed, tag);
            let mut freed = Vec::new();
            while next_manifest.live_count() > free_window {
                if let Some((owner, old_seq)) = next_manifest.pop_oldest() {
                    freed.push(ExtentId { cell: owner, sequence: old_seq });
                }
            }
            if !freed.is_empty() {
                cell.free_many(&freed)
                    .map_err(|e| anyhow!("free_many failed at seq {seq}: {e:?}"))?;
            }
            let encoded = next_manifest.encode();
            let do_upload = (done + 1) % upload_every == 0 || done + 1 == target_commits;
            let commit_res = if do_upload {
                cell.commit(Some(encoded.as_bytes()))
            } else {
                cell.commit_ordered(Some(encoded.as_bytes()))
            };
            if let Err(err) = commit_res {
                writeln!(stdout, "PRESSURE_ERR phase=commit seq={seq} err={err:?}")?;
                stdout.flush()?;
                bail!("commit failed at seq {seq}: {err:?}");
            }
            manifest = next_manifest;
            done += 1;
            next_seq += 1;
            if done % 4 == 0 || done == target_commits {
                writeln!(
                    stdout,
                    "PRESSURE_PROGRESS done={done}/{target_commits} commits={} live={} enospc={enospc_hits}",
                    manifest.commits,
                    manifest.live_count()
                )?;
                stdout.flush()?;
            }
        }

        writeln!(
            stdout,
            "PRESSURE_DONE cell={cell_id} commits={} live={} enospc_hits={enospc_hits}",
            manifest.commits,
            manifest.live_count()
        )?;
        stdout.flush()?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Subcommand: extent-session (keeps CellClient open across partitions/crashes)
    // -------------------------------------------------------------------------

    fn cmd_extent_session(args: &[String]) -> Result<()> {
        ensure!(args.len() >= 3, "{}", usage());
        let sock = PathBuf::from(&args[0]);
        let cell_id: CellId = parse_cell_id(&args[1])?;
        let fifo_path = PathBuf::from(&args[2]);

        let cell = CellClient::connect_cell(&sock, cell_id)
            .with_context(|| format!("connecting to cell {cell_id} on {}", sock.display()))?;
        let info = cell.info().context("reading cell info")?;
        let mut manifest =
            Manifest::parse(&cell.root().context("reading cell root")?, cell.cell())?;
        let mut next_seq =
            manifest.next_own_seq(cell.cell(), info.next_sequence.max(info.sequence_floor));

        // Open FIFO read+write so multiple sequential `echo > fifo` writers never trigger EOF.
        let fifo = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&fifo_path)
            .with_context(|| format!("opening FIFO {}", fifo_path.display()))?;
        let mut reader = BufReader::new(fifo);
        let mut stdout = std::io::stdout().lock();

        writeln!(stdout, "EXTENT_SESSION_READY cell={cell_id} commits={}", manifest.commits)?;
        stdout.flush()?;

        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            match parts.as_slice() {
                ["write", id, count_s, blocks_s, mode, seed_s, tag] => {
                    let count: u64 = count_s.parse()?;
                    let blocks: u64 = blocks_s.parse()?;
                    let seed: u64 = seed_s.parse()?;
                    let mut failed = false;
                    for i in 0..count {
                        let seq = next_seq;
                        let payload = build_extent_payload(seed, cell.cell(), seq, blocks);
                        if let Err(err) = cell.write(
                            ExtentId { cell: cell.cell(), sequence: seq },
                            0,
                            &[VolatileSlice::from(payload.as_slice())],
                        ) {
                            writeln!(
                                stdout,
                                "SESSION_ERR id={id} phase=write seq={seq} err={err:?}"
                            )?;
                            stdout.flush()?;
                            failed = true;
                            break;
                        }
                        let mut next_manifest = manifest.clone();
                        next_manifest.append_extent(cell.cell(), seq, blocks, seed, tag);
                        let encoded = next_manifest.encode();
                        let commit_level = match *mode {
                            "uploaded" => "uploaded",
                            "ordered" => "ordered",
                            "mixed" => {
                                if (i + 1) % 4 == 0 {
                                    "uploaded"
                                } else {
                                    "ordered"
                                }
                            }
                            other => bail!("invalid mode {other:?}"),
                        };
                        let res = if commit_level == "uploaded" {
                            cell.commit(Some(encoded.as_bytes()))
                        } else {
                            cell.commit_ordered(Some(encoded.as_bytes()))
                        };
                        if let Err(err) = res {
                            writeln!(
                                stdout,
                                "SESSION_ERR id={id} phase=commit mode={commit_level} seq={seq} err={err:?}"
                            )?;
                            stdout.flush()?;
                            failed = true;
                            break;
                        }
                        manifest = next_manifest;
                        next_seq += 1;
                        writeln!(
                            stdout,
                            "COMMIT_ACK id={id} commits={} seq={seq} mode={commit_level} tag={tag}",
                            manifest.commits
                        )?;
                        stdout.flush()?;
                    }
                    let rc = i32::from(failed);
                    writeln!(
                        stdout,
                        "SESSION_DONE id={id} rc={rc} commits={} live={}",
                        manifest.commits,
                        manifest.live_count()
                    )?;
                    stdout.flush()?;
                }
                ["sync", id] => match cell.commit(None) {
                    Ok(()) => {
                        writeln!(stdout, "SESSION_DONE id={id} rc=0 commits={}", manifest.commits)?;
                        stdout.flush()?;
                    }
                    Err(err) => {
                        writeln!(stdout, "SESSION_ERR id={id} phase=sync err={err:?}")?;
                        writeln!(stdout, "SESSION_DONE id={id} rc=1 commits={}", manifest.commits)?;
                        stdout.flush()?;
                    }
                },
                ["close", id] => {
                    drop(cell);
                    writeln!(stdout, "SESSION_DONE id={id} rc=0 closed=1")?;
                    stdout.flush()?;
                    return Ok(());
                }
                _ => {
                    writeln!(stdout, "SESSION_ERR unknown={trimmed:?}")?;
                    stdout.flush()?;
                }
            }
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Subcommands: sqlite-write, sqlite-verify, sqlite-session
    // -------------------------------------------------------------------------

    fn open_sqlite_db(
        sock: &PathBuf,
        cell_id: CellId,
        unmapped: bool,
    ) -> Result<(Arc<CellClient>, Arc<Database>)> {
        let cell = Arc::new(
            CellClient::connect_cell(sock, cell_id)
                .with_context(|| format!("connecting to sqlite cell {cell_id}"))?,
        );
        let db = if unmapped {
            let dev = cladefs::DaemonDevice::new(cell.clone())
                .map_err(|e| anyhow!("DaemonDevice::new: {e:?}"))?;
            Database::open(DeviceHolder::new(dev), Options::default())?
        } else {
            daemon::over(cell.clone(), 16 * 1024 * 1024, Options::default())?
        };
        Ok((cell, db))
    }

    fn row_payload(k: i64, tag: &str) -> (Vec<u8>, i64) {
        let mut data = Vec::with_capacity(512);
        let mut st = (k as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x517c_c1b7_2722_0a95;
        for b in tag.as_bytes() {
            st = splitmix64(st ^ u64::from(*b));
        }
        for _ in 0..64 {
            st = splitmix64(st);
            data.extend_from_slice(&st.to_le_bytes());
        }
        let digest = sha256(&data);
        let cksum = i64::from_le_bytes(digest[0..8].try_into().expect("8 bytes"));
        (data, cksum)
    }

    fn cmd_sqlite_write(args: &[String]) -> Result<()> {
        ensure!(args.len() >= 2, "{}", usage());
        let sock = PathBuf::from(&args[0]);
        let cell_id: CellId = parse_cell_id(&args[1])?;
        let flags = &args[2..];
        let start: i64 = req_flag(flags, "--start")?.parse()?;
        let count: i64 = req_flag(flags, "--count")?.parse()?;
        let tag = req_flag(flags, "--tag")?;
        let sync_after = has_flag(flags, "--sync-after");
        let unmapped = has_flag(flags, "--unmapped");

        let (cell, db) = open_sqlite_db(&sock, cell_id, unmapped)?;
        let vfs_name = format!("cladefs-rewind-w-{}-{}", cell_id.tenant, cell_id.id);
        let _reg = register(&vfs_name, db.clone())?;
        let conn = Connection::open_with_flags_and_vfs(
            "sim.db",
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
            vfs_name.as_str(),
        )?;
        conn.execute_batch(
            "PRAGMA journal_mode = DELETE;\n\
             PRAGMA synchronous = FULL;\n\
             CREATE TABLE IF NOT EXISTS kv (\n\
                 k INTEGER PRIMARY KEY,\n\
                 tag TEXT NOT NULL,\n\
                 val BLOB NOT NULL,\n\
                 cksum INTEGER NOT NULL\n\
             );",
        )?;

        let mut stdout = std::io::stdout().lock();
        for k in start..(start + count) {
            let (val, cksum) = row_payload(k, tag);
            conn.execute(
                "INSERT OR REPLACE INTO kv (k, tag, val, cksum) VALUES (?1, ?2, ?3, ?4)",
                params![k, tag, val, cksum],
            )?;
            writeln!(stdout, "SQLITE_COMMIT row={k} tag={tag}")?;
            stdout.flush()?;
        }

        let check: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        ensure!(check == "ok", "SQLite integrity_check failed after write: {check}");

        if sync_after {
            cell.commit(None).map_err(|e| anyhow!("sqlite uploaded sync failed: {e:?}"))?;
        }
        drop(conn);
        drop(_reg);
        db.close()?;
        writeln!(
            stdout,
            "SQLITE_WRITE_OK cell={cell_id} start={start} count={count} tag={tag} synced={sync_after}"
        )?;
        stdout.flush()?;
        Ok(())
    }

    fn cmd_sqlite_verify(args: &[String]) -> Result<()> {
        ensure!(args.len() >= 2, "{}", usage());
        let sock = PathBuf::from(&args[0]);
        let cell_id: CellId = parse_cell_id(&args[1])?;
        let flags = &args[2..];
        let min_rows: i64 = req_flag(flags, "--min-rows")?.parse()?;
        let expect_tag = flag_val(flags, "--expect-tag")?;
        let unmapped = has_flag(flags, "--unmapped");

        let (_cell, db) = open_sqlite_db(&sock, cell_id, unmapped)?;
        let vfs_name = format!("cladefs-rewind-v-{}-{}", cell_id.tenant, cell_id.id);
        let _reg = register(&vfs_name, db.clone())?;
        let conn = Connection::open_with_flags_and_vfs(
            "sim.db",
            OpenFlags::SQLITE_OPEN_READ_ONLY,
            vfs_name.as_str(),
        )?;

        let check: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        ensure!(check == "ok", "SQLite integrity_check failed: {check}");

        let mut stmt = conn.prepare("SELECT k, tag, val, cksum FROM kv ORDER BY k ASC")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })?;

        let mut count = 0i64;
        let mut prev_k: Option<i64> = None;
        let mut saw_expected_tag = expect_tag.is_none();
        for row in rows {
            let (k, tag, val, cksum) = row?;
            if let Some(pk) = prev_k {
                ensure!(k > pk, "out-of-order SQLite row key: prev {pk}, got {k}");
            }
            prev_k = Some(k);
            let (exp_val, exp_cksum) = row_payload(k, &tag);
            ensure!(
                val == exp_val && cksum == exp_cksum,
                "CORRUPT SQLite row k={k} tag={tag:?}: cksum got {cksum} expected {exp_cksum}"
            );
            if expect_tag == Some(tag.as_str()) {
                saw_expected_tag = true;
            }
            count += 1;
        }
        ensure!(count >= min_rows, "recovered SQLite rows {count} < min_rows {min_rows}");
        ensure!(saw_expected_tag, "expected SQLite tag {expect_tag:?} not found");

        drop(stmt);
        drop(conn);
        drop(_reg);
        db.close()?;
        println!("SQLITE_VERIFY_OK cell={cell_id} rows={count} integrity=ok");
        Ok(())
    }

    fn cmd_sqlite_session(args: &[String]) -> Result<()> {
        ensure!(args.len() >= 3, "{}", usage());
        let sock = PathBuf::from(&args[0]);
        let cell_id: CellId = parse_cell_id(&args[1])?;
        let fifo_path = PathBuf::from(&args[2]);
        let unmapped = has_flag(&args[3..], "--unmapped");

        let (cell, db) = open_sqlite_db(&sock, cell_id, unmapped)?;
        let vfs_name = format!("cladefs-rewind-s-{}-{}", cell_id.tenant, cell_id.id);
        let _reg = register(&vfs_name, db.clone())?;
        let conn = Connection::open_with_flags_and_vfs(
            "sim.db",
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
            vfs_name.as_str(),
        )?;
        conn.execute_batch(
            "PRAGMA journal_mode = DELETE;\n\
             PRAGMA synchronous = FULL;\n\
             CREATE TABLE IF NOT EXISTS kv (\n\
                 k INTEGER PRIMARY KEY,\n\
                 tag TEXT NOT NULL,\n\
                 val BLOB NOT NULL,\n\
                 cksum INTEGER NOT NULL\n\
             );",
        )?;

        let fifo = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&fifo_path)
            .with_context(|| format!("opening FIFO {}", fifo_path.display()))?;
        let mut reader = BufReader::new(fifo);
        let mut stdout = std::io::stdout().lock();
        writeln!(stdout, "SQLITE_SESSION_READY cell={cell_id}")?;
        stdout.flush()?;

        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            match parts.as_slice() {
                ["write", id, start_s, count_s, tag, sync_s] => {
                    let start: i64 = start_s.parse()?;
                    let count: i64 = count_s.parse()?;
                    let sync_after = *sync_s == "1" || *sync_s == "true";
                    let mut failed = false;
                    for k in start..(start + count) {
                        let (val, cksum) = row_payload(k, tag);
                        if let Err(err) = conn.execute(
                            "INSERT OR REPLACE INTO kv (k, tag, val, cksum) VALUES (?1, ?2, ?3, ?4)",
                            params![k, *tag, val, cksum],
                        ) {
                            writeln!(stdout, "SQLITE_SESSION_ERR id={id} row={k} err={err}")?;
                            stdout.flush()?;
                            failed = true;
                            break;
                        }
                        writeln!(stdout, "SQLITE_COMMIT id={id} row={k} tag={tag}")?;
                        stdout.flush()?;
                    }
                    if !failed && sync_after {
                        if let Err(err) = cell.commit(None) {
                            writeln!(stdout, "SQLITE_SESSION_ERR id={id} sync_err={err:?}")?;
                            stdout.flush()?;
                            failed = true;
                        }
                    }
                    let rc = i32::from(failed);
                    writeln!(stdout, "SQLITE_SESSION_DONE id={id} rc={rc}")?;
                    stdout.flush()?;
                }
                ["close", id] => {
                    drop(conn);
                    drop(_reg);
                    db.close()?;
                    writeln!(stdout, "SQLITE_SESSION_DONE id={id} rc=0 closed=1")?;
                    stdout.flush()?;
                    return Ok(());
                }
                _ => {
                    writeln!(stdout, "SQLITE_SESSION_ERR unknown={trimmed:?}")?;
                    stdout.flush()?;
                }
            }
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Subcommand: s3-init (RustFS readiness poll + SigV4 PUT /<bucket>)
    // -------------------------------------------------------------------------

    fn cmd_s3_init(args: &[String]) -> Result<()> {
        ensure!(args.len() >= 4, "{}", usage());
        let host_port = &args[0];
        let bucket = &args[1];
        let access_key = &args[2];
        let secret_key = &args[3];
        let region = args.get(4).map_or("us-east-1", String::as_str);

        // 1. Poll /health/ready up to 60s.
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut ready = false;
        while Instant::now() < deadline {
            if let Ok(resp) = http_exchange(
                host_port,
                &format!(
                    "GET /health/ready HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n"
                ),
            ) && resp.status == 200
            {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        ensure!(ready, "RustFS at {host_port} never answered 200 on /health/ready");

        // 2. Create bucket with AWS SigV4 signed PUT /<bucket>.
        let (date_stamp, amz_date) = utc_sigv4_timestamps()?;
        let empty_hash = hex_lower(&sha256(b""));
        let canonical_uri = format!("/{bucket}");
        let canonical_headers =
            format!("host:{host_port}\nx-amz-content-sha256:{empty_hash}\nx-amz-date:{amz_date}\n");
        let signed_headers = "host;x-amz-content-sha256;x-amz-date";
        let canonical_request =
            format!("PUT\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{empty_hash}");
        let scope = format!("{date_stamp}/{region}/s3/aws4_request");
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            hex_lower(&sha256(canonical_request.as_bytes()))
        );

        let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date_stamp.as_bytes());
        let k_region = hmac_sha256(&k_date, region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"s3");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

        let req = format!(
            "PUT {canonical_uri} HTTP/1.1\r\n\
             Host: {host_port}\r\n\
             x-amz-content-sha256: {empty_hash}\r\n\
             x-amz-date: {amz_date}\r\n\
             Authorization: AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}\r\n\
             Content-Length: 0\r\n\
             Connection: close\r\n\r\n"
        );
        let resp = http_exchange(host_port, &req)?;
        ensure!(
            resp.status == 200 || resp.status == 204 || resp.status == 409,
            "PUT /{bucket} failed with HTTP {}: {}",
            resp.status,
            resp.body
        );
        println!("S3_INIT_OK endpoint={host_port} bucket={bucket} status={}", resp.status);
        Ok(())
    }

    struct HttpResponse {
        status: u16,
        body: String,
    }

    fn http_exchange(host_port: &str, request: &str) -> Result<HttpResponse> {
        let mut stream =
            TcpStream::connect(host_port).with_context(|| format!("connecting to {host_port}"))?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        stream.write_all(request.as_bytes())?;
        stream.flush()?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw)?;
        let text = String::from_utf8_lossy(&raw);
        let first_line = text.lines().next().ok_or_else(|| anyhow!("empty HTTP response"))?;
        let status: u16 = first_line
            .split_whitespace()
            .nth(1)
            .ok_or_else(|| anyhow!("malformed HTTP status line: {first_line:?}"))?
            .parse()?;
        let body = text.split_once("\r\n\r\n").map_or("", |(_, b)| b).to_owned();
        Ok(HttpResponse { status, body })
    }

    fn utc_sigv4_timestamps() -> Result<(String, String)> {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock before UNIX_EPOCH")?
            .as_secs();
        let days = (secs / 86_400) as i64;
        let sod = secs % 86_400;
        let hh = sod / 3600;
        let mm = (sod % 3600) / 60;
        let ss = sod % 60;
        // Howard Hinnant's civil-from-days algorithm.
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = (yoe as i64) + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = y + i64::from(m <= 2);
        let date_stamp = format!("{year:04}{m:02}{d:02}");
        let amz_date = format!("{date_stamp}T{hh:02}{mm:02}{ss:02}Z");
        Ok((date_stamp, amz_date))
    }

    // -------------------------------------------------------------------------
    // Minimal pure-Rust FIPS 180-4 SHA-256 and RFC 2104 HMAC-SHA256
    // -------------------------------------------------------------------------

    const SHA256_K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn sha256(msg: &[u8]) -> [u8; 32] {
        let mut h: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        let bit_len = (msg.len() as u64).wrapping_mul(8);
        let mut padded = Vec::with_capacity(((msg.len() + 9 + 63) / 64) * 64);
        padded.extend_from_slice(msg);
        padded.push(0x80);
        while padded.len() % 64 != 56 {
            padded.push(0);
        }
        padded.extend_from_slice(&bit_len.to_be_bytes());

        for chunk in padded.chunks_exact(64) {
            let mut w = [0u32; 64];
            for (i, word) in chunk.chunks_exact(4).enumerate() {
                w[i] = u32::from_be_bytes(word.try_into().expect("4 bytes"));
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
            for i in 0..64 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ ((!e) & g);
                let t1 = hh
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(SHA256_K[i])
                    .wrapping_add(w[i]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let t2 = s0.wrapping_add(maj);
                hh = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }
            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e);
            h[5] = h[5].wrapping_add(f);
            h[6] = h[6].wrapping_add(g);
            h[7] = h[7].wrapping_add(hh);
        }

        let mut out = [0u8; 32];
        for (i, word) in h.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
        let mut block = [0u8; 64];
        if key.len() > 64 {
            let hashed = sha256(key);
            block[..32].copy_from_slice(&hashed);
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let mut ipad = Vec::with_capacity(64 + data.len());
        let mut opad = Vec::with_capacity(64 + 32);
        for b in block {
            ipad.push(b ^ 0x36);
            opad.push(b ^ 0x5c);
        }
        ipad.extend_from_slice(data);
        let inner = sha256(&ipad);
        opad.extend_from_slice(&inner);
        sha256(&opad)
    }

    fn hex_lower(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 0xf) as usize] as char);
        }
        s
    }

    // -------------------------------------------------------------------------
    // Direct BlockDevice subcommand: block-op (board 15646)
    // -------------------------------------------------------------------------

    fn fnv1a64(bytes: &[u8]) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h
    }

    fn fill_block_pattern(offset: usize, len: usize, seed: u64) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut st = seed ^ (offset as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        for (i, b) in out.iter_mut().enumerate() {
            if i % 8 == 0 {
                st = splitmix64(st.wrapping_add(i as u64));
            }
            *b = ((st >> ((i % 8) * 8)) & 0xff) as u8;
        }
        out
    }

    fn open_block_device(
        sock: &PathBuf,
        cell_id: CellId,
        read_only: bool,
    ) -> Result<Arc<block_device::BlockDevice>> {
        let cell = Arc::new(
            CellClient::connect_cell(sock, cell_id)
                .map_err(|e| anyhow!("connect_cell({cell_id}): {e}"))?,
        );
        let dev = DeviceHolder::new(
            cladefs::DaemonDevice::new(cell).map_err(|e| anyhow!("DaemonDevice: {e}"))?,
        );
        let opts = block_device::Options { max_extent_blocks: 16 };
        if read_only {
            block_device::BlockDevice::open_read_only(dev, opts)
        } else {
            block_device::BlockDevice::open(dev, opts)
        }
    }

    fn cmd_block_op(args: &[String]) -> Result<()> {
        ensure!(args.len() >= 3, "{}", usage());
        let sock = PathBuf::from(&args[0]);
        let cell_id = parse_cell_id(&args[1])?;
        let op = args[2].as_str();
        match op {
            "write" => {
                ensure!(args.len() >= 6, "block-op SOCK CELL write OFFSET LEN SEED");
                let offset: u64 = args[3].parse()?;
                let len: usize = args[4].parse()?;
                let seed: u64 = args[5].parse()?;
                let data = fill_block_pattern(offset as usize, len, seed);
                let bd = open_block_device(&sock, cell_id, false)?;
                bd.write(offset, &data)?;
                bd.flush()?;
                if let Err(err) = bd.check() {
                    bail!("BLOCK_CHECK_FAILED after write: {err:#}");
                }
                let sz = bd.size()?;
                bd.close()?;
                println!("BLOCK_OP_OK op=write size={sz}");
            }
            "stage-commit" => {
                ensure!(
                    args.len() >= 9,
                    "block-op SOCK CELL stage-commit OFF1 LEN1 SEED1 OFF2 LEN2 SEED2"
                );
                let off1: u64 = args[3].parse()?;
                let len1: usize = args[4].parse()?;
                let seed1: u64 = args[5].parse()?;
                let off2: u64 = args[6].parse()?;
                let len2: usize = args[7].parse()?;
                let seed2: u64 = args[8].parse()?;
                let d1 = fill_block_pattern(off1 as usize, len1, seed1);
                let d2 = fill_block_pattern(off2 as usize, len2, seed2);
                let bd = open_block_device(&sock, cell_id, false)?;
                bd.write(off1, &d1)?;
                bd.stage()?;
                bd.write(off2, &d2)?;
                bd.flush()?;
                if let Err(err) = bd.check() {
                    bail!("BLOCK_CHECK_FAILED after stage-commit: {err:#}");
                }
                let sz = bd.size()?;
                bd.close()?;
                println!("BLOCK_OP_OK op=stage-commit size={sz}");
            }
            "stage-abort" => {
                ensure!(args.len() >= 6, "block-op SOCK CELL stage-abort OFFSET LEN SEED");
                let offset: u64 = args[3].parse()?;
                let len: usize = args[4].parse()?;
                let seed: u64 = args[5].parse()?;
                let data = fill_block_pattern(offset as usize, len, seed);
                let bd = open_block_device(&sock, cell_id, false)?;
                bd.write(offset, &data)?;
                bd.stage()?;
                bd.abort_staged()?;
                if let Err(err) = bd.check() {
                    bail!("BLOCK_CHECK_FAILED after stage-abort: {err:#}");
                }
                let sz = bd.size()?;
                bd.close()?;
                println!("BLOCK_OP_OK op=stage-abort size={sz}");
            }
            "discard" => {
                ensure!(args.len() >= 5, "block-op SOCK CELL discard OFFSET LEN");
                let offset: u64 = args[3].parse()?;
                let len: u64 = args[4].parse()?;
                let bd = open_block_device(&sock, cell_id, false)?;
                bd.discard(offset, len)?;
                bd.flush()?;
                if let Err(err) = bd.check() {
                    bail!("BLOCK_CHECK_FAILED after discard: {err:#}");
                }
                let sz = bd.size()?;
                bd.close()?;
                println!("BLOCK_OP_OK op=discard size={sz}");
            }
            "resize" => {
                ensure!(args.len() >= 4, "block-op SOCK CELL resize NEW_SIZE");
                let new_size: u64 = args[3].parse()?;
                let bd = open_block_device(&sock, cell_id, false)?;
                bd.resize(new_size)?;
                bd.flush()?;
                if let Err(err) = bd.check() {
                    bail!("BLOCK_CHECK_FAILED after resize: {err:#}");
                }
                let sz = bd.size()?;
                bd.close()?;
                println!("BLOCK_OP_OK op=resize size={sz}");
            }
            "read-hash" => {
                let ro_only = has_flag(&args[3..], "--ro-only");
                let bd_ro = open_block_device(&sock, cell_id, true)?;
                if let Err(err) = bd_ro.check() {
                    bail!("BLOCK_CHECK_FAILED ro: {err:#}");
                }
                let sz = bd_ro.size()?;
                let max_read = sz.min(512 * 1024) as usize;
                let mut buf = vec![0u8; max_read];
                let mut pos = 0usize;
                while pos < max_read {
                    let n = bd_ro.read(pos as u64, &mut buf[pos..])?;
                    if n == 0 {
                        break;
                    }
                    pos += n;
                }
                bd_ro.close()?;
                if !ro_only {
                    // Also open writable to exercise orphan/dying-extent crash recovery and check!
                    let bd_rw = open_block_device(&sock, cell_id, false)?;
                    if let Err(err) = bd_rw.check() {
                        bail!("BLOCK_CHECK_FAILED rw: {err:#}");
                    }
                    let sz_rw = bd_rw.size()?;
                    ensure!(sz_rw == sz, "BLOCK_DATA_CORRUPT ro_size={sz} != rw_size={sz_rw}");
                    let mut buf2 = vec![0u8; max_read];
                    let mut pos2 = 0usize;
                    while pos2 < max_read {
                        let n = bd_rw.read(pos2 as u64, &mut buf2[pos2..])?;
                        if n == 0 {
                            break;
                        }
                        pos2 += n;
                    }
                    ensure!(
                        buf[..pos] == buf2[..pos2],
                        "BLOCK_DATA_CORRUPT ro_read != rw_read (len {pos} vs {pos2})"
                    );
                    bd_rw.close()?;
                }
                let mut hashes = Vec::new();
                for chunk in buf[..pos].chunks(BLOCK_SIZE) {
                    hashes.push(format!("{:016x}", fnv1a64(chunk)));
                }
                println!("BLOCK_STATE size={sz} read={pos} blocks={}", hashes.join(","));
            }
            other => bail!("unknown block-op {other:?}"),
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Direct doc-4 GUEST_STREAM fuzzer: stream-fuzz (board 15646)
    // -------------------------------------------------------------------------

    fn doc4_req(type_: u32, flags: u32, unique: u64, args: &[u8], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + args.len() + data.len());
        out.extend_from_slice(&type_.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&unique.to_le_bytes());
        out.extend_from_slice(args);
        out.extend_from_slice(data);
        out
    }

    fn doc4_io_args(cell: u64, seq: u64, offset: u64, len: u32, root_len: u32) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[0..8].copy_from_slice(&cell.to_le_bytes());
        b[8..16].copy_from_slice(&seq.to_le_bytes());
        b[16..24].copy_from_slice(&offset.to_le_bytes());
        b[24..28].copy_from_slice(&len.to_le_bytes());
        b[28..32].copy_from_slice(&root_len.to_le_bytes());
        b
    }

    fn doc4_send(
        s: &mut std::os::unix::net::UnixStream,
        tag: u64,
        readable: &[u8],
        writable: u32,
    ) -> std::io::Result<()> {
        let mut hdr = [0u8; 16];
        hdr[0..8].copy_from_slice(&tag.to_le_bytes());
        hdr[8..12].copy_from_slice(&(readable.len() as u32).to_le_bytes());
        hdr[12..16].copy_from_slice(&writable.to_le_bytes());
        s.write_all(&hdr)?;
        s.write_all(readable)?;
        Ok(())
    }

    fn doc4_recv(s: &mut std::os::unix::net::UnixStream) -> std::io::Result<(u64, Vec<u8>, u32)> {
        let mut hdr = [0u8; 16];
        s.read_exact(&mut hdr)?;
        let tag = u64::from_le_bytes(hdr[0..8].try_into().expect("8 bytes"));
        let written_len = u32::from_le_bytes(hdr[8..12].try_into().expect("4 bytes")) as usize;
        let mut body = vec![0u8; written_len];
        s.read_exact(&mut body)?;
        if body.len() < 8 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("short stream reply written_len={written_len}"),
            ));
        }
        let status =
            u32::from_le_bytes(body[body.len() - 8..body.len() - 4].try_into().expect("4 bytes"));
        body.truncate(body.len() - 8);
        Ok((tag, body, status))
    }

    fn cmd_stream_fuzz(args: &[String]) -> Result<()> {
        use cladefs::extent_requests::protocol as doc4;
        use std::os::fd::AsFd as _;
        use std::os::unix::net::{UnixListener, UnixStream};

        ensure!(args.len() >= 2, "{}", usage());
        let sock = PathBuf::from(&args[0]);
        let cell_id = parse_cell_id(&args[1])?;
        let flags = &args[2..];
        let seed: u64 = flag_val(flags, "--seed")?.unwrap_or("1").parse()?;
        let rounds: u64 = flag_val(flags, "--rounds")?.unwrap_or("4").parse()?;

        let cell = CellClient::connect_cell(&sock, cell_id)
            .map_err(|e| anyhow!("connect_cell({cell_id}): {e}"))?;
        let raw_cell = cell.cell();

        let listener_path =
            PathBuf::from(format!("/tmp/gstream-{}-{seed}.sock", std::process::id()));
        // A stale socket of an earlier run, if any: bind fails loudly if it stays.
        let _ = std::fs::remove_file(&listener_path);
        let listener = UnixListener::bind(&listener_path)
            .with_context(|| format!("binding {}", listener_path.display()))?;

        let mut token = [0u8; doc4::STREAM_TOKEN_LEN];
        for (i, b) in token.iter_mut().enumerate() {
            *b = ((seed.wrapping_add(i as u64 * 17)) & 0xff) as u8;
        }
        let ordered_only = seed % 2 == 1;
        cell.guest_stream(ordered_only, false, token, None, false, false, listener.as_fd())
            .map_err(|e| anyhow!("guest_stream: {e}"))?;

        // Duplicate guest_stream MUST fail with EEXIST.
        let dup = cell.guest_stream(false, false, token, None, false, false, listener.as_fd());
        ensure!(
            dup == Err(cladefs::Errno::EEXIST),
            "STREAM_CORRUPT duplicate guest_stream returned {dup:?}, expected EEXIST"
        );
        drop(listener);

        // 1. Wrong-token connection must be rejected cleanly.
        if let Ok(mut bad) = UnixStream::connect(&listener_path) {
            // Not zero: can't fail.
            let _ = bad.set_read_timeout(Some(Duration::from_millis(500)));
            let mut wrong = token;
            wrong[0] ^= 0xff;
            // Hostile: the daemon may hang up first, as it should; the valid stream after is the
            // check.
            let _ = bad.write_all(&wrong);
            let mut probe = [0u8; 1];
            // Hostile: refused either way; the valid stream after is the check.
            let _ = bad.read(&mut probe);
        }

        // 2. Valid stream: INFO + pipelined WRITE/READ/COMMIT/ROOT/FREE/RESERVE/FREEZE/STATS.
        let mut s = UnixStream::connect(&listener_path)?;
        s.set_read_timeout(Some(Duration::from_secs(3)))?;
        s.set_write_timeout(Some(Duration::from_secs(3)))?;
        s.write_all(&token)?;

        let check_ok = |st: u32, op: &str| -> Result<()> {
            if st == 0 {
                return Ok(());
            }
            let is_transient = matches!(
                st as i32,
                x if x == cladefs::Errno::EIO.raw()
                    || x == cladefs::Errno::EAGAIN.raw()
                    || x == cladefs::Errno::ENOSPC.raw()
                    || x == cladefs::Errno::ESTALE.raw()
                    || x == cladefs::Errno::ETIMEDOUT.raw()
            );
            if is_transient {
                // Failing already: a socket path left in /tmp harms no later run.
                let _ = std::fs::remove_file(&listener_path);
                anyhow::bail!("transient {op} status={st}");
            }
            anyhow::bail!("STREAM_CORRUPT {op} status={st}");
        };

        let info_req = doc4_req(doc4::VIRTIO_EXTENT_T_INFO, 0, 1, &[], &[]);
        doc4_send(&mut s, 1, &info_req, 48 + 8)?;
        let (tag, body, status) = doc4_recv(&mut s)?;
        ensure!(tag == 1, "STREAM_CORRUPT INFO tag={tag} status={status}");
        check_ok(status, "INFO")?;
        ensure!(body.len() == 48, "STREAM_CORRUPT INFO len={}", body.len());
        let floor = u64::from_le_bytes(body[32..40].try_into().expect("8 bytes"));
        let next_seq = u64::from_le_bytes(body[24..32].try_into().expect("8 bytes"));
        let mut seq = next_seq.max(floor).max(1);

        // Pipelined burst of writes + reads + root commit + free.
        let mut payloads: Vec<(u64, Vec<u8>)> = Vec::new();
        for r in 0..rounds {
            let data = fill_block_pattern((r as usize) * BLOCK_SIZE, BLOCK_SIZE * 2, seed + r);
            let io = doc4_io_args(raw_cell, seq, 0, data.len() as u32, 0);
            let wreq = doc4_req(doc4::VIRTIO_EXTENT_T_WRITE, 0, 100 + r, &io, &data);
            doc4_send(&mut s, 100 + r, &wreq, 8)?;
            payloads.push((seq, data));
            seq += 1;
        }
        let mut seen_tags = std::collections::BTreeSet::new();
        for _ in 0..rounds {
            let (t, _, st) = doc4_recv(&mut s)?;
            check_ok(st, &format!("pipelined WRITE tag={t}"))?;
            ensure!(seen_tags.insert(t), "STREAM_CORRUPT duplicate reply tag={t}");
        }

        // Slow-reader backpressure: pipeline many reads (including 64 KiB reads) before reading
        // replies to force Writer partial-write handoff & Credit accounting!
        let mut read_tags = std::collections::HashMap::new();
        for (i, (eseq, expected)) in payloads.iter().enumerate() {
            for copy in 0..4u64 {
                let t = 500 + (i as u64) * 10 + copy;
                let io = doc4_io_args(raw_cell, *eseq, 0, expected.len() as u32, 0);
                let rreq = doc4_req(doc4::VIRTIO_EXTENT_T_READ, 0, t, &io, &[]);
                doc4_send(&mut s, t, &rreq, expected.len() as u32 + 8)?;
                read_tags.insert(t, expected.as_slice());
            }
        }
        while !read_tags.is_empty() {
            let (t, body, st) = doc4_recv(&mut s)?;
            check_ok(st, &format!("pipelined READ tag={t}"))?;
            let exp = read_tags
                .remove(&t)
                .ok_or_else(|| anyhow!("STREAM_CORRUPT unexpected READ tag={t}"))?;
            ensure!(body.as_slice() == exp, "STREAM_CORRUPT READ data mismatch on tag={t}");
        }

        // Commit root + read root + FREEZE/thaw + RESERVE + STATS (valid & invalid UTF-8).
        let root_msg = format!("gstream-root-{seed}");
        let mut cargs = [0u8; 8];
        cargs[0..4].copy_from_slice(&(root_msg.len() as u32).to_le_bytes());
        let creq = doc4_req(
            doc4::VIRTIO_EXTENT_T_COMMIT,
            doc4::VIRTIO_EXTENT_COMMIT_UPLOADED | doc4::VIRTIO_EXTENT_COMMIT_ROOT,
            700,
            &cargs,
            root_msg.as_bytes(),
        );
        doc4_send(&mut s, 700, &creq, 8)?;
        let (t, _, st) = doc4_recv(&mut s)?;
        ensure!(t == 700, "STREAM_CORRUPT COMMIT tag={t} status={st}");
        check_ok(st, "COMMIT")?;

        // Read ROOT back and verify exact bytes.
        let rreq = doc4_req(doc4::VIRTIO_EXTENT_T_ROOT, 0, 701, &[], &[]);
        doc4_send(&mut s, 701, &rreq, 4096 + 8 + 8)?;
        let (t, body, st) = doc4_recv(&mut s)?;
        ensure!(t == 701, "STREAM_CORRUPT ROOT tag={t} status={st}");
        check_ok(st, "ROOT")?;
        ensure!(body.len() >= 8, "STREAM_CORRUPT ROOT short body len={}", body.len());
        let rlen =
            u32::from_le_bytes(body[body.len() - 8..body.len() - 4].try_into().expect("4 bytes"))
                as usize;
        ensure!(
            rlen <= body.len() - 8 && &body[..rlen] == root_msg.as_bytes(),
            "STREAM_CORRUPT ROOT mismatch rlen={rlen}"
        );

        // FREEZE + thaw + RESERVE + STATS (valid & invalid).
        let frz = doc4_req(
            doc4::VIRTIO_EXTENT_T_FREEZE,
            doc4::VIRTIO_EXTENT_FREEZE_FROZEN,
            702,
            &[],
            &[],
        );
        doc4_send(&mut s, 702, &frz, 8)?;
        check_ok(doc4_recv(&mut s)?.2, "FREEZE")?;
        let thaw = doc4_req(doc4::VIRTIO_EXTENT_T_FREEZE, 0, 703, &[], &[]);
        doc4_send(&mut s, 703, &thaw, 8)?;
        check_ok(doc4_recv(&mut s)?.2, "THAW")?;
        let resv = doc4_req(doc4::VIRTIO_EXTENT_T_RESERVE, 0, 704, &65536u64.to_le_bytes(), &[]);
        doc4_send(&mut s, 704, &resv, 8)?;
        // Its answer drained: granted or refused (a full disk refuses), either is right here.
        let _ = doc4_recv(&mut s)?;
        let stats_ok =
            doc4_req(doc4::VIRTIO_EXTENT_T_STATS, 0, 705, &1u64.to_le_bytes(), b"seals 1\n");
        doc4_send(&mut s, 705, &stats_ok, 8)?;
        check_ok(doc4_recv(&mut s)?.2, "STATS valid")?;
        let stats_bad =
            doc4_req(doc4::VIRTIO_EXTENT_T_STATS, 0, 706, &1u64.to_le_bytes(), b"bad \xff\n");
        doc4_send(&mut s, 706, &stats_bad, 8)?;
        ensure!(
            doc4_recv(&mut s)?.2 == cladefs::Errno::EINVAL.raw() as u32,
            "STREAM_CORRUPT STATS invalid UTF-8 not refused with EINVAL"
        );

        // 3. Stream-superseding reconnect race while old stream pipelines writes!
        let lp_clone = listener_path.clone();
        let old_seq_base = seq;
        let writer_thread = std::thread::spawn(move || {
            let mut s_old = s;
            let data = vec![0xABu8; BLOCK_SIZE];
            for k in 0..12u64 {
                let io = doc4_io_args(raw_cell, old_seq_base + k, 0, BLOCK_SIZE as u32, 0);
                let wreq = doc4_req(doc4::VIRTIO_EXTENT_T_WRITE, 0, 800 + k, &io, &data);
                if doc4_send(&mut s_old, 800 + k, &wreq, 8).is_err() {
                    break;
                }
            }
        });
        std::thread::sleep(Duration::from_millis(2));
        let mut s2 = UnixStream::connect(&lp_clone)?;
        s2.set_read_timeout(Some(Duration::from_secs(3)))?;
        s2.set_write_timeout(Some(Duration::from_secs(3)))?;
        s2.write_all(&token)?;
        // After superseding, verify root is still intact and new INFO + write + free work!
        doc4_send(&mut s2, 900, &rreq, 4096 + 8 + 8)?;
        let (t, body, st) = doc4_recv(&mut s2)?;
        ensure!(t == 900, "STREAM_CORRUPT post-supersede ROOT tag={t} status={st}");
        check_ok(st, "post-supersede ROOT")?;
        let rlen2 =
            u32::from_le_bytes(body[body.len() - 8..body.len() - 4].try_into().expect("4 bytes"))
                as usize;
        ensure!(
            rlen2 <= body.len() - 8 && &body[..rlen2] == root_msg.as_bytes(),
            "STREAM_CORRUPT post-supersede ROOT mismatch"
        );
        writer_thread.join().map_err(|_| anyhow::anyhow!("the superseded writer panicked"))?;

        // Free one of our extents on s2 and verify ENOENT on subsequent read.
        if let Some((fseq, _)) = payloads.first() {
            let mut fid = [0u8; 16];
            fid[0..8].copy_from_slice(&raw_cell.to_le_bytes());
            fid[8..16].copy_from_slice(&fseq.to_le_bytes());
            let freq = doc4_req(doc4::VIRTIO_EXTENT_T_FREE, 0, 901, &fid, &[]);
            doc4_send(&mut s2, 901, &freq, 8)?;
            check_ok(doc4_recv(&mut s2)?.2, "FREE")?;
            let io = doc4_io_args(raw_cell, *fseq, 0, BLOCK_SIZE as u32, 0);
            let rd = doc4_req(doc4::VIRTIO_EXTENT_T_READ, 0, 902, &io, &[]);
            doc4_send(&mut s2, 902, &rd, BLOCK_SIZE as u32 + 8)?;
            let rd_st = doc4_recv(&mut s2)?.2;
            if rd_st != cladefs::Errno::ENOENT.raw() as u32 {
                check_ok(rd_st, "READ after FREE")?;
                anyhow::bail!("STREAM_CORRUPT READ after FREE returned 0 instead of ENOENT");
            }
        }

        // 4. Hostile framing on s2 (out-of-bounds readable/writable) -> daemon must close s2,
        //    and a fresh reconnect s3 MUST still succeed cleanly!
        let mut bad_hdr = [0u8; 16];
        bad_hdr[0..8].copy_from_slice(&999u64.to_le_bytes());
        bad_hdr[8..12].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        bad_hdr[12..16].copy_from_slice(&0u32.to_le_bytes());
        // Hostile: the daemon may hang up first, as it should; the reconnect after is the check.
        let _ = s2.write_all(&bad_hdr);
        drop(s2);

        let mut s3 = UnixStream::connect(&listener_path)?;
        s3.set_read_timeout(Some(Duration::from_secs(3)))?;
        s3.set_write_timeout(Some(Duration::from_secs(3)))?;
        s3.write_all(&token)?;
        doc4_send(&mut s3, 1000, &info_req, 48 + 8)?;
        let (t, _, st) = doc4_recv(&mut s3)?;
        ensure!(t == 1000, "STREAM_CORRUPT post-hostile reconnect tag={t} status={st}");
        check_ok(st, "post-hostile reconnect INFO")?;
        drop(s3);
        drop(cell);
        // Cleanup: a socket path gone already, or left in /tmp, harms no later run.
        let _ = std::fs::remove_file(&listener_path);
        println!("STREAM_FUZZ_OK cell={cell_id} seed={seed} rounds={rounds}");
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Pure-Rust tar / raw-disk / memory-image generator: import-gen (board 15647)
    // -------------------------------------------------------------------------

    fn tar_write_octal(field: &mut [u8], val: u64) {
        let width = field.len().saturating_sub(1);
        let s = format!("{val:0width$o}");
        let bytes = s.as_bytes();
        let start = bytes.len().saturating_sub(width);
        field[..width].copy_from_slice(&bytes[start..]);
        if let Some(last) = field.last_mut() {
            *last = 0;
        }
    }

    fn tar_push_header(
        out: &mut Vec<u8>,
        name: &[u8],
        mode: u64,
        uid: u64,
        gid: u64,
        size: u64,
        mtime: u64,
        typeflag: u8,
        linkname: &[u8],
    ) {
        let mut hdr = [0u8; 512];
        let nlen = name.len().min(100);
        hdr[..nlen].copy_from_slice(&name[..nlen]);
        tar_write_octal(&mut hdr[100..108], mode);
        tar_write_octal(&mut hdr[108..116], uid);
        tar_write_octal(&mut hdr[116..124], gid);
        tar_write_octal(&mut hdr[124..136], size);
        tar_write_octal(&mut hdr[136..148], mtime);
        hdr[148..156].fill(b' ');
        hdr[156] = typeflag;
        let llen = linkname.len().min(100);
        hdr[157..157 + llen].copy_from_slice(&linkname[..llen]);
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let cksum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
        tar_write_octal(&mut hdr[148..155], cksum);
        hdr[155] = b' ';
        out.extend_from_slice(&hdr);
    }

    fn tar_push_padded(out: &mut Vec<u8>, data: &[u8]) {
        out.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            out.resize(out.len() + (512 - rem), 0);
        }
    }

    fn tar_push_pax(out: &mut Vec<u8>, records: &[(&str, &[u8])]) {
        let mut pax = Vec::new();
        for (k, v) in records {
            let body_len = k.len() + 1 + v.len() + 1;
            let mut total = body_len + 2;
            loop {
                let prefix = format!("{total} ");
                if prefix.len() + body_len == total {
                    pax.extend_from_slice(prefix.as_bytes());
                    pax.extend_from_slice(k.as_bytes());
                    pax.push(b'=');
                    pax.extend_from_slice(v);
                    pax.push(b'\n');
                    break;
                }
                total = prefix.len() + body_len;
            }
        }
        tar_push_header(out, b"PaxHeader", 0o644, 0, 0, pax.len() as u64, 1_700_000_000, b'x', b"");
        tar_push_padded(out, &pax);
    }

    fn tar_push_file(out: &mut Vec<u8>, name: &str, mode: u64, data: &[u8], pax: &[(&str, &[u8])]) {
        if !pax.is_empty() {
            tar_push_pax(out, pax);
        }
        tar_push_header(
            out,
            name.as_bytes(),
            mode,
            0,
            0,
            data.len() as u64,
            1_700_000_000,
            b'0',
            b"",
        );
        tar_push_padded(out, data);
    }

    fn tar_push_dir(out: &mut Vec<u8>, name: &str, mode: u64, pax: &[(&str, &[u8])]) {
        if !pax.is_empty() {
            tar_push_pax(out, pax);
        }
        tar_push_header(out, name.as_bytes(), mode, 0, 0, 0, 1_700_000_000, b'5', b"");
    }

    fn tar_push_symlink(out: &mut Vec<u8>, name: &str, target: &str, pax: &[(&str, &[u8])]) {
        if !pax.is_empty() {
            tar_push_pax(out, pax);
        }
        tar_push_header(
            out,
            name.as_bytes(),
            0o777,
            0,
            0,
            0,
            1_700_000_000,
            b'2',
            target.as_bytes(),
        );
    }

    fn tar_push_hardlink(out: &mut Vec<u8>, name: &str, target: &str) {
        tar_push_header(
            out,
            name.as_bytes(),
            0o644,
            0,
            0,
            0,
            1_700_000_000,
            b'1',
            target.as_bytes(),
        );
    }

    fn tar_finish(out: &mut Vec<u8>) {
        out.resize(out.len() + 1024, 0);
    }

    fn cmd_import_gen(args: &[String]) -> Result<()> {
        ensure!(!args.is_empty(), "{}", usage());
        let out_path = PathBuf::from(&args[0]);
        let flags = &args[1..];
        let kind = flag_val(flags, "--kind")?.unwrap_or("valid-ext4");
        let seed: u64 = flag_val(flags, "--seed")?.unwrap_or("1").parse()?;

        match kind {
            "raw-disk" => {
                let mut f = std::fs::File::create(&out_path)?;
                let mut img = vec![0u8; 64 * 1024];
                let pat = fill_block_pattern(0, 8192, seed);
                img[0..8192].copy_from_slice(&pat);
                img[40960..49152].copy_from_slice(&pat);
                f.write_all(&img)?;
                f.sync_all()?;
            }
            "mem-img" => {
                let mut f = std::fs::File::create(&out_path)?;
                let pat = fill_block_pattern(0, 256 * 1024, seed);
                f.write_all(&pat)?;
                f.sync_all()?;
            }
            _ => {
                let mut tar = Vec::new();
                let body = format!("payload-seed-{seed}\n").repeat(8);
                match kind {
                    "valid-ext4" => {
                        tar_push_dir(&mut tar, "etc/", 0o755, &[]);
                        tar_push_file(&mut tar, "etc/hello.txt", 0o644, body.as_bytes(), &[]);
                        tar_push_file(&mut tar, "etc/zero.bin", 0o600, &[], &[]);
                        tar_push_symlink(&mut tar, "etc/link", "hello.txt", &[]);
                        tar_push_hardlink(&mut tar, "etc/hard", "etc/hello.txt");
                        tar_finish(&mut tar);
                    }
                    "xattrs" => {
                        tar_push_dir(
                            &mut tar,
                            "d/",
                            0o755,
                            &[("SCHILY.xattr.user.dirtag", b"dirval"), ("atime", b"1700001234")],
                        );
                        tar_push_file(
                            &mut tar,
                            "d/f.txt",
                            0o644,
                            body.as_bytes(),
                            &[
                                ("SCHILY.xattr.user.k1", b"val-with-spaces; # -f/etc/passwd"),
                                ("SCHILY.xattr.user.semicolon;name", b"v2"),
                                ("atime", b"1700005678"),
                            ],
                        );
                        // Also test symlink with atime / xattr (dangling & live) to probe debugfs!
                        tar_push_symlink(
                            &mut tar,
                            "d/live_sym",
                            "f.txt",
                            &[("atime", b"1700009999")],
                        );
                        tar_push_symlink(
                            &mut tar,
                            "d/dangle_sym",
                            "/nonexistent/target",
                            &[("atime", b"1700009998")],
                        );
                        tar_finish(&mut tar);
                    }
                    "symlinks" => {
                        tar_push_dir(&mut tar, "s/", 0o755, &[]);
                        tar_push_file(&mut tar, "s/target.txt", 0o644, body.as_bytes(), &[]);
                        tar_push_symlink(&mut tar, "s/rel", "target.txt", &[]);
                        tar_push_symlink(&mut tar, "s/abs", "/s/target.txt", &[]);
                        tar_push_symlink(&mut tar, "s/dangle", "../missing", &[]);
                        tar_push_symlink(&mut tar, "s/loop_a", "loop_b", &[]);
                        tar_push_symlink(&mut tar, "s/loop_b", "loop_a", &[]);
                        tar_finish(&mut tar);
                    }
                    "hardlinks" => {
                        tar_push_dir(&mut tar, "h/", 0o755, &[]);
                        tar_push_file(
                            &mut tar,
                            "h/orig",
                            0o755,
                            body.as_bytes(),
                            &[("SCHILY.xattr.user.hl", b"shared")],
                        );
                        tar_push_hardlink(&mut tar, "h/hl1", "h/orig");
                        tar_push_hardlink(&mut tar, "h/hl2", "h/orig");
                        tar_finish(&mut tar);
                    }
                    "whiteouts" => {
                        tar_push_dir(&mut tar, "w/", 0o755, &[]);
                        tar_push_file(&mut tar, "w/keep.txt", 0o644, b"keep", &[]);
                        tar_push_file(&mut tar, "w/gone.txt", 0o644, b"gone", &[]);
                        tar_push_file(&mut tar, "w/.wh.gone.txt", 0o644, &[], &[]);
                        tar_push_dir(&mut tar, "w/sub/", 0o755, &[]);
                        tar_push_file(&mut tar, "w/sub/old.txt", 0o644, b"old", &[]);
                        tar_push_file(&mut tar, "w/sub/.wh..wh..opq", 0o644, &[], &[]);
                        tar_push_file(&mut tar, "w/sub/new.txt", 0o644, b"new", &[]);
                        tar_finish(&mut tar);
                    }
                    "special-names" => {
                        tar_push_dir(&mut tar, "sp/", 0o755, &[]);
                        tar_push_file(
                            &mut tar,
                            "sp/with space;semi#hash.txt",
                            0o644,
                            body.as_bytes(),
                            &[("SCHILY.xattr.user.sp", b"ok")],
                        );
                        tar_push_file(&mut tar, "sp/-dashfile", 0o644, b"dash", &[]);
                        tar_push_file(&mut tar, "sp/'singlequote'", 0o644, b"sq", &[]);
                        tar_push_file(
                            &mut tar,
                            "sp/has_dollar_$file",
                            0o644,
                            b"dlr",
                            &[("atime", b"1700001111")],
                        );
                        tar_finish(&mut tar);
                    }
                    "sparse" => {
                        tar_push_dir(&mut tar, "big/", 0o755, &[]);
                        let mut big = vec![0u8; 256 * 1024];
                        big[0..16].copy_from_slice(b"HEAD-SPARSE-FILE");
                        big[256 * 1024 - 16..].copy_from_slice(b"TAIL-SPARSE-FILE");
                        tar_push_file(&mut tar, "big/sparse.bin", 0o644, &big, &[]);
                        tar_finish(&mut tar);
                    }
                    "xfs-valid" => {
                        tar_push_dir(&mut tar, "app/", 0o755, &[]);
                        tar_push_file(
                            &mut tar,
                            "app/data.txt",
                            0o644,
                            body.as_bytes(),
                            &[("SCHILY.xattr.user.tag", b"xfsok")],
                        );
                        tar_push_symlink(&mut tar, "app/sym", "data.txt", &[]);
                        tar_finish(&mut tar);
                    }
                    "hostile-trunc" => {
                        tar_push_dir(&mut tar, "bad/", 0o755, &[]);
                        tar_push_file(&mut tar, "bad/cut.bin", 0o644, &vec![0x42u8; 8192], &[]);
                        // Deliberately truncate mid-file to test clean refusal without panic/leak.
                        tar.truncate(tar.len().saturating_sub(2048));
                    }
                    "sparse-huge" => {
                        // Adversarial PAX sparse file declaring a 1 GiB real size with tiny data
                        // (tests huge sparse OOM defenses like board 15283).
                        tar_push_dir(&mut tar, "sp/", 0o755, &[]);
                        tar_push_file(
                            &mut tar,
                            "sp/huge.bin",
                            0o644,
                            b"TINY",
                            &[
                                ("GNU.sparse.major", b"1"),
                                ("GNU.sparse.minor", b"0"),
                                ("GNU.sparse.name", b"sp/huge.bin"),
                                ("GNU.sparse.realsize", b"1073741824"),
                            ],
                        );
                        tar_finish(&mut tar);
                    }
                    "oci-adversarial" => {
                        // Real OCI image layout directory with whiteouts, opaque dir, and symlink
                        // escape attempt (tests OciImage::open / layer extraction, board 15182).
                        let _ = std::fs::remove_dir_all(&out_path);
                        let blobs = out_path.join("blobs/sha256");
                        std::fs::create_dir_all(&blobs)?;
                        std::fs::write(
                            out_path.join("oci-layout"),
                            r#"{"imageLayoutVersion":"1.0.0"}"#,
                        )?;
                        let mut layer = Vec::new();
                        tar_push_dir(&mut layer, "etc/", 0o755, &[]);
                        tar_push_file(&mut layer, "etc/ok.txt", 0o644, body.as_bytes(), &[]);
                        tar_push_symlink(&mut layer, "etc/escape", "../../../../etc/passwd", &[]);
                        tar_push_file(&mut layer, "etc/.wh.gone", 0o644, &[], &[]);
                        tar_push_dir(&mut layer, "var/", 0o755, &[]);
                        tar_push_file(&mut layer, "var/.wh..wh..opq", 0o644, &[], &[]);
                        tar_push_file(&mut layer, "var/fresh.txt", 0o644, b"fresh", &[]);
                        tar_finish(&mut layer);
                        let layer_sha = hex_lower(&sha256(&layer));
                        std::fs::write(blobs.join(&layer_sha), &layer)?;
                        let cfg = format!(
                            r#"{{"architecture":"arm64","os":"linux","rootfs":{{"type":"layers","diff_ids":["sha256:{layer_sha}"]}}}}"#
                        );
                        let cfg_sha = hex_lower(&sha256(cfg.as_bytes()));
                        std::fs::write(blobs.join(&cfg_sha), cfg.as_bytes())?;
                        let manifest = format!(
                            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:{cfg_sha}","size":{}}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"sha256:{layer_sha}","size":{}}}]}}"#,
                            cfg.len(),
                            layer.len()
                        );
                        let man_sha = hex_lower(&sha256(manifest.as_bytes()));
                        std::fs::write(blobs.join(&man_sha), manifest.as_bytes())?;
                        let index = format!(
                            r#"{{"schemaVersion":2,"manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:{man_sha}","size":{}}}]}}"#,
                            manifest.len()
                        );
                        std::fs::write(out_path.join("index.json"), index.as_bytes())?;
                        println!("IMPORT_GEN_OK kind={kind} path={}", out_path.display());
                        return Ok(());
                    }
                    other => bail!("unknown import-gen kind {other:?}"),
                }
                std::fs::write(&out_path, &tar)?;
            }
        }
        println!("IMPORT_GEN_OK kind={kind} path={}", out_path.display());
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Coverage-guided chaos exploration: chaos-agent (on hosts) & chaos-oracle (on driver)
    // -------------------------------------------------------------------------

    const DAEMON_LOG_PATH: &str = "/tmp/logs/cladefsd.log";
    const GRPC_SOCK_PATH: &str = "/run/cladefsd/control.sock";
    const VMS_SOCK_PATH: &str = "/run/cladefsd/vms.sock";

    // -------------------------------------------------------------------------
    // Batch 3 board-bug-driven helpers: shred-oracle, emfile-flood,
    // stalled-client, and tamper-file.
    // -------------------------------------------------------------------------

    fn cmd_shred_oracle(args: &[String]) -> Result<()> {
        ensure!(args.len() >= 3, "usage: shred-oracle VMS_SOCK CELL_ID SEED [--tenant T]");
        let sock = PathBuf::from(&args[0]);
        let cell_str = &args[1];
        let cell_id: CellId = parse_cell_id(cell_str)?;
        let seed: u64 = args[2].parse().context("parsing SEED")?;
        let shred_tenant = flag_val(&args[3..], "--tenant")?;

        let cell = CellClient::connect_cell(&sock, cell_id)
            .with_context(|| format!("shred-oracle connect {cell_id}"))?;
        let info = cell.info().context("shred-oracle info")?;
        let seq = info.next_sequence.max(info.sequence_floor);
        let payload = build_extent_payload(seed, cell.cell(), seq, 2);
        cell.write(
            ExtentId { cell: cell.cell(), sequence: seq },
            0,
            &[VolatileSlice::from(payload.as_slice())],
        )
        .context("shred-oracle pre-shred write")?;
        cell.commit(Some(b"shred-oracle-v1")).context("shred-oracle pre-shred commit")?;

        // Sanity: verify pre-shred read returns exact plaintext.
        let mut buf = vec![0u8; payload.len()];
        cell.read(
            ExtentId { cell: cell.cell(), sequence: seq },
            0,
            &mut [VolatileSliceMut::from(buf.as_mut_slice())],
        )
        .context("shred-oracle pre-shred read")?;
        ensure!(buf == payload, "shred-oracle pre-shred plaintext mismatch");

        // Keep `cell` LIVE while shredding the cell (or tenant) through cladefsctl!
        let status = if let Some(tenant) = shred_tenant {
            Command::new("/bin/cladefsctl")
                .args(["--timeout", "2", "shred-tenant", tenant])
                .status()
                .context("spawning cladefsctl shred-tenant")?
        } else {
            Command::new("/bin/cladefsctl")
                .args(["--timeout", "2", "shred-cell", cell_str])
                .status()
                .context("spawning cladefsctl shred-cell")?
        };
        if !status.success() {
            // Transient partition or bucket error during shred is allowed; exit 2 (non-fatal).
            std::process::exit(2);
        }

        // Negative security oracle: ALREADY-OPEN handle MUST refuse read & commit after shred!
        buf.fill(0);
        if cell
            .read(
                ExtentId { cell: cell.cell(), sequence: seq },
                0,
                &mut [VolatileSliceMut::from(buf.as_mut_slice())],
            )
            .is_ok()
            && buf == payload
        {
            bail!(
                "SHRED_LEAK_CORRUPT live CellClient still read pre-shred plaintext for {cell_str} after shred!"
            );
        }
        let next_payload = build_extent_payload(seed + 1, cell.cell(), seq + 1, 1);
        if cell
            .write(
                ExtentId { cell: cell.cell(), sequence: seq + 1 },
                0,
                &[VolatileSlice::from(next_payload.as_slice())],
            )
            .is_ok()
            && cell.commit(Some(b"shred-oracle-after")).is_ok()
        {
            bail!(
                "SHRED_LEAK_CORRUPT live CellClient committed new data to {cell_str} after shred!"
            );
        }
        // Fresh handle MUST also refuse reading pre-shred plaintext!
        if let Ok(fresh) = CellClient::connect_cell(&sock, cell_id) {
            buf.fill(0);
            if fresh
                .read(
                    ExtentId { cell: fresh.cell(), sequence: seq },
                    0,
                    &mut [VolatileSliceMut::from(buf.as_mut_slice())],
                )
                .is_ok()
                && buf == payload
            {
                bail!(
                    "SHRED_LEAK_CORRUPT fresh CellClient still read pre-shred plaintext for {cell_str} after shred!"
                );
            }
        }
        println!("SHRED_ORACLE_OK cell={cell_str} tenant={}", shred_tenant.unwrap_or("-"));
        Ok(())
    }

    fn cmd_emfile_flood(args: &[String]) -> Result<()> {
        use std::os::unix::net::UnixStream;
        ensure!(args.len() >= 3, "usage: emfile-flood VMS_SOCK COUNT HOLD_MS");
        let sock = PathBuf::from(&args[0]);
        let count: usize = args[1].parse().context("parsing COUNT")?;
        let hold_ms: u64 = args[2].parse().context("parsing HOLD_MS")?;
        let mut conns = Vec::with_capacity(count);
        for _ in 0..count {
            match UnixStream::connect(&sock) {
                Ok(s) => conns.push(s),
                // Refused (descriptors out, its backlog full): the flood's end; `opened` says how
                // far it got.
                Err(_) => break,
            }
        }
        let opened = conns.len();
        std::thread::sleep(Duration::from_millis(hold_ms));
        drop(conns);
        println!("EMFILE_FLOOD_OK opened={opened} target={count}");
        Ok(())
    }

    fn cmd_stalled_client(args: &[String]) -> Result<()> {
        use std::os::unix::net::UnixStream;
        ensure!(args.len() >= 2, "usage: stalled-client VMS_SOCK HOLD_MS");
        let sock = PathBuf::from(&args[0]);
        let hold_ms: u64 = args[1].parse().context("parsing HOLD_MS")?;
        let mut s = UnixStream::connect(&sock)
            .with_context(|| format!("stalled-client connect {}", sock.display()))?;
        // Write a partial frame header and never finish or read (hostile stalled peer).
        let _ = s.write_all(&[0x40, 0x00, 0x00, 0x00, 0x01, 0x02]);
        // Hostile stalled peer: the daemon may hang up first, as it should.
        let _ = s.flush();
        std::thread::sleep(Duration::from_millis(hold_ms));
        Ok(())
    }

    fn collect_matching_files(dir: &std::path::Path, pattern: &str, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                collect_matching_files(&path, pattern, out);
            } else if meta.is_file() && meta.len() > 0 {
                let s = path.to_string_lossy();
                if pattern == "*" || s.contains(pattern) {
                    out.push(path);
                }
            }
        }
    }

    fn cmd_tamper_file(args: &[String]) -> Result<()> {
        use std::io::Seek as _;
        ensure!(args.len() >= 4, "usage: tamper-file TARGET_DIR PATTERN MODE SEED");
        let dir = PathBuf::from(&args[0]);
        let pattern = &args[1];
        let mode = args[2].as_str();
        let seed: u64 = args[3].parse().context("parsing SEED")?;

        let mut files = Vec::new();
        collect_matching_files(&dir, pattern, &mut files);
        files.sort();
        if files.is_empty() {
            println!("TAMPER_NO_MATCH dir={} pattern={pattern}", dir.display());
            return Ok(());
        }
        let target = &files[(seed as usize) % files.len()];
        let mut f = OpenOptions::new().read(true).write(true).open(target)?;
        let orig_len = f.metadata()?.len();
        let mut data = Vec::new();
        f.read_to_end(&mut data)?;
        match mode {
            "bitflip" => {
                if !data.is_empty() {
                    let idxs = [
                        (seed as usize) % data.len(),
                        data.len() / 2,
                        data.len().saturating_sub(1),
                        data.len().saturating_sub(8),
                    ];
                    for i in idxs {
                        if i < data.len() {
                            data[i] ^= 0xa5 ^ ((seed & 0xff) as u8);
                        }
                    }
                    f.seek(std::io::SeekFrom::Start(0))?;
                    f.write_all(&data)?;
                }
            }
            "truncate" => {
                let new_len = match seed % 5 {
                    0 => 0,
                    1 => 1.min(orig_len),
                    2 => 7.min(orig_len),
                    3 => (orig_len / 2).max(1).min(orig_len),
                    _ => orig_len.saturating_sub(1),
                };
                f.set_len(new_len)?;
            }
            "ff-edge" => {
                let spots = [
                    0usize,
                    8,
                    16,
                    data.len() / 2,
                    data.len().saturating_sub(16),
                    data.len().saturating_sub(8),
                ];
                for off in spots {
                    for b in 0..8 {
                        if off + b < data.len() {
                            data[off + b] = 0xff;
                        }
                    }
                }
                f.seek(std::io::SeekFrom::Start(0))?;
                f.write_all(&data)?;
            }
            "zero" => {
                let start = if seed % 2 == 0 { 0 } else { data.len().saturating_sub(4096) };
                let end = (start + 4096).min(data.len());
                for b in &mut data[start..end] {
                    *b = 0;
                }
                f.seek(std::io::SeekFrom::Start(0))?;
                f.write_all(&data)?;
            }
            other => bail!("unknown tamper mode {other:?}"),
        }
        f.sync_all().with_context(|| format!("syncing {}", target.display()))?;
        println!("TAMPER_FILE_OK path={} mode={mode} orig_len={orig_len}", target.display());
        Ok(())
    }

    fn s3_uri_encode(s: &str, encode_slash: bool) -> String {
        let mut out = String::with_capacity(s.len());
        for b in s.bytes() {
            let unreserved = b.is_ascii_alphanumeric()
                || matches!(b, b'-' | b'_' | b'.' | b'~')
                || (!encode_slash && b == b'/');
            if unreserved {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
        out
    }

    fn decode_http_chunked(mut body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some(pos) = body.windows(2).position(|w| w == b"\r\n") {
            let line = std::str::from_utf8(&body[..pos]).unwrap_or("").trim();
            let hex = line.split(';').next().unwrap_or("");
            let Ok(len) = usize::from_str_radix(hex, 16) else {
                break;
            };
            body = &body[pos + 2..];
            if len == 0 || body.len() < len {
                break;
            }
            out.extend_from_slice(&body[..len]);
            body = &body[len..];
            if body.starts_with(b"\r\n") {
                body = &body[2..];
            }
        }
        out
    }

    fn s3_signed_exchange(
        host_port: &str,
        method: &str,
        canonical_uri: &str,
        canonical_query: &str,
        payload: &[u8],
    ) -> Result<(u16, Vec<u8>)> {
        let access_key = "cladefstest";
        let secret_key = "cladefstestsecret";
        let region = "us-east-1";
        let (date_stamp, amz_date) = utc_sigv4_timestamps()?;
        let payload_hash = hex_lower(&sha256(payload));
        let canonical_headers = format!(
            "host:{host_port}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
        );
        let signed_headers = "host;x-amz-content-sha256;x-amz-date";
        let canonical_request = format!(
            "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );
        let scope = format!("{date_stamp}/{region}/s3/aws4_request");
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            hex_lower(&sha256(canonical_request.as_bytes()))
        );
        let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date_stamp.as_bytes());
        let k_region = hmac_sha256(&k_date, region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"s3");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
        let target = if canonical_query.is_empty() {
            canonical_uri.to_owned()
        } else {
            format!("{canonical_uri}?{canonical_query}")
        };
        let header = format!(
            "{method} {target} HTTP/1.1\r\n\
             Host: {host_port}\r\n\
             x-amz-content-sha256: {payload_hash}\r\n\
             x-amz-date: {amz_date}\r\n\
             Authorization: AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n",
            payload.len()
        );
        let mut stream =
            TcpStream::connect(host_port).with_context(|| format!("s3 connect {host_port}"))?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        stream.write_all(header.as_bytes())?;
        if !payload.is_empty() {
            stream.write_all(payload)?;
        }
        stream.flush()?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw)?;
        let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            bail!("malformed HTTP response from {host_port}");
        };
        let hdr_str = String::from_utf8_lossy(&raw[..split]);
        let first_line = hdr_str.lines().next().unwrap_or("");
        let status: u16 = first_line
            .split_whitespace()
            .nth(1)
            .ok_or_else(|| anyhow!("bad status line {first_line:?}"))?
            .parse()?;
        let chunked = hdr_str.to_ascii_lowercase().contains("transfer-encoding: chunked");
        let body_slice = &raw[split + 4..];
        let body = if chunked { decode_http_chunked(body_slice) } else { body_slice.to_vec() };
        Ok((status, body))
    }

    fn cmd_s3_tamper(args: &[String]) -> Result<()> {
        ensure!(args.len() >= 5, "usage: s3-tamper HOST:PORT BUCKET CELL_ID MODE SEED");
        let host_port = &args[0];
        let bucket = &args[1];
        let cell_str = &args[2];
        let mode = args[3].as_str();
        let seed: u64 = args[4].parse().context("parsing SEED")?;

        // Format prefix matching cladefs's layout: tenants/{tenant:013}/cells/{cell:013}/
        let (t_part, c_part) =
            cell_str.split_once('/').ok_or_else(|| anyhow!("bad CELL_ID {cell_str}"))?;
        let prefix = format!("tenants/{t_part:0>13}/cells/{c_part:0>13}/");
        let query = format!("list-type=2&prefix={}", s3_uri_encode(&prefix, true));
        let (st, xml_bytes) =
            s3_signed_exchange(host_port, "GET", &format!("/{bucket}"), &query, b"")?;
        if st != 200 {
            println!("S3_TAMPER_LIST_ERR status={st}");
            return Ok(());
        }
        let xml = String::from_utf8_lossy(&xml_bytes);
        let mut keys = Vec::new();
        let mut rest = xml.as_ref();
        while let Some(a) = rest.find("<Key>") {
            rest = &rest[a + 5..];
            if let Some(b) = rest.find("</Key>") {
                keys.push(rest[..b].to_owned());
                rest = &rest[b + 6..];
            } else {
                break;
            }
        }
        keys.sort();
        if keys.is_empty() {
            println!("S3_TAMPER_NO_KEYS prefix={prefix}");
            return Ok(());
        }
        let key = &keys[(seed as usize) % keys.len()];
        let uri = format!("/{bucket}/{}", s3_uri_encode(key, false));
        let (gst, mut data) = s3_signed_exchange(host_port, "GET", &uri, "", b"")?;
        if gst != 200 || data.is_empty() {
            println!("S3_TAMPER_GET_ERR status={gst} key={key}");
            return Ok(());
        }
        let orig_len = data.len();
        match mode {
            "bitflip" => {
                for idx in [
                    (seed as usize) % data.len(),
                    data.len() / 2,
                    data.len().saturating_sub(1),
                    data.len().saturating_sub(8),
                ] {
                    if idx < data.len() {
                        data[idx] ^= 0x5a ^ ((seed & 0xff) as u8);
                    }
                }
            }
            "truncate" => {
                let new_len = match seed % 5 {
                    0 => 0,
                    1 => 1.min(orig_len),
                    2 => 7.min(orig_len),
                    3 => (orig_len / 2).max(1).min(orig_len),
                    _ => orig_len.saturating_sub(1),
                };
                data.truncate(new_len);
            }
            "ff-edge" => {
                for off in [
                    0usize,
                    8,
                    16,
                    data.len() / 2,
                    data.len().saturating_sub(16),
                    data.len().saturating_sub(8),
                ] {
                    for b in 0..8 {
                        if off + b < data.len() {
                            data[off + b] = 0xff;
                        }
                    }
                }
            }
            "zero" => {
                let start = if seed % 2 == 0 { 0 } else { data.len().saturating_sub(512) };
                let end = (start + 512).min(data.len());
                for b in &mut data[start..end] {
                    *b = 0;
                }
            }
            other => bail!("unknown s3-tamper mode {other:?}"),
        }
        let (pst, _) = s3_signed_exchange(host_port, "PUT", &uri, "", &data)?;
        println!(
            "S3_TAMPER_PUT_OK key={key} mode={mode} orig_len={orig_len} new_len={} status={pst}",
            data.len()
        );
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Batch 4: Persistent HTTP/1.1 S3 + S3 Express One Zone server
    // (`x-amz-write-offset-bytes`) for Fast WAL (`doc-29`) exploration.
    // -------------------------------------------------------------------------

    fn url_decode(s: &str) -> String {
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%'
                && i + 2 < b.len()
                && let Ok(hex) = std::str::from_utf8(&b[i + 1..i + 3])
                && let Ok(val) = u8::from_str_radix(hex, 16)
            {
                out.push(val);
                i += 3;
                continue;
            }
            out.push(if b[i] == b'+' { b' ' } else { b[i] });
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn xml_escape(s: &str) -> String {
        s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
    }

    struct FastWalObj {
        bytes: Vec<u8>,
        etag: String,
        appends: u32,
    }

    struct FastWalStore {
        objects: std::collections::BTreeMap<(String, String), FastWalObj>,
        version: u64,
        fastwal_outage: bool,
    }

    fn write_http_resp(
        stream: &mut TcpStream,
        status: u16,
        reason: &str,
        extra_headers: &[(&str, String)],
        body: &[u8],
        head_only: bool,
    ) -> std::io::Result<()> {
        let mut hdr = format!(
            "HTTP/1.1 {status} {reason}\r\nDate: Thu, 26 Nov 2026 00:00:00 GMT\r\nLast-Modified: Thu, 26 Nov 2026 00:00:00 GMT\r\nContent-Length: {}\r\n",
            body.len()
        );
        for (k, v) in extra_headers {
            hdr.push_str(k);
            hdr.push_str(": ");
            hdr.push_str(v);
            hdr.push_str("\r\n");
        }
        hdr.push_str("\r\n");
        stream.write_all(hdr.as_bytes())?;
        if !head_only && !body.is_empty() {
            stream.write_all(body)?;
        }
        stream.flush()
    }

    /// The lines of `output` that came whole: a last one cut short (an ack cut to fewer digits)
    /// left out.
    fn whole_lines(output: &[u8]) -> String {
        let whole = output.iter().rposition(|&b| b == b'\n').map_or(0, |end| end + 1);
        String::from_utf8_lossy(&output[..whole]).into_owned()
    }

    /// The next line of `reader`, its end of line included: one cut short by the end of the
    /// stream is an error, as is the end itself.
    fn read_whole_line(reader: &mut BufReader<TcpStream>) -> std::io::Result<String> {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        if !line.ends_with('\n') {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        Ok(line)
    }

    fn read_http_req(
        reader: &mut BufReader<TcpStream>,
    ) -> std::io::Result<Option<(String, String, Vec<(String, String)>, Vec<u8>)>> {
        let mut first = String::new();
        let n = reader.read_line(&mut first)?;
        if n == 0 {
            return Ok(None);
        }
        let first_trim = first.trim_end_matches(&['\r', '\n'][..]);
        let mut parts = first_trim.split_whitespace();
        let Some(method) = parts.next() else {
            return Ok(None);
        };
        let Some(target) = parts.next() else {
            return Ok(None);
        };
        let mut headers = Vec::new();
        let mut content_len: usize = 0;
        let mut chunked = false;
        let mut expect_continue = false;
        // A request cut short or framed wrong is no request: never one stored half.
        let framing = |what: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, what);
        loop {
            let line = read_whole_line(reader)?;
            let trim = line.trim_end_matches(&['\r', '\n'][..]);
            if trim.is_empty() {
                break;
            }
            if let Some((k, v)) = trim.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vt = v.trim().to_owned();
                if kl == "content-length" {
                    content_len = vt.parse().map_err(|_| framing("content-length"))?;
                } else if kl == "transfer-encoding" && vt.to_ascii_lowercase().contains("chunked") {
                    chunked = true;
                } else if kl == "expect" && vt.to_ascii_lowercase().contains("100-continue") {
                    expect_continue = true;
                }
                headers.push((kl, vt));
            }
        }
        if expect_continue {
            // Its client gone: the read of its body after fails and ends the connection.
            let _ = reader.get_mut().write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
            // Its client gone: the read of its body after fails and ends the connection.
            let _ = reader.get_mut().flush();
        }
        let mut body = Vec::new();
        if chunked {
            loop {
                let sz_line = read_whole_line(reader)?;
                let hex = sz_line.trim().split(';').next().unwrap_or("");
                let len = usize::from_str_radix(hex, 16).map_err(|_| framing("chunk size"))?;
                if len == 0 {
                    loop {
                        let trailer = read_whole_line(reader)?;
                        let trim = trailer.trim_end_matches(&['\r', '\n'][..]);
                        if trim.is_empty() {
                            break;
                        }
                    }
                    break;
                }
                let start = body.len();
                body.resize(start + len, 0);
                reader.read_exact(&mut body[start..])?;
                let mut crlf = [0u8; 2];
                reader.read_exact(&mut crlf)?;
                if &crlf != b"\r\n" {
                    return Err(framing("chunk delimiter"));
                }
            }
        } else if content_len > 0 {
            body.resize(content_len, 0);
            reader.read_exact(&mut body)?;
        }
        Ok(Some((method.to_owned(), target.to_owned(), headers, body)))
    }

    fn handle_fast_wal_conn(stream: TcpStream, store: Arc<std::sync::Mutex<FastWalStore>>) {
        // Latency only: a connection without it still serves.
        let _ = stream.set_nodelay(true);
        let Ok(mut out) = stream.try_clone() else {
            return;
        };
        let mut reader = BufReader::new(stream);
        while let Ok(Some((method, target, headers, body))) = read_http_req(&mut reader) {
            let hdr = |name: &str| -> Option<&str> {
                headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
            };
            let close_after = hdr("connection").is_some_and(|v| v.eq_ignore_ascii_case("close"));
            let (raw_path, raw_query) = target.split_once('?').unwrap_or((target.as_str(), ""));
            let path = url_decode(raw_path);
            if path == "/health/ready" {
                // Its client gone: the next read ends the connection.
                let _ = write_http_resp(&mut out, 200, "OK", &[], b"ok", false);
                if close_after {
                    break;
                }
                continue;
            }
            if path == "/_admin/fastwal-outage/on" {
                store.lock().unwrap().fastwal_outage = true;
                // Its client gone: the next read ends the connection.
                let _ = write_http_resp(&mut out, 200, "OK", &[], b"on", false);
                if close_after {
                    break;
                }
                continue;
            }
            if path == "/_admin/fastwal-outage/off" {
                store.lock().unwrap().fastwal_outage = false;
                // Its client gone: the next read ends the connection.
                let _ = write_http_resp(&mut out, 200, "OK", &[], b"off", false);
                if close_after {
                    break;
                }
                continue;
            }
            let trimmed = path.trim_start_matches('/');
            let (bucket, key) = trimmed.split_once('/').unwrap_or((trimmed, ""));
            if bucket.is_empty() {
                // Its client gone: the next read ends the connection.
                let _ = write_http_resp(&mut out, 404, "Not Found", &[], b"", false);
                continue;
            }
            let mut st = store.lock().unwrap();
            if st.fastwal_outage && (bucket == "fast-wal" || key.starts_with("fastwal/")) {
                drop(st);
                // Its client gone: the next read ends the connection.
                let _ = write_http_resp(
                    &mut out,
                    503,
                    "Service Unavailable",
                    &[],
                    b"<Error><Code>ServiceUnavailable</Code></Error>",
                    method == "HEAD",
                );
                if close_after {
                    break;
                }
                continue;
            }
            let res = match (method.as_str(), key) {
                ("PUT", "") => write_http_resp(&mut out, 200, "OK", &[], b"", false),
                ("GET", "") => {
                    let mut prefix = String::new();
                    let mut delimiter: Option<String> = None;
                    let mut max_keys: usize = 1000;
                    let mut after: Option<String> = None;
                    for kv in raw_query.split('&') {
                        if let Some((k, v)) = kv.split_once('=') {
                            let val = url_decode(v);
                            match k {
                                "prefix" => prefix = val,
                                "delimiter" if !val.is_empty() => delimiter = Some(val),
                                "max-keys" => max_keys = val.parse().unwrap_or(1000),
                                "continuation-token" if !val.is_empty() => after = Some(val),
                                _ => {}
                            }
                        }
                    }
                    let mut contents = String::new();
                    let mut prefixes = String::new();
                    let mut last: Option<String> = None;
                    let mut truncated = false;
                    let mut listed = 0usize;
                    let b_str = bucket.to_owned();
                    for ((b, k), obj) in st.objects.range((b_str.clone(), prefix.clone())..) {
                        if b != bucket || !k.starts_with(&prefix) {
                            break;
                        }
                        let common = delimiter.as_deref().and_then(|d| {
                            k[prefix.len()..].find(d).map(|pos| &k[..prefix.len() + pos + d.len()])
                        });
                        let entry = common.unwrap_or(k.as_str());
                        if last.as_deref() == Some(entry)
                            || after.as_deref().is_some_and(|a| entry <= a)
                        {
                            continue;
                        }
                        if listed == max_keys {
                            truncated = true;
                            break;
                        }
                        listed += 1;
                        last = Some(entry.to_owned());
                        if let Some(cp) = common {
                            prefixes.push_str(&format!(
                                "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                                xml_escape(cp)
                            ));
                        } else {
                            contents.push_str(&format!(
                                "<Contents><Key>{}</Key><LastModified>2026-11-26T00:00:00.000Z</LastModified><ETag>{}</ETag><Size>{}</Size></Contents>",
                                xml_escape(k),
                                xml_escape(&obj.etag),
                                obj.bytes.len()
                            ));
                        }
                    }
                    let mut xml = format!(
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><Name>{}</Name><IsTruncated>{truncated}</IsTruncated>",
                        xml_escape(bucket)
                    );
                    if truncated && let Some(ref l) = last {
                        xml.push_str(&format!(
                            "<NextContinuationToken>{}</NextContinuationToken>",
                            xml_escape(l)
                        ));
                    }
                    xml.push_str(&contents);
                    xml.push_str(&prefixes);
                    xml.push_str("</ListBucketResult>");
                    drop(st);
                    write_http_resp(
                        &mut out,
                        200,
                        "OK",
                        &[("Content-Type", "application/xml".to_owned())],
                        xml.as_bytes(),
                        false,
                    )
                }
                ("PUT", k) => {
                    let map_key = (bucket.to_owned(), k.to_owned());
                    if let Some(off_str) = hdr("x-amz-write-offset-bytes") {
                        let Ok(offset) = off_str.parse::<u64>() else {
                            drop(st);
                            // Its client gone: the next read ends the connection.
                            let _ = write_http_resp(&mut out, 400, "Bad Request", &[], b"", false);
                            continue;
                        };
                        let updated = if offset == 0 {
                            if st.objects.contains_key(&map_key) {
                                None
                            } else {
                                Some((body, 1u32))
                            }
                        } else if let Some(existing) = st.objects.get(&map_key) {
                            if existing.bytes.len() as u64 == offset && existing.appends < 10_000 {
                                let mut combined =
                                    Vec::with_capacity(existing.bytes.len() + body.len());
                                combined.extend_from_slice(&existing.bytes);
                                combined.extend_from_slice(&body);
                                Some((combined, existing.appends + 1))
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        if let Some((new_bytes, appends)) = updated {
                            st.version += 1;
                            let etag = format!("\"{}\"", st.version);
                            let size = new_bytes.len();
                            st.objects.insert(
                                map_key,
                                FastWalObj { bytes: new_bytes, etag: etag.clone(), appends },
                            );
                            drop(st);
                            write_http_resp(
                                &mut out,
                                200,
                                "OK",
                                &[("ETag", etag), ("x-amz-object-size", size.to_string())],
                                b"",
                                false,
                            )
                        } else {
                            drop(st);
                            write_http_resp(
                                &mut out,
                                412,
                                "Precondition Failed",
                                &[],
                                b"<Error><Code>PreconditionFailed</Code></Error>",
                                false,
                            )
                        }
                    } else {
                        let existing = st.objects.get(&map_key);
                        let refused = match (hdr("if-none-match"), hdr("if-match")) {
                            (Some(_), _) => existing.is_some(),
                            (None, Some(want)) => existing.is_none_or(|o| o.etag != want),
                            (None, None) => false,
                        };
                        if refused {
                            drop(st);
                            write_http_resp(
                                &mut out,
                                412,
                                "Precondition Failed",
                                &[],
                                b"<Error><Code>PreconditionFailed</Code></Error>",
                                false,
                            )
                        } else {
                            st.version += 1;
                            let etag = format!("\"{}\"", st.version);
                            st.objects.insert(
                                map_key,
                                FastWalObj { bytes: body, etag: etag.clone(), appends: 1 },
                            );
                            drop(st);
                            write_http_resp(&mut out, 200, "OK", &[("ETag", etag)], b"", false)
                        }
                    }
                }
                ("GET" | "HEAD", k) => {
                    let head_only = method == "HEAD";
                    let map_key = (bucket.to_owned(), k.to_owned());
                    if let Some(obj) = st.objects.get(&map_key) {
                        let total = obj.bytes.len();
                        let etag = obj.etag.clone();
                        if let Some(r) = hdr("range").and_then(|v| v.strip_prefix("bytes="))
                            && let Some((a, b)) = r.split_once('-')
                        {
                            let (start, end_excl) = match (a, b) {
                                ("", suf) => {
                                    (total.saturating_sub(suf.parse().unwrap_or(0)), total)
                                }
                                (st_s, "") => (st_s.parse().unwrap_or(0).min(total), total),
                                (st_s, en_s) => (
                                    st_s.parse().unwrap_or(0).min(total),
                                    (en_s.parse::<usize>().unwrap_or(0).saturating_add(1))
                                        .min(total),
                                ),
                            };
                            let slice = if start <= end_excl {
                                obj.bytes[start..end_excl].to_vec()
                            } else {
                                Vec::new()
                            };
                            let cr =
                                format!("bytes {start}-{}/{total}", end_excl.saturating_sub(1));
                            drop(st);
                            write_http_resp(
                                &mut out,
                                206,
                                "Partial Content",
                                &[("ETag", etag), ("Content-Range", cr)],
                                &slice,
                                head_only,
                            )
                        } else {
                            let bytes = obj.bytes.clone();
                            drop(st);
                            write_http_resp(
                                &mut out,
                                200,
                                "OK",
                                &[("ETag", etag)],
                                &bytes,
                                head_only,
                            )
                        }
                    } else {
                        drop(st);
                        write_http_resp(
                            &mut out,
                            404,
                            "Not Found",
                            &[],
                            b"<Error><Code>NoSuchKey</Code></Error>",
                            head_only,
                        )
                    }
                }
                ("DELETE", k) => {
                    st.objects.remove(&(bucket.to_owned(), k.to_owned()));
                    drop(st);
                    write_http_resp(&mut out, 204, "No Content", &[], b"", false)
                }
                ("POST", _) if raw_query.contains("delete") => {
                    // S3 batch DeleteObjects (`POST /<bucket>[/<subpath>]?delete`).
                    let xml_in = String::from_utf8_lossy(&body);
                    let mut rest = xml_in.as_ref();
                    let mut deleted = String::new();
                    while let Some(a) = rest.find("<Key>") {
                        rest = &rest[a + 5..];
                        if let Some(b) = rest.find("</Key>") {
                            let k = &rest[..b];
                            st.objects.remove(&(bucket.to_owned(), k.to_owned()));
                            deleted.push_str(&format!("<Deleted><Key>{k}</Key></Deleted>"));
                            rest = &rest[b + 6..];
                        } else {
                            break;
                        }
                    }
                    drop(st);
                    let resp_xml = format!(
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><DeleteResult>{deleted}</DeleteResult>"
                    );
                    write_http_resp(
                        &mut out,
                        200,
                        "OK",
                        &[("Content-Type", "application/xml".to_owned())],
                        resp_xml.as_bytes(),
                        false,
                    )
                }
                _ => {
                    drop(st);
                    write_http_resp(&mut out, 405, "Method Not Allowed", &[], b"", false)
                }
            };
            if res.is_err() || close_after {
                break;
            }
        }
    }

    fn cmd_fast_wal_server(args: &[String]) -> Result<()> {
        ensure!(args.len() >= 1, "usage: fast-wal-server LISTEN_ADDR [DATA_DIR]");
        let addr = &args[0];
        let listener =
            TcpListener::bind(addr).with_context(|| format!("fast-wal-server bind {addr}"))?;
        let store = Arc::new(std::sync::Mutex::new(FastWalStore {
            objects: std::collections::BTreeMap::new(),
            version: 0,
            fastwal_outage: false,
        }));
        println!("FAST_WAL_SERVER_READY addr={addr}");
        for incoming in listener.incoming() {
            let Ok(stream) = incoming else {
                continue;
            };
            let st = Arc::clone(&store);
            std::thread::spawn(move || handle_fast_wal_conn(stream, st));
        }
        Ok(())
    }

    fn find_daemon_panic_line() -> Option<String> {
        // Not there yet (no daemon started), or unreadable for now: none this time; asked again at
        // the next health check, and the host audit at the end fails on a log it can't read.
        // Read lossily: a byte not UTF-8 (a line torn by a crash) must not hide a panic after it.
        let Ok(bytes) = std::fs::read(DAEMON_LOG_PATH) else {
            return None;
        };
        let text = String::from_utf8_lossy(&bytes);
        for line in text.lines() {
            if line.contains("panicked at")
                || line.contains("BUGGIFY VIOLATION")
                || line.contains("SIGSEGV")
                || line.contains("SIGABRT")
                || line.contains("fatal runtime error")
                || line.contains("assertion failed")
                || line.contains("assertion `")
            {
                return Some(line.to_owned());
            }
        }
        None
    }

    fn cmd_chaos_agent(args: &[String]) -> Result<()> {
        ensure!(args.len() == 1, "{}", usage());
        let listen_addr = &args[0];

        // Background panic/violation watchdog so crashes even during partitions fail immediately.
        std::thread::spawn(|| {
            loop {
                if let Some(line) = find_daemon_panic_line() {
                    bucket_cell::buggify::always_fail("cladefsd_panic", &line);
                    eprintln!("CHAOS_AGENT_PANIC_DETECTED: {line}");
                    std::thread::sleep(Duration::from_secs(5));
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        });

        let listener = TcpListener::bind(listen_addr)
            .with_context(|| format!("binding chaos-agent on {listen_addr}"))?;
        println!("CHAOS_AGENT_READY addr={listen_addr}");
        // No one reads stdout: the agent serves all the same.
        let _ = std::io::stdout().flush();

        for incoming in listener.incoming() {
            let Ok(stream) = incoming else {
                continue;
            };
            std::thread::spawn(move || {
                // A connection's failure is its client's: it reads no reply, which it takes for
                // unreachable.
                let _ = handle_agent_conn(stream);
            });
        }
        Ok(())
    }

    fn handle_agent_conn(mut stream: TcpStream) -> Result<()> {
        // Not zero: can't fail.
        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
        // Not zero: can't fail.
        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
        let mut line = String::new();
        {
            let mut reader = BufReader::new(&stream);
            reader.read_line(&mut line)?;
        }
        let req = line.trim_end_matches(['\r', '\n']);
        if req == "HEALTH" {
            if let Some(panic_line) = find_daemon_panic_line() {
                bucket_cell::buggify::always_fail("cladefsd_panic", &panic_line);
                writeln!(stream, "PANIC {panic_line}")?;
            } else if std::path::Path::new(GRPC_SOCK_PATH).exists()
                && std::path::Path::new(VMS_SOCK_PATH).exists()
            {
                writeln!(stream, "OK")?;
            } else {
                writeln!(stream, "STARTING")?;
            }
            stream.flush()?;
            return Ok(());
        }
        if let Some(rest) = req.strip_prefix("EXEC ") {
            let Some((timeout_str, shell_cmd)) = rest.split_once(' ') else {
                writeln!(stream, "RC 2 12\nbad EXEC req")?;
                return Ok(());
            };
            let timeout_ms: u64 = timeout_str.parse().unwrap_or(5000);
            let mut child = Command::new("/bin/sh")
                .arg("-c")
                .arg(shell_cmd)
                .env("CLADEFSD_GRPC", GRPC_SOCK_PATH)
                .env("AWS_ACCESS_KEY_ID", "cladefstest")
                .env("AWS_SECRET_ACCESS_KEY", "cladefstestsecret")
                .env("AWS_REGION", "us-east-1")
                .env("AWS_DEFAULT_REGION", "us-east-1")
                .env("AWS_ENDPOINT", "http://10.0.0.1:9000")
                .env("AWS_ALLOW_HTTP", "true")
                .env("PATH", "/bin:/rewind/tools:/rewind/tools/bin")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;

            let mut stdout_pipe = child.stdout.take();
            let mut stderr_pipe = child.stderr.take();
            let t_out = std::thread::spawn(move || {
                let mut buf = Vec::new();
                if let Some(ref mut p) = stdout_pipe {
                    // Its output cut short: for diagnostics alone; the verdict is its exit status.
                    let _ = p.read_to_end(&mut buf);
                }
                buf
            });
            let t_err = std::thread::spawn(move || {
                let mut buf = Vec::new();
                if let Some(ref mut p) = stderr_pipe {
                    // Its output cut short: for diagnostics alone; the verdict is its exit status.
                    let _ = p.read_to_end(&mut buf);
                }
                buf
            });

            let deadline = Instant::now() + Duration::from_millis(timeout_ms);
            let status = loop {
                if let Some(st) = child.try_wait()? {
                    break Some(st);
                }
                if Instant::now() >= deadline {
                    // Exited already: nothing to kill; answered as a timeout.
                    let _ = child.kill();
                    // Reaped already, or killed just now: answered as a timeout.
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(10));
            };
            let mut combined = t_out.join().unwrap_or_default();
            let err_bytes = t_err.join().unwrap_or_default();
            if !err_bytes.is_empty() {
                if !combined.is_empty() && !combined.ends_with(b"\n") {
                    combined.push(b'\n');
                }
                combined.extend_from_slice(&err_bytes);
            }
            if combined.len() > 32 * 1024 {
                combined.truncate(32 * 1024);
            }
            match status {
                Some(st) => {
                    let rc = st.code().unwrap_or(128);
                    writeln!(stream, "RC {rc} {}", combined.len())?;
                    stream.write_all(&combined)?;
                }
                None => {
                    writeln!(stream, "TIMEOUT {}", combined.len())?;
                    stream.write_all(&combined)?;
                }
            }
            stream.flush()?;
            return Ok(());
        }
        writeln!(stream, "RC 2 11\nunknown cmd")?;
        stream.flush()?;
        Ok(())
    }

    // --- chaos-oracle helpers ---

    struct ChaosRng {
        state: u64,
    }

    impl ChaosRng {
        fn from_urandom() -> Self {
            Self { state: Self::read_urandom_u64() }
        }

        fn read_urandom_u64() -> u64 {
            let mut buf = [0u8; 8];
            if let Ok(mut f) = std::fs::File::open("/dev/urandom")
                && f.read_exact(&mut buf).is_ok()
            {
                let v = u64::from_le_bytes(buf);
                return if v == 0 { 0x9e37_79b9_7f4a_7c15 } else { v };
            }
            0x517c_c1b7_2722_0a95
        }

        fn remix_urandom(&mut self) {
            self.state ^= Self::read_urandom_u64();
            self.state = splitmix64(self.state);
        }

        fn next_u64(&mut self) -> u64 {
            self.state = splitmix64(self.state);
            self.state
        }

        fn range(&mut self, upper: usize) -> usize {
            if upper <= 1 {
                return 0;
            }
            (self.next_u64() as usize) % upper
        }

        fn chance(&mut self, pct: u64) -> bool {
            (self.next_u64() % 100) < pct
        }
    }

    #[derive(Debug)]
    enum AgentReply {
        Ok(i32, String),
        Timeout(String),
        Unreachable,
    }

    enum HealthReply {
        Ok,
        Starting,
        Panic(String),
        Unreachable,
    }

    fn agent_health(addr: &str) -> HealthReply {
        let Ok(sock_addr) = addr.parse() else {
            return HealthReply::Unreachable;
        };
        let Ok(mut stream) = TcpStream::connect_timeout(&sock_addr, Duration::from_millis(200))
        else {
            return HealthReply::Unreachable;
        };
        // Not zero: can't fail.
        let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));
        // Not zero: can't fail.
        let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
        if stream.write_all(b"HEALTH\n").is_err() || stream.flush().is_err() {
            return HealthReply::Unreachable;
        }
        let mut line = String::new();
        let mut reader = BufReader::new(stream);
        if reader.read_line(&mut line).is_err() {
            return HealthReply::Unreachable;
        }
        let s = line.trim();
        if s == "OK" {
            HealthReply::Ok
        } else if let Some(msg) = s.strip_prefix("PANIC ") {
            HealthReply::Panic(msg.to_owned())
        } else {
            HealthReply::Starting
        }
    }

    fn agent_exec(addr: &str, timeout_ms: u64, cmd: &str) -> AgentReply {
        let Ok(sock_addr) = addr.parse() else {
            return AgentReply::Unreachable;
        };
        let Ok(mut stream) = TcpStream::connect_timeout(&sock_addr, Duration::from_millis(250))
        else {
            return AgentReply::Unreachable;
        };
        let io_timeout = Duration::from_millis(timeout_ms.saturating_add(450));
        // Not zero: can't fail.
        let _ = stream.set_read_timeout(Some(io_timeout));
        // Not zero: can't fail.
        let _ = stream.set_write_timeout(Some(Duration::from_millis(300)));
        let req = format!("EXEC {timeout_ms} {cmd}\n");
        if stream.write_all(req.as_bytes()).is_err() || stream.flush().is_err() {
            return AgentReply::Unreachable;
        }
        let mut reader = BufReader::new(stream);
        let mut hdr = String::new();
        if reader.read_line(&mut hdr).is_err() {
            return AgentReply::Unreachable;
        }
        let parts: Vec<&str> = hdr.split_whitespace().collect();
        match parts.as_slice() {
            ["RC", rc_s, len_s] => {
                let rc = rc_s.parse::<i32>().unwrap_or(1);
                let len = len_s.parse::<usize>().unwrap_or(0).min(64 * 1024);
                let mut buf = Vec::with_capacity(len);
                let read = (&mut reader).take(len as u64).read_to_end(&mut buf);
                // Its output is evidence (COMMIT_ACK records, cell IDs). Cut short, a failure
                // stays one, with the whole lines that came; a success is unconfirmed, as a
                // timeout's, those lines still counting.
                if !matches!(read, Ok(n) if n == len) {
                    if rc != 0 {
                        return AgentReply::Ok(rc, whole_lines(&buf));
                    }
                    return AgentReply::Timeout(whole_lines(&buf));
                }
                AgentReply::Ok(rc, String::from_utf8_lossy(&buf).into_owned())
            }
            ["TIMEOUT", len_s] => {
                let len = len_s.parse::<usize>().unwrap_or(0).min(64 * 1024);
                let mut buf = Vec::with_capacity(len);
                // Cut short, the whole lines that came are all it says: an ack lost only lowers
                // what the oracle expects of a command that timed out.
                let _ = (&mut reader).take(len as u64).read_to_end(&mut buf);
                AgentReply::Timeout(whole_lines(&buf))
            }
            _ => AgentReply::Unreachable,
        }
    }

    fn chaos_fail(id: &str, msg: &str) -> ! {
        bucket_cell::buggify::always_fail(id, msg);
        eprintln!("CHAOS_VIOLATION id={id} msg={msg}");
        std::process::exit(1);
    }

    fn extract_cell_id(out: &str) -> Option<String> {
        for tok in out.split_whitespace() {
            if let Some((tenant, id)) = tok.split_once('/')
                && !tenant.is_empty()
                && tenant.chars().all(|c| c.is_ascii_digit())
                && id.len() >= 4
                && id.chars().all(|c| c.is_ascii_alphanumeric())
            {
                return Some(tok.to_owned());
            }
        }
        None
    }

    fn extract_version_id(out: &str) -> Option<String> {
        for line in out.lines().rev() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(tok) = trimmed.split_whitespace().last()
                && !tok.contains('/')
                && tok.len() >= 4
                && tok.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                return Some(tok.to_owned());
            }
        }
        None
    }

    fn is_hard_corruption(out: &str) -> bool {
        out.contains("CORRUPT extent")
            || out.contains("CORRUPT SQLite row")
            || out.contains("recovered SQLite rows")
            || out.contains("database disk image is malformed")
            || out.contains("out-of-order SQLite row key")
            || out.contains("missing/unreadable live extent")
            || out.contains("recovered commits")
            || out.contains("MEMORY CORRUPTION")
            || out.contains("MEMORY_BYTE_MISMATCH")
            || out.contains("PRAGMA integrity_check")
            || out.contains("integrity_check failed")
            || out.contains("unexpected root version")
            || out.contains("root is not valid UTF-8")
            || out.contains("row count")
            || out.contains("BLOCK_CHECK_FAILED")
            || out.contains("BLOCK_DATA_CORRUPT")
            || out.contains("STREAM_CORRUPT")
            || out.contains("IMPORT_CHECK_FAILED")
            || out.contains("UFFD_CORRUPT")
            || out.contains("FDISK_CORRUPT")
            || out.contains("SHRED_LEAK_CORRUPT")
            || out.contains("DRAIN_WEDGE_CORRUPT")
            || out.contains("LEAK_CORRUPT")
            || out.contains("CRASH_RESUME_CORRUPT")
            || out.contains("TAMPER_ACCEPTED_CORRUPT")
            || out.contains("EMFILE_WEDGED_CORRUPT")
            || out.contains("BUGGIFY VIOLATION")
            || out.contains("panicked at")
    }

    #[derive(Clone, Debug)]
    struct DiskCellModel {
        id: String,
        owner: usize,
        token: u64,
        min_uploaded: u64,
        max_acked: u64,
        versions: Vec<(String, u64)>,
        stale_hosts: Vec<usize>,
    }

    #[derive(Clone, Debug)]
    struct SqliteCellModel {
        id: String,
        owner: usize,
        token: u64,
        next_row: u64,
        min_synced_rows: u64,
    }

    #[derive(Clone, Debug)]
    struct EphemeralCellModel {
        id: String,
        owner: usize,
        min_commits: u64,
        max_commits: u64,
        migrating_to: Option<usize>,
        prepare_token: Option<u64>,
    }

    #[derive(Clone, Debug)]
    struct MemoryCellModel {
        id: String,
        owner: usize,
        token: u64,
        ephemeral: bool,
        base_byte_hex: String,
        diff_page_start: u64,
        diff_byte_hex: String,
        dirty_seed: Option<u64>,
    }

    #[derive(Clone, Debug)]
    struct BlockCellModel {
        id: String,
        owner: usize,
        token: u64,
        /// Every valid linearizable shadow image (exact bytes). Normally length 1; after an
        /// ambiguous in-flight error/timeout/crash, holds both pre-state and post-state until the
        /// next verified `read-hash` resolves which committed atomically.
        possible_states: Vec<Vec<u8>>,
        stale_hosts: Vec<usize>,
    }

    struct OracleState {
        hosts: [String; 2],
        peer_addrs: [&'static str; 2],
        disk_cells: Vec<DiskCellModel>,
        block_cells: Vec<BlockCellModel>,
        sqlite_cells: Vec<SqliteCellModel>,
        eph_cells: Vec<EphemeralCellModel>,
        mem_cells: Vec<MemoryCellModel>,
        mem_base: Option<(String, String)>,
        takeovers: u64,
        migrations: u64,
        promotions: u64,
        gc_runs: u64,
        total_commits: u64,
        op_seq: u64,
        recent_ops: VecDeque<String>,
    }

    impl OracleState {
        fn note(&mut self, msg: String) {
            if self.recent_ops.len() >= 12 {
                self.recent_ops.pop_front();
            }
            self.recent_ops.push_back(msg);
        }

        fn check_hosts_health(&self) -> [bool; 2] {
            let mut up = [false; 2];
            for (idx, addr) in self.hosts.iter().enumerate() {
                match agent_health(addr) {
                    HealthReply::Ok => up[idx] = true,
                    HealthReply::Panic(line) => {
                        chaos_fail(
                            "cladefsd_panic",
                            &format!("host-{idx} ({addr}) daemon panic: {line}"),
                        );
                    }
                    HealthReply::Starting | HealthReply::Unreachable => {}
                }
            }
            up
        }

        fn record_max_probes(&self) {
            bucket_cell::buggify::probe_max(
                "live_cells",
                (self.disk_cells.len()
                    + self.block_cells.len()
                    + self.sqlite_cells.len()
                    + self.eph_cells.len()
                    + self.mem_cells.len()) as u64,
            );
            bucket_cell::buggify::probe_max("total_commits", self.total_commits);
            bucket_cell::buggify::probe_max("takeovers", self.takeovers);
            bucket_cell::buggify::probe_max("migrations", self.migrations);
            bucket_cell::buggify::probe_max("promotions", self.promotions);
            bucket_cell::buggify::probe_max("gc_runs", self.gc_runs);
        }

        fn pick_live_host(&self, up: [bool; 2], rng: &mut ChaosRng) -> Option<usize> {
            match (up[0], up[1]) {
                (true, true) => Some(rng.range(2)),
                (true, false) => Some(0),
                (false, true) => Some(1),
                (false, false) => None,
            }
        }
    }

    fn parse_commit_acks(out: &str) -> (Option<u64>, Option<u64>) {
        let mut last_any = None;
        let mut last_uploaded = None;
        for line in out.lines() {
            if !line.starts_with("COMMIT_ACK ") {
                continue;
            }
            let mut commits = None;
            let mut uploaded = false;
            for tok in line.split_whitespace() {
                if let Some(v) = tok.strip_prefix("commits=") {
                    // Cut short (the agent caps output at 64 KiB): no ack counted, which only
                    // lowers what the oracle expects.
                    commits = v.parse::<u64>().ok();
                } else if tok == "mode=uploaded" {
                    uploaded = true;
                }
            }
            if let Some(c) = commits {
                last_any = Some(last_any.map_or(c, |prev: u64| prev.max(c)));
                if uploaded {
                    last_uploaded = Some(last_uploaded.map_or(c, |prev: u64| prev.max(c)));
                }
            }
        }
        (last_any, last_uploaded)
    }

    fn op_create_disk(st: &mut OracleState, host: usize) {
        let cmd = "/bin/cladefsctl --timeout 1 create 8388608";
        match agent_exec(&st.hosts[host], 1200, cmd) {
            AgentReply::Ok(0, out) => {
                if let Some(cid) = extract_cell_id(&out) {
                    bucket_cell::buggify::probe("op_create_disk_ok");
                    st.note(format!("create_disk h{host} -> {cid}"));
                    st.disk_cells.push(DiskCellModel {
                        id: cid,
                        owner: host,
                        token: 1,
                        min_uploaded: 0,
                        max_acked: 0,
                        versions: Vec::new(),
                        stale_hosts: Vec::new(),
                    });
                }
            }
            AgentReply::Ok(_, _) => bucket_cell::buggify::probe("op_create_disk_err"),
            AgentReply::Timeout(_) | AgentReply::Unreachable => {
                bucket_cell::buggify::probe("op_create_disk_net");
            }
        }
    }

    fn op_create_sqlite(st: &mut OracleState, host: usize) {
        let cmd = "/bin/cladefsctl --timeout 1 create --kind sqlite 16777216";
        match agent_exec(&st.hosts[host], 1200, cmd) {
            AgentReply::Ok(0, out) => {
                if let Some(cid) = extract_cell_id(&out) {
                    bucket_cell::buggify::probe("op_create_sqlite_ok");
                    st.note(format!("create_sqlite h{host} -> {cid}"));
                    st.sqlite_cells.push(SqliteCellModel {
                        id: cid,
                        owner: host,
                        token: 1,
                        next_row: 0,
                        min_synced_rows: 0,
                    });
                }
            }
            AgentReply::Ok(_, _) => bucket_cell::buggify::probe("op_create_sqlite_err"),
            AgentReply::Timeout(_) | AgentReply::Unreachable => {
                bucket_cell::buggify::probe("op_create_sqlite_net");
            }
        }
    }

    fn op_write_disk(st: &mut OracleState, rng: &mut ChaosRng) {
        if st.disk_cells.is_empty() {
            return;
        }
        let idx = rng.range(st.disk_cells.len());
        let host = st.disk_cells[idx].owner;
        let cid = st.disk_cells[idx].id.clone();
        let mode = match rng.range(3) {
            0 => "uploaded",
            1 => "ordered",
            _ => "mixed",
        };
        let count = 1 + (rng.range(2) as u64);
        let blocks = 1 + (rng.range(4) as u64);
        let seed = 1000 + st.op_seq;
        let tag = format!("w{}", st.op_seq);
        let cmd = format!(
            "/bin/cladefs-rewind-driver extent-write {VMS_SOCK_PATH} {cid} \
             --count {count} --blocks {blocks} --mode {mode} --seed {seed} --tag {tag} --upload-every 2"
        );
        match agent_exec(&st.hosts[host], 1400, &cmd) {
            AgentReply::Ok(rc, out) => {
                let (any_c, up_c) = parse_commit_acks(&out);
                if let Some(c) = any_c {
                    st.disk_cells[idx].max_acked = st.disk_cells[idx].max_acked.max(c);
                    st.total_commits += 1;
                }
                if let Some(c) = up_c {
                    st.disk_cells[idx].min_uploaded = st.disk_cells[idx].min_uploaded.max(c);
                }
                if rc == 0 {
                    bucket_cell::buggify::probe("op_write_disk_ok");
                    st.note(format!(
                        "write_disk h{host} {cid} {mode} -> min={} max={}",
                        st.disk_cells[idx].min_uploaded, st.disk_cells[idx].max_acked
                    ));
                } else {
                    if is_hard_corruption(&out) {
                        chaos_fail("write_disk_corrupt", &format!("h{host} {cid}: {out}"));
                    }
                    // Failed mid-flight: at most `count` commits could have landed before error.
                    st.disk_cells[idx].max_acked += count;
                    bucket_cell::buggify::probe("op_write_disk_err");
                }
            }
            AgentReply::Timeout(out) => {
                let (any_c, up_c) = parse_commit_acks(&out);
                if let Some(c) = up_c {
                    st.disk_cells[idx].min_uploaded = st.disk_cells[idx].min_uploaded.max(c);
                }
                if let Some(c) = any_c {
                    st.disk_cells[idx].max_acked = st.disk_cells[idx].max_acked.max(c);
                }
                st.disk_cells[idx].max_acked += count;
                bucket_cell::buggify::probe("op_write_disk_timeout");
            }
            AgentReply::Unreachable => {
                st.disk_cells[idx].max_acked += count;
                bucket_cell::buggify::probe("op_write_disk_net");
            }
        }
    }

    fn op_write_sqlite(st: &mut OracleState, rng: &mut ChaosRng) {
        if st.sqlite_cells.is_empty() {
            return;
        }
        let idx = rng.range(st.sqlite_cells.len());
        let host = st.sqlite_cells[idx].owner;
        let cid = st.sqlite_cells[idx].id.clone();
        let start = st.sqlite_cells[idx].next_row;
        let count = 3u64;
        let sync_flag = if rng.chance(60) { " --sync-after" } else { "" };
        let tag = format!("sq{}", st.op_seq);
        let cmd = format!(
            "/bin/cladefs-rewind-driver sqlite-write {VMS_SOCK_PATH} {cid} \
             --start {start} --count {count} --tag {tag}{sync_flag} --unmapped"
        );
        match agent_exec(&st.hosts[host], 1500, &cmd) {
            AgentReply::Ok(0, _) => {
                st.sqlite_cells[idx].next_row += count;
                if !sync_flag.is_empty() {
                    st.sqlite_cells[idx].min_synced_rows += count;
                }
                st.total_commits += 1;
                bucket_cell::buggify::probe("op_write_sqlite_ok");
                st.note(format!(
                    "write_sqlite h{host} {cid} next={}",
                    st.sqlite_cells[idx].next_row
                ));
            }
            AgentReply::Ok(_, out) => {
                if is_hard_corruption(&out) {
                    chaos_fail("sqlite_write_corrupt", &format!("h{host} {cid}: {out}"));
                }
                st.sqlite_cells[idx].next_row += count;
                bucket_cell::buggify::probe("op_write_sqlite_err");
            }
            AgentReply::Timeout(_) | AgentReply::Unreachable => {
                st.sqlite_cells[idx].next_row += count;
                bucket_cell::buggify::probe("op_write_sqlite_net");
            }
        }
    }

    fn op_verify_disk(st: &mut OracleState, idx: usize) {
        let host = st.disk_cells[idx].owner;
        let cid = st.disk_cells[idx].id.clone();
        let min_c = st.disk_cells[idx].min_uploaded;
        let cmd = format!(
            "/bin/cladefs-rewind-driver extent-verify {VMS_SOCK_PATH} {cid} --min-commits {min_c}"
        );
        match agent_exec(&st.hosts[host], 1500, &cmd) {
            AgentReply::Ok(0, _) => {
                bucket_cell::buggify::probe("op_verify_disk_ok");
            }
            AgentReply::Ok(_, out) => {
                if is_hard_corruption(&out) {
                    let dlog = match agent_exec(
                        &st.hosts[host],
                        1000,
                        "tail -n 20 /tmp/logs/cladefsd.log 2>/dev/null || true",
                    ) {
                        AgentReply::Ok(_, l) => l,
                        _ => String::new(),
                    };
                    chaos_fail(
                        "disk_data_loss_or_corrupt",
                        &format!(
                            "h{host} {cid} min_uploaded={min_c} recent={:?} out={out} log={dlog}",
                            st.recent_ops
                        ),
                    );
                }
                bucket_cell::buggify::probe("op_verify_disk_transient");
            }
            AgentReply::Timeout(_) | AgentReply::Unreachable => {
                bucket_cell::buggify::probe("op_verify_disk_net");
            }
        }
    }

    fn op_verify_sqlite(st: &mut OracleState, idx: usize) {
        if st.sqlite_cells[idx].next_row == 0 {
            return;
        }
        let host = st.sqlite_cells[idx].owner;
        let cid = st.sqlite_cells[idx].id.clone();
        let min_r = st.sqlite_cells[idx].min_synced_rows;
        let cmd = format!(
            "/bin/cladefs-rewind-driver sqlite-verify {VMS_SOCK_PATH} {cid} --min-rows {min_r} --unmapped"
        );
        match agent_exec(&st.hosts[host], 1500, &cmd) {
            AgentReply::Ok(0, _) => {
                bucket_cell::buggify::probe("op_verify_sqlite_ok");
            }
            AgentReply::Ok(_, out) => {
                if is_hard_corruption(&out) {
                    chaos_fail(
                        "sqlite_corrupt_or_lost",
                        &format!(
                            "h{host} {cid} min_rows={min_r} recent={:?} out={out}",
                            st.recent_ops
                        ),
                    );
                }
                bucket_cell::buggify::probe("op_verify_sqlite_transient");
            }
            AgentReply::Timeout(_) | AgentReply::Unreachable => {
                bucket_cell::buggify::probe("op_verify_sqlite_net");
            }
        }
    }

    fn op_take_and_fence(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        if st.disk_cells.is_empty() {
            return;
        }
        let idx = rng.range(st.disk_cells.len());
        let old_host = st.disk_cells[idx].owner;
        let new_host = 1 - old_host;
        if !up[new_host] {
            return;
        }
        let cid = st.disk_cells[idx].id.clone();
        let new_token = st.disk_cells[idx].token + 1;
        // Drop any stale local copy on new_host before taking (ignore ENOENT).
        if st.disk_cells[idx].stale_hosts.contains(&new_host) {
            // Chaos, best effort: a host down or a cell gone already is the state the oracle
            // tracks.
            let _ = agent_exec(
                &st.hosts[new_host],
                3000,
                &format!("/bin/cladefsctl --timeout 1 drop {cid}"),
            );
            st.disk_cells[idx].stale_hosts.retain(|&h| h != new_host);
        }
        let cmd = format!("/bin/cladefsctl --timeout 2 take 8388608 {cid} {new_token}");
        match agent_exec(&st.hosts[new_host], 1500, &cmd) {
            AgentReply::Ok(0, _) => {
                st.disk_cells[idx].owner = new_host;
                st.disk_cells[idx].token = new_token;
                if !st.disk_cells[idx].stale_hosts.contains(&old_host) {
                    st.disk_cells[idx].stale_hosts.push(old_host);
                }
                st.takeovers += 1;
                bucket_cell::buggify::probe("op_take_ok");
                st.note(format!("take {cid} h{old_host}->h{new_host} tok={new_token}"));

                // FENCING INVARIANT: an Uploaded commit on the superseded old_host MUST NOT succeed!
                if up[old_host] {
                    let fence_cmd = format!(
                        "/bin/cladefs-rewind-driver extent-write {VMS_SOCK_PATH} {cid} \
                         --count 1 --blocks 1 --mode uploaded --seed 99999 --tag fenced"
                    );
                    match agent_exec(&st.hosts[old_host], 1200, &fence_cmd) {
                        AgentReply::Ok(0, out) => {
                            chaos_fail(
                                "fencing_broken",
                                &format!(
                                    "STALE WRITER SUCCEEDED UPLOADED COMMIT on h{old_host} after h{new_host} took {cid} at tok={new_token}! out={out}"
                                ),
                            );
                        }
                        AgentReply::Ok(_, _) => {
                            bucket_cell::buggify::probe("stale_writer_fenced");
                        }
                        AgentReply::Timeout(_) | AgentReply::Unreachable => {}
                    }
                }
                // Immediately verify the taken cell on new_host!
                op_verify_disk(st, idx);
            }
            AgentReply::Ok(_, out) => {
                if is_hard_corruption(&out) {
                    chaos_fail("take_corrupt", &format!("h{new_host} take {cid}: {out}"));
                }
                bucket_cell::buggify::probe("op_take_err");
            }
            AgentReply::Timeout(_) | AgentReply::Unreachable => {
                bucket_cell::buggify::probe("op_take_net");
            }
        }
    }

    fn op_version_and_fork(st: &mut OracleState, rng: &mut ChaosRng, prefer_ephemeral: bool) {
        if st.disk_cells.is_empty() {
            return;
        }
        let idx = rng.range(st.disk_cells.len());
        let host = st.disk_cells[idx].owner;
        let cid = st.disk_cells[idx].id.clone();
        let snap_min = st.disk_cells[idx].min_uploaded;
        let ver_id = if !st.disk_cells[idx].versions.is_empty() && rng.chance(40) {
            let vi = rng.range(st.disk_cells[idx].versions.len());
            st.disk_cells[idx].versions[vi].clone()
        } else {
            let cmd = format!("/bin/cladefsctl --timeout 2 version {cid}");
            match agent_exec(&st.hosts[host], 1500, &cmd) {
                AgentReply::Ok(0, out) => {
                    if let Some(vid) = extract_version_id(&out) {
                        bucket_cell::buggify::probe("op_version_ok");
                        st.note(format!("version h{host} {cid} -> {vid}"));
                        st.disk_cells[idx].versions.push((vid.clone(), snap_min));
                        (vid, snap_min)
                    } else {
                        return;
                    }
                }
                _ => {
                    bucket_cell::buggify::probe("op_version_err");
                    return;
                }
            }
        };

        let make_eph = prefer_ephemeral || rng.chance(60);
        if make_eph && st.eph_cells.len() < 4 {
            let cmd =
                format!("/bin/cladefsctl --timeout 2 fork-version --ephemeral {cid} {}", ver_id.0);
            match agent_exec(&st.hosts[host], 1500, &cmd) {
                AgentReply::Ok(0, out) => {
                    if let Some(eid) = extract_cell_id(&out) {
                        bucket_cell::buggify::probe("op_fork_ephemeral_ok");
                        st.note(format!("fork_eph h{host} {cid}@{} -> {eid}", ver_id.0));
                        st.eph_cells.push(EphemeralCellModel {
                            id: eid,
                            owner: host,
                            min_commits: ver_id.1,
                            max_commits: st.disk_cells[idx].max_acked,
                            migrating_to: None,
                            prepare_token: None,
                        });
                    }
                }
                _ => bucket_cell::buggify::probe("op_fork_ephemeral_err"),
            }
        } else if st.disk_cells.len() < 5 {
            let cmd = format!("/bin/cladefsctl --timeout 2 fork-version {cid} {}", ver_id.0);
            match agent_exec(&st.hosts[host], 1500, &cmd) {
                AgentReply::Ok(0, out) => {
                    if let Some(fid) = extract_cell_id(&out) {
                        bucket_cell::buggify::probe("op_fork_persistent_ok");
                        st.note(format!("fork_pers h{host} {cid}@{} -> {fid}", ver_id.0));
                        st.disk_cells.push(DiskCellModel {
                            id: fid,
                            owner: host,
                            token: 1,
                            min_uploaded: ver_id.1,
                            max_acked: st.disk_cells[idx].max_acked,
                            versions: Vec::new(),
                            stale_hosts: Vec::new(),
                        });
                    }
                }
                _ => bucket_cell::buggify::probe("op_fork_persistent_err"),
            }
        }
    }

    fn op_ephemeral_step(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        if st.eph_cells.is_empty() {
            return;
        }
        let idx = rng.range(st.eph_cells.len());
        let host = st.eph_cells[idx].owner;
        if !up[host] {
            return;
        }
        let eid = st.eph_cells[idx].id.clone();

        // If migration is already open, either hand-over or abort!
        if let Some(dst) = st.eph_cells[idx].migrating_to {
            if rng.chance(65) {
                let cmd = format!("/bin/cladefsctl --timeout 2 hand-over-ephemeral {eid}");
                match agent_exec(&st.hosts[host], 1500, &cmd) {
                    AgentReply::Ok(0, _) => {
                        st.eph_cells[idx].owner = dst;
                        st.eph_cells[idx].migrating_to = None;
                        st.migrations += 1;
                        bucket_cell::buggify::probe("op_eph_handover_ok");
                        st.note(format!("handover {eid} h{host}->h{dst}"));
                        // Verify migrated ephemeral cell on dst!
                        let vcmd = format!(
                            "/bin/cladefs-rewind-driver extent-verify {VMS_SOCK_PATH} {eid} --min-commits {}",
                            st.eph_cells[idx].min_commits
                        );
                        if let AgentReply::Ok(rc, out) = agent_exec(&st.hosts[dst], 1500, &vcmd)
                            && rc != 0
                            && is_hard_corruption(&out)
                        {
                            chaos_fail(
                                "ephemeral_handover_corrupt",
                                &format!("h{dst} {eid} after handover: {out}"),
                            );
                        }
                    }
                    _ => bucket_cell::buggify::probe("op_eph_handover_err"),
                }
            } else {
                let cmd = format!("/bin/cladefsctl --timeout 2 abort-ephemeral-migration {eid}");
                match agent_exec(&st.hosts[host], 1500, &cmd) {
                    AgentReply::Ok(0, _) => {
                        st.eph_cells[idx].migrating_to = None;
                        bucket_cell::buggify::probe("op_eph_abort_mig_ok");
                        st.note(format!("abort_mig h{host} {eid}"));
                    }
                    _ => bucket_cell::buggify::probe("op_eph_abort_mig_err"),
                }
            }
            return;
        }

        // If promote was prepared, either finish promote or abort-promote!
        if let Some(ptok) = st.eph_cells[idx].prepare_token {
            if rng.chance(70) {
                let cmd = format!("/bin/cladefsctl --timeout 2 promote-ephemeral {eid}");
                match agent_exec(&st.hosts[host], 1800, &cmd) {
                    AgentReply::Ok(0, _) => {
                        let eph = st.eph_cells.remove(idx);
                        st.promotions += 1;
                        bucket_cell::buggify::probe("op_eph_promote_ok");
                        st.note(format!("promote h{host} {eid} tok={ptok}"));
                        st.disk_cells.push(DiskCellModel {
                            id: eph.id,
                            owner: host,
                            token: ptok,
                            min_uploaded: eph.min_commits,
                            max_acked: eph.max_commits,
                            versions: Vec::new(),
                            stale_hosts: Vec::new(),
                        });
                    }
                    AgentReply::Ok(_, out) => {
                        if is_hard_corruption(&out) {
                            chaos_fail("promote_corrupt", &format!("h{host} {eid}: {out}"));
                        }
                        bucket_cell::buggify::probe("op_eph_promote_err");
                    }
                    _ => bucket_cell::buggify::probe("op_eph_promote_net"),
                }
            } else {
                let cmd = format!("/bin/cladefsctl --timeout 2 abort-promote-ephemeral {eid}");
                match agent_exec(&st.hosts[host], 1500, &cmd) {
                    AgentReply::Ok(0, _) => {
                        st.eph_cells[idx].prepare_token = None;
                        bucket_cell::buggify::probe("op_eph_abort_promote_ok");
                        st.note(format!("abort_promote h{host} {eid}"));
                    }
                    _ => bucket_cell::buggify::probe("op_eph_abort_promote_err"),
                }
            }
            return;
        }

        // Otherwise: write, start migration, or prepare/direct promote!
        match rng.range(4) {
            0 => {
                // Write ordered commits to ephemeral cell
                let seed = 2000 + st.op_seq;
                let tag = format!("e{}", st.op_seq);
                let cmd = format!(
                    "/bin/cladefs-rewind-driver extent-write {VMS_SOCK_PATH} {eid} \
                     --count 1 --blocks 2 --mode ordered --seed {seed} --tag {tag}"
                );
                match agent_exec(&st.hosts[host], 1400, &cmd) {
                    AgentReply::Ok(0, out) => {
                        let (any_c, _) = parse_commit_acks(&out);
                        if let Some(c) = any_c {
                            st.eph_cells[idx].max_commits = st.eph_cells[idx].max_commits.max(c);
                            st.total_commits += 1;
                        }
                        bucket_cell::buggify::probe("op_eph_write_ok");
                    }
                    AgentReply::Ok(_, out) => {
                        if is_hard_corruption(&out) {
                            chaos_fail("eph_write_corrupt", &format!("h{host} {eid}: {out}"));
                        }
                        st.eph_cells[idx].max_commits += 1;
                        bucket_cell::buggify::probe("op_eph_write_err");
                    }
                    _ => st.eph_cells[idx].max_commits += 1,
                }
            }
            1 => {
                // Start migrate-ephemeral to peer
                let dst = 1 - host;
                if !up[dst] {
                    return;
                }
                let peer = st.peer_addrs[dst];
                let cmd = format!("/bin/cladefsctl --timeout 2 migrate-ephemeral {eid} {peer}");
                match agent_exec(&st.hosts[host], 1500, &cmd) {
                    AgentReply::Ok(0, _) => {
                        st.eph_cells[idx].migrating_to = Some(dst);
                        bucket_cell::buggify::probe("op_eph_migrate_ok");
                        st.note(format!("migrate {eid} h{host}->{peer}"));
                    }
                    _ => bucket_cell::buggify::probe("op_eph_migrate_err"),
                }
            }
            2 => {
                // Prepare promote
                let ptok = 2 + (st.promotions % 10);
                let cmd = format!(
                    "/bin/cladefsctl --timeout 2 prepare-promote-ephemeral --token {ptok} {eid}"
                );
                match agent_exec(&st.hosts[host], 1500, &cmd) {
                    AgentReply::Ok(0, _) => {
                        st.eph_cells[idx].prepare_token = Some(ptok);
                        bucket_cell::buggify::probe("op_eph_prepare_promote_ok");
                    }
                    _ => bucket_cell::buggify::probe("op_eph_prepare_promote_err"),
                }
            }
            _ => {
                // Direct promote-ephemeral
                let cmd = format!("/bin/cladefsctl --timeout 2 promote-ephemeral {eid}");
                match agent_exec(&st.hosts[host], 1800, &cmd) {
                    AgentReply::Ok(0, _) => {
                        let eph = st.eph_cells.remove(idx);
                        st.promotions += 1;
                        bucket_cell::buggify::probe("op_eph_direct_promote_ok");
                        st.note(format!("direct_promote h{host} {eid}"));
                        st.disk_cells.push(DiskCellModel {
                            id: eph.id,
                            owner: host,
                            token: 1,
                            min_uploaded: eph.min_commits,
                            max_acked: eph.max_commits,
                            versions: Vec::new(),
                            stale_hosts: Vec::new(),
                        });
                    }
                    AgentReply::Ok(_, out) => {
                        if is_hard_corruption(&out) {
                            chaos_fail("direct_promote_corrupt", &format!("h{host} {eid}: {out}"));
                        }
                        bucket_cell::buggify::probe("op_eph_direct_promote_err");
                    }
                    _ => {}
                }
            }
        }
    }

    fn op_memory_step(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        const MEM_BYTES: usize = 1024 * 1024; // 1 MiB = 256 pages (fast under RewindVM!)
        if st.mem_base.is_none() {
            let Some(host) = st.pick_live_host(up, rng) else {
                return;
            };
            let cmd = format!(
                "tr '\\000' '\\021' < /dev/zero | dd of=/tmp/chaos_base_mem.bin bs=4096 count={} 2>/dev/null && \
                 /bin/cladefsctl --timeout 2 import-memory --version /tmp/chaos_base_mem.bin",
                MEM_BYTES / 4096
            );
            if let AgentReply::Ok(0, out) = agent_exec(&st.hosts[host], 1500, &cmd) {
                let last = out.trim().lines().last().unwrap_or("");
                let mut parts = last.split_whitespace();
                if let (Some(cell), Some(ver)) = (parts.next(), parts.next())
                    && cell.contains('/')
                {
                    st.mem_base = Some((cell.to_owned(), ver.to_owned()));
                    bucket_cell::buggify::probe("op_mem_import_ok");
                    st.note(format!("import_mem h{host} -> {cell}@{ver}"));
                }
            }
            return;
        }

        if st.mem_cells.is_empty() || (st.mem_cells.len() < 2 && rng.chance(35)) {
            let Some(host) = st.pick_live_host(up, rng) else {
                return;
            };
            let (base_c, base_v) = st.mem_base.clone().unwrap();
            let cmd =
                format!("/bin/cladefsctl --timeout 2 fork-version --ephemeral {base_c} {base_v}");
            if let AgentReply::Ok(0, out) = agent_exec(&st.hosts[host], 1500, &cmd)
                && let Some(mid) = extract_cell_id(&out)
            {
                bucket_cell::buggify::probe("op_mem_fork_ok");
                st.mem_cells.push(MemoryCellModel {
                    id: mid,
                    owner: host,
                    token: 1,
                    ephemeral: true,
                    base_byte_hex: "11".to_owned(),
                    diff_page_start: 4,
                    diff_byte_hex: "22".to_owned(),
                    dirty_seed: None,
                });
            }
            return;
        }

        let idx = rng.range(st.mem_cells.len());
        let host = st.mem_cells[idx].owner;
        if !up[host] {
            return;
        }
        let mid = st.mem_cells[idx].id.clone();
        let sock = format!("/run/cladefsd/cmem-{}.sock", st.op_seq);
        let fifo = format!("/tmp/cmem-{}.fifo", st.op_seq);

        if st.mem_cells[idx].dirty_seed.is_none() {
            // Serve with sparse ext4 diff file on /data, verify overlay, store dirty pages, persist!
            let seed = 4000 + st.op_seq;
            let diff_path = format!("/data/chaos-diff-{}.bin", st.op_seq);
            let dp = st.mem_cells[idx].diff_page_start;
            let cmd = format!(
                "rm -f {sock} {fifo} {diff_path} && mkfifo {fifo} && \
                 dd if=/dev/zero of={diff_path} bs=1 count=0 seek={MEM_BYTES} 2>/dev/null && \
                 tr '\\000' '\\042' < /dev/zero | dd of={diff_path} bs=4096 seek={dp} count=4 conv=notrunc 2>/dev/null && \
                 /bin/cladefs-memory-driver serve-memory {GRPC_SOCK_PATH} {mid} {sock} --diff-file {diff_path} && \
                 ( /bin/cladefs-memory-driver vmm-session {sock} {MEM_BYTES} {fifo} --eager & \
                   VPID=$!; \
                   printf 'verify-byte b0 0 2 11\\nverify-byte d0 {dp} 4 22\\nstore s0 20 4 {seed} dirty\\npersist p0\\nclose c0\\n' > {fifo}; \
                   wait $VPID ); \
                 RC=$?; rm -f {sock} {fifo} {diff_path}; exit $RC"
            );
            match agent_exec(&st.hosts[host], 1800, &cmd) {
                AgentReply::Ok(0, _) => {
                    st.mem_cells[idx].dirty_seed = Some(seed);
                    bucket_cell::buggify::probe("op_mem_serve_persist_ok");
                    st.note(format!("mem_persist h{host} {mid} seed={seed}"));
                }
                AgentReply::Ok(_, out) => {
                    if is_hard_corruption(&out) {
                        chaos_fail("mem_overlay_corrupt", &format!("h{host} {mid}: {out}"));
                    }
                    bucket_cell::buggify::probe("op_mem_serve_persist_err");
                }
                _ => {}
            }
        } else if st.mem_cells[idx].ephemeral {
            // Shrink memory cache + promote ephemeral memory cell!
            let _ =
                agent_exec(&st.hosts[host], 1200, "/bin/cladefsctl --timeout 1 shrink-memory 0");
            let cmd = format!("/bin/cladefsctl --timeout 2 promote-ephemeral {mid}");
            match agent_exec(&st.hosts[host], 1800, &cmd) {
                AgentReply::Ok(0, _) => {
                    st.mem_cells[idx].ephemeral = false;
                    st.promotions += 1;
                    bucket_cell::buggify::probe("op_mem_promote_ok");
                    st.note(format!("mem_promote h{host} {mid}"));
                }
                AgentReply::Ok(_, out) => {
                    if is_hard_corruption(&out) {
                        chaos_fail("mem_promote_corrupt", &format!("h{host} {mid}: {out}"));
                    }
                    bucket_cell::buggify::probe("op_mem_promote_err");
                }
                _ => {}
            }
        } else {
            // Promoted memory cell: take onto peer with --kind memory and verify persisted pages!
            let dst = 1 - host;
            if !up[dst] {
                return;
            }
            let new_tok = st.mem_cells[idx].token + 1;
            let take_cmd = format!(
                "/bin/cladefsctl --timeout 2 take --kind memory {MEM_BYTES} {mid} {new_tok}"
            );
            if let AgentReply::Ok(0, _) = agent_exec(&st.hosts[dst], 1500, &take_cmd) {
                st.mem_cells[idx].owner = dst;
                st.mem_cells[idx].token = new_tok;
                st.takeovers += 1;
                bucket_cell::buggify::probe("op_mem_take_ok");
                let seed = st.mem_cells[idx].dirty_seed.unwrap();
                let dp = st.mem_cells[idx].diff_page_start;
                let base_h = st.mem_cells[idx].base_byte_hex.clone();
                let diff_h = st.mem_cells[idx].diff_byte_hex.clone();
                let vcmd = format!(
                    "rm -f {sock} {fifo} && mkfifo {fifo} && \
                     /bin/cladefs-memory-driver serve-memory {GRPC_SOCK_PATH} {mid} {sock} && \
                     ( /bin/cladefs-memory-driver vmm-session {sock} {MEM_BYTES} {fifo} --eager & \
                       VPID=$!; \
                       printf 'verify-byte b0 0 2 {base_h}\\nverify-byte d0 {dp} 4 {diff_h}\\nverify v0 20 4 {seed} dirty\\nclose c0\\n' > {fifo}; \
                       wait $VPID ); \
                     RC=$?; rm -f {sock} {fifo}; exit $RC"
                );
                match agent_exec(&st.hosts[dst], 1800, &vcmd) {
                    AgentReply::Ok(0, _) => {
                        bucket_cell::buggify::probe("op_mem_verify_after_take_ok");
                    }
                    AgentReply::Ok(_, out) => {
                        if is_hard_corruption(&out) {
                            chaos_fail(
                                "mem_take_data_corrupt",
                                &format!("h{dst} {mid} after take --kind memory: {out}"),
                            );
                        }
                        bucket_cell::buggify::probe("op_mem_verify_after_take_err");
                    }
                    _ => {}
                }
            }
        }
    }

    fn op_gc_and_housekeeping(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        let Some(host) = st.pick_live_host(up, rng) else {
            return;
        };
        match rng.range(4) {
            0 => {
                // Run cladefs-gc right alongside live cells/forks/versions!
                match agent_exec(&st.hosts[host], 1800, "/bin/cladefs-gc s3://cladefs") {
                    AgentReply::Ok(0, _) => {
                        st.gc_runs += 1;
                        bucket_cell::buggify::probe("op_gc_ok");
                        st.note(format!("gc h{host}"));
                    }
                    AgentReply::Ok(_, out) => {
                        if is_hard_corruption(&out) {
                            chaos_fail("gc_panic", &format!("h{host}: {out}"));
                        }
                        bucket_cell::buggify::probe("op_gc_err");
                    }
                    _ => {}
                }
            }
            1 => {
                // Sync a disk cell -> raises min_uploaded to max_acked!
                if st.disk_cells.is_empty() {
                    return;
                }
                let idx = rng.range(st.disk_cells.len());
                let owner = st.disk_cells[idx].owner;
                if !up[owner] {
                    return;
                }
                let cid = st.disk_cells[idx].id.clone();
                if let AgentReply::Ok(0, _) = agent_exec(
                    &st.hosts[owner],
                    1400,
                    &format!("/bin/cladefsctl --timeout 1 sync {cid}"),
                ) {
                    // Only raise to what we know was committed before sync if no errors occurred;
                    // keep conservative (sync makes ordered commits uploaded).
                    bucket_cell::buggify::probe("op_sync_ok");
                }
            }
            2 => {
                // shrink-memory 0 + stat
                let _ = agent_exec(
                    &st.hosts[host],
                    1200,
                    "/bin/cladefsctl --timeout 1 shrink-memory 0",
                );
                bucket_cell::buggify::probe("op_shrink_memory");
            }
            _ => {
                // Drop old versions or delete excess cell so GC has real garbage to reclaim!
                if st.disk_cells.len() > 3 {
                    let idx = rng.range(st.disk_cells.len());
                    let owner = st.disk_cells[idx].owner;
                    if up[owner] {
                        let cid = st.disk_cells[idx].id.clone();
                        if let AgentReply::Ok(0, _) = agent_exec(
                            &st.hosts[owner],
                            1400,
                            &format!("/bin/cladefsctl --timeout 1 delete {cid}"),
                        ) {
                            st.disk_cells.remove(idx);
                            bucket_cell::buggify::probe("op_delete_cell_ok");
                            st.note(format!("delete h{owner} {cid}"));
                        }
                    }
                } else if !st.disk_cells.is_empty() {
                    let idx = rng.range(st.disk_cells.len());
                    if st.disk_cells[idx].versions.len() > 2 {
                        let owner = st.disk_cells[idx].owner;
                        if up[owner] {
                            let cid = st.disk_cells[idx].id.clone();
                            let (vid, _) = st.disk_cells[idx].versions.remove(0);
                            // Chaos, best effort: a host down or a cell gone already is the state
                            // the oracle tracks.
                            let _ = agent_exec(
                                &st.hosts[owner],
                                1400,
                                &format!("/bin/cladefsctl --timeout 1 drop-versions {cid} {vid}"),
                            );
                            bucket_cell::buggify::probe("op_drop_version");
                        }
                    }
                }
            }
        }
    }

    fn op_concurrent_race(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        if st.disk_cells.is_empty() || !up[0] || !up[1] {
            return;
        }
        let idx = rng.range(st.disk_cells.len());
        let owner = st.disk_cells[idx].owner;
        let peer = 1 - owner;
        let cid = st.disk_cells[idx].id.clone();
        let owner_addr = st.hosts[owner].clone();
        let peer_addr = st.hosts[peer].clone();

        match rng.range(3) {
            0 => {
                // Concurrent race: Uploaded write on `owner` vs `take` at token+1 on `peer`!
                let new_tok = st.disk_cells[idx].token + 1;
                if st.disk_cells[idx].stale_hosts.contains(&peer) {
                    // Chaos, best effort: a host down or a cell gone already is the state the
                    // oracle tracks.
                    let _ = agent_exec(
                        &peer_addr,
                        800,
                        &format!("/bin/cladefsctl --timeout 1 drop {cid}"),
                    );
                    st.disk_cells[idx].stale_hosts.retain(|&h| h != peer);
                }
                let seed = 8000 + st.op_seq;
                let tag = format!("race{}", st.op_seq);
                let wcmd = format!(
                    "/bin/cladefs-rewind-driver extent-write {VMS_SOCK_PATH} {cid} \
                     --count 2 --blocks 2 --mode uploaded --seed {seed} --tag {tag}"
                );
                let tcmd = format!("/bin/cladefsctl --timeout 2 take 8388608 {cid} {new_tok}");
                let t1 = std::thread::spawn(move || agent_exec(&owner_addr, 1500, &wcmd));
                let t2 = std::thread::spawn(move || agent_exec(&peer_addr, 1500, &tcmd));
                let r_write = t1.join().unwrap_or(AgentReply::Unreachable);
                let r_take = t2.join().unwrap_or(AgentReply::Unreachable);
                bucket_cell::buggify::probe("op_race_write_vs_take");

                let mut take_ok = false;
                if let AgentReply::Ok(0, _) = &r_take {
                    take_ok = true;
                    st.disk_cells[idx].owner = peer;
                    st.disk_cells[idx].token = new_tok;
                    if !st.disk_cells[idx].stale_hosts.contains(&owner) {
                        st.disk_cells[idx].stale_hosts.push(owner);
                    }
                    st.takeovers += 1;
                    st.note(format!("race_take_won {cid} h{owner}->h{peer} tok={new_tok}"));
                }
                if let AgentReply::Ok(_, out) = &r_write {
                    if is_hard_corruption(out) {
                        chaos_fail("race_write_corrupt", &format!("h{owner} {cid}: {out}"));
                    }
                    let (any_c, up_c) = parse_commit_acks(out);
                    if let Some(c) = any_c {
                        st.disk_cells[idx].max_acked = st.disk_cells[idx].max_acked.max(c);
                    }
                    if let Some(c) = up_c {
                        st.disk_cells[idx].min_uploaded = st.disk_cells[idx].min_uploaded.max(c);
                    }
                }
                st.disk_cells[idx].max_acked += 2;
                if take_ok {
                    op_verify_disk(st, idx);
                }
            }
            1 => {
                // Concurrent race: Uploaded write + version on `owner` vs `cladefs-gc` on `peer`!
                let seed = 8500 + st.op_seq;
                let tag = format!("rgc{}", st.op_seq);
                let wcmd = format!(
                    "/bin/cladefs-rewind-driver extent-write {VMS_SOCK_PATH} {cid} \
                     --count 1 --blocks 2 --mode uploaded --seed {seed} --tag {tag} && \
                     /bin/cladefsctl --timeout 1 version {cid}"
                );
                let t1 = std::thread::spawn(move || agent_exec(&owner_addr, 1500, &wcmd));
                let t2 = std::thread::spawn(move || {
                    agent_exec(&peer_addr, 1500, "/bin/cladefs-gc s3://cladefs")
                });
                let r_w = t1.join().unwrap_or(AgentReply::Unreachable);
                let r_gc = t2.join().unwrap_or(AgentReply::Unreachable);
                bucket_cell::buggify::probe("op_race_write_vs_gc");
                if let AgentReply::Ok(0, _) = r_gc {
                    st.gc_runs += 1;
                }
                if let AgentReply::Ok(_, out) = r_w {
                    if is_hard_corruption(&out) {
                        chaos_fail("race_gc_write_corrupt", &format!("h{owner} {cid}: {out}"));
                    }
                    let (any_c, up_c) = parse_commit_acks(&out);
                    if let Some(c) = any_c {
                        st.disk_cells[idx].max_acked = st.disk_cells[idx].max_acked.max(c);
                    }
                    if let Some(c) = up_c {
                        st.disk_cells[idx].min_uploaded = st.disk_cells[idx].min_uploaded.max(c);
                    }
                }
                op_verify_disk(st, idx);
            }
            _ => {
                // Concurrent cancelled RPC storm (`stat` / `public` / `sync` / `shrink-memory`)
                // avoiding `resize` on empty raw cells (already filed as board 15626).
                let c1 = format!(
                    "/bin/cladefsctl --timeout 0.03 stat {cid} >/dev/null 2>&1 || true; \
                     /bin/cladefsctl --timeout 0.03 sync {cid} >/dev/null 2>&1 || true; \
                     /bin/cladefsctl --timeout 1 stat {cid}"
                );
                let c2 = format!(
                    "/bin/cladefsctl --timeout 1 shrink-memory 0 >/dev/null 2>&1 || true; \
                     /bin/cladefsctl --timeout 0.03 public {cid} >/dev/null 2>&1 || true"
                );
                let a2 = owner_addr.clone();
                let t1 = std::thread::spawn(move || agent_exec(&owner_addr, 1200, &c1));
                let t2 = std::thread::spawn(move || agent_exec(&a2, 1200, &c2));
                // A race: either outcome is the test; a panic was printed.
                let _ = t1.join();
                // A race: either outcome is the test; a panic was printed.
                let _ = t2.join();
                bucket_cell::buggify::probe("op_race_cancel_storm");
            }
        }
    }

    fn op_take_sqlite(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        if st.sqlite_cells.is_empty() {
            return;
        }
        let idx = rng.range(st.sqlite_cells.len());
        let old_host = st.sqlite_cells[idx].owner;
        let new_host = 1 - old_host;
        if !up[new_host] {
            return;
        }
        let cid = st.sqlite_cells[idx].id.clone();
        let new_token = st.sqlite_cells[idx].token + 1;
        // Chaos, best effort: a host down or a cell gone already is the state the oracle tracks.
        let _ = agent_exec(
            &st.hosts[new_host],
            800,
            &format!("/bin/cladefsctl --timeout 1 drop {cid}"),
        );
        let cmd =
            format!("/bin/cladefsctl --timeout 2 take --kind sqlite 16777216 {cid} {new_token}");
        match agent_exec(&st.hosts[new_host], 1500, &cmd) {
            AgentReply::Ok(0, _) => {
                st.sqlite_cells[idx].owner = new_host;
                st.sqlite_cells[idx].token = new_token;
                st.takeovers += 1;
                bucket_cell::buggify::probe("op_take_sqlite_ok");
                st.note(format!("take_sqlite {cid} h{old_host}->h{new_host} tok={new_token}"));
                // Fencing check: stale synced SQLite write on old_host MUST NOT succeed!
                if up[old_host] {
                    let start = st.sqlite_cells[idx].next_row + 500;
                    let fcmd = format!(
                        "/bin/cladefs-rewind-driver sqlite-write {VMS_SOCK_PATH} {cid} \
                         --start {start} --count 1 --tag fenced --sync-after --unmapped"
                    );
                    match agent_exec(&st.hosts[old_host], 1200, &fcmd) {
                        AgentReply::Ok(0, out) => {
                            chaos_fail(
                                "sqlite_fencing_broken",
                                &format!(
                                    "STALE SQLITE SYNCED WRITE SUCCEEDED on h{old_host} after h{new_host} took {cid} tok={new_token}: {out}"
                                ),
                            );
                        }
                        AgentReply::Ok(_, _) => {
                            bucket_cell::buggify::probe("sqlite_stale_writer_fenced");
                        }
                        _ => {}
                    }
                }
                op_verify_sqlite(st, idx);
            }
            AgentReply::Ok(_, out) => {
                if is_hard_corruption(&out) {
                    chaos_fail("take_sqlite_corrupt", &format!("h{new_host} {cid}: {out}"));
                }
                bucket_cell::buggify::probe("op_take_sqlite_err");
            }
            _ => {}
        }
    }

    fn op_sqlite_version_fork(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        if st.sqlite_cells.is_empty() || st.sqlite_cells.len() >= 3 {
            return;
        }
        let idx = rng.range(st.sqlite_cells.len());
        let host = st.sqlite_cells[idx].owner;
        if !up[host] {
            return;
        }
        let cid = st.sqlite_cells[idx].id.clone();
        let min_r = st.sqlite_cells[idx].min_synced_rows;
        let next_r = st.sqlite_cells[idx].next_row;
        let vcmd = format!("/bin/cladefsctl --timeout 2 version {cid}");
        let AgentReply::Ok(0, vout) = agent_exec(&st.hosts[host], 1500, &vcmd) else {
            return;
        };
        let Some(vid) = extract_version_id(&vout) else {
            return;
        };
        let fcmd = format!("/bin/cladefsctl --timeout 2 fork-version {cid} {vid}");
        if let AgentReply::Ok(0, fout) = agent_exec(&st.hosts[host], 1500, &fcmd)
            && let Some(fid) = extract_cell_id(&fout)
        {
            bucket_cell::buggify::probe("op_sqlite_fork_ok");
            st.note(format!("sqlite_fork h{host} {cid}@{vid} -> {fid}"));
            let new_idx = st.sqlite_cells.len();
            st.sqlite_cells.push(SqliteCellModel {
                id: fid,
                owner: host,
                token: 1,
                next_row: next_r,
                min_synced_rows: min_r,
            });
            op_verify_sqlite(st, new_idx);
        }
    }

    fn op_memory_concurrent_race(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        const MEM_BYTES: usize = 1024 * 1024;
        if st.mem_cells.is_empty() {
            op_memory_step(st, rng, up);
            return;
        }
        let idx = rng.range(st.mem_cells.len());
        let host = st.mem_cells[idx].owner;
        if !up[host] {
            return;
        }
        let mid = st.mem_cells[idx].id.clone();
        let sock = format!("/run/cladefsd/cmrace-{}.sock", st.op_seq);
        let fifo = format!("/tmp/cmrace-{}.fifo", st.op_seq);
        let seed = 6000 + st.op_seq;
        let host_addr = st.hosts[host].clone();
        let peer_addr = st.peer_addrs[1 - host];
        let is_eph = st.mem_cells[idx].ephemeral;

        let vmm_cmd = format!(
            "rm -f {sock} {fifo} && mkfifo {fifo} && \
             /bin/cladefs-memory-driver serve-memory {GRPC_SOCK_PATH} {mid} {sock} && \
             ( /bin/cladefs-memory-driver vmm-session {sock} {MEM_BYTES} {fifo} --eager & \
               VPID=$!; \
               printf 'store s0 30 4 {seed} race\\npersist p0\\nverify v0 30 4 {seed} race\\nclose c0\\n' > {fifo}; \
               wait $VPID ); \
             RC=$?; rm -f {sock} {fifo}; exit $RC"
        );
        let side_cmd = if is_eph && rng.chance(50) {
            format!("/bin/cladefsctl --timeout 2 promote-ephemeral {mid}")
        } else if is_eph && up[1 - host] {
            format!(
                "/bin/cladefsctl --timeout 2 migrate-ephemeral {mid} {peer_addr} && \
                 /bin/cladefsctl --timeout 2 abort-ephemeral-migration {mid}"
            )
        } else {
            "/bin/cladefsctl --timeout 1 shrink-memory 0".to_owned()
        };
        let is_promote = side_cmd.contains("promote-ephemeral");
        let a2 = host_addr.clone();
        let t1 = std::thread::spawn(move || agent_exec(&host_addr, 1800, &vmm_cmd));
        let t2 = std::thread::spawn(move || agent_exec(&a2, 1800, &side_cmd));
        let r_vmm = t1.join().unwrap_or(AgentReply::Unreachable);
        let r_side = t2.join().unwrap_or(AgentReply::Unreachable);
        bucket_cell::buggify::probe("op_mem_concurrent_race");
        if let AgentReply::Ok(_, out) = r_vmm
            && is_hard_corruption(&out)
        {
            chaos_fail("mem_concurrent_race_corrupt", &format!("h{host} {mid}: {out}"));
        }
        if let AgentReply::Ok(0, _) = r_side
            && is_promote
        {
            st.mem_cells[idx].ephemeral = false;
            st.promotions += 1;
            bucket_cell::buggify::probe("op_mem_live_promote_ok");
        }
    }

    fn op_tenant_share_shred(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        let Some(host) = st.pick_live_host(up, rng) else {
            return;
        };
        // If we have a tenant-0 disk cell, version it, share it, cross-tenant fork it into
        // tenant 2 (persistent or ephemeral), then unshare + shred tenant 2 + run GC!
        let share_part = if !st.disk_cells.is_empty() {
            let idx = rng.range(st.disk_cells.len());
            if st.disk_cells[idx].owner == host {
                let cid = st.disk_cells[idx].id.clone();
                let eph = if rng.chance(50) { "--ephemeral " } else { "" };
                format!(
                    "V0=$(/bin/cladefsctl --timeout 1 version {cid} 2>/dev/null | awk '{{print $NF}}'); \
                     if [ -n \"$V0\" ]; then \
                       /bin/cladefsctl --timeout 1 share {cid} \"$V0\" >/dev/null 2>&1 || true; \
                       /bin/cladefsctl --timeout 1 fork-version {eph}--tenant 2 {cid} \"$V0\" >/dev/null 2>&1 || true; \
                       /bin/cladefsctl --timeout 1 unshare {cid} \"$V0\" >/dev/null 2>&1 || true; \
                     fi; "
                )
            } else {
                String::new()
            }
        } else {
            String::new()
        };
        let cmd = format!(
            "/bin/cladefsctl --timeout 1 grant 2 >/dev/null 2>&1 || true; \
             {share_part}\
             C2=$(/bin/cladefsctl --timeout 1 create --tenant 2 8388608 2>/dev/null | awk '{{print $1}}'); \
             if [ -n \"$C2\" ]; then \
               /bin/cladefsctl --timeout 1 version \"$C2\" >/dev/null 2>&1 || true; \
             fi; \
             /bin/cladefsctl --timeout 1 revoke 2 >/dev/null 2>&1 || true; \
             /bin/cladefsctl --timeout 2 shred-tenant 2 >/dev/null 2>&1 || true"
        );
        if let AgentReply::Ok(_, out) = agent_exec(&st.hosts[host], 1800, &cmd)
            && is_hard_corruption(&out)
        {
            chaos_fail("tenant_shred_corrupt", &format!("h{host}: {out}"));
        }
        bucket_cell::buggify::probe("op_tenant_share_shred");
        if up[1 - host] {
            let _ = agent_exec(&st.hosts[1 - host], 1500, "/bin/cladefs-gc s3://cladefs");
            st.gc_runs += 1;
        }
    }

    fn op_ephemeral_multihop(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        // Multi-hop ephemeral migration: write -> migrate hA->hB -> handover -> write on hB ->
        // either migrate BACK hB->hA or promote on hB -> verify!
        if st.eph_cells.is_empty() || !up[0] || !up[1] {
            return;
        }
        let idx = rng.range(st.eph_cells.len());
        if st.eph_cells[idx].migrating_to.is_some() || st.eph_cells[idx].prepare_token.is_some() {
            op_ephemeral_step(st, rng, up);
            return;
        }
        let src = st.eph_cells[idx].owner;
        let dst = 1 - src;
        let eid = st.eph_cells[idx].id.clone();
        let peer_dst = st.peer_addrs[dst];
        let seed1 = 9100 + st.op_seq;
        // Write + migrate + handover in tight sequence (nemesis can crash/partition mid-handover!)
        let cmd1 = format!(
            "/bin/cladefs-rewind-driver extent-write {VMS_SOCK_PATH} {eid} \
             --count 1 --blocks 2 --mode ordered --seed {seed1} --tag mh1 && \
             /bin/cladefsctl --timeout 2 migrate-ephemeral {eid} {peer_dst} && \
             /bin/cladefsctl --timeout 2 hand-over-ephemeral {eid}"
        );
        match agent_exec(&st.hosts[src], 1800, &cmd1) {
            AgentReply::Ok(0, out) => {
                let (any_c, _) = parse_commit_acks(&out);
                if let Some(c) = any_c {
                    st.eph_cells[idx].max_commits = st.eph_cells[idx].max_commits.max(c);
                    st.eph_cells[idx].min_commits = st.eph_cells[idx].min_commits.max(c);
                }
                st.eph_cells[idx].owner = dst;
                st.migrations += 1;
                bucket_cell::buggify::probe("op_eph_multihop_1_ok");
                // Hop 2: write on dst, verify, then migrate BACK to src!
                let seed2 = 9500 + st.op_seq;
                let peer_src = st.peer_addrs[src];
                let cmd2 = format!(
                    "/bin/cladefs-rewind-driver extent-verify {VMS_SOCK_PATH} {eid} --min-commits {} && \
                     /bin/cladefs-rewind-driver extent-write {VMS_SOCK_PATH} {eid} \
                     --count 1 --blocks 2 --mode ordered --seed {seed2} --tag mh2 && \
                     /bin/cladefsctl --timeout 2 migrate-ephemeral {eid} {peer_src} && \
                     /bin/cladefsctl --timeout 2 hand-over-ephemeral {eid}",
                    st.eph_cells[idx].min_commits
                );
                match agent_exec(&st.hosts[dst], 1800, &cmd2) {
                    AgentReply::Ok(0, out2) => {
                        let (any_c2, _) = parse_commit_acks(&out2);
                        if let Some(c2) = any_c2 {
                            st.eph_cells[idx].max_commits = st.eph_cells[idx].max_commits.max(c2);
                            st.eph_cells[idx].min_commits = st.eph_cells[idx].min_commits.max(c2);
                        }
                        st.eph_cells[idx].owner = src;
                        st.migrations += 1;
                        bucket_cell::buggify::probe("op_eph_multihop_2_ok");
                        st.note(format!("multihop {eid} h{src}->h{dst}->h{src}"));
                    }
                    AgentReply::Ok(_, out2) => {
                        if is_hard_corruption(&out2) {
                            chaos_fail(
                                "multihop_corrupt",
                                &format!("h{dst} {eid} after hop1: {out2}"),
                            );
                        }
                        bucket_cell::buggify::probe("op_eph_multihop_2_err");
                    }
                    _ => {}
                }
            }
            AgentReply::Ok(_, out) => {
                if is_hard_corruption(&out) {
                    chaos_fail("multihop1_corrupt", &format!("h{src} {eid}: {out}"));
                }
                bucket_cell::buggify::probe("op_eph_multihop_1_err");
            }
            _ => {}
        }
    }

    fn op_import_ext4(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        let Some(host) = st.pick_live_host(up, rng) else {
            return;
        };
        let seq = st.op_seq;
        // Build a small valid tar with files + symlink + hardlink and import via real mke2fs!
        let cmd = format!(
            "D=/tmp/imp{seq}; T=/tmp/imp{seq}.tar; rm -rf $D $T && mkdir -p $D/sub && \
             echo hello-{seq} > $D/sub/a.txt && ln $D/sub/a.txt $D/sub/b.txt && \
             ln -s a.txt $D/sub/link.txt && \
             busybox tar -cf $T -C $D . && \
             OUT=$(/bin/cladefsctl --timeout 2 import --fs ext4 --version 8388608 $T 2>&1); RC=$?; \
             rm -rf $D $T; printf '%s\\n' \"$OUT\"; exit $RC"
        );
        match agent_exec(&st.hosts[host], 1800, &cmd) {
            AgentReply::Ok(0, out) => {
                bucket_cell::buggify::probe("op_import_ext4_ok");
                // Also fork the imported version onto the OTHER host (cross-bucket when multi-bucket!)
                let last = out.trim().lines().last().unwrap_or("");
                let mut parts = last.split_whitespace();
                if let (Some(c), Some(v)) = (parts.next(), parts.next())
                    && c.contains('/')
                {
                    let peer = 1 - host;
                    if up[peer] {
                        let fcmd =
                            format!("/bin/cladefsctl --timeout 2 fork-version --ephemeral {c} {v}");
                        if let AgentReply::Ok(0, _) = agent_exec(&st.hosts[peer], 1500, &fcmd) {
                            bucket_cell::buggify::probe("op_cross_bucket_ext4_fork_ok");
                        }
                    }
                }
            }
            AgentReply::Ok(_, out) => {
                if is_hard_corruption(&out) {
                    chaos_fail("import_ext4_corrupt", &format!("h{host}: {out}"));
                }
                bucket_cell::buggify::probe("op_import_ext4_err");
            }
            _ => {}
        }
    }

    fn op_kms_rotate(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        // Live master-key rotation across both hosts when CLADEFS_MASTER_KEY_FILE=/data/master.keys!
        const K1: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        const K2: &str = "a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0";
        if !up[0] || !up[1] {
            return;
        }
        let (first, second) = if rng.chance(50) { (K2, K1) } else { (K1, K2) };
        let add_cmd = format!(
            "if [ -f /data/master.keys ]; then \
               printf '{first}\\n{second}\\n' > /data/master.keys && sync && \
               /bin/cladefsctl --timeout 2 kms reload; \
             fi"
        );
        // Chaos, best effort: a host down or a cell gone already is the state the oracle tracks.
        let _ = agent_exec(&st.hosts[0], 1400, &add_cmd);
        // Chaos, best effort: a host down or a cell gone already is the state the oracle tracks.
        let _ = agent_exec(&st.hosts[1], 1400, &add_cmd);
        let rot_cmd = "if [ -f /data/master.keys ]; then \
                         CLADEFS_MASTER_KEY_FILE=/data/master.keys /bin/cladefs-gc s3://cladefs --rotate-master-key; \
                       fi";
        match agent_exec(&st.hosts[0], 1800, rot_cmd) {
            AgentReply::Ok(0, _) => {
                bucket_cell::buggify::probe("op_kms_rotate_ok");
            }
            AgentReply::Ok(_, out) => {
                if is_hard_corruption(&out) {
                    chaos_fail("kms_rotate_corrupt", &out);
                }
                bucket_cell::buggify::probe("op_kms_rotate_err");
            }
            _ => {}
        }
    }

    fn op_extent_pressure(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        if st.disk_cells.is_empty() {
            return;
        }
        let idx = rng.range(st.disk_cells.len());
        let host = st.disk_cells[idx].owner;
        if !up[host] {
            return;
        }
        let cid = st.disk_cells[idx].id.clone();
        let seed = 7000 + st.op_seq;
        let tag = format!("pr{}", st.op_seq);
        let cmd = format!(
            "/bin/cladefs-rewind-driver extent-pressure {VMS_SOCK_PATH} {cid} \
             --target-commits 4 --blocks 4 --free-window 2 --seed {seed} --tag {tag} --upload-every 2"
        );
        match agent_exec(&st.hosts[host], 1800, &cmd) {
            AgentReply::Ok(0, _) => {
                st.disk_cells[idx].min_uploaded += 4;
                st.disk_cells[idx].max_acked += 4;
                st.total_commits += 4;
                bucket_cell::buggify::probe("op_extent_pressure_ok");
            }
            AgentReply::Ok(_, out) => {
                if is_hard_corruption(&out) {
                    chaos_fail("pressure_corrupt", &format!("h{host} {cid}: {out}"));
                }
                st.disk_cells[idx].max_acked += 4;
                bucket_cell::buggify::probe("op_extent_pressure_err");
            }
            _ => {
                st.disk_cells[idx].max_acked += 4;
            }
        }
    }

    // -------------------------------------------------------------------------
    // Suite: stream_block (BlockDevice linearizability + GUEST_STREAM fuzzer)
    // -------------------------------------------------------------------------

    fn block_state_hashes(bytes: &[u8]) -> (usize, Vec<String>) {
        let mut hashes = Vec::new();
        for chunk in bytes.chunks(BLOCK_SIZE) {
            hashes.push(format!("{:016x}", fnv1a64(chunk)));
        }
        (bytes.len(), hashes)
    }

    fn parse_block_state_line(out: &str) -> Option<(usize, Vec<String>)> {
        for line in out.lines() {
            if !line.starts_with("BLOCK_STATE ") {
                continue;
            }
            let mut sz = None;
            let mut blocks = None;
            for tok in line.split_whitespace() {
                if let Some(v) = tok.strip_prefix("size=") {
                    // Cut short (the agent caps output at 64 KiB): no state, as none printed.
                    sz = v.parse::<usize>().ok();
                } else if let Some(v) = tok.strip_prefix("blocks=") {
                    blocks = Some(if v.is_empty() {
                        Vec::new()
                    } else {
                        v.split(',').map(str::to_owned).collect()
                    });
                }
            }
            if let (Some(s), Some(b)) = (sz, blocks) {
                return Some((s, b));
            }
        }
        None
    }

    fn apply_shadow_write(base: &[u8], offset: usize, len: usize, seed: u64) -> Vec<u8> {
        let mut next = base.to_vec();
        let end = offset + len;
        if next.len() < end {
            next.resize(end, 0);
        }
        let pat = fill_block_pattern(offset, len, seed);
        next[offset..end].copy_from_slice(&pat);
        next
    }

    fn apply_shadow_discard(base: &[u8], offset: usize, len: usize) -> Vec<u8> {
        let mut next = base.to_vec();
        if offset < next.len() {
            let end = (offset + len).min(next.len());
            next[offset..end].fill(0);
        }
        next
    }

    fn apply_shadow_resize(base: &[u8], new_size: usize) -> Vec<u8> {
        let mut next = base.to_vec();
        next.resize(new_size, 0);
        next
    }

    fn op_verify_block(st: &mut OracleState, idx: usize) {
        let owner = st.block_cells[idx].owner;
        let cid = st.block_cells[idx].id.clone();
        let cmd = format!("/bin/cladefs-rewind-driver block-op {VMS_SOCK_PATH} {cid} read-hash");
        match agent_exec(&st.hosts[owner], 1600, &cmd) {
            AgentReply::Ok(0, out) => {
                if let Some((got_sz, got_hashes)) = parse_block_state_line(&out) {
                    let matching: Vec<Vec<u8>> = st.block_cells[idx]
                        .possible_states
                        .iter()
                        .filter(|cand| block_state_hashes(cand) == (got_sz, got_hashes.clone()))
                        .cloned()
                        .collect();
                    if matching.is_empty() {
                        let expected_sizes: Vec<usize> =
                            st.block_cells[idx].possible_states.iter().map(Vec::len).collect();
                        chaos_fail(
                            "block_linearizability_violation",
                            &format!(
                                "h{owner} {cid}: got size={got_sz} hashes={:?} matched NONE of {} \
                                 expected states (sizes={expected_sizes:?}); recent={:?}",
                                &got_hashes[..got_hashes.len().min(8)],
                                st.block_cells[idx].possible_states.len(),
                                st.recent_ops
                            ),
                        );
                    }
                    st.block_cells[idx].possible_states = matching;
                    bucket_cell::buggify::probe("op_verify_block_ok");
                }
            }
            AgentReply::Ok(_, out) => {
                if is_hard_corruption(&out) {
                    chaos_fail("verify_block_corrupt", &format!("h{owner} {cid}: {out}"));
                }
                bucket_cell::buggify::probe("op_verify_block_err");
            }
            _ => {}
        }
    }

    fn op_create_block_cell(st: &mut OracleState, host: usize) {
        let cmd = "/bin/cladefsctl --timeout 1 create 8388608";
        if let AgentReply::Ok(0, out) = agent_exec(&st.hosts[host], 1200, cmd)
            && let Some(cid) = extract_cell_id(&out)
        {
            // Initialize BlockDevice cleanly with an initial 64 KiB write+flush so it has a real
            // CLADEBLK root from birth.
            let seed = 30_000 + st.op_seq;
            let init_cmd = format!(
                "/bin/cladefs-rewind-driver block-op {VMS_SOCK_PATH} {cid} write 0 16384 {seed}"
            );
            if let AgentReply::Ok(0, _) = agent_exec(&st.hosts[host], 1500, &init_cmd) {
                let init_bytes = apply_shadow_write(&[], 0, 16384, seed);
                bucket_cell::buggify::probe("op_create_block_ok");
                st.note(format!("create_block h{host} -> {cid}"));
                st.block_cells.push(BlockCellModel {
                    id: cid,
                    owner: host,
                    token: 1,
                    possible_states: vec![init_bytes],
                    stale_hosts: Vec::new(),
                });
            }
        }
    }

    fn op_block_step(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        if st.block_cells.is_empty() || (st.block_cells.len() < 2 && rng.chance(20)) {
            if let Some(h) = st.pick_live_host(up, rng) {
                op_create_block_cell(st, h);
                return;
            }
        }
        if st.block_cells.is_empty() {
            return;
        }
        let idx = rng.range(st.block_cells.len());
        // If we accumulated >4 ambiguous states from crashes, resolve first via verify.
        if st.block_cells[idx].possible_states.len() > 4 {
            if up[st.block_cells[idx].owner] {
                op_verify_block(st, idx);
            }
            return;
        }
        let owner = st.block_cells[idx].owner;
        let peer = 1 - owner;
        let cid = st.block_cells[idx].id.clone();

        match rng.range(8) {
            0 | 1 => {
                // Direct write + flush (including unaligned and cross-chunk offsets!)
                if !up[owner] {
                    return;
                }
                let off = (rng.range(48) * 4096) + if rng.chance(30) { 512 } else { 0 };
                let len = (1 + rng.range(8)) * 4096;
                let seed = 40_000 + st.op_seq;
                let cmd = format!(
                    "/bin/cladefs-rewind-driver block-op {VMS_SOCK_PATH} {cid} write {off} {len} {seed}"
                );
                let next_states: Vec<Vec<u8>> = st.block_cells[idx]
                    .possible_states
                    .iter()
                    .map(|s| apply_shadow_write(s, off, len, seed))
                    .collect();
                match agent_exec(&st.hosts[owner], 1600, &cmd) {
                    AgentReply::Ok(0, _) => {
                        st.block_cells[idx].possible_states = next_states;
                        st.total_commits += 1;
                        bucket_cell::buggify::probe("op_block_write_ok");
                    }
                    AgentReply::Ok(_, out) => {
                        if is_hard_corruption(&out) {
                            chaos_fail("block_write_corrupt", &format!("h{owner} {cid}: {out}"));
                        }
                        for ns in next_states {
                            if !st.block_cells[idx].possible_states.contains(&ns) {
                                st.block_cells[idx].possible_states.push(ns);
                            }
                        }
                        bucket_cell::buggify::probe("op_block_write_err");
                    }
                    _ => {
                        for ns in next_states {
                            if !st.block_cells[idx].possible_states.contains(&ns) {
                                st.block_cells[idx].possible_states.push(ns);
                            }
                        }
                    }
                }
            }
            2 => {
                // Multi-chunk stage() + write() + atomic flush()
                if !up[owner] {
                    return;
                }
                let off1 = rng.range(32) * 4096;
                let len1 = (1 + rng.range(4)) * 4096;
                let seed1 = 41_000 + st.op_seq;
                let off2 = rng.range(32) * 4096;
                let len2 = (1 + rng.range(4)) * 4096;
                let seed2 = 42_000 + st.op_seq;
                let cmd = format!(
                    "/bin/cladefs-rewind-driver block-op {VMS_SOCK_PATH} {cid} stage-commit \
                     {off1} {len1} {seed1} {off2} {len2} {seed2}"
                );
                let next_states: Vec<Vec<u8>> = st.block_cells[idx]
                    .possible_states
                    .iter()
                    .map(|s| {
                        let mid = apply_shadow_write(s, off1, len1, seed1);
                        apply_shadow_write(&mid, off2, len2, seed2)
                    })
                    .collect();
                match agent_exec(&st.hosts[owner], 1600, &cmd) {
                    AgentReply::Ok(0, _) => {
                        st.block_cells[idx].possible_states = next_states;
                        st.total_commits += 1;
                        bucket_cell::buggify::probe("op_block_stage_commit_ok");
                    }
                    AgentReply::Ok(_, out) => {
                        if is_hard_corruption(&out) {
                            chaos_fail("block_stage_corrupt", &format!("h{owner} {cid}: {out}"));
                        }
                        for ns in next_states {
                            if !st.block_cells[idx].possible_states.contains(&ns) {
                                st.block_cells[idx].possible_states.push(ns);
                            }
                        }
                    }
                    _ => {
                        for ns in next_states {
                            if !st.block_cells[idx].possible_states.contains(&ns) {
                                st.block_cells[idx].possible_states.push(ns);
                            }
                        }
                    }
                }
            }
            3 => {
                // stage() + abort_staged(): MUST leave committed bytes completely unchanged!
                if !up[owner] {
                    return;
                }
                let off = rng.range(24) * 4096;
                let len = (1 + rng.range(4)) * 4096;
                let seed = 43_000 + st.op_seq;
                let cmd = format!(
                    "/bin/cladefs-rewind-driver block-op {VMS_SOCK_PATH} {cid} stage-abort \
                     {off} {len} {seed}"
                );
                match agent_exec(&st.hosts[owner], 1600, &cmd) {
                    AgentReply::Ok(0, _) => {
                        bucket_cell::buggify::probe("op_block_stage_abort_ok");
                    }
                    AgentReply::Ok(_, out) => {
                        if is_hard_corruption(&out) {
                            chaos_fail("block_abort_corrupt", &format!("h{owner} {cid}: {out}"));
                        }
                    }
                    _ => {}
                }
            }
            4 => {
                // discard() + flush()
                if !up[owner] {
                    return;
                }
                let off = rng.range(32) * 4096;
                let len = (1 + rng.range(6)) * 4096;
                let cmd = format!(
                    "/bin/cladefs-rewind-driver block-op {VMS_SOCK_PATH} {cid} discard {off} {len}"
                );
                let next_states: Vec<Vec<u8>> = st.block_cells[idx]
                    .possible_states
                    .iter()
                    .map(|s| apply_shadow_discard(s, off, len))
                    .collect();
                match agent_exec(&st.hosts[owner], 1600, &cmd) {
                    AgentReply::Ok(0, _) => {
                        st.block_cells[idx].possible_states = next_states;
                        st.total_commits += 1;
                        bucket_cell::buggify::probe("op_block_discard_ok");
                    }
                    AgentReply::Ok(_, out) => {
                        if is_hard_corruption(&out) {
                            chaos_fail("block_discard_corrupt", &format!("h{owner} {cid}: {out}"));
                        }
                        for ns in next_states {
                            if !st.block_cells[idx].possible_states.contains(&ns) {
                                st.block_cells[idx].possible_states.push(ns);
                            }
                        }
                    }
                    _ => {
                        for ns in next_states {
                            if !st.block_cells[idx].possible_states.contains(&ns) {
                                st.block_cells[idx].possible_states.push(ns);
                            }
                        }
                    }
                }
            }
            5 => {
                // resize() (both grow and shrink!) + flush()
                if !up[owner] {
                    return;
                }
                let new_sz = (1 + rng.range(48)) * 4096;
                let cmd = format!(
                    "/bin/cladefs-rewind-driver block-op {VMS_SOCK_PATH} {cid} resize {new_sz}"
                );
                let next_states: Vec<Vec<u8>> = st.block_cells[idx]
                    .possible_states
                    .iter()
                    .map(|s| apply_shadow_resize(s, new_sz))
                    .collect();
                match agent_exec(&st.hosts[owner], 1600, &cmd) {
                    AgentReply::Ok(0, _) => {
                        st.block_cells[idx].possible_states = next_states;
                        st.total_commits += 1;
                        bucket_cell::buggify::probe("op_block_resize_ok");
                    }
                    AgentReply::Ok(_, out) => {
                        if is_hard_corruption(&out) {
                            chaos_fail("block_resize_corrupt", &format!("h{owner} {cid}: {out}"));
                        }
                        for ns in next_states {
                            if !st.block_cells[idx].possible_states.contains(&ns) {
                                st.block_cells[idx].possible_states.push(ns);
                            }
                        }
                    }
                    _ => {
                        for ns in next_states {
                            if !st.block_cells[idx].possible_states.contains(&ns) {
                                st.block_cells[idx].possible_states.push(ns);
                            }
                        }
                    }
                }
            }
            6 => {
                // Cross-host takeover (`take` at token+1) + immediate byte-for-byte verification!
                if !up[peer] {
                    if up[owner] {
                        op_verify_block(st, idx);
                    }
                    return;
                }
                if up[owner] {
                    // Chaos, best effort: a host down or a cell gone already is the state the
                    // oracle tracks.
                    let _ = agent_exec(
                        &st.hosts[owner],
                        1200,
                        &format!("/bin/cladefsctl --timeout 1 sync {cid}"),
                    );
                }
                if st.block_cells[idx].stale_hosts.contains(&peer) {
                    // Chaos, best effort: a host down or a cell gone already is the state the
                    // oracle tracks.
                    let _ = agent_exec(
                        &st.hosts[peer],
                        900,
                        &format!("/bin/cladefsctl --timeout 1 drop {cid}"),
                    );
                    st.block_cells[idx].stale_hosts.retain(|&h| h != peer);
                }
                let new_tok = st.block_cells[idx].token + 1;
                let tcmd = format!("/bin/cladefsctl --timeout 2 take 8388608 {cid} {new_tok}");
                if let AgentReply::Ok(0, _) = agent_exec(&st.hosts[peer], 1600, &tcmd) {
                    st.block_cells[idx].owner = peer;
                    st.block_cells[idx].token = new_tok;
                    if !st.block_cells[idx].stale_hosts.contains(&owner) {
                        st.block_cells[idx].stale_hosts.push(owner);
                    }
                    st.takeovers += 1;
                    bucket_cell::buggify::probe("op_block_take_ok");
                    op_verify_block(st, idx);
                }
            }
            _ => {
                if up[owner] {
                    op_verify_block(st, idx);
                }
            }
        }
    }

    fn op_stream_fuzz(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        if st.disk_cells.is_empty() {
            if let Some(h) = st.pick_live_host(up, rng) {
                op_create_disk(st, h);
            }
            return;
        }
        let idx = rng.range(st.disk_cells.len());
        let owner = st.disk_cells[idx].owner;
        if !up[owner] {
            return;
        }
        let cid = st.disk_cells[idx].id.clone();
        let seed = 50_000 + st.op_seq;
        // Run stream-fuzz on a freshly created dedicated disk cell so its custom root does not
        // collide with extent-write's v1|commits=... manifest format.
        let cmd = format!(
            "SC=$(/bin/cladefsctl --timeout 1 create 8388608 2>/dev/null | awk '{{print $1}}'); \
             if [ -n \"$SC\" ]; then \
               /bin/cladefs-rewind-driver stream-fuzz {VMS_SOCK_PATH} \"$SC\" --seed {seed} --rounds 4; \
               RC=$?; \
               /bin/cladefsctl --timeout 1 delete \"$SC\" >/dev/null 2>&1 || true; \
               exit $RC; \
             fi; exit 0"
        );
        match agent_exec(&st.hosts[owner], 1800, &cmd) {
            AgentReply::Ok(0, _) => {
                bucket_cell::buggify::probe("op_stream_fuzz_ok");
                st.note(format!("stream_fuzz h{owner} seed={seed} (ref {cid})"));
            }
            AgentReply::Ok(_, out) => {
                if is_hard_corruption(&out) {
                    chaos_fail("stream_fuzz_corrupt", &format!("h{owner}: {out}"));
                }
                bucket_cell::buggify::probe("op_stream_fuzz_err");
            }
            _ => bucket_cell::buggify::probe("op_stream_fuzz_net"),
        }
    }

    // -------------------------------------------------------------------------
    // Suite: import_fuzz (ext4, xfs, raw, import-memory + hostile tars)
    // -------------------------------------------------------------------------

    fn op_import_fuzz_step(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        let Some(host) = st.pick_live_host(up, rng) else {
            return;
        };
        let seq = st.op_seq;
        let roll = rng.range(100);
        if roll < 52 {
            // ext4 import with diverse valid & adversarial tarballs + BlockDevice::check()!
            let kinds = [
                "valid-ext4",
                "xattrs",
                "symlinks",
                "hardlinks",
                "whiteouts",
                "special-names",
                "sparse",
                "sparse-huge",
                "oci-adversarial",
                "hostile-trunc",
            ];
            let kind = kinds[rng.range(kinds.len())];
            let eph = if rng.chance(30) { "--ephemeral " } else { "" };
            let ver = if eph.is_empty() && rng.chance(50) { "--version " } else { "" };
            let timeout = if rng.chance(15) { "0.15" } else { "2" };
            let cmd = format!(
                "T=/tmp/impfuzz-{seq}.src; rm -rf $T && \
                 /bin/cladefs-rewind-driver import-gen $T --kind {kind} --seed {seq} >/dev/null && \
                 OUT=$(/bin/cladefsctl --timeout {timeout} import --fs ext4 {eph}{ver}8388608 $T 2>&1); \
                 RC=$?; rm -rf $T; \
                 if [ $RC -eq 0 ]; then \
                   CID=$(printf '%s\\n' \"$OUT\" | tail -n 1 | awk '{{print $1}}'); \
                   if [ -n \"$CID\" ]; then \
                     /bin/cladefs-rewind-driver block-op {VMS_SOCK_PATH} \"$CID\" read-hash --ro-only || exit 99; \
                     /bin/cladefsctl --timeout 1 stat \"$CID\" >/dev/null || exit 98; \
                     /bin/cladefsctl --timeout 1 delete \"$CID\" >/dev/null 2>&1 || true; \
                   fi; \
                 fi; \
                 printf '%s\\n' \"$OUT\"; exit $RC"
            );
            match agent_exec(&st.hosts[host], 2200, &cmd) {
                AgentReply::Ok(0, _) => {
                    bucket_cell::buggify::probe("op_import_fuzz_ext4_ok");
                    if kind == "hostile-trunc" {
                        chaos_fail(
                            "import_accepted_truncated_tar",
                            &format!("h{host} ext4 import accepted truncated tar!"),
                        );
                    }
                    if kind == "xattrs" {
                        bucket_cell::buggify::probe("op_import_fuzz_xattrs_ok");
                    }
                    if kind == "special-names" {
                        bucket_cell::buggify::probe("op_import_fuzz_special_ok");
                    }
                }
                AgentReply::Ok(rc, out) => {
                    if rc == 99
                        || (rc == 98 && !out.contains("ETIMEDOUT"))
                        || is_hard_corruption(&out)
                    {
                        chaos_fail(
                            "import_ext4_corrupt",
                            &format!("h{host} kind={kind} rc={rc}: {out}"),
                        );
                    }
                    bucket_cell::buggify::probe("op_import_fuzz_ext4_err");
                }
                _ => bucket_cell::buggify::probe("op_import_fuzz_ext4_net"),
            }
        } else if roll < 76 {
            // XFS import (320 MiB sparse image via mkfs.xfs + xfs_db)!
            let kind = if rng.chance(70) { "xfs-valid" } else { "special-names" };
            let cmd = format!(
                "T=/tmp/impfuzz-xfs-{seq}.tar; rm -f $T && \
                 /bin/cladefs-rewind-driver import-gen $T --kind {kind} --seed {seq} >/dev/null && \
                 OUT=$(/bin/cladefsctl --timeout 3 import --fs xfs 335544320 $T 2>&1); \
                 RC=$?; rm -f $T; \
                 if [ $RC -eq 0 ]; then \
                   CID=$(printf '%s\\n' \"$OUT\" | tail -n 1 | awk '{{print $1}}'); \
                   if [ -n \"$CID\" ]; then \
                     /bin/cladefsctl --timeout 1 stat \"$CID\" >/dev/null || exit 98; \
                     /bin/cladefsctl --timeout 1 delete \"$CID\" >/dev/null 2>&1 || true; \
                   fi; \
                 fi; \
                 printf '%s\\n' \"$OUT\"; exit $RC"
            );
            match agent_exec(&st.hosts[host], 2800, &cmd) {
                AgentReply::Ok(0, _) => {
                    bucket_cell::buggify::probe("op_import_fuzz_xfs_ok");
                }
                AgentReply::Ok(rc, out) => {
                    let is_transient_timeout =
                        rc == 98 && (out.contains("ETIMEDOUT") || out.contains("no answer within"));
                    if is_transient_timeout {
                        bucket_cell::buggify::probe("op_import_fuzz_xfs_net");
                    } else if rc == 98 || is_hard_corruption(&out) {
                        chaos_fail(
                            "import_xfs_corrupt",
                            &format!("h{host} kind={kind} rc={rc}: {out}"),
                        );
                    } else {
                        bucket_cell::buggify::probe("op_import_fuzz_xfs_err");
                    }
                }
                _ => bucket_cell::buggify::probe("op_import_fuzz_xfs_net"),
            }
        } else if roll < 90 {
            // Raw disk import + BlockDevice::check()!
            let cmd = format!(
                "R=/tmp/impfuzz-raw-{seq}.img; rm -f $R && \
                 /bin/cladefs-rewind-driver import-gen $R --kind raw-disk --seed {seq} >/dev/null && \
                 OUT=$(/bin/cladefsctl --timeout 2 import --fs raw 8388608 $R 2>&1); \
                 RC=$?; rm -f $R; \
                 if [ $RC -eq 0 ]; then \
                   CID=$(printf '%s\\n' \"$OUT\" | tail -n 1 | awk '{{print $1}}'); \
                   if [ -n \"$CID\" ]; then \
                     /bin/cladefs-rewind-driver block-op {VMS_SOCK_PATH} \"$CID\" read-hash --ro-only || exit 99; \
                     /bin/cladefsctl --timeout 1 delete \"$CID\" >/dev/null 2>&1 || true; \
                   fi; \
                 fi; \
                 printf '%s\\n' \"$OUT\"; exit $RC"
            );
            match agent_exec(&st.hosts[host], 1800, &cmd) {
                AgentReply::Ok(0, _) => bucket_cell::buggify::probe("op_import_fuzz_raw_ok"),
                AgentReply::Ok(rc, out) => {
                    if rc == 99 || is_hard_corruption(&out) {
                        chaos_fail("import_raw_corrupt", &format!("h{host} rc={rc}: {out}"));
                    }
                    bucket_cell::buggify::probe("op_import_fuzz_raw_err");
                }
                _ => {}
            }
        } else {
            // import-memory + stat + delete!
            let cmd = format!(
                "M=/tmp/impfuzz-mem-{seq}.img; rm -f $M && \
                 /bin/cladefs-rewind-driver import-gen $M --kind mem-img --seed {seq} >/dev/null && \
                 OUT=$(/bin/cladefsctl --timeout 2 import-memory $M 2>&1); \
                 RC=$?; rm -f $M; \
                 if [ $RC -eq 0 ]; then \
                   CID=$(printf '%s\\n' \"$OUT\" | tail -n 1 | awk '{{print $1}}'); \
                   if [ -n \"$CID\" ]; then \
                     /bin/cladefsctl --timeout 1 stat \"$CID\" >/dev/null || exit 98; \
                     /bin/cladefsctl --timeout 1 delete \"$CID\" >/dev/null 2>&1 || true; \
                   fi; \
                 fi; \
                 printf '%s\\n' \"$OUT\"; exit $RC"
            );
            match agent_exec(&st.hosts[host], 1800, &cmd) {
                AgentReply::Ok(0, _) => bucket_cell::buggify::probe("op_import_fuzz_mem_ok"),
                AgentReply::Ok(rc, out) => {
                    if (rc == 98 && !out.contains("ETIMEDOUT")) || is_hard_corruption(&out) {
                        chaos_fail("import_mem_corrupt", &format!("h{host} rc={rc}: {out}"));
                    }
                    bucket_cell::buggify::probe("op_import_fuzz_mem_err");
                }
                _ => {}
            }
        }
    }

    // -------------------------------------------------------------------------
    // Suite: storage_chaos (JBOD governance, ENOSPC fill+recovery, live memory)
    // -------------------------------------------------------------------------

    fn op_storage_chaos_step(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        let Some(host) = st.pick_live_host(up, rng) else {
            return;
        };
        let roll = rng.range(100);
        if roll < 30 {
            // JBOD live disk governance: list disks, toggle placement (drain/read_only/read_write),
            // cap, cache-cap, dirty-budget, and restore read_write so future ops don't starve!
            let mode = match rng.range(3) {
                0 => "drain",
                1 => "read_only",
                _ => "read_write",
            };
            let disk_id = if rng.chance(50) { "disk-0" } else { "disk-1" };
            let cap = if rng.chance(50) { "16777216" } else { "none" };
            let cmd = format!(
                "/bin/cladefsctl --timeout 1 disks --json >/dev/null && \
                 /bin/cladefsctl --timeout 1 set-disk {disk_id} --placement {mode} --cap {cap} --cache-cap 4194304 --dirty-budget 4194304 && \
                 /bin/cladefsctl --timeout 1 set-disk {disk_id} --placement read_write --cap none"
            );
            match agent_exec(&st.hosts[host], 1600, &cmd) {
                AgentReply::Ok(0, _) => bucket_cell::buggify::probe("op_jbod_governance_ok"),
                AgentReply::Ok(_, out) => {
                    if is_hard_corruption(&out) {
                        chaos_fail("jbod_governance_corrupt", &format!("h{host}: {out}"));
                    }
                    bucket_cell::buggify::probe("op_jbod_governance_err");
                }
                _ => {}
            }
        } else if roll < 58 {
            // Real tenant disk-limit ENOSPC fill + clean refusal + lift limit + recovery + verify!
            if st.disk_cells.is_empty() {
                op_create_disk(st, host);
                return;
            }
            let idx = rng.range(st.disk_cells.len());
            let owner = st.disk_cells[idx].owner;
            if !up[owner] {
                return;
            }
            let cid = st.disk_cells[idx].id.clone();
            let seed = 60_000 + st.op_seq;
            let tag = format!("enospc{}", st.op_seq);
            let cmd = format!(
                "/bin/cladefsctl --timeout 1 disk-limit 1048576 >/dev/null 2>&1 || true; \
                 /bin/cladefsctl --timeout 1 disk-weight 0 150 >/dev/null 2>&1 || true; \
                 /bin/cladefs-rewind-driver extent-write {VMS_SOCK_PATH} {cid} \
                   --count 6 --blocks 16 --mode ordered --seed {seed} --tag {tag} >/dev/null 2>&1 || true; \
                 /bin/cladefsctl --timeout 1 tenant-disk --json >/dev/null 2>&1 || true; \
                 /bin/cladefsctl --timeout 1 disk-limit none && \
                 /bin/cladefsctl --timeout 1 shrink-memory 0 && \
                 /bin/cladefs-rewind-driver extent-verify {VMS_SOCK_PATH} {cid} --min-commits {}",
                st.disk_cells[idx].min_uploaded
            );
            match agent_exec(&st.hosts[owner], 1800, &cmd) {
                AgentReply::Ok(0, _) => {
                    st.disk_cells[idx].max_acked += 6;
                    bucket_cell::buggify::probe("op_enospc_recovery_ok");
                }
                AgentReply::Ok(_, out) => {
                    if is_hard_corruption(&out) {
                        chaos_fail("enospc_recovery_corrupt", &format!("h{owner} {cid}: {out}"));
                    }
                    // Always restore disk-limit none on error path too.
                    let _ = agent_exec(
                        &st.hosts[owner],
                        1000,
                        "/bin/cladefsctl --timeout 1 disk-limit none",
                    );
                    st.disk_cells[idx].max_acked += 6;
                    bucket_cell::buggify::probe("op_enospc_recovery_err");
                }
                _ => {
                    st.disk_cells[idx].max_acked += 6;
                }
            }
        } else if roll < 82 {
            // Live ServeMemory + promote / migrate / shrink-memory race
            op_memory_concurrent_race(st, rng, up);
        } else {
            op_gc_and_housekeeping(st, rng, up);
        }
    }

    // -------------------------------------------------------------------------
    // Suite: uffd_memory (UFFD + uffd-wp ServeMemory + live eviction & migration)
    // -------------------------------------------------------------------------

    fn op_uffd_memory_step(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        const MEM_BYTES: usize = 1024 * 1024;
        if st.mem_cells.is_empty() || (st.mem_cells.len() < 2 && rng.chance(25)) {
            op_memory_step(st, rng, up);
            return;
        }
        let idx = rng.range(st.mem_cells.len());
        let host = st.mem_cells[idx].owner;
        if !up[host] {
            return;
        }
        let mid = st.mem_cells[idx].id.clone();
        let sock = format!("/run/cladefsd/uffd-{}.sock", st.op_seq);
        let fifo = format!("/tmp/uffd-{}.fifo", st.op_seq);
        let seed = 70_000 + st.op_seq;
        let host_addr = st.hosts[host].clone();
        let peer_addr = st.peer_addrs[1 - host];
        let is_eph = st.mem_cells[idx].ephemeral;

        // Uses `--uffd --wp` automatically when `/dev/userfaultfd` exists, else falls back to
        // `--eager` so the suite runs cleanly both before and after CONFIG_USERFAULTFD=y.
        let vmm_cmd = format!(
            "MODE='--eager'; \
             if [ -c /dev/userfaultfd ]; then MODE='--uffd --wp'; echo UFFD_DEVICE_ACTIVE; fi; \
             rm -f {sock} {fifo} && mkfifo {fifo} && \
             /bin/cladefs-memory-driver serve-memory {GRPC_SOCK_PATH} {mid} {sock} && \
             ( /bin/cladefs-memory-driver vmm-session {sock} {MEM_BYTES} {fifo} $MODE & \
               VPID=$!; \
               printf 'hammer h0 0 16 3 {seed} uffd\\npersist p0\\nverify v0 0 16 {} uffd\\nclose c0\\n' > {fifo}; \
               wait $VPID ); \
             RC=$?; rm -f {sock} {fifo}; exit $RC",
            seed + 2
        );
        let side_cmd = match rng.range(3) {
            0 => "/bin/cladefsctl --timeout 1 shrink-memory 0".to_owned(),
            1 if is_eph => format!("/bin/cladefsctl --timeout 2 promote-ephemeral {mid}"),
            _ if is_eph && up[1 - host] => format!(
                "/bin/cladefsctl --timeout 2 migrate-ephemeral {mid} {peer_addr} && \
                 /bin/cladefsctl --timeout 2 abort-ephemeral-migration {mid}"
            ),
            _ => "/bin/cladefsctl --timeout 1 shrink-memory 0".to_owned(),
        };
        let is_promote = side_cmd.contains("promote-ephemeral");
        let a2 = host_addr.clone();
        let t1 = std::thread::spawn(move || agent_exec(&host_addr, 2000, &vmm_cmd));
        let t2 = std::thread::spawn(move || agent_exec(&a2, 2000, &side_cmd));
        let r_vmm = t1.join().unwrap_or(AgentReply::Unreachable);
        let r_side = t2.join().unwrap_or(AgentReply::Unreachable);
        match r_vmm {
            AgentReply::Ok(0, out) => {
                if out.contains("UFFD_DEVICE_ACTIVE") {
                    bucket_cell::buggify::probe("op_uffd_active_ok");
                } else {
                    bucket_cell::buggify::probe("op_uffd_eager_fallback_ok");
                }
            }
            AgentReply::Ok(_, out) => {
                if is_hard_corruption(&out) {
                    chaos_fail("uffd_memory_corrupt", &format!("h{host} {mid}: {out}"));
                }
                bucket_cell::buggify::probe("op_uffd_memory_err");
            }
            _ => {}
        }
        if let AgentReply::Ok(0, _) = r_side
            && is_promote
        {
            st.mem_cells[idx].ephemeral = false;
            st.promotions += 1;
            bucket_cell::buggify::probe("op_uffd_live_promote_ok");
        }
    }

    // -------------------------------------------------------------------------
    // Suite: fdisk_window (F_DISK pmem-window + CommitWorker + UFFD + verify)
    // -------------------------------------------------------------------------

    fn op_fdisk_window_step(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        const MEM_BYTES: usize = 1024 * 1024;
        if st.mem_cells.is_empty() {
            op_memory_step(st, rng, up);
            return;
        }
        let midx = rng.range(st.mem_cells.len());
        let host = st.mem_cells[midx].owner;
        if !up[host] {
            return;
        }
        let mid = st.mem_cells[midx].id.clone();
        let seq = st.op_seq;
        let sock = format!("/run/cladefsd/fdisk-{seq}.sock");
        let seed = 80_000 + seq;
        let host_addr = st.hosts[host].clone();
        // Create a fresh 512 KiB disk cell, attach it to region 1 ("disk0") via ServeMemory +
        // GUEST_STREAM(disk=true), run async COMMIT_DIRTY + sync COMMIT_DIRTY|UPLOADED + UNMAP +
        // full COMMIT, detach, and independently verify the committed BlockDevice bytes!
        let cmd = format!(
            "DC=$(/bin/cladefsctl --timeout 1 create 262144 2>/dev/null | awk '{{print $1}}'); \
             if [ -z \"$DC\" ]; then exit 2; fi; \
             rm -f {sock} && \
             /bin/cladefs-memory-driver serve-memory {GRPC_SOCK_PATH} {mid} {sock} && \
             FOUT=$(/bin/cladefs-memory-driver fdisk-fuzz {sock} {VMS_SOCK_PATH} \"$DC\" {seed} --mem-bytes {MEM_BYTES} --window-bytes 524288 --do-resize 2>&1); \
             FRC=$?; rm -f {sock}; \
             if [ $FRC -ne 0 ]; then \
               /bin/cladefsctl --timeout 1 delete \"$DC\" >/dev/null 2>&1 || true; \
               printf '%s\\n' \"$FOUT\"; exit $FRC; \
             fi; \
             EXP=$(printf '%s\\n' \"$FOUT\" | sed -n 's/.*p0_3=\\([^ ]*\\).*/\\1/p' | tail -n 1); \
             BOUT=$(/bin/cladefs-rewind-driver block-op {VMS_SOCK_PATH} \"$DC\" read-hash --ro-only 2>&1); \
             BRC=$?; \
             /bin/cladefsctl --timeout 1 delete \"$DC\" >/dev/null 2>&1 || true; \
             if [ $BRC -ne 0 ]; then printf 'FDISK_CORRUPT block-op rc=%s: %s\\n' \"$BRC\" \"$BOUT\"; exit 99; fi; \
             GOT=$(printf '%s\\n' \"$BOUT\" | sed -n 's/.*blocks=\\([^ ]*\\).*/\\1/p' | tail -n 1 | cut -d, -f1-4); \
             if [ -n \"$EXP\" ] && [ \"$GOT\" != \"$EXP\" ]; then \
               printf 'FDISK_CORRUPT post-detach mismatch exp=%s got=%s\\n' \"$EXP\" \"$GOT\"; exit 99; \
             fi; \
             printf '%s\\n' \"$FOUT\""
        );
        // Optional concurrent shrink-memory 0 pressure while F_DISK CommitWorker is active!
        let side_handle = if rng.chance(40) {
            let a2 = host_addr.clone();
            Some(std::thread::spawn(move || {
                agent_exec(&a2, 1200, "/bin/cladefsctl --timeout 1 shrink-memory 0")
            }))
        } else {
            None
        };
        let res = agent_exec(&host_addr, 2400, &cmd);
        if let Some(h) = side_handle {
            // Side pressure: its outcome is not the oracle's; the main command's is.
            let _ = h.join();
        }
        match res {
            AgentReply::Ok(0, out) => {
                bucket_cell::buggify::probe("op_fdisk_window_ok");
                if out.contains("wp=true") {
                    bucket_cell::buggify::probe("op_fdisk_window_wp_ok");
                }
            }
            AgentReply::Ok(rc, out) => {
                if rc == 99 || is_hard_corruption(&out) {
                    chaos_fail("fdisk_window_corrupt", &format!("h{host} {mid} rc={rc}: {out}"));
                }
                bucket_cell::buggify::probe("op_fdisk_window_err");
            }
            _ => bucket_cell::buggify::probe("op_fdisk_window_net"),
        }
    }

    // -------------------------------------------------------------------------
    // Suite: hostile_fuzz (hostile wire frames, hostile KMS reload, peers, shred)
    // -------------------------------------------------------------------------

    fn op_hostile_fuzz_step(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        let Some(host) = st.pick_live_host(up, rng) else {
            return;
        };
        let seq = st.op_seq;
        match rng.range(5) {
            0 => {
                // Hostile Unix socket framing + SCM_RIGHTS fds directly at cladefsd's vms.sock!
                let cmd = format!("/bin/cladefs-memory-driver hostile-probe vms {VMS_SOCK_PATH}");
                match agent_exec(&st.hosts[host], 1800, &cmd) {
                    AgentReply::Ok(0, _) => bucket_cell::buggify::probe("op_hostile_vms_ok"),
                    AgentReply::Ok(_, out) => {
                        if is_hard_corruption(&out) {
                            chaos_fail("hostile_vms_corrupt", &format!("h{host}: {out}"));
                        }
                        bucket_cell::buggify::probe("op_hostile_vms_err");
                    }
                    _ => {}
                }
            }
            1 => {
                // Hostile ServeMemory handshake & hostile Persist frames (pipe fd, u64::MAX runs, no fd)!
                if st.mem_cells.is_empty() {
                    op_memory_step(st, rng, up);
                    return;
                }
                let idx = rng.range(st.mem_cells.len());
                let mhost = st.mem_cells[idx].owner;
                if !up[mhost] {
                    return;
                }
                let mid = st.mem_cells[idx].id.clone();
                let target = if rng.chance(50) { "memory" } else { "memory-persist" };
                let sock = format!("/run/cladefsd/hmem-{seq}.sock");
                let cmd = format!(
                    "rm -f {sock} && \
                     /bin/cladefs-memory-driver serve-memory {GRPC_SOCK_PATH} {mid} {sock} && \
                     /bin/cladefs-memory-driver hostile-probe {target} {sock}; \
                     RC=$?; rm -f {sock}; exit $RC"
                );
                match agent_exec(&st.hosts[mhost], 1800, &cmd) {
                    AgentReply::Ok(0, _) => bucket_cell::buggify::probe("op_hostile_mem_ok"),
                    AgentReply::Ok(_, out) => {
                        if is_hard_corruption(&out) {
                            chaos_fail("hostile_mem_corrupt", &format!("h{mhost}: {out}"));
                        }
                        bucket_cell::buggify::probe("op_hostile_mem_err");
                    }
                    _ => {}
                }
            }
            2 => {
                // Hostile KMS reload with malformed / empty / garbage master.keys, then restore valid key!
                const VALID_K: &str =
                    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
                let bad_body = match rng.range(3) {
                    0 => "",
                    1 => "not-a-valid-hex-key\n",
                    _ => "deadbeef\n",
                };
                let cmd = format!(
                    "if [ -f /data/master.keys ]; then \
                       printf '{bad_body}' > /data/master.keys && \
                       /bin/cladefsctl --timeout 1 kms reload >/dev/null 2>&1 && exit 97; \
                       printf '{VALID_K}\\n' > /data/master.keys && \
                       /bin/cladefsctl --timeout 1 kms reload; \
                     fi"
                );
                match agent_exec(&st.hosts[host], 1600, &cmd) {
                    AgentReply::Ok(0, _) => bucket_cell::buggify::probe("op_hostile_kms_ok"),
                    AgentReply::Ok(97, _) => {
                        chaos_fail(
                            "hostile_kms_accepted_bad_key",
                            &format!("h{host} kms reload accepted malformed master.keys!"),
                        );
                    }
                    AgentReply::Ok(_, out) => {
                        if is_hard_corruption(&out) {
                            chaos_fail("hostile_kms_corrupt", &format!("h{host}: {out}"));
                        }
                        bucket_cell::buggify::probe("op_hostile_kms_err");
                    }
                    _ => {}
                }
            }
            3 => {
                // Control-plane cluster ops: set-peers, ephemeral-hosts, stats, cells, shred-cell!
                let cmd = "/bin/cladefsctl --timeout 1 ephemeral-hosts >/dev/null 2>&1 || true; \
                     /bin/cladefsctl --timeout 1 cells >/dev/null 2>&1 || true; \
                     /bin/cladefsctl --timeout 1 stats >/dev/null 2>&1 || true; \
                     /bin/cladefsctl --timeout 1 set-peers 10.0.0.2:7000 10.0.0.3:7000 >/dev/null 2>&1 || true; \
                     SC=$(/bin/cladefsctl --timeout 1 create 8388608 2>/dev/null | awk '{print $1}'); \
                     if [ -n \"$SC\" ]; then \
                       /bin/cladefsctl --timeout 1 shred-cell \"$SC\" >/dev/null 2>&1 || true; \
                     fi";
                if let AgentReply::Ok(_, out) = agent_exec(&st.hosts[host], 1600, cmd)
                    && is_hard_corruption(&out)
                {
                    chaos_fail("hostile_ctrl_corrupt", &format!("h{host}: {out}"));
                }
                bucket_cell::buggify::probe("op_hostile_ctrl_ok");
            }
            _ => op_storage_chaos_step(st, rng, up),
        }
    }

    // -------------------------------------------------------------------------
    // Batch 3 board-bug-driven suites:
    //   security_drain, crash_emfile, fdisk_race, tamper_fuzz, two_bucket_outage
    // -------------------------------------------------------------------------

    fn op_shred_oracle_step(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        let Some(host) = st.pick_live_host(up, rng) else {
            return;
        };
        let seq = st.op_seq;
        let seed = 110_000 + seq;
        match rng.range(3) {
            0 => {
                // Same-host live CellClient held open across synchronous shred-cell!
                let cmd = format!(
                    "C=$(/bin/cladefsctl --timeout 1 create 8388608 2>/dev/null | awk '{{print $1}}'); \
                     if [ -z \"$C\" ]; then exit 2; fi; \
                     /bin/cladefs-rewind-driver shred-oracle {VMS_SOCK_PATH} \"$C\" {seed}"
                );
                match agent_exec(&st.hosts[host], 2400, &cmd) {
                    AgentReply::Ok(0, _) => bucket_cell::buggify::probe("op_shred_cell_oracle_ok"),
                    AgentReply::Ok(2, _) => bucket_cell::buggify::probe("op_shred_cell_oracle_err"),
                    AgentReply::Ok(_, out) => {
                        if is_hard_corruption(&out) {
                            chaos_fail("shred_cell_leak", &format!("h{host}: {out}"));
                        }
                        bucket_cell::buggify::probe("op_shred_cell_oracle_err");
                    }
                    _ => {}
                }
            }
            1 => {
                // Dedicated throwaway tenant: live CellClient held across shred-tenant + peer forget!
                let tenant = 500 + (seq % 128);
                let cmd = format!(
                    "/bin/cladefsctl --timeout 1 grant {tenant} >/dev/null 2>&1 || true; \
                     C=$(/bin/cladefsctl --timeout 1 create --tenant {tenant} 8388608 2>/dev/null | awk '{{print $1}}'); \
                     if [ -z \"$C\" ]; then exit 2; fi; \
                     /bin/cladefs-rewind-driver shred-oracle {VMS_SOCK_PATH} \"$C\" {seed} --tenant {tenant}"
                );
                match agent_exec(&st.hosts[host], 2400, &cmd) {
                    AgentReply::Ok(0, _) => {
                        bucket_cell::buggify::probe("op_shred_tenant_oracle_ok");
                        if up[1 - host] {
                            // Chaos, best effort: a host down or a cell gone already is the state
                            // the oracle tracks.
                            let _ = agent_exec(
                                &st.hosts[1 - host],
                                1200,
                                &format!("/bin/cladefsctl --timeout 1 forget-tenant-keys {tenant}"),
                            );
                        }
                    }
                    AgentReply::Ok(2, _) => {
                        bucket_cell::buggify::probe("op_shred_tenant_oracle_err")
                    }
                    AgentReply::Ok(_, out) => {
                        if is_hard_corruption(&out) {
                            chaos_fail("shred_tenant_leak", &format!("h{host} t={tenant}: {out}"));
                        }
                        bucket_cell::buggify::probe("op_shred_tenant_oracle_err");
                    }
                    _ => {}
                }
            }
            _ => {
                // Promoted ephemeral cell: create --ephemeral -> write -> promote -> live shred-oracle!
                let cmd = format!(
                    "C=$(/bin/cladefsctl --timeout 1 create --ephemeral 8388608 2>/dev/null | awk '{{print $1}}'); \
                     if [ -z \"$C\" ]; then exit 2; fi; \
                     /bin/cladefs-rewind-driver extent-write {VMS_SOCK_PATH} \"$C\" --count 1 --blocks 2 --mode ordered --seed {seed} --tag eph >/dev/null 2>&1 || exit 2; \
                     /bin/cladefsctl --timeout 2 promote \"$C\" >/dev/null 2>&1 || exit 2; \
                     /bin/cladefs-rewind-driver shred-oracle {VMS_SOCK_PATH} \"$C\" {}",
                    seed + 50
                );
                match agent_exec(&st.hosts[host], 2600, &cmd) {
                    AgentReply::Ok(0, _) => {
                        bucket_cell::buggify::probe("op_shred_promoted_oracle_ok")
                    }
                    AgentReply::Ok(2, _) => {
                        bucket_cell::buggify::probe("op_shred_promoted_oracle_err")
                    }
                    AgentReply::Ok(_, out) => {
                        if is_hard_corruption(&out) {
                            chaos_fail("shred_promoted_leak", &format!("h{host}: {out}"));
                        }
                        bucket_cell::buggify::probe("op_shred_promoted_oracle_err");
                    }
                    _ => {}
                }
            }
        }
    }

    fn op_resource_drain_step(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        let Some(host) = st.pick_live_host(up, rng) else {
            return;
        };
        let seq = st.op_seq;
        if rng.chance(60) {
            // Resource conservation oracle: FD / thread / tenant-disk accounting across create+stream+delete bursts.
            let tenant = 900 + (seq % 8);
            let cmd = format!(
                "DPID=$(cat /run/cladefsd/cladefsd.pid 2>/dev/null || true); \
                 if [ -z \"$DPID\" ]; then exit 2; fi; \
                 FD0=$(ls /proc/$DPID/fd 2>/dev/null | wc -l); \
                 TH0=$(awk '/^Threads:/{{print $2}}' /proc/$DPID/status 2>/dev/null || echo 0); \
                 /bin/cladefsctl --timeout 1 grant {tenant} >/dev/null 2>&1 || true; \
                 for k in 1 2 3 4; do \
                   C=$(/bin/cladefsctl --timeout 1 create --tenant {tenant} 8388608 2>/dev/null | awk '{{print $1}}'); \
                   if [ -n \"$C\" ]; then \
                     /bin/cladefs-rewind-driver stream-fuzz {VMS_SOCK_PATH} \"$C\" --seed $(( {seq} * 10 + k )) --rounds 1 >/dev/null 2>&1 || true; \
                     /bin/cladefsctl --timeout 1 delete \"$C\" >/dev/null 2>&1 || true; \
                   fi; \
                 done; \
                 sleep 0.05; \
                 DPID2=$(cat /run/cladefsd/cladefsd.pid 2>/dev/null || true); \
                 if [ \"$DPID\" != \"$DPID2\" ] || [ -z \"$DPID2\" ]; then exit 0; fi; \
                 FD1=$(ls /proc/$DPID2/fd 2>/dev/null | wc -l); \
                 TH1=$(awk '/^Threads:/{{print $2}}' /proc/$DPID2/status 2>/dev/null || echo 0); \
                 TD=$(/bin/cladefsctl --timeout 1 tenant-disk --tenant {tenant} --json 2>/dev/null || true); \
                 FD_DELTA=$((FD1 - FD0)); TH_DELTA=$((TH1 - TH0)); \
                 if [ \"$FD_DELTA\" -gt 96 ] || [ \"$TH_DELTA\" -gt 32 ]; then \
                   printf 'LEAK_CORRUPT fd0=%s fd1=%s th0=%s th1=%s td=%s\\n' \"$FD0\" \"$FD1\" \"$TH0\" \"$TH1\" \"$TD\"; exit 99; \
                 fi; \
                 printf 'RESOURCE_OK fd=%s->%s th=%s->%s\\n' \"$FD0\" \"$FD1\" \"$TH0\" \"$TH1\""
            );
            match agent_exec(&st.hosts[host], 2800, &cmd) {
                AgentReply::Ok(0, _) => bucket_cell::buggify::probe("op_resource_check_ok"),
                AgentReply::Ok(rc, out) => {
                    if rc == 99 || is_hard_corruption(&out) {
                        chaos_fail("resource_leak", &format!("h{host} rc={rc}: {out}"));
                    }
                    bucket_cell::buggify::probe("op_resource_check_err");
                }
                _ => {}
            }
        } else {
            // SIGTERM clean-drain oracle with a stalled/hostile vms.sock client attached (catches 15085, 15171, 15614).
            let cmd = format!(
                "DPID=$(cat /run/cladefsd/cladefsd.pid 2>/dev/null || true); \
                 if [ -z \"$DPID\" ]; then exit 2; fi; \
                 /bin/cladefs-rewind-driver stalled-client {VMS_SOCK_PATH} 4000 >/dev/null 2>&1 & \
                 SPID=$!; sleep 0.04; \
                 kill -TERM \"$DPID\" 2>/dev/null || true; \
                 EXITED=0; \
                 for i in $(seq 1 80); do \
                   if ! kill -0 \"$DPID\" 2>/dev/null; then EXITED=1; break; fi; \
                   sleep 0.05; \
                 done; \
                 kill -KILL \"$SPID\" 2>/dev/null || true; wait \"$SPID\" 2>/dev/null || true; \
                 if [ \"$EXITED\" -eq 0 ]; then \
                   if /bin/cladefs-rewind-driver s3-init 10.0.0.1:9000 cladefs cladefstest cladefstestsecret us-east-1 >/dev/null 2>&1; then \
                     printf 'DRAIN_WEDGE_CORRUPT cladefsd pid=%s did not drain within 4s after SIGTERM with stalled client\\n' \"$DPID\"; exit 99; \
                   fi; \
                   exit 2; \
                 fi; \
                 echo SIGTERM_DRAIN_OK"
            );
            match agent_exec(&st.hosts[host], 5500, &cmd) {
                AgentReply::Ok(0, _) => bucket_cell::buggify::probe("op_sigterm_drain_ok"),
                AgentReply::Ok(rc, out) => {
                    if rc == 99 || is_hard_corruption(&out) {
                        chaos_fail("sigterm_drain_wedge", &format!("h{host} rc={rc}: {out}"));
                    }
                    bucket_cell::buggify::probe("op_sigterm_drain_err");
                }
                _ => {}
            }
        }
    }

    fn op_crash_resume_pair(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        let Some(host) = st.pick_live_host(up, rng) else {
            return;
        };
        let seq = st.op_seq;
        let seed = 120_000 + seq;
        match rng.range(3) {
            0 => {
                // DropCell -> mid-op SIGKILL -> restart -> DeleteCell -> assert peer take fails (catches 15630).
                let cmd = format!(
                    "C=$(/bin/cladefsctl --timeout 1 create 8388608 2>/dev/null | awk '{{print $1}}'); \
                     if [ -z \"$C\" ]; then exit 2; fi; \
                     /bin/cladefs-rewind-driver extent-write {VMS_SOCK_PATH} \"$C\" --count 2 --blocks 2 --mode uploaded --seed {seed} --tag drp >/dev/null 2>&1 || exit 2; \
                     DPID=$(cat /run/cladefsd/cladefsd.pid 2>/dev/null || true); \
                     if [ -z \"$DPID\" ]; then exit 2; fi; \
                     /bin/cladefsctl --timeout 2 drop \"$C\" >/dev/null 2>&1 & \
                     sleep 0.005; touch /tmp/intentional-kill; kill -9 \"$DPID\" 2>/dev/null || true; \
                     for i in $(seq 1 60); do \
                       if [ -S {GRPC_SOCK_PATH} ] && /bin/cladefsctl --timeout 1 cells >/dev/null 2>&1; then break; fi; \
                       sleep 0.05; \
                     done; \
                     if /bin/cladefsctl --timeout 2 delete \"$C\" >/dev/null 2>&1; then \
                       printf 'DROP_DELETE_OK cell=%s\\n' \"$C\"; \
                     else \
                       exit 2; \
                     fi"
                );
                match agent_exec(&st.hosts[host], 5000, &cmd) {
                    AgentReply::Ok(0, out) => {
                        bucket_cell::buggify::probe("op_crash_drop_delete_ok");
                        if let Some(cid) = extract_cell_id(&out)
                            && up[1 - host]
                        {
                            // Peer take of a successfully deleted cell MUST NOT succeed with old data!
                            let peer_cmd = format!(
                                "if /bin/cladefsctl --timeout 1 take 8388608 {cid} 99 >/dev/null 2>&1; then \
                                   if /bin/cladefs-rewind-driver extent-verify {VMS_SOCK_PATH} {cid} --min-commits 1 >/dev/null 2>&1; then \
                                     printf 'CRASH_RESUME_CORRUPT deleted cell %s resurrected on peer after DropCell->SIGKILL->DeleteCell\\n' {cid}; exit 99; \
                                   fi; \
                                 fi"
                            );
                            if let AgentReply::Ok(rc, pout) =
                                agent_exec(&st.hosts[1 - host], 1800, &peer_cmd)
                                && (rc == 99 || is_hard_corruption(&pout))
                            {
                                chaos_fail(
                                    "drop_delete_resurrect",
                                    &format!("h{host}->h{} {cid}: {pout}", 1 - host),
                                );
                            }
                        }
                    }
                    AgentReply::Ok(rc, out) => {
                        if rc == 99 || is_hard_corruption(&out) {
                            chaos_fail("crash_drop_delete_corrupt", &format!("h{host}: {out}"));
                        }
                        bucket_cell::buggify::probe("op_crash_drop_delete_err");
                    }
                    _ => {}
                }
            }
            1 => {
                // PromoteEphemeralCell -> mid-op SIGKILL -> restart -> DeleteCell must succeed (catches 15064, 15065).
                let cmd = format!(
                    "C=$(/bin/cladefsctl --timeout 1 create --ephemeral 8388608 2>/dev/null | awk '{{print $1}}'); \
                     if [ -z \"$C\" ]; then exit 2; fi; \
                     /bin/cladefs-rewind-driver extent-write {VMS_SOCK_PATH} \"$C\" --count 2 --blocks 2 --mode ordered --seed {seed} --tag prm >/dev/null 2>&1 || exit 2; \
                     DPID=$(cat /run/cladefsd/cladefsd.pid 2>/dev/null || true); \
                     if [ -z \"$DPID\" ]; then exit 2; fi; \
                     /bin/cladefsctl --timeout 2 promote \"$C\" >/dev/null 2>&1 & \
                     sleep 0.005; touch /tmp/intentional-kill; kill -9 \"$DPID\" 2>/dev/null || true; \
                     for i in $(seq 1 60); do \
                       if [ -S {GRPC_SOCK_PATH} ] && /bin/cladefsctl --timeout 1 cells >/dev/null 2>&1; then break; fi; \
                       sleep 0.05; \
                     done; \
                     if ! /bin/cladefsctl --timeout 2 delete \"$C\" >/dev/null 2>&1; then \
                       if /bin/cladefs-rewind-driver s3-init 10.0.0.1:9000 cladefs cladefstest cladefstestsecret us-east-1 >/dev/null 2>&1; then \
                         /bin/cladefsctl --timeout 2 delete \"$C\" 2>&1 || true; \
                       fi; \
                       exit 2; \
                     fi; \
                     echo PROMOTE_CRASH_DELETE_OK"
                );
                match agent_exec(&st.hosts[host], 5000, &cmd) {
                    AgentReply::Ok(0, _) => {
                        bucket_cell::buggify::probe("op_crash_promote_delete_ok")
                    }
                    AgentReply::Ok(_, out) => {
                        if is_hard_corruption(&out) {
                            chaos_fail("crash_promote_corrupt", &format!("h{host}: {out}"));
                        }
                        bucket_cell::buggify::probe("op_crash_promote_delete_err");
                    }
                    _ => {}
                }
            }
            _ => {
                // EMFILE flood concurrently with GUEST_STREAM + extent-write, then verify full post-flood recovery (14983, 14990, 15015, 15394).
                let cmd = format!(
                    "C=$(/bin/cladefsctl --timeout 1 create 8388608 2>/dev/null | awk '{{print $1}}'); \
                     if [ -z \"$C\" ]; then exit 2; fi; \
                     /bin/cladefs-rewind-driver emfile-flood {VMS_SOCK_PATH} 72 450 >/dev/null 2>&1 & \
                     FPID=$!; \
                     /bin/cladefs-rewind-driver stream-fuzz {VMS_SOCK_PATH} \"$C\" --seed {seed} --rounds 1 >/dev/null 2>&1 || true; \
                     wait \"$FPID\" 2>/dev/null || true; \
                     sleep 0.05; \
                     SOUT=$(/bin/cladefs-rewind-driver stream-fuzz {VMS_SOCK_PATH} \"$C\" --seed {} --rounds 1 2>&1); \
                     SRC=$?; \
                     C2=$(/bin/cladefsctl --timeout 1 create 8388608 2>/dev/null | awk '{{print $1}}'); \
                     if [ -n \"$C2\" ]; then \
                       WOUT=$(/bin/cladefs-rewind-driver extent-write {VMS_SOCK_PATH} \"$C2\" --count 1 --blocks 1 --mode ordered --seed {} --tag emf 2>&1); \
                       WRC=$?; \
                       /bin/cladefsctl --timeout 1 delete \"$C2\" >/dev/null 2>&1 || true; \
                     else \
                       /bin/cladefsctl --timeout 1 delete \"$C\" >/dev/null 2>&1 || true; \
                       if [ $SRC -eq 0 ]; then exit 2; fi; \
                       WOUT=create_c2_failed; WRC=1; \
                     fi; \
                     /bin/cladefsctl --timeout 1 delete \"$C\" >/dev/null 2>&1 || true; \
                     if [ $SRC -ne 0 ] || [ $WRC -ne 0 ]; then \
                       if /bin/cladefsctl --timeout 1 cells >/dev/null 2>&1 && \
                          /bin/cladefs-rewind-driver s3-init 10.0.0.1:9000 cladefs cladefstest cladefstestsecret us-east-1 >/dev/null 2>&1; then \
                         printf 'EMFILE_WEDGED_CORRUPT src=%s wrc=%s sout=%s wout=%s\\n' \"$SRC\" \"$WRC\" \"$SOUT\" \"$WOUT\"; exit 99; \
                       fi; \
                       exit 2; \
                     fi; \
                     echo EMFILE_RECOVER_OK",
                    seed + 1,
                    seed + 2
                );
                match agent_exec(&st.hosts[host], 4000, &cmd) {
                    AgentReply::Ok(0, _) => bucket_cell::buggify::probe("op_emfile_recover_ok"),
                    AgentReply::Ok(rc, out) => {
                        if rc == 99 || is_hard_corruption(&out) {
                            chaos_fail("emfile_wedged", &format!("h{host} rc={rc}: {out}"));
                        }
                        bucket_cell::buggify::probe("op_emfile_recover_err");
                    }
                    _ => {}
                }
            }
        }
    }

    fn op_fdisk_race_step(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        const MEM_BYTES: usize = 1024 * 1024;
        if st.mem_cells.is_empty() {
            op_memory_step(st, rng, up);
            return;
        }
        let midx = rng.range(st.mem_cells.len());
        let host = st.mem_cells[midx].owner;
        if !up[host] {
            return;
        }
        let mid = st.mem_cells[midx].id.clone();
        let seq = st.op_seq;
        let sock = format!("/run/cladefsd/fdiskr-{seq}.sock");
        let seed = 130_000 + seq;
        let host_addr = st.hosts[host].clone();
        let mode_flag = if rng.chance(55) { "--concurrent-race" } else { "--discard-crash-check" };
        let cmd = format!(
            "DC=$(/bin/cladefsctl --timeout 1 create 262144 2>/dev/null | awk '{{print $1}}'); \
             if [ -z \"$DC\" ]; then exit 2; fi; \
             rm -f {sock} && \
             /bin/cladefs-memory-driver serve-memory {GRPC_SOCK_PATH} {mid} {sock} && \
             FOUT=$(/bin/cladefs-memory-driver fdisk-fuzz {sock} {VMS_SOCK_PATH} \"$DC\" {seed} --mem-bytes {MEM_BYTES} --window-bytes 524288 {mode_flag} 2>&1); \
             FRC=$?; rm -f {sock}; \
             if [ $FRC -ne 0 ]; then \
               /bin/cladefsctl --timeout 1 delete \"$DC\" >/dev/null 2>&1 || true; \
               printf '%s\\n' \"$FOUT\"; exit $FRC; \
             fi; \
             EXP=$(printf '%s\\n' \"$FOUT\" | sed -n 's/.*p0_3=\\([^ ]*\\).*/\\1/p' | tail -n 1); \
             BOUT=$(/bin/cladefs-rewind-driver block-op {VMS_SOCK_PATH} \"$DC\" read-hash --ro-only 2>&1); \
             BRC=$?; \
             /bin/cladefsctl --timeout 1 delete \"$DC\" >/dev/null 2>&1 || true; \
             if [ $BRC -ne 0 ]; then printf 'FDISK_CORRUPT block-op rc=%s: %s\\n' \"$BRC\" \"$BOUT\"; exit 99; fi; \
             GOT=$(printf '%s\\n' \"$BOUT\" | sed -n 's/.*blocks=\\([^ ]*\\).*/\\1/p' | tail -n 1 | cut -d, -f1-4); \
             if [ -n \"$EXP\" ] && [ \"$GOT\" != \"$EXP\" ]; then \
               printf 'FDISK_CORRUPT mode={mode_flag} post-detach mismatch exp=%s got=%s\\n' \"$EXP\" \"$GOT\"; exit 99; \
             fi; \
             printf '%s\\n' \"$FOUT\""
        );
        let side_handle = if rng.chance(45) {
            let a2 = host_addr.clone();
            Some(std::thread::spawn(move || {
                agent_exec(&a2, 1200, "/bin/cladefsctl --timeout 1 shrink-memory 0")
            }))
        } else {
            None
        };
        let res = agent_exec(&host_addr, 3000, &cmd);
        if let Some(h) = side_handle {
            // Side pressure: its outcome is not the oracle's; the main command's is.
            let _ = h.join();
        }
        match res {
            AgentReply::Ok(0, out) => {
                if mode_flag == "--concurrent-race" {
                    bucket_cell::buggify::probe("op_fdisk_concurrent_race_ok");
                } else {
                    bucket_cell::buggify::probe("op_fdisk_discard_crash_ok");
                }
                if out.contains("persists=") && !out.contains("persists=0 ") {
                    bucket_cell::buggify::probe("op_fdisk_concurrent_persist_ok");
                }
            }
            AgentReply::Ok(rc, out) => {
                if rc == 99 || is_hard_corruption(&out) {
                    chaos_fail(
                        "fdisk_race_corrupt",
                        &format!("h{host} {mid} mode={mode_flag} rc={rc}: {out}"),
                    );
                }
                bucket_cell::buggify::probe("op_fdisk_race_err");
            }
            _ => bucket_cell::buggify::probe("op_fdisk_race_net"),
        }
    }

    fn op_tamper_fuzz_step(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        let Some(host) = st.pick_live_host(up, rng) else {
            return;
        };
        let peer = 1 - host;
        let seq = st.op_seq;
        let seed = 140_000 + seq;
        let mode = match rng.range(4) {
            0 => "bitflip",
            1 => "truncate",
            2 => "ff-edge",
            _ => "zero",
        };
        // Create scratch cell, write 2 uploaded extents + version, sync to bucket.
        let setup_cmd = format!(
            "C=$(/bin/cladefsctl --timeout 1 create 8388608 2>/dev/null | awk '{{print $1}}'); \
             if [ -z \"$C\" ]; then exit 2; fi; \
             /bin/cladefs-rewind-driver extent-write {VMS_SOCK_PATH} \"$C\" --count 2 --blocks 2 --mode uploaded --seed {seed} --tag tmp >/dev/null 2>&1 || exit 2; \
             /bin/cladefsctl --timeout 1 version \"$C\" >/dev/null 2>&1 || true; \
             /bin/cladefsctl --timeout 1 sync \"$C\" >/dev/null 2>&1 || true; \
             printf 'SCRATCH_CELL %s\\n' \"$C\""
        );
        let cid = match agent_exec(&st.hosts[host], 2200, &setup_cmd) {
            AgentReply::Ok(0, out) => match extract_cell_id(&out) {
                Some(c) => c,
                None => return,
            },
            _ => return,
        };
        let cell_part = cid.split_once('/').map_or(cid.as_str(), |(_, id)| id);
        if rng.chance(50) {
            // Local WAL/segment tamper under /data/cells on host, then drop/reopen/read!
            let tcmd = format!(
                "/bin/cladefsctl --timeout 1 drop {cid} >/dev/null 2>&1 || true; \
                 /bin/cladefs-rewind-driver tamper-file /data/cells {cell_part} {mode} {seed}; \
                 /bin/cladefsctl --timeout 1 take 8388608 {cid} 55 >/dev/null 2>&1 || true; \
                 VOUT=$(/bin/cladefs-rewind-driver extent-verify {VMS_SOCK_PATH} {cid} --min-commits 0 2>&1); \
                 VRC=$?; \
                 /bin/cladefsctl --timeout 1 delete {cid} >/dev/null 2>&1 || true; \
                 if [ $VRC -ne 0 ]; then printf '%s\\n' \"$VOUT\"; fi"
            );
            match agent_exec(&st.hosts[host], 2600, &tcmd) {
                AgentReply::Ok(_, out) => {
                    if out.contains("CORRUPT extent")
                        || out.contains("panicked at")
                        || out.contains("BUGGIFY VIOLATION")
                    {
                        chaos_fail(
                            "tamper_local_corrupt",
                            &format!("h{host} {cid} mode={mode}: {out}"),
                        );
                    }
                    bucket_cell::buggify::probe("op_tamper_local_ok");
                }
                _ => {}
            }
        } else {
            // Real S3 HTTP GET -> mutate bytes -> PUT back to RustFS (so RustFS serves HTTP 200 OK
            // with tampered bytes straight into cladefsd & cladefs-gc's pre-MAC decoders!).
            let target_host = if up[peer] { peer } else { host };
            let vcmd = format!(
                "TOUT=$(/bin/cladefs-rewind-driver s3-tamper 10.0.0.1:9000 cladefs {cid} {mode} {seed} 2>&1); \
                 /bin/cladefsctl --timeout 1 drop {cid} >/dev/null 2>&1 || true; \
                 /bin/cladefsctl --timeout 1 take 8388608 {cid} 66 >/dev/null 2>&1 || true; \
                 VOUT=$(/bin/cladefs-rewind-driver extent-verify {VMS_SOCK_PATH} {cid} --min-commits 0 2>&1); \
                 VRC=$?; \
                 /bin/cladefsctl --timeout 1 delete {cid} >/dev/null 2>&1 || true; \
                 printf '%s\\n' \"$TOUT\"; \
                 if [ $VRC -ne 0 ]; then printf '%s\\n' \"$VOUT\"; fi"
            );
            match agent_exec(&st.hosts[target_host], 2800, &vcmd) {
                AgentReply::Ok(_, out) => {
                    if out.contains("CORRUPT extent")
                        || out.contains("panicked at")
                        || out.contains("BUGGIFY VIOLATION")
                    {
                        chaos_fail(
                            "tamper_s3_corrupt",
                            &format!("h{target_host} {cid} mode={mode}: {out}"),
                        );
                    }
                    if out.contains("S3_TAMPER_PUT_OK") && out.contains("status=200") {
                        bucket_cell::buggify::probe("op_tamper_s3_put_ok");
                    }
                    bucket_cell::buggify::probe("op_tamper_s3_ok");
                }
                _ => {}
            }
        }
        // Immediately verify neither cladefsd panicked or crashed during tampered decode!
        let _ = st.check_hosts_health();
    }

    fn op_two_bucket_outage_step(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        // Cross-bucket parent-region outage test: host-a owns bucket-a (10.0.0.1), host-b owns
        // bucket-b (10.0.0.4). Fork/mirror/close/GC across buckets while nemesis partitions either
        // bucket independently (catches 15134, 15438, 15443).
        if st.disk_cells.is_empty() && up[0] {
            op_create_disk(st, 0);
            return;
        }
        match rng.range(5) {
            0 => op_write_disk(st, rng),
            1 => op_version_and_fork(st, rng, false),
            2 => {
                // Explicit cross-bucket fork + write + drop/close while parent bucket may be partitioned!
                if !st.disk_cells.is_empty() && up[0] && up[1] {
                    let idx = rng.range(st.disk_cells.len());
                    let parent_id = st.disk_cells[idx].id.clone();
                    let parent_host = st.disk_cells[idx].owner;
                    let child_host = 1 - parent_host;
                    let seq = st.op_seq;
                    let vcmd = format!(
                        "/bin/cladefsctl --timeout 1 sync {parent_id} >/dev/null 2>&1 || true; \
                         /bin/cladefsctl --timeout 1 version {parent_id}"
                    );
                    if let AgentReply::Ok(0, vout) = agent_exec(&st.hosts[parent_host], 1800, &vcmd)
                        && let Some(ver) = extract_version_id(&vout)
                    {
                        let fcmd = format!(
                            "FC=$(/bin/cladefsctl --timeout 2 fork-version {parent_id} {ver} 2>/dev/null | awk '{{print $1}}'); \
                             if [ -z \"$FC\" ]; then exit 2; fi; \
                             /bin/cladefs-rewind-driver extent-write {VMS_SOCK_PATH} \"$FC\" --count 1 --blocks 2 --mode ordered --seed {} --tag xb >/dev/null 2>&1 || true; \
                             /bin/cladefsctl --timeout 2 drop \"$FC\" >/dev/null 2>&1 || true; \
                             echo XB_FORK_CLOSE_OK",
                            150_000 + seq
                        );
                        match agent_exec(&st.hosts[child_host], 3000, &fcmd) {
                            AgentReply::Ok(0, _) => {
                                bucket_cell::buggify::probe("op_two_bucket_fork_close_ok")
                            }
                            AgentReply::Ok(_, out) => {
                                if is_hard_corruption(&out) {
                                    chaos_fail(
                                        "two_bucket_corrupt",
                                        &format!("h{child_host} parent={parent_id}: {out}"),
                                    );
                                }
                                bucket_cell::buggify::probe("op_two_bucket_fork_close_err");
                            }
                            _ => bucket_cell::buggify::probe("op_two_bucket_fork_close_net"),
                        }
                    }
                }
            }
            3 => op_take_and_fence(st, rng, up),
            _ => op_gc_and_housekeeping(st, rng, up),
        }
    }

    // -------------------------------------------------------------------------
    // Batch 4 suites: fast_wal (doc-29) and toml_jbod (boot_with_config + DiskPool)
    // -------------------------------------------------------------------------

    fn op_fast_wal_step(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        let Some(host) = st.pick_live_host(up, rng) else {
            return;
        };
        let seq = st.op_seq;
        let roll = rng.range(100);
        if st.disk_cells.len() < 3 && roll < 22 {
            // Create a fresh Fast WAL cell via gRPC CreateCell(kind=Disk, fast_wal=true, fsync=FastWal|Ordered)!
            let fsync_mode = if rng.chance(75) { "fast-wal" } else { "ordered" };
            let cmd = format!(
                "/bin/cladefs-memory-driver create-fast-wal {GRPC_SOCK_PATH} 8388608 --fsync {fsync_mode}"
            );
            match agent_exec(&st.hosts[host], 1800, &cmd) {
                AgentReply::Ok(0, out) => {
                    if let Some(cid) = extract_cell_id(&out) {
                        st.disk_cells.push(DiskCellModel {
                            id: cid.clone(),
                            owner: host,
                            token: 1,
                            min_uploaded: 0,
                            max_acked: 0,
                            versions: Vec::new(),
                            stale_hosts: Vec::new(),
                        });
                        st.note(format!("fw_create h{host} {cid} ({fsync_mode})"));
                        bucket_cell::buggify::probe("op_fast_wal_create_ok");
                    }
                }
                AgentReply::Ok(_, out) => {
                    if is_hard_corruption(&out) {
                        chaos_fail("fast_wal_create_corrupt", &format!("h{host}: {out}"));
                    }
                    bucket_cell::buggify::probe("op_fast_wal_create_err");
                }
                _ => bucket_cell::buggify::probe("op_fast_wal_create_net"),
            }
            return;
        }
        if roll < 36 {
            // F_DISK durability on a Fast WAL cell (f356ec4ee): attach Fast WAL cell to ServeMemory
            // pmem window, run async+sync F_DISK commits + discard + resize, detach, and verify!
            const MEM_BYTES: usize = 1024 * 1024;
            let sock = format!("/run/cladefsd/fwfdisk-{seq}.sock");
            let seed = 165_000 + seq;
            let cmd = format!(
                "MC=$(/bin/cladefs-memory-driver create-ephemeral-memory {GRPC_SOCK_PATH} {MEM_BYTES} 2>/dev/null | awk '{{print $1}}'); \
                 DC=$(/bin/cladefs-memory-driver create-fast-wal {GRPC_SOCK_PATH} 262144 2>/dev/null | awk '{{print $1}}'); \
                 if [ -z \"$MC\" ] || [ -z \"$DC\" ]; then exit 2; fi; \
                 rm -f {sock} && \
                 /bin/cladefs-memory-driver serve-memory {GRPC_SOCK_PATH} \"$MC\" {sock} && \
                 FOUT=$(/bin/cladefs-memory-driver fdisk-fuzz {sock} {VMS_SOCK_PATH} \"$DC\" {seed} --mem-bytes {MEM_BYTES} --window-bytes 524288 --do-resize 2>&1); \
                 FRC=$?; rm -f {sock}; \
                 if [ $FRC -ne 0 ]; then \
                   /bin/cladefsctl --timeout 1 delete \"$DC\" >/dev/null 2>&1 || true; \
                   /bin/cladefsctl --timeout 1 delete \"$MC\" >/dev/null 2>&1 || true; \
                   printf '%s\\n' \"$FOUT\"; exit $FRC; \
                 fi; \
                 EXP=$(printf '%s\\n' \"$FOUT\" | sed -n 's/.*p0_3=\\([^ ]*\\).*/\\1/p' | tail -n 1); \
                 BOUT=$(/bin/cladefs-rewind-driver block-op {VMS_SOCK_PATH} \"$DC\" read-hash --ro-only 2>&1); \
                 BRC=$?; \
                 /bin/cladefsctl --timeout 1 delete \"$DC\" >/dev/null 2>&1 || true; \
                 /bin/cladefsctl --timeout 1 delete \"$MC\" >/dev/null 2>&1 || true; \
                 if [ $BRC -ne 0 ]; then printf 'FDISK_CORRUPT fw block-op rc=%s: %s\\n' \"$BRC\" \"$BOUT\"; exit 99; fi; \
                 GOT=$(printf '%s\\n' \"$BOUT\" | sed -n 's/.*blocks=\\([^ ]*\\).*/\\1/p' | tail -n 1 | cut -d, -f1-4); \
                 if [ -n \"$EXP\" ] && [ \"$GOT\" != \"$EXP\" ]; then \
                   printf 'FDISK_CORRUPT fw post-detach mismatch exp=%s got=%s\\n' \"$EXP\" \"$GOT\"; exit 99; \
                 fi; \
                 echo FW_FDISK_OK"
            );
            match agent_exec(&st.hosts[host], 2800, &cmd) {
                AgentReply::Ok(0, _) => {
                    st.note(format!("fw_fdisk h{host} ok"));
                    bucket_cell::buggify::probe("op_fast_wal_fdisk_ok");
                }
                AgentReply::Ok(rc, out) => {
                    if rc == 99 || is_hard_corruption(&out) {
                        chaos_fail("fast_wal_fdisk_corrupt", &format!("h{host} rc={rc}: {out}"));
                    }
                    bucket_cell::buggify::probe("op_fast_wal_fdisk_err");
                }
                _ => bucket_cell::buggify::probe("op_fast_wal_fdisk_net"),
            }
            return;
        }
        if roll < 64 && !st.disk_cells.is_empty() {
            // Write mix of small (inline Fast WAL, 8 KiB) and large (regional LargeRef, 24 KiB) extents!
            let idx = rng.range(st.disk_cells.len());
            let owner = st.disk_cells[idx].owner;
            if !up[owner] {
                return;
            }
            let cid = st.disk_cells[idx].id.clone();
            let blocks = if rng.chance(55) { 2 } else { 6 };
            let mode = if rng.chance(70) { "uploaded" } else { "mixed" };
            let seed = 160_000 + seq;
            let cmd = format!(
                "/bin/cladefs-rewind-driver extent-write {VMS_SOCK_PATH} {cid} --count 3 --blocks {blocks} --mode {mode} --seed {seed} --tag fw{seq}"
            );
            match agent_exec(&st.hosts[owner], 2400, &cmd) {
                AgentReply::Ok(0, out) => {
                    let (last_any, last_up) = parse_commit_acks(&out);
                    if let Some(c) = last_any {
                        st.disk_cells[idx].max_acked = st.disk_cells[idx].max_acked.max(c);
                        st.total_commits = st.total_commits.max(c);
                    }
                    if let Some(u) = last_up {
                        st.disk_cells[idx].min_uploaded = st.disk_cells[idx].min_uploaded.max(u);
                    }
                    st.note(format!(
                        "fw_write h{owner} {cid} blk={blocks} mode={mode} tag=fw{seq}"
                    ));
                    if blocks == 6 {
                        bucket_cell::buggify::probe("op_fast_wal_large_write_ok");
                    } else {
                        bucket_cell::buggify::probe("op_fast_wal_inline_write_ok");
                    }
                }
                AgentReply::Ok(_, out) => {
                    let (last_any, last_up) = parse_commit_acks(&out);
                    if let Some(c) = last_any {
                        st.disk_cells[idx].max_acked = st.disk_cells[idx].max_acked.max(c);
                    }
                    if let Some(u) = last_up {
                        st.disk_cells[idx].min_uploaded = st.disk_cells[idx].min_uploaded.max(u);
                    }
                    if is_hard_corruption(&out) {
                        chaos_fail("fast_wal_write_corrupt", &format!("h{owner} {cid}: {out}"));
                    }
                    bucket_cell::buggify::probe("op_fast_wal_write_err");
                }
                _ => bucket_cell::buggify::probe("op_fast_wal_write_net"),
            }
        } else if roll < 74 {
            // Toggle Fast WAL-only 503 outage on/off to test fast_wal_degraded fallback & recovery!
            let toggle = if rng.chance(45) { "on" } else { "off" };
            let req = format!(
                "POST /_admin/fastwal-outage/{toggle} HTTP/1.1\r\nHost: 10.0.0.1:9000\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            if http_exchange("10.0.0.1:9000", &req).is_ok() {
                st.note(format!("fw_outage={toggle}"));
                if toggle == "on" {
                    bucket_cell::buggify::probe("op_fast_wal_outage_on");
                } else {
                    bucket_cell::buggify::probe("op_fast_wal_outage_off");
                }
            }
        } else if roll < 86 && !st.disk_cells.is_empty() {
            // Cross-host Fast WAL takeover + linearizable verification!
            let idx = rng.range(st.disk_cells.len());
            let old_owner = st.disk_cells[idx].owner;
            let dst = 1 - old_owner;
            if !up[dst] {
                return;
            }
            let cid = st.disk_cells[idx].id.clone();
            let new_tok = st.disk_cells[idx].token + 1;
            // Chaos, best effort: a host down or a cell gone already is the state the oracle
            // tracks.
            let _ = agent_exec(
                &st.hosts[dst],
                1000,
                &format!("/bin/cladefsctl --timeout 1 drop {cid}"),
            );
            let tcmd = format!(
                "/bin/cladefs-memory-driver create-fast-wal {GRPC_SOCK_PATH} 8388608 --take {cid} {new_tok}"
            );
            match agent_exec(&st.hosts[dst], 2400, &tcmd) {
                AgentReply::Ok(0, _) => {
                    st.disk_cells[idx].owner = dst;
                    st.disk_cells[idx].token = new_tok;
                    st.takeovers += 1;
                    st.note(format!("fw_take h{old_owner}->h{dst} {cid} tok={new_tok}"));
                    bucket_cell::buggify::probe("op_fast_wal_take_ok");
                    op_verify_disk(st, idx);
                }
                AgentReply::Ok(_, out) => {
                    if is_hard_corruption(&out) {
                        chaos_fail("fast_wal_take_corrupt", &format!("h{dst} {cid}: {out}"));
                    }
                    bucket_cell::buggify::probe("op_fast_wal_take_err");
                }
                _ => bucket_cell::buggify::probe("op_fast_wal_take_net"),
            }
        } else if roll < 93 && !st.disk_cells.is_empty() {
            let idx = rng.range(st.disk_cells.len());
            op_verify_disk(st, idx);
        } else {
            op_gc_and_housekeeping(st, rng, up);
        }
    }

    // -------------------------------------------------------------------------
    // Batch 5 suite: warm_hydrator (WarmVersion, ForkCell.warm, HostHydrator,
    // batched hot DAX maps f375c1ae5, Packing::Own overlays 53e318a05)
    // -------------------------------------------------------------------------

    fn op_warm_hydrator_step(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        let Some(host) = st.pick_live_host(up, rng) else {
            return;
        };
        let peer = 1 - host;
        let seq = st.op_seq;
        let roll = rng.range(100);
        if st.disk_cells.is_empty() {
            op_create_disk(st, host);
            return;
        }
        if roll < 42 {
            // Write multi-leaf BlockDevice data on host, cut version, then WarmVersion +
            // ForkCell(warm=true) on peer, verify exact BlockDevice hash matches parent,
            // attach to F_DISK pmem window (exercises HostHydrator + warm tree on attach +
            // batched hot DAX maps!), run fdisk-fuzz, and verify post-detach BlockDevice!
            let owner = host;
            let dst = peer;
            if !up[owner] || !up[dst] {
                return;
            }
            let seed = 175_000 + seq;
            let prep_cmd = format!(
                "C=$(/bin/cladefsctl --timeout 2 create 8388608 2>/dev/null | awk '{{print $1}}'); \
                 if [ -z \"$C\" ]; then exit 2; fi; \
                 /bin/cladefs-rewind-driver block-op {VMS_SOCK_PATH} \"$C\" write 0 32768 {s1} >/dev/null 2>&1 || {{ /bin/cladefsctl --timeout 1 delete \"$C\" >/dev/null 2>&1 || true; exit 3; }}; \
                 /bin/cladefs-rewind-driver block-op {VMS_SOCK_PATH} \"$C\" write 65536 32768 {s2} >/dev/null 2>&1 || {{ /bin/cladefsctl --timeout 1 delete \"$C\" >/dev/null 2>&1 || true; exit 4; }}; \
                 /bin/cladefs-rewind-driver block-op {VMS_SOCK_PATH} \"$C\" write 131072 16384 {s3} >/dev/null 2>&1 || {{ /bin/cladefsctl --timeout 1 delete \"$C\" >/dev/null 2>&1 || true; exit 5; }}; \
                 PH=$(/bin/cladefs-rewind-driver block-op {VMS_SOCK_PATH} \"$C\" read-hash --ro-only 2>/dev/null | awk '/^BLOCK_STATE /{{print $4}}'); \
                 V=$(/bin/cladefsctl --timeout 2 version \"$C\" 2>/dev/null | awk '{{print $NF}}'); \
                 if [ -z \"$V\" ] || [ -z \"$PH\" ]; then /bin/cladefsctl --timeout 1 delete \"$C\" >/dev/null 2>&1 || true; exit 6; fi; \
                 printf '%s %s %s\\n' \"$C\" \"$V\" \"$PH\"",
                s1 = seed,
                s2 = seed + 1,
                s3 = seed + 2,
            );
            let AgentReply::Ok(0, pout) = agent_exec(&st.hosts[owner], 3000, &prep_cmd) else {
                bucket_cell::buggify::probe("op_warm_prep_err");
                return;
            };
            let parts: Vec<&str> = pout.split_whitespace().collect();
            if parts.len() < 3 {
                return;
            }
            let cid = parts[0].to_owned();
            let ver = parts[1].to_owned();
            let parent_hash = parts[2].to_owned();
            let eph = if rng.chance(60) { " --ephemeral" } else { "" };
            let sock = format!("/run/cladefsd/wh-{seq}.sock");
            const MEM_BYTES: usize = 1024 * 1024;
            let dst_cmd = format!(
                "WOUT=$(/bin/cladefs-memory-driver warm-version {GRPC_SOCK_PATH} {cid} {ver} 2>&1); \
                 FC=$(/bin/cladefs-memory-driver fork-warm {GRPC_SOCK_PATH} {cid} {ver}{eph} 2>/dev/null | awk '{{print $1}}'); \
                 if [ -z \"$FC\" ]; then printf '%s\\n' \"$WOUT\"; exit 2; fi; \
                 FHOUT=$(/bin/cladefs-rewind-driver block-op {VMS_SOCK_PATH} \"$FC\" read-hash --ro-only 2>&1); \
                 FHRC=$?; \
                 FH=$(printf '%s\\n' \"$FHOUT\" | awk '/^BLOCK_STATE /{{print $4}}'); \
                 if [ $FHRC -ne 0 ] || [ \"$FH\" != \"{parent_hash}\" ]; then \
                   /bin/cladefsctl --timeout 1 delete \"$FC\" >/dev/null 2>&1 || true; \
                   printf 'WARM_FORK_HASH_MISMATCH expected={parent_hash} got=%s rc=%s out=%s\\n' \"$FH\" \"$FHRC\" \"$FHOUT\"; \
                   exit 99; \
                 fi; \
                 MC=$(/bin/cladefs-memory-driver create-ephemeral-memory {GRPC_SOCK_PATH} {MEM_BYTES} 2>/dev/null | awk '{{print $1}}'); \
                 FRC=0; FOUT=''; BRC=0; BOUT=''; \
                 if [ -n \"$MC\" ]; then \
                   rm -f {sock} && \
                   /bin/cladefs-memory-driver serve-memory {GRPC_SOCK_PATH} \"$MC\" {sock} && \
                   FOUT=$(/bin/cladefs-memory-driver fdisk-fuzz {sock} {VMS_SOCK_PATH} \"$FC\" {} --mem-bytes {MEM_BYTES} --window-bytes 524288 2>&1); \
                   FRC=$?; rm -f {sock}; \
                   if [ $FRC -eq 0 ]; then \
                     BOUT=$(/bin/cladefs-rewind-driver block-op {VMS_SOCK_PATH} \"$FC\" read-hash --ro-only 2>&1); \
                     BRC=$?; \
                   fi; \
                 fi; \
                 if [ -n \"$MC\" ]; then /bin/cladefsctl --timeout 1 delete \"$MC\" >/dev/null 2>&1 || true; fi; \
                 /bin/cladefsctl --timeout 1 delete \"$FC\" >/dev/null 2>&1 || true; \
                 if [ $FRC -ne 0 ]; then printf '%s\\n' \"$FOUT\"; exit $FRC; fi; \
                 if [ $BRC -ne 0 ]; then printf 'WARM_POST_FDISK_CORRUPT rc=%s: %s\\n' \"$BRC\" \"$BOUT\"; exit 99; fi; \
                 printf '%s\\nWARM_HYDRATOR_OK\\n' \"$WOUT\"",
                seed + 7
            );
            match agent_exec(&st.hosts[dst], 3600, &dst_cmd) {
                AgentReply::Ok(0, out) => {
                    if out.contains("scheduled=true") {
                        bucket_cell::buggify::probe("op_warm_version_scheduled_ok");
                    }
                    bucket_cell::buggify::probe("op_warm_hydrator_ok");
                }
                AgentReply::Ok(rc, out) => {
                    if rc == 99
                        || out.contains("WARM_FORK_HASH_MISMATCH")
                        || is_hard_corruption(&out)
                    {
                        chaos_fail(
                            "warm_hydrator_corrupt",
                            &format!("h{dst} parent={cid}@{ver}: {out}"),
                        );
                    }
                    bucket_cell::buggify::probe("op_warm_hydrator_err");
                }
                _ => bucket_cell::buggify::probe("op_warm_hydrator_net"),
            }
            // Chaos, best effort: a host down or a cell gone already is the state the oracle
            // tracks.
            let _ = agent_exec(
                &st.hosts[owner],
                1200,
                &format!("/bin/cladefsctl --timeout 1 delete {cid} >/dev/null 2>&1 || true"),
            );
        } else if roll < 64 {
            // Concurrent WarmVersion + shrink-memory + shred/forget-tenant-keys cancellation race!
            let tenant = 600 + (seq % 32);
            let seed = 180_000 + seq;
            let cmd = format!(
                "/bin/cladefsctl --timeout 1 grant {tenant} >/dev/null 2>&1 || true; \
                 C=$(/bin/cladefsctl --timeout 1 create --tenant {tenant} 8388608 2>/dev/null | awk '{{print $1}}'); \
                 if [ -z \"$C\" ]; then exit 2; fi; \
                 /bin/cladefs-rewind-driver extent-write {VMS_SOCK_PATH} \"$C\" --count 2 --blocks 4 --mode uploaded --seed {seed} --tag wc{seq} >/dev/null 2>&1 || true; \
                 V=$(/bin/cladefsctl --timeout 1 version \"$C\" 2>/dev/null | awk '{{print $NF}}'); \
                 if [ -n \"$V\" ]; then \
                   /bin/cladefs-memory-driver warm-version {GRPC_SOCK_PATH} \"$C\" \"$V\" >/dev/null 2>&1 || true; \
                 fi; \
                 /bin/cladefsctl --timeout 1 shrink-memory 0 >/dev/null 2>&1 || true; \
                 /bin/cladefsctl --timeout 1 shred-tenant {tenant} >/dev/null 2>&1 || true; \
                 echo WARM_CANCEL_OK"
            );
            match agent_exec(&st.hosts[host], 2600, &cmd) {
                AgentReply::Ok(0, _) => {
                    bucket_cell::buggify::probe("op_warm_cancel_ok");
                    if up[peer] {
                        // Chaos, best effort: a host down or a cell gone already is the state the
                        // oracle tracks.
                        let _ = agent_exec(
                            &st.hosts[peer],
                            1200,
                            &format!("/bin/cladefsctl --timeout 1 forget-tenant-keys {tenant}"),
                        );
                    }
                }
                AgentReply::Ok(_, out) => {
                    if is_hard_corruption(&out) {
                        chaos_fail("warm_cancel_corrupt", &format!("h{host} t={tenant}: {out}"));
                    }
                    bucket_cell::buggify::probe("op_warm_cancel_err");
                }
                _ => {}
            }
        } else if roll < 86 {
            // BlockDevice + Packing::Own multi-block overwrite + flush + takeover linearizability!
            op_block_step(st, rng, up);
        } else {
            op_gc_and_housekeeping(st, rng, up);
        }
    }

    fn op_toml_jbod_step(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        let Some(host) = st.pick_live_host(up, rng) else {
            return;
        };
        let roll = rng.range(100);
        if roll < 32 {
            // Exercise DiskPool governance via cladefsctl disks + set-disk drain/read_only/read_write!
            let disk_id = if rng.chance(50) { "disk-0" } else { "disk-1" };
            let policy = match rng.range(3) {
                0 => "drain",
                1 => "read_only",
                _ => "read_write",
            };
            let cmd = format!(
                "/bin/cladefsctl --timeout 1 disks >/dev/null && \
                 /bin/cladefsctl --timeout 1 set-disk {disk_id} --placement {policy} >/dev/null 2>&1 || \
                 /bin/cladefsctl --timeout 1 set-disk {disk_id} {policy} >/dev/null 2>&1 || true; \
                 /bin/cladefsctl --timeout 1 disks"
            );
            match agent_exec(&st.hosts[host], 1800, &cmd) {
                AgentReply::Ok(0, out) => {
                    if out.contains("disk-0") || out.contains("disk-1") {
                        bucket_cell::buggify::probe("op_toml_jbod_disks_ok");
                    }
                }
                AgentReply::Ok(_, out) => {
                    if is_hard_corruption(&out) {
                        chaos_fail("toml_jbod_corrupt", &format!("h{host}: {out}"));
                    }
                    bucket_cell::buggify::probe("op_toml_jbod_disks_err");
                }
                _ => {}
            }
        } else if roll < 46 && st.disk_cells.len() < 4 {
            op_create_disk(st, host);
        } else if roll < 68 {
            op_write_disk(st, rng);
        } else if roll < 82 {
            op_take_and_fence(st, rng, up);
        } else if roll < 92 {
            op_version_and_fork(st, rng, false);
        } else {
            op_gc_and_housekeeping(st, rng, up);
        }
    }

    fn op_kms_rotate_step(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        const KEY_A: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        const KEY_B: &str = "201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201";
        const KEY_C: &str = "a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0";
        let Some(host) = st.pick_live_host(up, rng) else {
            return;
        };
        let peer = 1 - host;
        let seq = st.op_seq;
        let roll = rng.range(100);
        if st.disk_cells.is_empty() {
            op_create_disk(st, host);
            return;
        }
        if roll < 24 {
            // Add KEY_B (or KEY_C + KEY_B) ahead of KEY_A in /data/master.keys and live-reload KMS!
            let keys_body = if rng.chance(50) {
                format!("{KEY_B}\\n{KEY_A}\\n")
            } else {
                format!("{KEY_C}\\n{KEY_B}\\n{KEY_A}\\n")
            };
            let cmd = format!(
                "printf '{keys_body}' > /data/master.keys.tmp && chmod 600 /data/master.keys.tmp && \
                 mv -f /data/master.keys.tmp /data/master.keys && sync && \
                 /bin/cladefsctl --timeout 2 kms reload"
            );
            match agent_exec(&st.hosts[host], 2400, &cmd) {
                AgentReply::Ok(0, out) => {
                    st.note(format!("kms_reload_add h{host}: {}", out.trim()));
                    bucket_cell::buggify::probe("op_kms_reload_add_ok");
                    if up[peer] {
                        // Chaos, best effort: a host down or a cell gone already is the state the
                        // oracle tracks.
                        let _ = agent_exec(&st.hosts[peer], 2000, &cmd);
                    }
                }
                AgentReply::Ok(_, out) => {
                    if is_hard_corruption(&out) {
                        chaos_fail("kms_reload_corrupt", &format!("h{host}: {out}"));
                    }
                    bucket_cell::buggify::probe("op_kms_reload_err");
                }
                _ => bucket_cell::buggify::probe("op_kms_reload_net"),
            }
        } else if roll < 44 {
            // Rotate all tenant KEKs in the bucket under the newest key in /data/master.keys!
            let cmd = "if [ ! -f /data/master.keys ]; then exit 2; fi; \
                       CLADEFS_MASTER_KEY_FILE=/data/master.keys /bin/cladefs-gc s3://cladefs --rotate-master-key";
            match agent_exec(&st.hosts[host], 3200, cmd) {
                AgentReply::Ok(0, out) => {
                    st.note(format!("kms_rotate_gc h{host}: {}", out.trim()));
                    bucket_cell::buggify::probe("op_kms_rotate_gc_ok");
                }
                AgentReply::Ok(_, out) => {
                    if is_hard_corruption(&out) {
                        chaos_fail("kms_rotate_gc_corrupt", &format!("h{host}: {out}"));
                    }
                    bucket_cell::buggify::probe("op_kms_rotate_gc_err");
                }
                _ => bucket_cell::buggify::probe("op_kms_rotate_gc_net"),
            }
        } else if roll < 60 {
            // Attempt removing old keys (leaving only the newest line in /data/master.keys) and
            // run `cladefsctl kms reload`:
            // - If any tenant KEK is still sealed under an old key, daemon MUST refuse (EBUSY/InUse),
            //   and we restore the previous key file.
            // - If rotation completed and reload succeeds, verify existing cell readability!
            let cid = st.disk_cells[rng.range(st.disk_cells.len())].id.clone();
            let cmd = format!(
                "if [ ! -f /data/master.keys ]; then exit 2; fi; \
                 cp -f /data/master.keys /data/master.keys.bak && \
                 head -n 1 /data/master.keys > /data/master.keys.tmp && \
                 chmod 600 /data/master.keys.tmp && mv -f /data/master.keys.tmp /data/master.keys && \
                 OUT=$(/bin/cladefsctl --timeout 2 kms reload 2>&1); RC=$?; \
                 if [ $RC -ne 0 ]; then \
                   mv -f /data/master.keys.bak /data/master.keys; \
                   printf 'RELOAD_REFUSED rc=%s out=%s\\n' \"$RC\" \"$OUT\"; \
                   exit 10; \
                 fi; \
                 rm -f /data/master.keys.bak; \
                 printf 'RELOAD_REMOVED_OK %s\\n' \"$OUT\""
            );
            match agent_exec(&st.hosts[host], 2800, &cmd) {
                AgentReply::Ok(0, out) => {
                    st.note(format!("kms_remove_old_ok h{host} cell={cid}: {}", out.trim()));
                    bucket_cell::buggify::probe("op_kms_reload_removed_ok");
                }
                AgentReply::Ok(10, out) => {
                    if out.contains("rotate") || out.contains("master key") || out.contains("busy")
                    {
                        bucket_cell::buggify::probe("op_kms_reload_refused_in_use");
                    } else {
                        bucket_cell::buggify::probe("op_kms_reload_refused_other");
                    }
                }
                AgentReply::Ok(_, out) => {
                    if is_hard_corruption(&out) {
                        chaos_fail("kms_remove_corrupt", &format!("h{host}: {out}"));
                    }
                    bucket_cell::buggify::probe("op_kms_reload_err");
                }
                _ => {}
            }
        } else if roll < 70 {
            // Malformed key-file reload rejection oracle: daemon MUST refuse malformed key file
            // without losing active keys or crashing!
            let cmd = "if [ ! -f /data/master.keys ]; then exit 2; fi; \
                       cp -f /data/master.keys /data/master.keys.bak && \
                       printf 'not-a-valid-hex-master-key\\n' > /data/master.keys.tmp && \
                       chmod 600 /data/master.keys.tmp && mv -f /data/master.keys.tmp /data/master.keys && \
                       OUT=$(/bin/cladefsctl --timeout 2 kms reload 2>&1); RC=$?; \
                       mv -f /data/master.keys.bak /data/master.keys; \
                       if [ $RC -eq 0 ]; then printf 'MALFORMED_ACCEPTED: %s\\n' \"$OUT\"; exit 99; fi; \
                       echo MALFORMED_REFUSED_OK";
            match agent_exec(&st.hosts[host], 2400, cmd) {
                AgentReply::Ok(0, _) => bucket_cell::buggify::probe("op_kms_malformed_refused_ok"),
                AgentReply::Ok(99, out) => {
                    chaos_fail("kms_malformed_accepted", &format!("h{host}: {out}"));
                }
                AgentReply::Ok(_, out) => {
                    if is_hard_corruption(&out) {
                        chaos_fail("kms_malformed_corrupt", &format!("h{host}: {out}"));
                    }
                }
                _ => {}
            }
        } else if roll < 80 {
            // Multi-tenant create + write + optional shred-tenant concurrently with master-key rotation!
            let tenant = 750 + (seq % 12);
            let do_shred = rng.chance(40);
            let shred_part = if do_shred {
                format!(
                    "/bin/cladefsctl --timeout 1 shred-tenant {tenant} >/dev/null 2>&1 || true;"
                )
            } else {
                String::new()
            };
            let cmd = format!(
                "/bin/cladefsctl --timeout 1 grant {tenant} >/dev/null 2>&1 || true; \
                 C=$(/bin/cladefsctl --timeout 1 create --tenant {tenant} 8388608 2>/dev/null | awk '{{print $1}}'); \
                 if [ -z \"$C\" ]; then exit 2; fi; \
                 /bin/cladefs-rewind-driver extent-write {VMS_SOCK_PATH} \"$C\" --count 1 --blocks 2 --mode uploaded --seed {} --tag kr{seq} >/dev/null 2>&1 || true; \
                 {shred_part} \
                 /bin/cladefsctl --timeout 1 delete \"$C\" >/dev/null 2>&1 || true; \
                 echo KMS_TENANT_OK",
                190_000 + seq
            );
            if let AgentReply::Ok(0, _) = agent_exec(&st.hosts[host], 2600, &cmd) {
                bucket_cell::buggify::probe("op_kms_tenant_ok");
            }
        } else if roll < 90 {
            op_write_disk(st, rng);
        } else {
            op_take_and_fence(st, rng, up);
        }
    }

    fn op_lifecycle_acl_step(st: &mut OracleState, rng: &mut ChaosRng, up: [bool; 2]) {
        let Some(host) = st.pick_live_host(up, rng) else {
            return;
        };
        let peer = 1 - host;
        let seq = st.op_seq;
        let roll = rng.range(100);
        if st.disk_cells.is_empty() {
            op_create_disk(st, host);
            return;
        }
        if roll < 44 {
            // Full cross-tenant ACL + share/unshare + drop-versions + GC survival oracle!
            if !up[peer] {
                return;
            }
            let t1 = 700 + (seq % 12);
            let t2 = 800 + (seq % 12);
            let seed = 210_000 + seq;
            let eph = if rng.chance(50) { " --ephemeral" } else { "" };
            let prep_cmd = format!(
                "/bin/cladefsctl --timeout 1 grant {t1} >/dev/null 2>&1 || true; \
                 C=$(/bin/cladefsctl --timeout 2 create --tenant {t1} 8388608 2>/dev/null | awk '{{print $1}}'); \
                 if [ -z \"$C\" ]; then exit 2; fi; \
                 /bin/cladefs-rewind-driver block-op {VMS_SOCK_PATH} \"$C\" write 0 16384 {s1} >/dev/null 2>&1 || {{ /bin/cladefsctl --timeout 1 delete \"$C\" >/dev/null 2>&1 || true; exit 3; }}; \
                 /bin/cladefs-rewind-driver block-op {VMS_SOCK_PATH} \"$C\" write 32768 16384 {s2} >/dev/null 2>&1 || {{ /bin/cladefsctl --timeout 1 delete \"$C\" >/dev/null 2>&1 || true; exit 4; }}; \
                 PH=$(/bin/cladefs-rewind-driver block-op {VMS_SOCK_PATH} \"$C\" read-hash --ro-only 2>/dev/null | awk '/^BLOCK_STATE /{{print $4}}'); \
                 V=$(/bin/cladefsctl --timeout 2 version \"$C\" 2>/dev/null | awk '{{print $NF}}'); \
                 if [ -z \"$V\" ] || [ -z \"$PH\" ]; then /bin/cladefsctl --timeout 1 delete \"$C\" >/dev/null 2>&1 || true; exit 5; fi; \
                 printf '%s %s %s\\n' \"$C\" \"$V\" \"$PH\"",
                s1 = seed,
                s2 = seed + 1,
            );
            let AgentReply::Ok(0, pout) = agent_exec(&st.hosts[host], 3000, &prep_cmd) else {
                bucket_cell::buggify::probe("op_acl_prep_err");
                return;
            };
            let parts: Vec<&str> = pout.split_whitespace().collect();
            if parts.len() < 3 {
                return;
            }
            let cid = parts[0].to_owned();
            let ver = parts[1].to_owned();
            let phash = parts[2].to_owned();

            // 1. Negative ACL oracle on peer: unshared version MUST refuse cross-tenant fork!
            let neg_cmd = format!(
                "/bin/cladefsctl --timeout 1 grant {t2} >/dev/null 2>&1 || true; \
                 OUT=$(/bin/cladefsctl --timeout 2 fork-version{eph} --tenant {t2} {cid} {ver} 2>&1); RC=$?; \
                 if [ $RC -eq 0 ]; then printf 'ACL_UNSHARED_FORK_ALLOWED: %s\\n' \"$OUT\"; exit 99; fi; \
                 echo ACL_REFUSED_OK"
            );
            match agent_exec(&st.hosts[peer], 2200, &neg_cmd) {
                AgentReply::Ok(0, _) => bucket_cell::buggify::probe("op_acl_unshared_refused_ok"),
                AgentReply::Ok(99, out) => {
                    chaos_fail(
                        "acl_unshared_fork_allowed",
                        &format!("peer=h{peer} t1={t1} t2={t2} {cid}@{ver}: {out}"),
                    );
                }
                _ => {
                    // Chaos, best effort: a host down or a cell gone already is the state the
                    // oracle tracks.
                    let _ = agent_exec(
                        &st.hosts[host],
                        1000,
                        &format!(
                            "/bin/cladefsctl --timeout 1 delete {cid} >/dev/null 2>&1 || true"
                        ),
                    );
                    return;
                }
            }

            // 2. Share version on owner host.
            let share_cmd = format!("/bin/cladefsctl --timeout 2 share {cid} {ver}");
            let AgentReply::Ok(0, _) = agent_exec(&st.hosts[host], 2200, &share_cmd) else {
                // Chaos, best effort: a host down or a cell gone already is the state the oracle
                // tracks.
                let _ = agent_exec(
                    &st.hosts[host],
                    1000,
                    &format!("/bin/cladefsctl --timeout 1 delete {cid} >/dev/null 2>&1 || true"),
                );
                return;
            };
            bucket_cell::buggify::probe("op_acl_share_ok");

            // 3. Cross-tenant fork on peer -> verify EXACT block-by-block hash equality!
            let fork_cmd = format!(
                "FC=$(/bin/cladefsctl --timeout 2 fork-version{eph} --tenant {t2} {cid} {ver} 2>/dev/null | awk '{{print $1}}'); \
                 if [ -z \"$FC\" ]; then exit 2; fi; \
                 FHOUT=$(/bin/cladefs-rewind-driver block-op {VMS_SOCK_PATH} \"$FC\" read-hash --ro-only 2>&1); \
                 FHRC=$?; \
                 FH=$(printf '%s\\n' \"$FHOUT\" | awk '/^BLOCK_STATE /{{print $4}}'); \
                 if [ $FHRC -ne 0 ] || [ \"$FH\" != \"{phash}\" ]; then \
                   printf 'ACL_SHARED_FORK_HASH_MISMATCH expected={phash} got=%s rc=%s out=%s\\n' \"$FH\" \"$FHRC\" \"$FHOUT\"; \
                   exit 99; \
                 fi; \
                 printf '%s\\n' \"$FC\""
            );
            let forked_id = match agent_exec(&st.hosts[peer], 2600, &fork_cmd) {
                AgentReply::Ok(0, out) => {
                    bucket_cell::buggify::probe("op_acl_shared_fork_ok");
                    out.lines().last().unwrap_or("").trim().to_owned()
                }
                AgentReply::Ok(99, out) => {
                    chaos_fail(
                        "acl_shared_fork_hash_mismatch",
                        &format!("peer=h{peer} {cid}@{ver}: {out}"),
                    );
                }
                AgentReply::Ok(_, out) => {
                    if is_hard_corruption(&out) {
                        chaos_fail("acl_shared_fork_corrupt", &format!("peer=h{peer}: {out}"));
                    }
                    String::new()
                }
                _ => String::new(),
            };

            // 4. Unshare + drop-versions on owner, verify post-unshare refusal AND existing fork survival!
            let unshare_drop_cmd = format!(
                "/bin/cladefsctl --timeout 2 unshare {cid} {ver} && \
                 /bin/cladefsctl --timeout 2 drop-versions {cid} {ver}"
            );
            if let AgentReply::Ok(0, _) = agent_exec(&st.hosts[host], 2400, &unshare_drop_cmd) {
                bucket_cell::buggify::probe("op_acl_unshare_drop_ok");
                if !forked_id.is_empty() {
                    let post_cmd = format!(
                        "OUT=$(/bin/cladefsctl --timeout 2 fork-version --tenant {t2} {cid} {ver} 2>&1); RC=$?; \
                         if [ $RC -eq 0 ]; then printf 'ACL_POST_UNSHARE_ALLOWED: %s\\n' \"$OUT\"; exit 98; fi; \
                         FHOUT=$(/bin/cladefs-rewind-driver block-op {VMS_SOCK_PATH} {forked_id} read-hash --ro-only 2>&1); \
                         FHRC=$?; \
                         FH=$(printf '%s\\n' \"$FHOUT\" | awk '/^BLOCK_STATE /{{print $4}}'); \
                         /bin/cladefsctl --timeout 1 delete {forked_id} >/dev/null 2>&1 || true; \
                         if [ $FHRC -ne 0 ] || [ \"$FH\" != \"{phash}\" ]; then \
                           printf 'DROP_VERSIONS_FORK_CORRUPT expected={phash} got=%s rc=%s out=%s\\n' \"$FH\" \"$FHRC\" \"$FHOUT\"; \
                           exit 99; \
                         fi; \
                         echo DROP_VERSIONS_SURVIVED_OK"
                    );
                    match agent_exec(&st.hosts[peer], 2600, &post_cmd) {
                        AgentReply::Ok(0, _) => {
                            bucket_cell::buggify::probe("op_drop_versions_fork_survived_ok");
                        }
                        AgentReply::Ok(98, out) => {
                            chaos_fail(
                                "acl_post_unshare_allowed",
                                &format!("peer=h{peer} {cid}@{ver}: {out}"),
                            );
                        }
                        AgentReply::Ok(99, out) => {
                            chaos_fail(
                                "drop_versions_fork_corrupt",
                                &format!("peer=h{peer} {forked_id}: {out}"),
                            );
                        }
                        _ => {}
                    }
                }
            } else if !forked_id.is_empty() {
                // Chaos, best effort: a host down or a cell gone already is the state the oracle
                // tracks.
                let _ = agent_exec(
                    &st.hosts[peer],
                    1000,
                    &format!(
                        "/bin/cladefsctl --timeout 1 delete {forked_id} >/dev/null 2>&1 || true"
                    ),
                );
            }
            // Chaos, best effort: a host down or a cell gone already is the state the oracle
            // tracks.
            let _ = agent_exec(
                &st.hosts[host],
                1000,
                &format!("/bin/cladefsctl --timeout 1 delete {cid} >/dev/null 2>&1 || true"),
            );
        } else if roll < 64 {
            // Ephemeral-hosts + decommission-host safety guards (refuse even & own incarnation;
            // publish HostDecommissioned for a synthetic unused odd incarnation with --none-ok)!
            let synth_odd = format!("{:013x}", 0x1000_0001u64 + ((seq % 64) * 2));
            let cmd = format!(
                "HOSTS=$(/bin/cladefsctl --timeout 2 ephemeral-hosts 2>&1); \
                 OWN=$(grep -oE 'incarnation [a-z0-9]+' /tmp/logs/cladefsd.log 2>/dev/null | tail -n 1 | awk '{{print $2}}'); \
                 if [ -n \"$OWN\" ]; then \
                   if /bin/cladefsctl --timeout 2 decommission-host --none-ok \"$OWN\" >/dev/null 2>&1; then \
                     echo DECOMMISSION_OWN_ACCEPTED; exit 99; \
                   fi; \
                 fi; \
                 if /bin/cladefsctl --timeout 2 decommission-host --none-ok 0000000000002 >/dev/null 2>&1; then \
                   echo DECOMMISSION_EVEN_ACCEPTED; exit 98; \
                 fi; \
                 /bin/cladefsctl --timeout 2 decommission-host --none-ok 0000000000003 >/dev/null 2>&1 || true; \
                 printf 'DECOMM_GUARDS_OK own=%s synth={synth_odd}\\n' \"$OWN\""
            );
            match agent_exec(&st.hosts[host], 2600, &cmd) {
                AgentReply::Ok(0, _) => bucket_cell::buggify::probe("op_decommission_guards_ok"),
                AgentReply::Ok(99, out) => {
                    chaos_fail("decommission_own_accepted", &format!("h{host}: {out}"));
                }
                AgentReply::Ok(98, out) => {
                    chaos_fail("decommission_even_accepted", &format!("h{host}: {out}"));
                }
                AgentReply::Ok(_, out) => {
                    if is_hard_corruption(&out) {
                        chaos_fail("decommission_corrupt", &format!("h{host}: {out}"));
                    }
                }
                _ => {}
            }
        } else if roll < 78 {
            // Format gates + ratchet oracle: inspect `formats`, idempotent `ratchet`, and assert
            // future storage version `--storage 999` is refused!
            let cmd = "FOUT=$(/bin/cladefsctl formats s3://cladefs 2>&1) || exit 2; \
                       if /bin/cladefsctl ratchet s3://cladefs --storage 999 >/dev/null 2>&1; then \
                         echo RATCHET_FUTURE_ACCEPTED; exit 99; \
                       fi; \
                       /bin/cladefsctl ratchet s3://cladefs >/dev/null 2>&1 || true; \
                       printf 'FORMATS_OK %s\\n' \"$FOUT\"";
            match agent_exec(&st.hosts[host], 2400, cmd) {
                AgentReply::Ok(0, out) => {
                    if out.contains("storage") {
                        bucket_cell::buggify::probe("op_formats_ratchet_ok");
                    }
                }
                AgentReply::Ok(99, out) => {
                    chaos_fail("ratchet_future_accepted", &format!("h{host}: {out}"));
                }
                AgentReply::Ok(_, out) => {
                    if is_hard_corruption(&out) {
                        chaos_fail("formats_ratchet_corrupt", &format!("h{host}: {out}"));
                    }
                }
                _ => {}
            }
        } else if roll < 90 {
            op_write_disk(st, rng);
        } else {
            op_gc_and_housekeeping(st, rng, up);
        }
    }

    fn cmd_chaos_oracle(args: &[String]) -> Result<()> {
        ensure!(args.len() >= 2, "{}", usage());
        let host_a = args[0].clone();
        let host_b = args[1].clone();
        let flags = &args[2..];
        let ops: u64 = flag_val(flags, "--ops")?.unwrap_or("24").parse()?;
        let suite = flag_val(flags, "--suite")?.unwrap_or("mixed");
        let budget_ms: u64 = flag_val(flags, "--budget-ms")?.unwrap_or("3500").parse()?;

        let mut st = OracleState {
            hosts: [host_a, host_b],
            peer_addrs: ["10.0.0.2:7000", "10.0.0.3:7000"],
            disk_cells: Vec::new(),
            block_cells: Vec::new(),
            sqlite_cells: Vec::new(),
            eph_cells: Vec::new(),
            mem_cells: Vec::new(),
            mem_base: None,
            takeovers: 0,
            migrations: 0,
            promotions: 0,
            gc_runs: 0,
            total_commits: 0,
            op_seq: 0,
            recent_ops: VecDeque::new(),
        };

        // Wait for both hosts to boot and be healthy before starting chaos.
        for _ in 0..400 {
            let up = st.check_hosts_health();
            if up[0] && up[1] {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let initial_up = st.check_hosts_health();
        ensure!(initial_up[0] || initial_up[1], "neither host became ready during boot");
        bucket_cell::buggify::probe("cluster_ready");
        // Small sleep so warm_ms snapshot lands cleanly before per-branch urandom seeding.
        std::thread::sleep(Duration::from_millis(20));

        let loop_start = Instant::now();
        let mut rng = ChaosRng::from_urandom();

        // Seed 1 initial persistent disk cell right away so ops have a target immediately.
        if let Some(h) = st.pick_live_host(initial_up, &mut rng) {
            op_create_disk(&mut st, h);
        }

        for step in 0..ops {
            if loop_start.elapsed() >= Duration::from_millis(budget_ms) {
                bucket_cell::buggify::probe("oracle_budget_cap");
                break;
            }
            st.op_seq = step + 1;
            if step % 3 == 0 {
                rng.remix_urandom();
            }
            let up = st.check_hosts_health();
            if !up[0] && !up[1] {
                std::thread::sleep(Duration::from_millis(60));
                continue;
            }

            let roll = rng.range(100);
            match suite {
                "stream_block" => {
                    if roll < 58 {
                        op_block_step(&mut st, &mut rng, up);
                    } else if roll < 88 {
                        op_stream_fuzz(&mut st, &mut rng, up);
                    } else {
                        op_gc_and_housekeeping(&mut st, &mut rng, up);
                    }
                }
                "import_fuzz" => {
                    if roll < 86 {
                        op_import_fuzz_step(&mut st, &mut rng, up);
                    } else {
                        op_gc_and_housekeeping(&mut st, &mut rng, up);
                    }
                }
                "storage_chaos" => {
                    if roll < 75 {
                        op_storage_chaos_step(&mut st, &mut rng, up);
                    } else if roll < 90 {
                        op_block_step(&mut st, &mut rng, up);
                    } else {
                        op_concurrent_race(&mut st, &mut rng, up);
                    }
                }
                "uffd_memory" => {
                    if roll < 80 {
                        op_uffd_memory_step(&mut st, &mut rng, up);
                    } else if roll < 92 {
                        op_memory_step(&mut st, &mut rng, up);
                    } else {
                        op_gc_and_housekeeping(&mut st, &mut rng, up);
                    }
                }
                "fdisk_window" => {
                    if roll < 68 {
                        op_fdisk_window_step(&mut st, &mut rng, up);
                    } else if roll < 86 {
                        op_uffd_memory_step(&mut st, &mut rng, up);
                    } else {
                        op_gc_and_housekeeping(&mut st, &mut rng, up);
                    }
                }
                "hostile_fuzz" => {
                    if roll < 76 {
                        op_hostile_fuzz_step(&mut st, &mut rng, up);
                    } else if roll < 90 {
                        op_stream_fuzz(&mut st, &mut rng, up);
                    } else {
                        op_gc_and_housekeeping(&mut st, &mut rng, up);
                    }
                }
                "security_drain" => {
                    if roll < 52 {
                        op_shred_oracle_step(&mut st, &mut rng, up);
                    } else if roll < 88 {
                        op_resource_drain_step(&mut st, &mut rng, up);
                    } else {
                        op_gc_and_housekeeping(&mut st, &mut rng, up);
                    }
                }
                "crash_emfile" => {
                    if roll < 78 {
                        op_crash_resume_pair(&mut st, &mut rng, up);
                    } else if roll < 92 {
                        op_stream_fuzz(&mut st, &mut rng, up);
                    } else {
                        op_gc_and_housekeeping(&mut st, &mut rng, up);
                    }
                }
                "fdisk_race" => {
                    if roll < 74 {
                        op_fdisk_race_step(&mut st, &mut rng, up);
                    } else if roll < 90 {
                        op_uffd_memory_step(&mut st, &mut rng, up);
                    } else {
                        op_gc_and_housekeeping(&mut st, &mut rng, up);
                    }
                }
                "tamper_fuzz" => {
                    if roll < 82 {
                        op_tamper_fuzz_step(&mut st, &mut rng, up);
                    } else {
                        op_gc_and_housekeeping(&mut st, &mut rng, up);
                    }
                }
                "two_bucket_outage" => {
                    op_two_bucket_outage_step(&mut st, &mut rng, up);
                }
                "fast_wal" => {
                    op_fast_wal_step(&mut st, &mut rng, up);
                }
                "toml_jbod" => {
                    op_toml_jbod_step(&mut st, &mut rng, up);
                }
                "warm_hydrator" => {
                    op_warm_hydrator_step(&mut st, &mut rng, up);
                }
                "kms_rotate" => {
                    op_kms_rotate_step(&mut st, &mut rng, up);
                }
                "lifecycle_acl" => {
                    op_lifecycle_acl_step(&mut st, &mut rng, up);
                }
                "multibucket" => {
                    if st.disk_cells.len() < 2 && rng.chance(40) {
                        if let Some(h) = st.pick_live_host(up, &mut rng) {
                            op_create_disk(&mut st, h);
                        }
                    } else if roll < 16 {
                        op_write_disk(&mut st, &mut rng);
                    } else if roll < 32 {
                        op_version_and_fork(&mut st, &mut rng, true);
                    } else if roll < 46 {
                        op_ephemeral_multihop(&mut st, &mut rng, up);
                    } else if roll < 58 {
                        op_ephemeral_step(&mut st, &mut rng, up);
                    } else if roll < 70 {
                        op_import_ext4(&mut st, &mut rng, up);
                    } else if roll < 80 {
                        op_kms_rotate(&mut st, &mut rng, up);
                    } else if roll < 90 {
                        op_take_and_fence(&mut st, &mut rng, up);
                    } else {
                        op_gc_and_housekeeping(&mut st, &mut rng, up);
                    }
                }
                "deep" => {
                    if st.sqlite_cells.is_empty() && rng.chance(60) {
                        if let Some(h) = st.pick_live_host(up, &mut rng) {
                            op_create_sqlite(&mut st, h);
                        }
                    } else if roll < 20 && !st.sqlite_cells.is_empty() {
                        op_write_sqlite(&mut st, &mut rng);
                    } else if roll < 32 && !st.sqlite_cells.is_empty() {
                        op_take_sqlite(&mut st, &mut rng, up);
                    } else if roll < 42 && !st.sqlite_cells.is_empty() {
                        op_sqlite_version_fork(&mut st, &mut rng, up);
                    } else if roll < 58 {
                        op_memory_concurrent_race(&mut st, &mut rng, up);
                    } else if roll < 72 {
                        op_tenant_share_shred(&mut st, &mut rng, up);
                    } else if roll < 84 {
                        op_extent_pressure(&mut st, &mut rng, up);
                    } else if roll < 93 {
                        op_concurrent_race(&mut st, &mut rng, up);
                    } else {
                        op_gc_and_housekeeping(&mut st, &mut rng, up);
                    }
                }
                "ephemeral" => {
                    if st.disk_cells.is_empty() {
                        if let Some(h) = st.pick_live_host(up, &mut rng) {
                            op_create_disk(&mut st, h);
                        }
                    } else if roll < 12 {
                        op_write_disk(&mut st, &mut rng);
                    } else if roll < 32 {
                        op_version_and_fork(&mut st, &mut rng, true);
                    } else if roll < 56 {
                        op_ephemeral_multihop(&mut st, &mut rng, up);
                    } else if roll < 78 {
                        op_ephemeral_step(&mut st, &mut rng, up);
                    } else if roll < 88 {
                        op_take_and_fence(&mut st, &mut rng, up);
                    } else if roll < 94 {
                        op_concurrent_race(&mut st, &mut rng, up);
                    } else {
                        op_gc_and_housekeeping(&mut st, &mut rng, up);
                    }
                }
                "memory" => {
                    if roll < 72 {
                        op_memory_step(&mut st, &mut rng, up);
                    } else if roll < 86 {
                        op_gc_and_housekeeping(&mut st, &mut rng, up);
                    } else if st.disk_cells.is_empty() {
                        if let Some(h) = st.pick_live_host(up, &mut rng) {
                            op_create_disk(&mut st, h);
                        }
                    } else {
                        op_concurrent_race(&mut st, &mut rng, up);
                    }
                }
                "fencing" => {
                    if st.disk_cells.is_empty() {
                        if let Some(h) = st.pick_live_host(up, &mut rng) {
                            op_create_disk(&mut st, h);
                        }
                    } else if roll < 8 && st.disk_cells.len() < 3 {
                        if let Some(h) = st.pick_live_host(up, &mut rng) {
                            op_create_disk(&mut st, h);
                        }
                    } else if roll < 16 && st.sqlite_cells.is_empty() {
                        if let Some(h) = st.pick_live_host(up, &mut rng) {
                            op_create_sqlite(&mut st, h);
                        }
                    } else if roll < 38 {
                        op_write_disk(&mut st, &mut rng);
                    } else if roll < 48 && !st.sqlite_cells.is_empty() {
                        op_write_sqlite(&mut st, &mut rng);
                    } else if roll < 68 {
                        op_take_and_fence(&mut st, &mut rng, up);
                    } else if roll < 86 {
                        op_concurrent_race(&mut st, &mut rng, up);
                    } else if roll < 93 {
                        let i = rng.range(st.disk_cells.len());
                        op_verify_disk(&mut st, i);
                    } else {
                        op_gc_and_housekeeping(&mut st, &mut rng, up);
                    }
                }
                _ => {
                    // "mixed": full adversarial coverage across every cladefs subsystem!
                    if roll < 7 && st.disk_cells.len() < 4 {
                        if let Some(h) = st.pick_live_host(up, &mut rng) {
                            op_create_disk(&mut st, h);
                        }
                    } else if roll < 12 && st.sqlite_cells.len() < 2 {
                        if let Some(h) = st.pick_live_host(up, &mut rng) {
                            op_create_sqlite(&mut st, h);
                        }
                    } else if roll < 27 {
                        op_write_disk(&mut st, &mut rng);
                    } else if roll < 34 && !st.sqlite_cells.is_empty() {
                        op_write_sqlite(&mut st, &mut rng);
                    } else if roll < 46 {
                        op_take_and_fence(&mut st, &mut rng, up);
                    } else if roll < 57 {
                        op_version_and_fork(&mut st, &mut rng, false);
                    } else if roll < 69 {
                        op_ephemeral_step(&mut st, &mut rng, up);
                    } else if roll < 78 {
                        op_memory_step(&mut st, &mut rng, up);
                    } else if roll < 88 {
                        op_concurrent_race(&mut st, &mut rng, up);
                    } else if roll < 94 {
                        if !st.disk_cells.is_empty() && rng.chance(70) {
                            let i = rng.range(st.disk_cells.len());
                            op_verify_disk(&mut st, i);
                        } else if !st.sqlite_cells.is_empty() {
                            let i = rng.range(st.sqlite_cells.len());
                            op_verify_sqlite(&mut st, i);
                        }
                    } else {
                        op_gc_and_housekeeping(&mut st, &mut rng, up);
                    }
                }
            }
            st.record_max_probes();
        }

        // Final health & integrity verification pass on all live persistent cells!
        let mut final_up = st.check_hosts_health();
        for _ in 0..20 {
            if final_up[0] && final_up[1] {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
            final_up = st.check_hosts_health();
        }
        for i in 0..st.disk_cells.len() {
            let owner = st.disk_cells[i].owner;
            if final_up[owner] {
                op_verify_disk(&mut st, i);
            } else if final_up[1 - owner] {
                let dst = 1 - owner;
                let cid = st.disk_cells[i].id.clone();
                let tok = st.disk_cells[i].token + 10;
                // Chaos, best effort: a host down or a cell gone already is the state the oracle
                // tracks.
                let _ = agent_exec(
                    &st.hosts[dst],
                    1000,
                    &format!("/bin/cladefsctl --timeout 1 drop {cid}"),
                );
                if let AgentReply::Ok(0, _) = agent_exec(
                    &st.hosts[dst],
                    1400,
                    &format!("/bin/cladefsctl --timeout 1 take 8388608 {cid} {tok}"),
                ) {
                    st.disk_cells[i].owner = dst;
                    st.disk_cells[i].token = tok;
                    op_verify_disk(&mut st, i);
                }
            }
        }
        for i in 0..st.block_cells.len() {
            let owner = st.block_cells[i].owner;
            if final_up[owner] {
                op_verify_block(&mut st, i);
            } else if final_up[1 - owner] {
                let dst = 1 - owner;
                let cid = st.block_cells[i].id.clone();
                let tok = st.block_cells[i].token + 10;
                // Chaos, best effort: a host down or a cell gone already is the state the oracle
                // tracks.
                let _ = agent_exec(
                    &st.hosts[dst],
                    1000,
                    &format!("/bin/cladefsctl --timeout 1 drop {cid}"),
                );
                if let AgentReply::Ok(0, _) = agent_exec(
                    &st.hosts[dst],
                    1400,
                    &format!("/bin/cladefsctl --timeout 1 take 8388608 {cid} {tok}"),
                ) {
                    st.block_cells[i].owner = dst;
                    st.block_cells[i].token = tok;
                    op_verify_block(&mut st, i);
                }
            }
        }
        for i in 0..st.sqlite_cells.len() {
            if final_up[st.sqlite_cells[i].owner] {
                op_verify_sqlite(&mut st, i);
            }
        }
        // For its PANIC check, which fails the run; which hosts are up matters no more.
        let _ = st.check_hosts_health();
        bucket_cell::buggify::probe("chaos_oracle_done");
        println!(
            "CHAOS_ORACLE_OK suite={suite} ops={ops} disk={} sqlite={} eph={} mem={} \
             commits={} takeovers={} migrations={} promotions={} gc={}",
            st.disk_cells.len(),
            st.sqlite_cells.len(),
            st.eph_cells.len(),
            st.mem_cells.len(),
            st.total_commits,
            st.takeovers,
            st.migrations,
            st.promotions,
            st.gc_runs,
        );
        Ok(())
    }
}
