// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: what a guest's kernel says of itself on its console (TASK-44.8): which of its lines
//! complain, and its first report. One rule for the host, whose runner fails a test on its VMs'
//! consoles (`complaints`), and for a guest, whose test checks its kernel's log as it goes
//! (`complaints_in`): a copy of its own in a test once took the host CPU's boot advisories for
//! a complaint, which this rule had stopped doing (TASK-335, board 19020).

use std::path::Path;

/// The change of a word in a race of cladefs's code that KCSAN reports, looked into: a task's
/// flags, its PF_MEMALLOC_NOFS set or cleared, as fs/cladefs's NOFS scopes around its calls into
/// its Rust do (memalloc_nofs_save and restore, inlined), which other tasks read for other bits of
/// the word, read whole (the scheduler's kthread_is_per_cpu, for PF_KTHREAD; mem_cgroup_from_task).
const KCSAN_REVIEWED_CHANGE: u64 = 0x0004_0000;

/// A folio's flag bits (include/linux/page-flags.h's enum pageflags): its lock, which a holder
/// releases, and which a task that would take it marks waited for, waiting; and its contents' being
/// read in.
const PG_LOCKED: u64 = 1 << 0;
const PG_UPTODATE: u64 = 1 << 3;
const PG_WAITERS: u64 = 1 << 7;

/// The functions of the kernel's whose races with cladefs's code KCSAN reports, looked into, each
/// with the bits of the word that the race may change: each reads a folio's flags plainly, for a
/// field of the word that doesn't change while the folio is in the page cache (its zone, its
/// node), as cladefs's code changes the folio's flag bits through the folio API, atomically, as any
/// filesystem's does.
///
/// folio_batch_move_lru reads a folio new to the LRU as the worker that read it
/// (cladefs_vfs_read_folios) marks it uptodate and unlocks it, waking its waiters, as the reads of
/// any filesystem finishing on another thread race it; KCSAN names lru_add for the same race where
/// it's inlined into folio_batch_move_lru (GCE r565, TASK-168), and lru_gen_add_folio, the
/// multi-gen LRU's, for its folio_zonenum (r611, r613), and folios_put_refs, where
/// folio_batch_move_lru puts its batch, for its folio_is_zone_device (r617).
///
/// Writeback cleans a folio holding its lock (writeback_get_folio; folio_clear_dirty_for_io
/// asserts it) and, the folio clean, counts it so: __lruvec_stat_mod_folio reads its node
/// (folio_pgdat, r611), and zone_stat_mod_folio, inlined into folio_clear_dirty_for_io, its zone
/// (folio_zone, TASK-286). A write's page_mkwrite (cladefs_vfs_page_mkwrite) meanwhile takes the
/// lock, as filemap_page_mkwrite does, to dirty the folio under it (the exclusion
/// folio_clear_dirty_for_io's comment asks of a fault handler): its folio_trylock fails, marked,
/// and it waits, setting PG_waiters. Only the lock's bits change: a dirtying, or any change of the
/// folio's bits but its lock's, while writeback holds the lock, would be a race of cladefs's.
///
/// Reviewed only while cladefs's side of the race is marked: a plain access of its own to a folio's
/// flags would be a race of cladefs's, whichever of the kernel's functions met it (TASK-44.8.1).
const KCSAN_REVIEWED_PEERS: [(&str, u64); 6] = [
    ("folio_batch_move_lru", PG_LOCKED | PG_UPTODATE | PG_WAITERS),
    ("lru_add", PG_LOCKED | PG_UPTODATE | PG_WAITERS),
    ("lru_gen_add_folio", PG_LOCKED | PG_UPTODATE | PG_WAITERS),
    ("folios_put_refs", PG_LOCKED | PG_UPTODATE | PG_WAITERS),
    ("__lruvec_stat_mod_folio", PG_LOCKED | PG_WAITERS),
    ("folio_clear_dirty_for_io", PG_LOCKED | PG_WAITERS),
];

/// Whether the kernel's function `function` is cladefs's code's: fs/cladefs's, its Rust's
/// (whose mangled names name its crates, fxfs and cladefs_linux), or virtio_extent's.
///
/// A debug kernel's KCSAN reports races in all of the kernel; a test fails on those of cladefs's
/// code: a report naming a function of fs/cladefs's, virtio_extent's or their Rust's, whether both
/// of its accesses are, or one is at unknown origin (one KCSAN doesn't see: uninstrumented, as the
/// Rust and the scheduler are, or the host's, writing shared memory). But for its races whose
/// change is KCSAN_REVIEWED_CHANGE's, looked into. The others are the kernel's, which the tests
/// leave to it. Those seen, each looked into: two of the kernel's accesses, alloc_pid /
/// copy_process (a PID namespace's flags), _find_next_bit / gen_pool_alloc_algo_owner (genalloc's
/// lockless bitmap, of fs/cladefs's DAX window), folio_batch_move_lru / folios_put_refs (a folio's
/// flags); at unknown origin, kthread_is_per_cpu, wq_worker_running and kick_pool (a task's flags,
/// CPU time and wake CPU, which the scheduler writes), process_one_work (a work item of
/// fs/cladefs's Rust runtime, rt.c, as the Rust writes it), virtqueue_enable_cb, virtqueue_get_buf_ctx_split and vring_interrupt (the used
/// ring's index, which the device, the host, writes as virtio has it).
fn ours(function: &str) -> bool {
    function.contains("cladefs")
        || function.contains("cladefs")
        || function.starts_with("vext_")
        || function.starts_with("virtio_extent")
}

/// The function of a frame or of a KCSAN report's title, "FUNCTION[+OFFSET/LENGTH]".
fn function_of(frame: &str) -> &str {
    frame.trim().split('+').next().unwrap_or_default()
}

/// One of the accesses a KCSAN report says raced: the function at the top of its stack, and
/// whether the access was marked (an atomic, a bit operation, READ_ONCE) or plain.
struct KcsanAccess<'a> {
    function: &'a str,
    marked: bool,
}

/// The accesses of a KCSAN report, its lines after its title: each a line "read-write (marked) to
/// 0xADDRESS of 8 bytes by task 1 on cpu 0:", or "race at unknown origin, with read to ...", and
/// its stack on the lines after.
fn kcsan_accesses<'a>(report: &[&'a str]) -> Vec<KcsanAccess<'a>> {
    let text = |line: &'a str| line.split_once("] ").map_or(line, |(_, text)| text).trim();
    report
        .windows(2)
        .filter(|pair| text(pair[0]).contains(" to 0x") && text(pair[0]).ends_with(':'))
        .map(|pair| KcsanAccess {
            function: function_of(text(pair[1])),
            marked: text(pair[0]).contains("(marked)"),
        })
        .collect()
}

/// What a kernel says as it finds itself wrong, anywhere in a line: a BUG's, after a prefix too
/// (the watchdog's "watchdog: BUG: soft lockup"), an oops' (a BUG()'s, "kernel BUG at FILE:LINE!"
/// then "Oops: invalid opcode", or a general protection fault's, neither of which says "BUG:"),
/// lockdep's, KCSAN's, and a sleep in atomic context; and [`WARNING`], at a message's start. KASAN's
/// and KFENCE's say "BUG:" too ("BUG: KASAN: slab-use-after-free in ..."); UBSAN's don't ("UBSAN:
/// shift-out-of-bounds in ...", the KASAN kernel's, board 17469).
const COMPLAINTS: [&str; 8] = [
    "BUG:",
    "Oops:",
    "UBSAN:",
    "possible circular locking",
    "possible recursive locking",
    "inconsistent lock state",
    "suspicious RCU usage",
    "sleeping function called from invalid context",
];

/// cladefs: what a WARN_ON's report ("WARNING: CPU: N PID: N at FILE:LINE") and lockdep's begin
/// their message with: a complaint there alone. x86's CPU-vulnerability advisories say it behind
/// their subsystem's prefix, of the host's CPU, not of the guest's code ("Speculative Return
/// Stack Overflow: WARNING: See ...", on GitHub's AMD runners), and failed every case there
/// (TASK-335).
const WARNING: &str = "WARNING:";

/// cladefs: whether a console's `line` complains ([`COMPLAINTS`], [`WARNING`]).
fn complains(line: &str) -> bool {
    message(line).starts_with(WARNING)
        || COMPLAINTS.iter().any(|complaint| line.contains(complaint))
}

/// cladefs: the kernel's message on a console's `line`: past its time, "[    1.234] ", and its
/// caller's, "[    T1] ", if printed.
fn message(line: &str) -> &str {
    let mut text = line.trim_start();
    while let Some((_, rest)) = text.strip_prefix('[').and_then(|rest| rest.split_once(']')) {
        text = rest.trim_start();
    }
    text
}

/// Fails with the lines of the console at `console` in which its kernel complains, but for KCSAN's
/// reports of races that aren't cladefs's code's, or were reviewed (see [`ours`]). The runner
/// checks every test's consoles so (TASK-44.8): a release kernel's WARN_ON in fs/cladefs, which
/// once hid a bug a stress test alone found (TASK-44.2), fails its test as a debug kernel's
/// lockdep, KCSAN and atomic-sleep reports do.
pub fn complaints(console: &Path) -> anyhow::Result<()> {
    let console = String::from_utf8_lossy(&std::fs::read(console)?).into_owned();
    let complained = complaints_in(&console);
    anyhow::ensure!(complained.is_empty(), "a kernel complained: {complained:#?}");
    Ok(())
}

/// The lines of a kernel's log, `log` (a console's, or `dmesg`'s in the guest), in which it
/// complains, but for KCSAN's reports of races that aren't cladefs's code's, or were reviewed
/// (see [`ours`]): what [`complaints`] fails a console on, and what a guest's own checks of its
/// kernel take for a complaint, so that the two never differ (board 19020).
pub fn complaints_in(log: &str) -> Vec<&str> {
    let lines: Vec<&str> = log.lines().collect();
    complained(&lines).map(|at| lines[at]).collect()
}

/// How many of a console's lines before its first complaint [`first_report`] keeps: what a report
/// says before the line that names it, as a list's corruption does ("list_del corruption. ..."
/// then BUG()'s "cut here" and "kernel BUG at", before its "Oops:"), or lockdep its ruler.
const REPORT_BEFORE: usize = 8;

/// The most of a report [`first_report`] keeps, as LangSmith's host keeps of a guest's first fault
/// report: an oops' registers, its stack and the modules linked, with room to spare.
const REPORT_BYTES: usize = 16 << 10;

/// cladefs: a kernel's first report ([`first_report`]).
#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    /// The message of the line that complains, which names the report: "BUG: KASAN:
    /// slab-use-after-free in cladefs_dax_seal+0x1/0x2", what a run's summary lists (board 17469).
    pub title: String,
    /// The report, as [`first_report`] keeps it.
    pub text: String,
}

/// cladefs: the first report of a console's kernel, of its first complaint (as [`complaints`] finds
/// them): from REPORT_BEFORE lines before it to the end of its trace ("---[ end trace ...]---"),
/// REPORT_BYTES at most. A guest whose task died holding a lock prints its oops once, then soft
/// lockups for minutes, every CPU's, till a console's tail holds them alone: what went wrong
/// first is the one report to keep (TASK-311). None if its kernel didn't complain.
pub fn first_report(console: &str) -> Option<Report> {
    let lines: Vec<&str> = console.lines().collect();
    let first = complained(&lines).next()?;
    let title = message(lines[first]).to_owned();
    let cut =
        format!("(the rest of the report, past {} KiB, is in the console)\n", REPORT_BYTES >> 10);
    let mut report = String::new();
    let start = first.saturating_sub(REPORT_BEFORE);
    for (at, line) in lines.iter().enumerate().skip(start) {
        if report.len() + line.len() + 1 + cut.len() > REPORT_BYTES {
            report.push_str(&cut);
            break;
        }
        report.push_str(line);
        report.push('\n');
        // A trace's end, or the ruler KASAN's, KFENCE's and KCSAN's reports end with, as they
        // begin (board 17469).
        if line.contains("---[ end ") || (at > first && ruler(line)) {
            break;
        }
    }
    Some(Report { title, text: report })
}

/// cladefs: whether a console's `line` is a ruler, a message of '='s alone, which brackets a
/// KASAN, KFENCE or KCSAN report.
fn ruler(line: &str) -> bool {
    let text = message(line);
    text.len() >= 16 && text.bytes().all(|byte| byte == b'=')
}

/// The indices of the lines of a console, `lines`, in which its kernel complains, but for KCSAN's
/// reports of races that aren't cladefs's code's, or were reviewed (see [`ours`]).
fn complained<'a>(lines: &'a [&'a str]) -> impl Iterator<Item = usize> + 'a {
    lines.iter().enumerate().filter_map(|(at, line)| {
        if !complains(line) {
            return None;
        }
        // "BUG: KCSAN: data-race in FUNCTION[+OFFSET/LENGTH][ / FUNCTION[+...]]", then the
        // report, to a line of '='s: its accesses, each with its stack, and "value changed:
        // 0xOLD -> 0xNEW".
        if let Some((_, functions)) = line.split_once("BUG: KCSAN: data-race in ") {
            let names: Vec<&str> = functions.split(" / ").map(function_of).collect();
            let of_ours = names.iter().any(|function| ours(function));
            let rest = &lines[at + 1..];
            let report = &rest
                [..rest.iter().position(|line| line.contains("==========")).unwrap_or(rest.len())];
            let accesses = kcsan_accesses(report);
            let ours_marked = accesses.iter().any(|access| ours(access.function))
                && accesses.iter().all(|access| access.marked || !ours(access.function));
            // The bits that changed, if KCSAN saw the word change.
            let changed = report
                .iter()
                .filter_map(|line| line.split_once("value changed: "))
                .find_map(|(_, change)| {
                    let (old, new) = change.split_once(" -> ")?;
                    let word =
                        |hex: &str| u64::from_str_radix(hex.trim().strip_prefix("0x")?, 16).ok();
                    Some(word(old)? ^ word(new)?)
                });
            let reviewed = ours_marked
                && KCSAN_REVIEWED_PEERS
                    .iter()
                    .any(|(peer, bits)| names.contains(peer) && changed.unwrap_or(0) & !bits == 0);
            if !of_ours || reviewed || changed == Some(KCSAN_REVIEWED_CHANGE) {
                return None;
            }
        }
        Some(at)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TASK-311: a console's first report is its first complaint's, from the lines before it to
    /// its trace's end, however many soft lockups follow; an oops without "BUG:" a complaint.
    #[test]
    fn a_consoles_first_report_is_kept_whole() {
        let boot: String = (0..20).map(|at| format!("[    0.{at:02}] booting\n")).collect();
        let oops = "[   27.90] list_del corruption. prev->next should be ffff8880049e5a28, but was ffff8880049e5a00\n\
                    [   27.90] ------------[ cut here ]------------\n\
                    [   27.90] kernel BUG at lib/list_debug.c:62!\n\
                    [   27.90] Oops: invalid opcode: 0000 [#1] SMP NOPTI\n\
                    [   27.90] CPU: 3 UID: 0 PID: 812 Comm: docker-buildx Not tainted 6.18.54+ #1\n\
                    [   27.90] RIP: 0010:__list_del_entry_valid_or_report+0xb2/0xc0\n\
                    [   27.90] Call Trace:\n\
                    [   27.90]  list_lru_del+0x6a/0x110\n\
                    [   27.90]  workingset_update_node+0x5c/0x90\n\
                    [   27.90] ---[ end trace 0000000000000000 ]---\n";
        let lockups: String = (0..2000)
            .map(|at| {
                format!(
                    "[   {}.00] watchdog: BUG: soft lockup - CPU#{} stuck for 22s! [dockerd:{at}]\n\
                     [   {}.00]  smp_call_function_many_cond+0x11e/0x4b0\n",
                    50 + at,
                    at % 8,
                    50 + at
                )
            })
            .collect();
        let console = format!("{boot}{oops}{lockups}");
        // REPORT_BEFORE lines before the oops' own: the corruption's, BUG()'s and boot's.
        let before: String = (15..20).map(|at| format!("[    0.{at:02}] booting\n")).collect();
        assert_eq!(
            first_report(&console),
            Some(Report {
                title: "Oops: invalid opcode: 0000 [#1] SMP NOPTI".to_owned(),
                text: format!("{before}{oops}"),
            })
        );
        assert_eq!(first_report(&boot), None);
        // A report with no end, as a panic cuts one off, kept to REPORT_BYTES.
        let endless = format!("[ 1.0] BUG: unable to handle page fault\n{lockups}");
        let kept = first_report(&endless).unwrap().text;
        assert!(kept.len() <= REPORT_BYTES, "{} bytes kept", kept.len());
        assert!(kept.starts_with("[ 1.0] BUG: unable to handle page fault\n"), "{kept}");
        assert!(kept.ends_with("(the rest of the report, past 16 KiB, is in the console)\n"));
        // Board 17469: a KASAN report ends at its closing ruler, as it began, not at a trace's end,
        // which it doesn't print.
        let ruler = "[ 5.1] ==================================================================\n";
        let kasan = format!(
            "{ruler}[ 5.1] BUG: KASAN: slab-use-after-free in cladefs_dax_seal+0x1/0x2\n\
             [ 5.1] Read of size 8 at addr ffff888004a1e2c8 by task kworker/0:1/7\n{ruler}"
        );
        assert_eq!(
            first_report(&format!("{kasan}{lockups}")),
            Some(Report {
                title: "BUG: KASAN: slab-use-after-free in cladefs_dax_seal+0x1/0x2".to_owned(),
                text: kasan,
            })
        );
        let dir = tempfile::Builder::new().prefix("console").tempdir().unwrap();
        let path = dir.path().join("gpf.console.txt");
        let gpf = "[ 3.0] Oops: general protection fault, probably for non-canonical address 0xdead000000000122: 0000 [#1] SMP NOPTI";
        std::fs::write(&path, format!("{gpf}\n")).unwrap();
        assert_eq!(
            complaints(&path).map_err(|err| err.to_string()),
            Err(format!("a kernel complained: {:#?}", vec![gpf]))
        );
    }

    /// TASK-44.8: a console's complaints fail its test: a WARN_ON's, lockdep's, a KCSAN report of
    /// a race in cladefs's code; not KCSAN's of a race of the rest of the kernel's, nor of the race
    /// looked into (KCSAN_REVIEWED_CHANGE, KCSAN_REVIEWED_PEERS).
    #[test]
    fn consoles_fail_on_their_kernels_complaints() {
        let dir = tempfile::Builder::new().prefix("console").tempdir().unwrap();
        let checked = |name: &str, console: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, console).unwrap();
            complaints(&path).map_err(|err| err.to_string())
        };
        // A report of `functions`, with each access of `accesses`, "read (marked)" or the like,
        // and the function at its stack's top.
        let kcsan_of = |functions: &str, accesses: &[(&str, &str)], change: &str| {
            let accesses: String = (accesses.iter())
                .map(|(access, function)| {
                    format!(
                        "[ 1.0] {access} to 0xffffea0000306840 of 8 bytes by task 7 on cpu 0:\n\
                         [ 1.0]  {function}+0x10/0x20\n\
                         [ 1.0]  worker_thread+0x413/0x730\n\
                         [ 1.0] \n"
                    )
                })
                .collect();
            format!(
                "[ 1.0] ==================================================================\n\
                 [ 1.0] BUG: KCSAN: data-race in {functions}\n\
                 [ 1.0] \n\
                 {accesses}\
                 [ 1.0] value changed: {change}\n\
                 [ 1.0] ==================================================================\n"
            )
        };
        let kcsan = |functions: &str, change: &str| kcsan_of(functions, &[], change);
        assert_eq!(checked("quiet.console.txt", "[ 0.1] Linux version 6.18\n"), Ok(()));
        let warned =
            "[ 2.0] WARNING: CPU: 1 PID: 7 at fs/cladefs/dax.c:120 cladefs_dax_seal+0x1/0x2\n";
        assert_eq!(
            checked("warned.console.txt", warned),
            Err(format!("a kernel complained: {:#?}", vec![warned.trim_end()]))
        );
        // TASK-335: x86's CPU-vulnerability advisories, of the host's CPU, are none, on GitHub's
        // AMD runners as anywhere; a WARN_ON's report, the caller's id printed, and the
        // watchdog's soft lockup, behind its prefix, are.
        let advisories = "[    0.033593] Speculative Return Stack Overflow: WARNING: See \
                          https://kernel.org/doc/html/latest/admin-guide/hw-vuln/srso.html for \
                          mitigation options.\n\
                          [    0.033601] RETBleed: WARNING: Spectre v2 mitigation leaves CPU \
                          vulnerable to RETBleed attacks, data leaks possible!\n";
        assert_eq!(checked("advisories.console.txt", advisories), Ok(()));
        let caller = "[    3.5][    T1] WARNING: CPU: 0 PID: 1 at fs/cladefs/super.c:9 cladefs_fill+0x1/0x2\n";
        assert_eq!(
            checked("caller.console.txt", caller),
            Err(format!("a kernel complained: {:#?}", vec![caller.trim_end()]))
        );
        let lockup = "[   52.1] watchdog: BUG: soft lockup - CPU#3 stuck for 26s! [dockerd:812]\n";
        assert_eq!(
            checked("lockup.console.txt", lockup),
            Err(format!("a kernel complained: {:#?}", vec![lockup.trim_end()]))
        );
        // Board 17469: the KASAN kernel's reports, KASAN's own and UBSAN's, which says no "BUG:".
        let kasan = "[    5.1] BUG: KASAN: slab-use-after-free in cladefs_dax_seal+0x1/0x2\n";
        assert_eq!(
            checked("kasan.console.txt", kasan),
            Err(format!("a kernel complained: {:#?}", vec![kasan.trim_end()]))
        );
        let ubsan = "[    5.1] UBSAN: shift-out-of-bounds in fs/cladefs/dax.c:120:9\n";
        assert_eq!(
            checked("ubsan.console.txt", ubsan),
            Err(format!("a kernel complained: {:#?}", vec![ubsan.trim_end()]))
        );
        assert_eq!(
            first_report(ubsan).map(|report| report.title),
            Some("UBSAN: shift-out-of-bounds in fs/cladefs/dax.c:120:9".to_owned())
        );
        let theirs = kcsan("alloc_pid / copy_process", "0x1 -> 0x2");
        assert_eq!(checked("theirs.console.txt", &theirs), Ok(()));
        let reviewed = kcsan("cladefs_dax_seal+0x10/0x20 / kthread_is_per_cpu", "0x40000 -> 0x0");
        assert_eq!(checked("reviewed.console.txt", &reviewed), Ok(()));
        // A folio's flags, which a reviewed peer reads plainly as cladefs's code changes them,
        // marked: its reads finishing (r565, r611), or a page_mkwrite's lock as writeback holds it
        // (r611), each changing the bits its peer's review allows.
        let peer = kcsan_of(
            "folio_batch_move_lru / cladefs_vfs_read_folios+0x1b3/0x1f0",
            &[("write (marked)", "cladefs_vfs_read_folios"), ("read", "folio_batch_move_lru")],
            "0x1 -> 0x8",
        );
        assert_eq!(checked("peer.console.txt", &peer), Ok(()));
        // The same race, as KCSAN named it for lru_add inlined into folio_batch_move_lru (r565).
        let inlined = kcsan_of(
            "cladefs_vfs_read_folios / lru_add",
            &[("write (marked)", "cladefs_vfs_read_folios"), ("read", "lru_add")],
            "0x000fffe000000001 -> 0x000fffe000000008",
        );
        assert_eq!(checked("inlined-peer.console.txt", &inlined), Ok(()));
        let generations = kcsan_of(
            "cladefs_vfs_read_folios / lru_gen_add_folio",
            &[("write (marked)", "cladefs_vfs_read_folios"), ("read", "lru_gen_add_folio")],
            "0x000fffe000000001 -> 0x000fffe000000008",
        );
        assert_eq!(checked("generations-peer.console.txt", &generations), Ok(()));
        let put = kcsan_of(
            "folios_put_refs / cladefs_vfs_read_folios",
            &[("write (marked)", "cladefs_vfs_read_folios"), ("read", "folios_put_refs")],
            "0x000fffe000000021 -> 0x000fffe000000028",
        );
        assert_eq!(checked("put-peer.console.txt", &put), Ok(()));
        let mkwrite = kcsan_of(
            "__lruvec_stat_mod_folio / cladefs_vfs_page_mkwrite",
            &[
                ("read-write (marked)", "cladefs_vfs_page_mkwrite"),
                ("read", "__lruvec_stat_mod_folio"),
            ],
            "0x000fffe00000412d -> 0x000fffe0000041ad",
        );
        assert_eq!(checked("mkwrite-peer.console.txt", &mkwrite), Ok(()));
        // The same, KCSAN naming zone_stat_mod_folio's read, inlined (TASK-286).
        let writeback = |change: &str| {
            kcsan_of(
                "folio_clear_dirty_for_io / cladefs_vfs_page_mkwrite",
                &[
                    ("read-write (marked)", "cladefs_vfs_page_mkwrite"),
                    ("read", "folio_clear_dirty_for_io"),
                ],
                change,
            )
        };
        let waits = writeback("0x000fffe00000412d -> 0x000fffe0000041ad");
        assert_eq!(checked("writeback-peer.console.txt", &waits), Ok(()));
        // A page_mkwrite dirtying a folio that writeback holds locked, cleaning it: a race of
        // cladefs's, whatever its side's marking.
        let dirties = writeback("0x000fffe00000412d -> 0x000fffe00000413d");
        assert_eq!(
            checked("writeback-dirtied.console.txt", &dirties),
            Err(format!(
                "a kernel complained: {:#?}",
                vec![
                    "[ 1.0] BUG: KCSAN: data-race in folio_clear_dirty_for_io / cladefs_vfs_page_mkwrite"
                ]
            ))
        );
        // cladefs's side plain, or not in the report: a race of its own, whatever its peer.
        let plain = kcsan_of(
            "cladefs_vfs_read_folios / lru_gen_add_folio",
            &[("write", "cladefs_vfs_read_folios"), ("read", "lru_gen_add_folio")],
            "0x1 -> 0x8",
        );
        let unsaid = kcsan("cladefs_vfs_read_folios / lru_gen_add_folio", "0x1 -> 0x8");
        for (name, console) in [("plain-peer.console.txt", plain), ("unsaid.console.txt", unsaid)] {
            assert_eq!(
                checked(name, &console),
                Err(format!(
                    "a kernel complained: {:#?}",
                    vec![
                        "[ 1.0] BUG: KCSAN: data-race in cladefs_vfs_read_folios / lru_gen_add_folio"
                    ]
                ))
            );
        }
        let ours =
            kcsan("cladefs_dax_region_open+0x10/0x20 / cladefs_dax_map_to+0x30/0x40", "0x0 -> 0x1");
        assert_eq!(
            checked("ours.console.txt", &ours),
            Err(format!(
                "a kernel complained: {:#?}",
                vec![
                    "[ 1.0] BUG: KCSAN: data-race in cladefs_dax_region_open+0x10/0x20 / cladefs_dax_map_to+0x30/0x40"
                ]
            ))
        );
    }
}
