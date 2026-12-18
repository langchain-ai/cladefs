// Copyright The libkrun Authors.
// Copyright 2026 The cladefs Authors: changed for cladefs's guest tests.
// SPDX-License-Identifier: Apache-2.0

use anyhow::Context;
use clap::Parser;
use nix::sys::resource::{Resource, getrlimit, setrlimit};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::Write;
use std::panic::catch_unwind;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tempfile::Builder as TempDirBuilder;
use test_cases::{
    Report, Shard, ShouldRun, Tag, Test, TestCase, TestOutcome, TestSetup, encrypted,
    kernel_complaints, test_cases,
};

struct TestResult {
    name: String,
    outcome: TestOutcome,
    log_path: Option<PathBuf>,
    /// cladefs: what the test ran, its outcome as data: what it took, the checks it failed, and
    /// what it chose that replays it (TASK-160.31). None if it didn't run.
    ran: Option<Ran>,
}

/// cladefs: what a test that ran says of itself besides its outcome.
struct Ran {
    /// How long it took, and its limit.
    took: std::time::Duration,
    limit: std::time::Duration,
    /// The checks its guest said failed (`failed_checks`).
    failed_checks: Vec<String>,
    /// What it chose that a replay needs, as the knobs that choose it: CLADEFS_SEED, of a test that
    /// keeps its seed in its directory's file `seed` (fxfs-guest-checks', fxfs-guest-script's).
    chosen: BTreeMap<String, String>,
    /// What a test that ran out of time had to add (`Test::timed_out`).
    said: Option<String>,
    /// The first report of each of its VMs' kernels that complained, of a test that failed or ran
    /// out of time (`kernel_complaints::first_report`, TASK-311).
    kernel_reports: Vec<KernelReport>,
}

/// cladefs: the first report of a VM's kernel, on its console, the file `console` of the test's
/// directory.
#[derive(Clone, Debug, PartialEq)]
struct KernelReport {
    console: String,
    report: kernel_complaints::Report,
}

/// cladefs: the first report of each kernel of a test's VMs that complained, on their consoles in
/// its directory `dir`, saying each to standard error: what went wrong first, which the soft
/// lockups after an oops push out of a console's tail and a log's (TASK-311).
fn first_kernel_reports(dir: &Path) -> Vec<KernelReport> {
    let consoles = consoles(dir).unwrap_or_else(|err| {
        eprintln!("the consoles in {}: {err}", dir.display());
        Vec::new()
    });
    let reports: Vec<KernelReport> = consoles
        .iter()
        .filter_map(|path| {
            let console =
                fs::read(path).inspect_err(|err| eprintln!("{}: {err}", path.display())).ok()?;
            let report = kernel_complaints::first_report(&String::from_utf8_lossy(&console))?;
            let console = path.file_name()?.to_string_lossy().into_owned();
            Some(KernelReport { console, report })
        })
        .collect();
    for KernelReport { console, report } in &reports {
        eprintln!("the first kernel report on {console}, {}:\n{}", report.title, report.text);
    }
    reports
}

/// cladefs: the checks a test's guest said failed, as the checks suites' guest says them as it
/// ends, a line `FAILED: a, b`, or as one outruns its budget, `FAILED: a, still running after …`:
/// the names of checks, identifiers, the rest of such a line left out.
fn failed_checks(stdout: &str) -> Vec<String> {
    let identifier = |word: &&str| {
        !word.is_empty()
            && word.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    };
    let lines = stdout.lines().filter_map(|line| line.strip_prefix("FAILED: "));
    lines.flat_map(|names| names.split(", ").filter(identifier)).map(str::to_owned).collect()
}

/// cladefs: what a test chose that a replay needs, from what it left in its directory `dir`.
fn chosen(dir: &Path) -> BTreeMap<String, String> {
    let seed = fs::read_to_string(dir.join("seed")).ok();
    seed.map(|seed| ("CLADEFS_SEED".to_owned(), seed.trim().to_owned())).into_iter().collect()
}

fn get_test(name: &str) -> anyhow::Result<Box<dyn Test>> {
    let tests = test_cases();
    tests
        .into_iter()
        .find(|t| t.name() == name)
        .with_context(|| format!("No such test: {name}"))
        .map(|t| t.test)
}

fn start_vm(test_setup: TestSetup) -> anyhow::Result<()> {
    // Raise soft fd limit up to the hard limit
    let (_soft_limit, hard_limit) =
        getrlimit(Resource::RLIMIT_NOFILE).context("getrlimit RLIMIT_NOFILE")?;
    setrlimit(Resource::RLIMIT_NOFILE, hard_limit, hard_limit)
        .context("setrlimit RLIMIT_NOFILE")?;

    let test = get_test(&test_setup.test_case)?;
    let host_error = test_setup.tmp_dir.join(HOST_ERROR);
    let panicked = host_error.clone();
    let panic_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        keep_host_error(&panicked, &format!("panicked: {info}"));
        panic_hook(info);
    }));
    let started = test.start_vm(test_setup.clone());
    if let Err(err) = &started {
        keep_host_error(&host_error, &format!("{err:#}"));
    }
    started.with_context(|| format!("testcase: {test_setup:?}"))
}

/// cladefs: the file of a test's directory its host side's error is kept in, should it fail
/// (`start-vm`'s error or panic), which its verdict says: its guests' output alone, empty as the host
/// side stopped before they said anything, says nothing of why (board 17614).
const HOST_ERROR: &str = "host-error.txt";

/// cladefs: keeps `error` in `path` ([`HOST_ERROR`]) unless an error is kept there already: the
/// first, as a panic's on a thread of the case's comes before the error it then returns.
fn keep_host_error(path: &Path, error: &str) {
    let kept = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut file| std::io::Write::write_all(&mut file, error.as_bytes()));
    match kept {
        Ok(()) => {}
        // The first error is kept already.
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        // Its log has it still, as the host side wrote it on standard error.
        Err(err) => eprintln!("WARNING: keeping the host side's error in {}: {err}", path.display()),
    }
}

/// cladefs: what a test's verdict adds of its host side's exiting `exited`, unsuccessfully: its error
/// as it kept it in `test_dir` ([`HOST_ERROR`]), or, with none kept, as a signal killed it, how it
/// exited.
fn host_side_failed(test_dir: &Path, exited: std::process::ExitStatus) -> String {
    match fs::read_to_string(test_dir.join(HOST_ERROR)) {
        Ok(err) if !err.trim().is_empty() => format!("the test's host side failed: {}", err.trim()),
        _ => format!("the test's host side exited with {exited}; see its log"),
    }
}

/// Kill background processes registered for cleanup via
/// [`TestSetup::register_cleanup_pid`]. Sends SIGTERM first, waits up to 5s
/// for graceful exit, then SIGKILL any survivors.
fn kill_cleanup_pids(test_dir: &Path) {
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;
    use std::io::BufRead;

    let Ok(file) = File::open(test_dir.join("cleanup.pids")) else {
        return;
    };

    let mut pids = Vec::new();
    for line in std::io::BufReader::new(file).lines() {
        let Ok(line) = line else { continue };
        if let Ok(raw) = line.trim().parse::<i32>() {
            pids.push(Pid::from_raw(raw));
        }
    }

    for &pid in &pids {
        let _ = kill(pid, Signal::SIGTERM);
    }

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        pids.retain(|&pid| kill(pid, None).is_ok());
        if pids.is_empty() || std::time::Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }

    for &pid in &pids {
        eprintln!("WARNING: cleanup process {} did not exit after SIGTERM, sending SIGKILL", pid);
        let _ = kill(pid, Signal::SIGKILL);
    }
}

/// cladefs: how the runner isolates a case: in a network namespace of its own, its loopback alone,
/// so that cases on one host share no ports (TASK-149.20.6).
#[derive(Debug, PartialEq, Eq)]
enum Isolation {
    /// `unshare --net`, as root: root maps its own IDs.
    Net,
    /// `buildah unshare`, mapping the user's subordinate IDs, then `unshare --net`: as any other
    /// user.
    MappedNet,
    /// None, and why.
    None(&'static str),
}

/// cladefs: what [`isolation`] goes by.
struct Host {
    linux: bool,
    root: bool,
    /// CLADEFS_NO_UNSHARE: set, the cases run as they are.
    no_unshare: bool,
    /// CLADEFSD_BUCKET, the bucket cases' own extent daemons keep their cells in.
    bucket: Option<String>,
    has: fn(&str) -> bool,
}

impl Host {
    fn this() -> Self {
        Self {
            linux: cfg!(target_os = "linux"),
            root: nix::unistd::geteuid().is_root(),
            no_unshare: std::env::var_os("CLADEFS_NO_UNSHARE").is_some(),
            bucket: std::env::var("CLADEFSD_BUCKET").ok().filter(|url| !url.is_empty()),
            has: on_path,
        }
    }
}

/// cladefs: whether `command` is an executable file in a directory of PATH. Not whether it runs
/// with `--version`, which `ip` refuses: the hosts ran every case unisolated, `ip` taken for
/// missing (GCE r961).
fn on_path(command: &str) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    let Some(path) = std::env::var_os("PATH") else { return false };
    std::env::split_paths(&path).any(|dir| {
        let metadata = std::fs::metadata(dir.join(command));
        metadata
            .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
    })
}

/// cladefs: how a case runs on `host`. Root, as on the test host, unshares its network itself:
/// `buildah unshare` as root, with no subordinate IDs, entered user namespace after user namespace
/// till its memfd's name, which grows with each, was past the kernel's 249 bytes (`memfd_create:
/// invalid argument`), which once had the hosts run every case unisolated (CLADEFS_NO_UNSHARE). A
/// case whose own extent daemons keep their cells in a bucket over the network, as a GCS run's do,
/// runs in the host's network.
fn isolation(host: &Host) -> Isolation {
    let networked = |url: &str| !url.starts_with("file://") && !url.starts_with("memory://");
    if !host.linux {
        Isolation::None("network namespaces are Linux's")
    } else if host.no_unshare {
        Isolation::None("CLADEFS_NO_UNSHARE is set")
    } else if host.bucket.as_deref().is_some_and(networked) {
        Isolation::None("CLADEFSD_BUCKET names a bucket over the network")
    } else if !(host.has)("unshare") || !(host.has)("ip") {
        Isolation::None("unshare or ip is missing")
    } else if host.root {
        Isolation::Net
    } else if (host.has)("buildah") {
        Isolation::MappedNet
    } else {
        Isolation::None("buildah, which maps a user's IDs, is missing")
    }
}

fn run_single_test(
    test_case: &TestCase,
    base_dir: &Path,
    keep_all: bool,
    max_name_len: usize,
) -> anyhow::Result<TestResult> {
    eprint!(
        "[{}] {:.<width$} ",
        test_case.name,
        "",
        width = max_name_len - test_case.name.len() + 3
    );

    // Check if test should run
    let skipped = match test_case.should_run() {
        ShouldRun::Yes => None,
        ShouldRun::No(reason) => Some((reason, "")),
        ShouldRun::LinuxOnly(reason) => Some((reason, "Linux-only: ")),
    };
    if let Some((reason, kind)) = skipped {
        eprintln!("SKIP ({kind}{reason})");
        return Ok(TestResult {
            name: test_case.name.to_string(),
            outcome: TestOutcome::Skip(reason),
            log_path: None,
            ran: None,
        });
    }

    let executable = env::current_exe().context("Failed to detect current executable")?;
    let test_dir = base_dir.join(test_case.name);
    fs::create_dir(&test_dir).context("Failed to create test directory")?;

    // Prepare rootfs: build from container image if needed, otherwise create empty dir
    let rootfs_dir = test_dir.join("rootfs");
    if let Some(image) = test_case.rootfs_image() {
        use test_cases::rootfs;
        if let Err(e) = rootfs::prepare_rootfs(&image, &rootfs_dir) {
            eprintln!("SKIP ({e})");
            return Ok(TestResult {
                name: test_case.name.to_string(),
                outcome: TestOutcome::Skip("rootfs image build failed"),
                log_path: None,
                ran: None,
            });
        }
    } else {
        fs::create_dir(&rootfs_dir).context("Failed to create rootfs directory")?;
    }

    let log_path = test_dir.join("log.txt");
    let log_file = File::create(&log_path).context("Failed to create log file")?;
    let stdout_path = test_dir.join("stdout.txt");
    let stdout_file = File::create(&stdout_path).context("Failed to create stdout file")?;

    let isolation = isolation(&Host::this());
    // Enforce a per-test timeout. If the child doesn't exit within the
    // deadline, kill it so we don't hang the entire suite.
    let timeout = std::time::Duration::from_secs(test_case.timeout_secs());
    // cladefs: the deadline, for the test's VMs, whose guests say where they are stuck before it.
    let killed_at = (std::time::SystemTime::now() + timeout)
        .duration_since(std::time::UNIX_EPOCH)
        .context("the clock is before the epoch")?
        .as_secs()
        .to_string();
    // The case, in a network of its own, its loopback up, unless it runs as is: `unshare`'s
    // arguments.
    let net = |command: &mut Command| {
        command.args(["--net", "--", "sh", "-c"]).arg(format!(
            "ip addr add 127.0.0.1/8 dev lo && ip link set lo up || exit 1; exec {} start-vm \
             --test-case {} --tmp-dir {}",
            executable.display(),
            test_case.name,
            test_dir.display()
        ));
    };
    let mut command = match &isolation {
        Isolation::Net => {
            let mut command = Command::new("unshare");
            net(&mut command);
            command
        }
        Isolation::MappedNet => {
            let mut command = Command::new("buildah");
            command.args(["unshare", "--", "unshare"]);
            net(&mut command);
            command
        }
        Isolation::None(why) => {
            eprintln!("WARNING: running {} without network isolation: {why}.", test_case.name);
            let mut command = Command::new(&executable);
            command.arg("start-vm").arg("--test-case").arg(test_case.name).arg("--tmp-dir");
            command.arg(&test_dir);
            command
        }
    };
    // cladefs: in a process group of its own, which its VMs' processes and daemons are in too: ended
    // whole as the case ends (`CaseGroup`).
    use std::os::unix::process::CommandExt as _;
    let child = command
        .env(test_cases::TEST_DEADLINE, &killed_at)
        .stdin(Stdio::piped())
        .stdout(stdout_file)
        .stderr(log_file)
        .process_group(0)
        .spawn()
        .context("Failed to start subprocess for test")?;
    let _group = CaseGroup::new(child.id());

    let mut child = child;
    let began = std::time::Instant::now();
    let deadline = began + timeout;
    let exited = loop {
        if let Some(status) = child.try_wait().unwrap_or(None) {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            eprintln!("TIMEOUT ({}s)", timeout.as_secs());
            save_stacks(&test_dir, child.id());
            let _ = child.kill();
            let _ = child.wait();
            kill_cleanup_pids(&test_dir);
            let test_name = test_case.name.to_string();
            let test_dir_clone = test_dir.clone();
            let said = catch_unwind(|| {
                let test = get_test(&test_name).unwrap();
                test.timed_out(TestSetup { test_case: test_name, tmp_dir: test_dir_clone })
            });
            let said = said.ok().flatten();
            if let Some(said) = &said {
                eprintln!("{said}");
            }
            let ran = Ran {
                took: began.elapsed(),
                limit: timeout,
                failed_checks: Vec::new(),
                chosen: chosen(&test_dir),
                said,
                kernel_reports: first_kernel_reports(&test_dir),
            };
            return Ok(TestResult {
                name: test_case.name.to_string(),
                outcome: TestOutcome::Timeout,
                log_path: Some(log_path),
                ran: Some(ran),
            });
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    };

    // cladefs: how long it took of its limit, which the verdict says: a test near its limit shows
    // before it times out (TASK-168).
    let elapsed = began.elapsed();
    let took = format!("{} s of {} s", elapsed.as_secs(), timeout.as_secs());
    let stdout = fs::read(&stdout_path).unwrap_or_default();
    let said_failed = failed_checks(&String::from_utf8_lossy(&stdout));

    let test_name = test_case.name.to_string();
    let checks_console = get_test(&test_name).unwrap().checks_console();
    let test_dir_clone = test_dir.clone();
    let outcome = match catch_unwind(|| {
        let test = get_test(&test_name).unwrap();
        let test_setup = TestSetup { test_case: test_name, tmp_dir: test_dir_clone };
        test.check(stdout, test_setup)
    }) {
        Ok(outcome) => outcome,
        Err(_) => TestOutcome::Fail("test.check() panicked".to_string()),
    };
    // cladefs: a test whose host side failed, or died, fails, though its guests said what they
    // should: start_vm's errors went unseen, as did its process's aborting. One failing says why
    // its host side did too, which its guests' output, cut short, doesn't (board 17614).
    let outcome = match outcome {
        TestOutcome::Pass if !exited.success() => {
            TestOutcome::Fail(host_side_failed(&test_dir, exited))
        }
        TestOutcome::Fail(reason) if !exited.success() => {
            TestOutcome::Fail(format!("{reason}\n{}", host_side_failed(&test_dir, exited)))
        }
        outcome => outcome,
    };
    // cladefs: a test that passed fails if a kernel of its VMs complained (TASK-44.8).
    let outcome = match outcome {
        TestOutcome::Pass if checks_console => match consoles_complaints(&test_dir) {
            Ok(()) => TestOutcome::Pass,
            Err(err) => TestOutcome::Fail(format!("{err:#}")),
        },
        outcome => outcome,
    };

    // Kill any background processes registered for cleanup (e.g. gvproxy).
    // Runs after check() regardless of outcome, so leaked processes are
    // cleaned up even if the test crashed.
    kill_cleanup_pids(&test_dir);
    // cladefs: a test that passed fails if the run's cells are to be encrypted and its are not
    // (TASK-411.15): checked once its processes are gone, before its directory is.
    let outcome = match outcome {
        TestOutcome::Pass | TestOutcome::Report(_)
            if env::var_os(encrypted::ENCRYPTED).is_some() =>
        {
            match encrypted::case(&test_dir) {
                Ok(report) => match report.verdict() {
                    Ok(()) => {
                        eprint!("[encrypted: {}] ", report.summary());
                        outcome
                    }
                    Err(err) => TestOutcome::Fail(format!("{err:#}")),
                },
                Err(err) => TestOutcome::Fail(format!("checking its cells are encrypted: {err:#}")),
            }
        }
        outcome => outcome,
    };
    // cladefs: before a test that passed has its directory removed. The checks it failed only if it
    // failed: an overrun run passes on its check's failing (TASK-168).
    let failed = if matches!(outcome, TestOutcome::Fail(_)) { said_failed } else { Vec::new() };
    let mut ran = Ran {
        took: elapsed,
        limit: timeout,
        failed_checks: failed,
        chosen: chosen(&test_dir),
        said: None,
        kernel_reports: Vec::new(),
    };

    match &outcome {
        TestOutcome::Pass => {
            eprintln!("OK ({took})");
            if !keep_all {
                let _ = fs::remove_dir_all(&test_dir);
            }
        }
        TestOutcome::Fail(reason) => {
            eprintln!("FAIL ({took}):");
            eprintln!("{reason}");
            ran.kernel_reports = first_kernel_reports(&test_dir);
        }
        TestOutcome::Skip(reason) => {
            eprintln!("SKIP ({})", reason);
        }
        TestOutcome::Timeout => {
            eprintln!("TIMEOUT");
        }
        TestOutcome::Report(report) => {
            eprintln!("REPORT ({took})");
            eprintln!("{:2}", report.text());
            if !keep_all {
                let _ = fs::remove_dir_all(&test_dir);
            }
        }
    }

    Ok(TestResult {
        name: test_case.name.to_string(),
        outcome,
        log_path: Some(log_path),
        ran: Some(ran),
    })
}

/// cladefs: the process group of the case running, its first process's ID, killed (SIGKILL) as the
/// case ends, and as the runner is interrupted, terminated or hung up on: whatever of the case
/// outlives it, its VMs' processes, which macOS has no parent-death signal to end (vm.rs's
/// `confine`), and its daemons, goes. 0 for none.
static CASE_GROUP: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// cladefs: the case's process group, from its making until dropped, which kills it.
struct CaseGroup(i32);

impl CaseGroup {
    fn new(leader: u32) -> Self {
        use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, sigaction};
        let group = i32::try_from(leader).expect("a process ID");
        CASE_GROUP.store(group, std::sync::atomic::Ordering::SeqCst);
        let ends =
            SigAction::new(SigHandler::Handler(end_case), SaFlags::SA_RESETHAND, SigSet::empty());
        for signal in [Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP] {
            // SAFETY: end_case is async-signal-safe: an atomic's load, kill and raise.
            if let Err(err) = unsafe { sigaction(signal, &ends) } {
                eprintln!("WARNING: the case outlives the runner's {signal}: {err}");
            }
        }
        Self(group)
    }
}

impl Drop for CaseGroup {
    fn drop(&mut self) {
        CASE_GROUP.store(0, std::sync::atomic::Ordering::SeqCst);
        // Gone already, its processes all ended, is what a case that cleaned up leaves: ESRCH.
        match nix::sys::signal::killpg(
            nix::unistd::Pid::from_raw(self.0),
            nix::sys::signal::SIGKILL,
        ) {
            Ok(()) | Err(nix::errno::Errno::ESRCH) => {}
            Err(err) => eprintln!("WARNING: ending the case's process group {}: {err}", self.0),
        }
    }
}

/// cladefs: ends the case running, its process group, then the runner as `signal` would have.
extern "C" fn end_case(signal: nix::libc::c_int) {
    let group = CASE_GROUP.load(std::sync::atomic::Ordering::SeqCst);
    // SAFETY: kill and raise are async-signal-safe; SA_RESETHAND restored the default action.
    unsafe {
        if group > 0 {
            nix::libc::kill(-group, nix::libc::SIGKILL);
        }
        nix::libc::raise(signal);
    }
}

/// cladefs: saves, before a test that hung is killed, the stacks of every thread of its processes,
/// `pid`'s and its descendants', and those it registered for cleanup, to `stacks-<pid>.txt` in its
/// directory `dir`: what waits for what, which a timeout alone kept nothing of (TASK-44.13). With
/// elfutils' eu-stack (macOS's sample); without it, a note says so.
fn save_stacks(dir: &Path, pid: u32) {
    let mut pids = case_processes(pid);
    let cleanup = fs::read_to_string(dir.join("cleanup.pids")).unwrap_or_default();
    pids.extend(cleanup.lines().filter_map(|line| line.trim().parse::<u32>().ok()));
    pids.sort_unstable();
    pids.dedup();
    let (tool, args) = stacks_tool();
    for pid in pids {
        let comm = fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
        match Command::new(tool).args(args(pid)).output() {
            Ok(output) => {
                let mut saved = format!("{pid} {}\n", comm.trim()).into_bytes();
                saved.extend(output.stdout);
                saved.extend(output.stderr);
                let path = dir.join(format!("stacks-{pid}.txt"));
                if let Err(err) = fs::write(&path, saved) {
                    eprintln!("saving {}: {err}", path.display());
                }
            }
            Err(err) => {
                eprintln!("no stacks of the hung test's processes: {tool}: {err}");
                return;
            }
        }
    }
    eprintln!("the hung test's stacks: {}/stacks-*.txt", dir.display());
}

/// cladefs: the processes of the case whose first is `pid`: it and its descendants, as /proc's
/// tasks' children say.
#[cfg(target_os = "linux")]
fn case_processes(pid: u32) -> Vec<u32> {
    let mut pids = vec![pid];
    let mut at = 0;
    while at < pids.len() {
        let tasks = fs::read_dir(format!("/proc/{}/task", pids[at])).into_iter().flatten();
        for task in tasks.flatten() {
            let children = fs::read_to_string(task.path().join("children")).unwrap_or_default();
            pids.extend(children.split_whitespace().filter_map(|child| child.parse::<u32>().ok()));
        }
        at += 1;
    }
    pids
}

/// cladefs: the processes of the case whose first is `pid`: its process group's (`CaseGroup`), as
/// pgrep says, with no /proc to walk.
#[cfg(not(target_os = "linux"))]
fn case_processes(pid: u32) -> Vec<u32> {
    let listed = Command::new("pgrep").args(["-g", &pid.to_string()]).output();
    let listed = listed.map(|output| String::from_utf8_lossy(&output.stdout).into_owned());
    let listed = listed.unwrap_or_else(|err| {
        eprintln!("the hung test's processes: pgrep: {err}");
        String::new()
    });
    std::iter::once(pid).chain(listed.lines().filter_map(|line| line.trim().parse().ok())).collect()
}

/// cladefs: the tool that prints a process's threads' stacks, and its arguments for a process: elfutils'
/// eu-stack on Linux, macOS's sample.
fn stacks_tool() -> (&'static str, fn(u32) -> Vec<String>) {
    if cfg!(target_os = "macos") {
        ("sample", |pid| vec![pid.to_string(), "1".to_owned()])
    } else {
        ("eu-stack", |pid| vec!["-p".to_owned(), pid.to_string()])
    }
}

/// cladefs: fails with what the kernels of a test's VMs complained of on their consoles, the files
/// `console.txt` and `<name>.console.txt` in its directory `dir` (`kernel_complaints::complaints`).
fn consoles_complaints(dir: &Path) -> anyhow::Result<()> {
    for path in consoles(dir)? {
        kernel_complaints::complaints(&path).with_context(|| format!("in {}", path.display()))?;
    }
    Ok(())
}

/// cladefs: the consoles of a test's VMs, the files `console.txt` and `<name>.console.txt` in its
/// directory `dir`, by name.
fn consoles(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut consoles = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.file_name().is_some_and(|name| name.to_string_lossy().ends_with("console.txt")) {
            consoles.push(path);
        }
    }
    consoles.sort();
    Ok(consoles)
}

fn write_github_summary(
    results: &[TestResult],
    num_pass: usize,
    num_fail: usize,
    num_skip: usize,
    num_report: usize,
) -> anyhow::Result<()> {
    let summary_path = env::var("GITHUB_STEP_SUMMARY")
        .context("GITHUB_STEP_SUMMARY environment variable not set")?;

    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&summary_path)
        .context("Failed to open GITHUB_STEP_SUMMARY")?;

    let num_ran = num_pass + num_fail;
    let status = if num_fail == 0 { "✅" } else { "❌" };
    let mut extra = Vec::new();
    if num_skip > 0 {
        extra.push(format!("{num_skip} skipped"));
    }
    if num_report > 0 {
        extra.push(format!("{num_report} reports"));
    }
    let extra_msg =
        if extra.is_empty() { String::new() } else { format!(" ({})", extra.join(", ")) };

    writeln!(file, "## {status} Integration Tests - {num_pass}/{num_ran} passed{extra_msg}\n")?;

    for result in results {
        let (icon, status_text) = match &result.outcome {
            TestOutcome::Pass => ("✅", String::new()),
            TestOutcome::Fail(_) => ("❌", String::new()),
            TestOutcome::Skip(reason) => ("⏭️", format!(" - {}", reason)),
            TestOutcome::Timeout => ("⏳", String::from(" - Timeout")),
            TestOutcome::Report(_) => ("📊", String::new()),
        };

        writeln!(file, "<details>")?;
        writeln!(file, "<summary>{icon} {}{}</summary>\n", result.name, status_text)?;

        if let TestOutcome::Fail(reason) = &result.outcome {
            writeln!(file, "**Error:**\n```\n{reason}\n```\n---\n")?;
        }
        // cladefs: what a VM's kernel said first, which the log's tail below may have lost
        // (TASK-311).
        for KernelReport { console, report } in
            result.ran.iter().flat_map(|ran| &ran.kernel_reports)
        {
            writeln!(
                file,
                "**The first kernel report on {console}, `{}`:**\n```\n{}```\n---\n",
                report.title, report.text
            )?;
        }

        if let TestOutcome::Report(report) = &result.outcome {
            writeln!(file, "{}", report.gh_markdown())?;
        } else if let Some(log_path) = &result.log_path {
            let log_content = fs::read_to_string(log_path).unwrap_or_default();
            writeln!(file, "```")?;
            writeln!(file, "{}", log_tail(&log_content))?;
            writeln!(file, "```")?;
        }

        writeln!(file, "</details>\n")?;
    }

    Ok(())
}

/// cladefs: the most of a log a GitHub summary shows, its last bytes: half of the 1 MiB GitHub
/// keeps of a step's summary, the rest for the error and the kernels' first reports above it.
const MAX_LOG_SIZE: usize = 512 * 1024;

/// cladefs: the last MAX_LOG_SIZE bytes of `log` at most, from a character's start, saying so if
/// that isn't all of it: a log's tail at a byte offset in a character panicked.
fn log_tail(log: &str) -> std::borrow::Cow<'_, str> {
    if log.len() <= MAX_LOG_SIZE {
        return log.into();
    }
    let mut start = log.len() - MAX_LOG_SIZE;
    while !log.is_char_boundary(start) {
        start += 1;
    }
    format!("... (truncated, showing the last {} KiB) ...\n{}", MAX_LOG_SIZE >> 10, &log[start..])
        .into()
}

/// cladefs: where `runner test` writes its case's outcome as data, and of which repeat of which run
/// (TASK-160.31).
struct Record {
    outcome: PathBuf,
    /// scripts/guest_results.py's run.json: its commit, its knobs and its repeats.
    run: Option<PathBuf>,
    repeat: u32,
}

/// cladefs: `result`'s outcome as data, in repeat `repeat` of the run `run` says (`Record::run`),
/// with the knobs that replay it, those of the run and those the case chose, and the command that
/// does.
fn outcome_json(result: &TestResult, run: &serde_json::Value, repeat: u32) -> serde_json::Value {
    let ran = result.ran.as_ref();
    let (outcome, reason) = match &result.outcome {
        TestOutcome::Pass => ("pass", None),
        TestOutcome::Fail(reason) => ("fail", Some(reason.clone())),
        TestOutcome::Timeout => ("timeout", ran.and_then(|ran| ran.said.clone())),
        TestOutcome::Skip(reason) => ("skip", Some(reason.to_string())),
        TestOutcome::Report(_) => ("report", None),
    };
    let given = run["knobs"].as_object().into_iter().flatten();
    let mut knobs: BTreeMap<String, String> = given
        .filter_map(|(name, value)| Some((name.clone(), value.as_str()?.to_owned())))
        .collect();
    knobs.extend(ran.into_iter().flat_map(|ran| ran.chosen.clone()));
    let kernel_reports: Vec<serde_json::Value> = (ran.into_iter())
        .flat_map(|ran| &ran.kernel_reports)
        .map(|each| {
            serde_json::json!({
                "console": each.console,
                "title": each.report.title,
                "report": each.report.text,
            })
        })
        .collect();
    serde_json::json!({
        "case": result.name,
        "repeat": repeat,
        "repeats": run["repeats"].as_u64().unwrap_or(1),
        "outcome": outcome,
        "reason": reason,
        "failed_checks": ran.map(|ran| ran.failed_checks.clone()).unwrap_or_default(),
        "kernel_reports": kernel_reports,
        "took_secs": ran.map(|ran| ran.took.as_secs_f64()),
        "limit_secs": ran.map(|ran| ran.limit.as_secs()),
        "commit": run["commit"],
        "replay": replay(&result.name, &knobs),
        "knobs": knobs,
    })
}

/// cladefs: the command that runs `case` again on a host as it ran (scripts/test-host.sh), its
/// knobs `knobs`.
fn replay(case: &str, knobs: &BTreeMap<String, String>) -> String {
    let mut words =
        vec!["CLADEFS_WORKSPACE_TESTS=0".to_owned(), format!("CLADEFS_E2E_TEST={case}")];
    let others = knobs.iter().filter(|(name, _)| {
        !["CLADEFS_WORKSPACE_TESTS", "CLADEFS_E2E_TEST"].contains(&name.as_str())
    });
    words.extend(others.map(|(name, value)| format!("{name}={}", shell_word(value))));
    words.push("scripts/test-host.sh".to_owned());
    words.join(" ")
}

/// cladefs: `value` as a shell reads it back: as it is if it holds nothing a shell treats
/// specially, in single quotes otherwise.
fn shell_word(value: &str) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"_./:=,@%+-".contains(&b);
    if !value.is_empty() && value.bytes().all(plain) {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

fn run_tests(
    test_case: &str,
    base_dir: Option<PathBuf>,
    keep_all: bool,
    github_summary: bool,
    record: Option<Record>,
) -> anyhow::Result<()> {
    // Create the base directory - either use provided path or create a temp one
    let base_dir = match base_dir {
        Some(path) => {
            fs::create_dir_all(&path).context("Failed to create base directory")?;
            path
        }
        None => TempDirBuilder::new()
            .prefix("cladefs-guest-tests")
            .tempdir_in("/tmp")
            .context("Failed to create temp base directory")?
            .keep(),
    };

    let mut results: Vec<TestResult> = Vec::new();
    let all_tests = test_cases();

    let tests_to_run: Vec<_> = if test_case == "all" {
        all_tests
    } else {
        all_tests.into_iter().filter(|t| t.name == test_case).collect()
    };

    if tests_to_run.is_empty() {
        anyhow::bail!("No such test: {test_case}");
    }
    anyhow::ensure!(
        record.is_none() || tests_to_run.len() == 1,
        "--outcome is a single case's: name it"
    );

    let max_name_len = tests_to_run.iter().map(|t| t.name.len()).max().unwrap_or(0);

    for tc in &tests_to_run {
        results.push(run_single_test(tc, &base_dir, keep_all, max_name_len).context(tc.name)?);
    }
    if let (Some(record), [result]) = (&record, &results[..]) {
        let run = match &record.run {
            Some(path) => {
                serde_json::from_slice(&fs::read(path).with_context(|| path.display().to_string())?)
                    .with_context(|| path.display().to_string())?
            }
            None => serde_json::Value::Null,
        };
        let mut outcome = serde_json::to_vec_pretty(&outcome_json(result, &run, record.repeat))?;
        outcome.push(b'\n');
        fs::write(&record.outcome, outcome)
            .with_context(|| record.outcome.display().to_string())?;
    }

    let num_pass = results.iter().filter(|r| matches!(r.outcome, TestOutcome::Pass)).count();
    let num_fail = results
        .iter()
        .filter(|r| matches!(r.outcome, TestOutcome::Fail(_) | TestOutcome::Timeout))
        .count();
    let num_skip = results.iter().filter(|r| matches!(r.outcome, TestOutcome::Skip(_))).count();
    let num_report = results.iter().filter(|r| matches!(r.outcome, TestOutcome::Report(_))).count();
    let num_ran = num_pass + num_fail;

    // Write GitHub Actions summary if requested
    if github_summary {
        write_github_summary(&results, num_pass, num_fail, num_skip, num_report)?;
    }

    let mut extra = Vec::new();
    if num_skip > 0 {
        extra.push(format!("{num_skip} skipped"));
    }
    if num_report > 0 {
        extra.push(format!("{num_report} reports"));
    }
    let extra_msg =
        if extra.is_empty() { String::new() } else { format!(" ({})", extra.join(", ")) };

    // cladefs: a case asked for by name that skips fails: it was to run. Fresh hosts without a
    // guest kernel skipped every guest case asked for, and the run passed, run after run.
    let skipped_asked = test_case != "all" && num_skip > 0;
    if num_fail > 0 || skipped_asked {
        eprintln!("(See test artifacts at: {})", base_dir.display());
        println!("\nFAIL - {num_pass}/{num_ran} passed{extra_msg}");
        if skipped_asked {
            println!("{test_case} was asked for, and skipped");
        }
        anyhow::bail!("")
    } else {
        if keep_all {
            eprintln!("(See test artifacts at: {})", base_dir.display());
        }
        eprintln!("\nOK - {num_pass}/{num_ran} passed{extra_msg}");
    }

    Ok(())
}

#[derive(clap::Subcommand, Clone, Debug)]
enum CliCommand {
    Test {
        /// Specify which test to run or "all"
        #[arg(long, default_value = "all")]
        test_case: String,
        /// Base directory for test artifacts
        #[arg(long)]
        base_dir: Option<PathBuf>,
        /// Keep all test artifacts even on success
        #[arg(long)]
        keep_all: bool,
        /// Write test results to GitHub Actions job summary ($GITHUB_STEP_SUMMARY)
        #[arg(long)]
        github_summary: bool,
        /// cladefs: write the case's outcome, as JSON, to this file
        #[arg(long)]
        outcome: Option<PathBuf>,
        /// cladefs: the run the case is of, its commit, knobs and repeats (a run.json of
        /// scripts/guest_results.py's), which its outcome records
        #[arg(long, requires = "outcome")]
        run: Option<PathBuf>,
        /// cladefs: the repeat of the case it is, in a run that repeats each case, which its
        /// outcome records
        #[arg(long, default_value_t = 1, requires = "outcome")]
        repeat: u32,
    },
    StartVm {
        #[arg(long)]
        test_case: String,
        #[arg(long)]
        tmp_dir: PathBuf,
    },
    /// cladefs: makes a local KMS in DIR holding a KEK for each tenant the cases use, for a run's
    /// cells to be encrypted under (CLADEFS_KMS=local://DIR, TASK-411.15)
    Kms { dir: PathBuf },
    /// cladefs: checks, holding no key, that the cells under DIRS and the buckets BUCKETS, whole,
    /// are encrypted: the run's own bucket and part cache, at its end (TASK-411.15)
    Encrypted {
        /// A bucket, by its URL, checked whole
        #[arg(long = "bucket", value_name = "URL")]
        buckets: Vec<String>,
        dirs: Vec<PathBuf>,
    },
    /// cladefs: prints the names of the cases selected, a line each, as registered: what the
    /// scripts run, by tag, keeping no lists of names (TASK-160.29).
    List {
        /// Every case of the suite TAG
        #[arg(long = "tag", value_name = "TAG", value_parser = tag_parser())]
        tags: Vec<Tag>,
        /// The cases of these names
        names: Vec<String>,
        /// Of those, part K of N alone: every Nth from the Kth, as registered, so that N jobs
        /// run them together
        #[arg(long, value_name = "K/N")]
        shard: Option<Shard>,
    },
}

/// cladefs: a [`Tag`] by its name, the tags and what each selects in `--help`.
fn tag_parser() -> impl clap::builder::TypedValueParser<Value = Tag> {
    use clap::builder::{PossibleValue, PossibleValuesParser, TypedValueParser};
    let tags = Tag::ALL.iter().map(|tag| PossibleValue::new(tag.name()).help(tag.about()));
    PossibleValuesParser::new(tags).map(|name| Tag::named(&name).expect("a tag clap took"))
}

/// cladefs: `runner list`'s, which fails if it selects nothing: a run of no cases passes.
fn list(names: &[String], tags: &[Tag], shard: Option<Shard>) -> anyhow::Result<()> {
    let mut cases = test_cases::select(test_cases(), names, tags).map_err(anyhow::Error::msg)?;
    if let Some(shard) = shard {
        cases = shard.of(cases);
    }
    anyhow::ensure!(!cases.is_empty(), "no test case selected: name cases, or --tag a suite");
    for case in cases {
        println!("{}", case.name);
    }
    Ok(())
}

impl Default for CliCommand {
    fn default() -> Self {
        Self::Test {
            test_case: "all".to_string(),
            base_dir: None,
            keep_all: false,
            github_summary: false,
            outcome: None,
            run: None,
            repeat: 1,
        }
    }
}

#[derive(clap::Parser)]
struct Cli {
    #[command(subcommand)]
    command: Option<CliCommand>,
}

/// cladefs: the longest temporary directory the cases' sockets may be in. They put their sockets
/// there, Firecracker's APIs, vsocks, their daemons' control sockets and tenants', as its path is
/// short, which a socket's must be (107 bytes, SUN_LEN): names of up to 60 bytes, such as
/// `cladefs-PID-sandbox-15-writer.api` and a vsock's `_PORT`, under a directory of this many.
const MAX_TMPDIR: usize = 40;

/// cladefs: refuses a temporary directory, `dir`, too long for the cases' sockets ([`MAX_TMPDIR`]):
/// every case then fails, each as its own sockets do, or not at all where it has none, and a run
/// whose TMPDIR was a host run's results' (scripts/sandboxes.sh's) compared nothing for hours,
/// its sandboxes' daemons unable to listen (TASK-330.4).
fn sockets_fit(dir: &std::path::Path) -> anyhow::Result<()> {
    let length = dir.as_os_str().len();
    anyhow::ensure!(
        length <= MAX_TMPDIR,
        "the temporary directory {} is {length} bytes, past the {MAX_TMPDIR} the cases' sockets \
         fit under (SUN_LEN): set TMPDIR to a shorter one, such as /tmp",
        dir.display()
    );
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let command = cli.command.unwrap_or_default();

    match command {
        CliCommand::StartVm { test_case, tmp_dir } => start_vm(TestSetup { test_case, tmp_dir }),
        CliCommand::List { tags, names, shard } => list(&names, &tags, shard),
        CliCommand::Kms { dir } => encrypted::kms(&dir),
        CliCommand::Encrypted { buckets, dirs } => {
            let report = encrypted::run(&buckets, &dirs)?;
            report.verdict()?;
            eprintln!("encrypted: {}", report.summary());
            Ok(())
        }
        CliCommand::Test {
            test_case,
            base_dir,
            keep_all,
            github_summary,
            outcome,
            run,
            repeat,
        } => {
            sockets_fit(&std::env::temp_dir())?;
            // cladefs: the cells its cases make and open in its own processes are encrypted under
            // the host's KMS: none named (CLADEFS_KMS, CLADEFS_MASTER_KEY), it refuses to start, as
            // every process that opens cells does (TASK-411.28); scripts/test-e2e.sh names one.
            encrypted::require_kms()?;
            let record = outcome.map(|outcome| Record { outcome, run, repeat });
            run_tests(&test_case, base_dir, keep_all, github_summary, record)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Host, Isolation, MAX_TMPDIR, isolation, on_path, sockets_fit};
    use std::path::Path;

    /// TASK-330.4: a temporary directory too long for the cases' sockets is refused before any
    /// case runs, saying so; /tmp, and one of the limit's length, are not.
    #[test]
    fn a_temporary_directory_too_long_for_sockets_is_refused() {
        assert!(sockets_fit(Path::new("/tmp")).is_ok());
        assert!(sockets_fit(Path::new(&format!("/{}", "t".repeat(MAX_TMPDIR - 1)))).is_ok());
        let long = "/work/cladefs/target/host-runs/run-r3305-20261112T014517Z-8434a7ea/results";
        assert_eq!(
            sockets_fit(Path::new(long)).unwrap_err().to_string(),
            format!(
                "the temporary directory {long} is 74 bytes, past the 40 the cases' sockets fit \
                 under (SUN_LEN): set TMPDIR to a shorter one, such as /tmp"
            )
        );
    }

    /// A Linux host as root with every command, CLADEFSD_BUCKET `bucket`.
    fn host(bucket: Option<&str>) -> Host {
        let bucket = bucket.map(str::to_owned);
        Host { linux: true, root: true, no_unshare: false, bucket, has: |_| true }
    }

    /// A command is found on PATH, executable, whatever it says to `--version`.
    #[test]
    fn commands_are_found_on_the_path() {
        assert!(on_path("sh"));
        assert!(!on_path("no-such-command-anywhere"));
    }

    /// TASK-149.20.6: root unshares its network itself, as `buildah unshare` failed as root on the
    /// hosts; another user maps its IDs with buildah first; a case whose daemons reach a bucket
    /// over the network, or a host told not to, isolates nothing.
    #[test]
    fn cases_run_in_a_network_of_their_own_but_where_they_need_one() {
        assert_eq!(isolation(&host(None)), Isolation::Net);
        assert_eq!(isolation(&host(Some("file:///dev/shm/bucket/"))), Isolation::Net);
        assert_eq!(isolation(&host(Some("memory:///vmm"))), Isolation::Net);
        assert_eq!(
            isolation(&host(Some("gs://bucket/run"))),
            Isolation::None("CLADEFSD_BUCKET names a bucket over the network")
        );
        assert_eq!(isolation(&Host { root: false, ..host(None) }), Isolation::MappedNet);
        assert_eq!(
            isolation(&Host { root: false, has: |command| command != "buildah", ..host(None) }),
            Isolation::None("buildah, which maps a user's IDs, is missing")
        );
        assert_eq!(
            isolation(&Host { has: |command| command != "ip", ..host(None) }),
            Isolation::None("unshare or ip is missing")
        );
        assert_eq!(
            isolation(&Host { no_unshare: true, ..host(None) }),
            Isolation::None("CLADEFS_NO_UNSHARE is set")
        );
        assert_eq!(
            isolation(&Host { linux: false, ..host(None) }),
            Isolation::None("network namespaces are Linux's")
        );
    }

    use super::*;

    /// cladefs: a checks suite's guest's failures as it says them, and nothing else on its lines.
    #[test]
    fn failed_checks_are_those_the_guest_names() {
        let stdout = "OK base\nFAILED: sparse, acls\nFAILED: random_ops, still running after its \
            budget of 1.50s\nFAILED setxattr\n";
        assert_eq!(failed_checks(stdout), ["sparse", "acls", "random_ops"]);
        assert_eq!(failed_checks("OK\n"), Vec::<String>::new());
    }

    #[test]
    fn shell_words_read_back_as_they_are() {
        assert_eq!(shell_word("gs://bucket/prefix"), "gs://bucket/prefix");
        assert_eq!(shell_word("--tag e2e"), "'--tag e2e'");
        assert_eq!(shell_word("it's"), "'it'\\''s'");
        assert_eq!(shell_word(""), "''");
    }

    /// cladefs: a repeat's outcome as data: the run's knobs and those the case chose, which its
    /// replay runs it with, alone, on the test host.
    #[test]
    fn an_outcome_says_how_to_replay_it() {
        let ran = Ran {
            took: std::time::Duration::from_millis(41_500),
            limit: std::time::Duration::from_secs(180),
            failed_checks: vec!["sparse".to_owned()],
            chosen: [("CLADEFS_SEED".to_owned(), "77".to_owned())].into(),
            said: None,
            kernel_reports: vec![KernelReport {
                console: "console.txt".to_owned(),
                report: kernel_complaints::Report {
                    title: "Oops: invalid opcode: 0000 [#1] SMP NOPTI".to_owned(),
                    text: "[ 2.0] Oops: invalid opcode: 0000 [#1] SMP NOPTI\n".to_owned(),
                },
            }],
        };
        let result = TestResult {
            name: "fxfs-guest-checks-dax".to_owned(),
            outcome: TestOutcome::Fail("seed 77: expected exactly \"OK\\n\"".to_owned()),
            log_path: None,
            ran: Some(ran),
        };
        let run = serde_json::json!({
            "commit": "abc123",
            "repeats": 5,
            "knobs": {
                "CLADEFS_E2E_TEST": "--tag dax-gate",
                "CLADEFS_E2E_REPEATS": "5",
                "CLADEFS_GUEST_CMDLINE": "cladefs.dax_fail_maps=1 quiet",
                "CLADEFS_WORKSPACE_TESTS": "0",
            },
        });
        assert_eq!(
            outcome_json(&result, &run, 3),
            serde_json::json!({
                "case": "fxfs-guest-checks-dax",
                "repeat": 3,
                "repeats": 5,
                "outcome": "fail",
                "reason": "seed 77: expected exactly \"OK\\n\"",
                "failed_checks": ["sparse"],
                "kernel_reports": [{
                    "console": "console.txt",
                    "title": "Oops: invalid opcode: 0000 [#1] SMP NOPTI",
                    "report": "[ 2.0] Oops: invalid opcode: 0000 [#1] SMP NOPTI\n",
                }],
                "took_secs": 41.5,
                "limit_secs": 180,
                "commit": "abc123",
                "replay": "CLADEFS_WORKSPACE_TESTS=0 CLADEFS_E2E_TEST=fxfs-guest-checks-dax \
                    CLADEFS_E2E_REPEATS=5 CLADEFS_GUEST_CMDLINE='cladefs.dax_fail_maps=1 quiet' \
                    CLADEFS_SEED=77 scripts/test-host.sh",
                "knobs": {
                    "CLADEFS_E2E_REPEATS": "5",
                    "CLADEFS_E2E_TEST": "--tag dax-gate",
                    "CLADEFS_GUEST_CMDLINE": "cladefs.dax_fail_maps=1 quiet",
                    "CLADEFS_SEED": "77",
                    "CLADEFS_WORKSPACE_TESTS": "0",
                },
            })
        );
    }

    /// cladefs: a failed test's first kernel reports are its consoles', each with its file's name,
    /// those whose kernels complained, in their names' order (TASK-311).
    #[test]
    fn a_failed_tests_kernel_reports_are_its_consoles_first() {
        let dir = TempDirBuilder::new().prefix("reports").tempdir().unwrap();
        let oops =
            "[ 2.0] Oops: invalid opcode: 0000 [#1] SMP NOPTI\n[ 2.0] ---[ end trace 0 ]---\n";
        let lockup = "[ 3.0] watchdog: BUG: soft lockup - CPU#1 stuck for 22s! [dockerd:9]\n";
        fs::write(dir.path().join("console.txt"), format!("[ 1.0] booting\n{oops}{lockup}"))
            .unwrap();
        fs::write(dir.path().join("base.console.txt"), "[ 1.0] booting\n").unwrap();
        fs::write(dir.path().join("fork.console.txt"), lockup).unwrap();
        fs::write(dir.path().join("log.txt"), oops).unwrap();
        assert_eq!(
            first_kernel_reports(dir.path()),
            [
                KernelReport {
                    console: "console.txt".to_owned(),
                    report: kernel_complaints::Report {
                        title: "Oops: invalid opcode: 0000 [#1] SMP NOPTI".to_owned(),
                        text: format!("[ 1.0] booting\n{oops}"),
                    },
                },
                KernelReport {
                    console: "fork.console.txt".to_owned(),
                    report: kernel_complaints::Report {
                        title: "watchdog: BUG: soft lockup - CPU#1 stuck for 22s! [dockerd:9]"
                            .to_owned(),
                        text: lockup.to_owned(),
                    },
                },
            ]
        );
    }

    /// cladefs: a log's tail starts at a character, however its bytes fall.
    #[test]
    fn a_logs_tail_starts_at_a_character() {
        assert_eq!(log_tail("short"), "short");
        let log = format!("{}{}", "é".repeat(MAX_LOG_SIZE / 2), "x");
        let tail = log_tail(&log);
        let kept = tail.strip_prefix("... (truncated, showing the last 512 KiB) ...\n").unwrap();
        assert_eq!(kept, format!("{}x", "é".repeat(MAX_LOG_SIZE / 2 - 1)));
    }

    /// cladefs: a case run without a run's record, by hand, and skipped.
    #[test]
    fn an_outcome_of_no_run() {
        let result = TestResult {
            name: "runner-deadlock".to_owned(),
            outcome: TestOutcome::Skip("a deadlock on purpose"),
            log_path: None,
            ran: None,
        };
        let outcome = outcome_json(&result, &serde_json::Value::Null, 1);
        assert_eq!(
            (&outcome["outcome"], &outcome["reason"], &outcome["repeats"], &outcome["commit"]),
            (
                &serde_json::json!("skip"),
                &serde_json::json!("a deadlock on purpose"),
                &serde_json::json!(1),
                &serde_json::Value::Null
            )
        );
        assert_eq!(
            outcome["replay"],
            "CLADEFS_WORKSPACE_TESTS=0 CLADEFS_E2E_TEST=runner-deadlock scripts/test-host.sh"
        );
    }
}
