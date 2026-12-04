// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The host's client of the guest agent (`libmachine-agent`, in the guest):
//! running commands with their stdio, and copying files in and out, over
//! the machine's vsock.
//!
//! The protocol is `libmachine_agent`'s, versioned: an agent of another
//! version is refused with an error naming both. Each exchange takes a new
//! connection, and the client follows cladefs's reconnect rules (its
//! integrator guide, "Guests' vsock connections across a restore"):
//!
//! - **A reset means connect again.** A connect the guest refuses or resets,
//!   or a connection that ends before the whole answer is in, is tried
//!   again on a new connection a few milliseconds later, for up to about a
//!   second ([`Agent::retry_for`]).
//! - **Only what is safe to see twice is sent again.** Pings, reading a
//!   file and writing one (a whole file, renamed into place) are. A command
//!   is made so by a request ID the client picks: the agent runs a command
//!   once per ID, and a request sent again attaches to the first. A running
//!   [`Process`] whose connection is reset takes up its command again on a
//!   new one, from the output it has; the stdin written that the agent had
//!   not taken is sent again on `Attach` so each byte arrives once. Signals
//!   and unfinished-command releases go out of band on their own connections
//!   (`Frame::Signal` with a per-command sequence number, `Frame::ReleaseJob`)
//!   so they never wait behind unread stdin, and each in-progress `signal`
//!   call retries its own request with the same sequence number across resets
//!   so it delivers at most once.
//! - **What cannot be taken up fails with [`Error::ConnectionReset`]:** the
//!   agent restarted (it then has another instance number) after the
//!   request may have reached it, it forgot the command (its result is kept
//!   [`RESULT_KEPT`](libmachine_agent::RESULT_KEPT) seconds after its
//!   connection went), or output the client had not received is no longer
//!   kept.
//!
//! A guest that stops (it powers off, resets or triple-faults) or whose
//! machine is dropped fails every call, waiting or new, at once with
//! [`Error::GuestGone`]. The agent kills a command whose [`Process`] is
//! dropped (or whose connection stays gone for
//! [`ORPHAN_GRACE`](libmachine_agent::ORPHAN_GRACE) seconds), so a dropped
//! [`Process`] does not leave it running.

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

use libmachine_agent::{
    CHUNK, ENOBUFS, ESRCH, ExecRequest, Exit, Frame, check_preamble, preamble, read_frame,
    write_frame,
};

use crate::devices::virtio::vsock::{Vsock, VsockStream, is_guest_stopped};
use crate::error::{Error, Result};

pub use libmachine_agent::{DEFAULT_PORT, VERSION as PROTOCOL_VERSION};

/// The `PATH` a [`Command`] has unless it sets its own.
pub const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// How long a connect waits for the guest to answer, unless
/// [`Agent::timeout`] says otherwise.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const FIRST_RETRY_DELAY: Duration = Duration::from_millis(2);
const MAX_RETRY_DELAY: Duration = Duration::from_millis(50);
/// The longest a command's request is sent again, or its process taken up
/// again, after a reset, whatever [`Agent::retry_for`] says: well within
/// how long the agent remembers a command whose connection went (60 s), so
/// that it never takes a request sent again for a new one.
pub const MAX_RECONNECT: Duration = Duration::from_secs(30);
/// The largest file [`Agent::read_file`] takes from the guest unless
/// [`Agent::max_file_size`] says otherwise: what the guest sends is
/// untrusted, and a guest that sends without end must not take the host's
/// memory with it (board 13488).
pub const DEFAULT_MAX_FILE_SIZE: usize = 64 << 20;
/// How much of what it wrote to a process's stdin the client keeps, to
/// send again what had not reached the agent when a connection was reset:
/// more than libmachine's vsock can have in flight (the host's 256 KiB send
/// queue, the guest's 256 KiB receive buffer and a frame).
const STDIN_KEPT: usize = 1 << 20;
/// How long a reader waits at a time for a link being replaced by another
/// thread (it is woken as soon as it is; this bounds a missed wake-up).
const RELINK_POLL: Duration = Duration::from_millis(10);

/// A connection to the agent, as the client needs it: reads and writes
/// through `&self`, so one thread can read while another writes.
pub(crate) trait Link: Send + Sync {
    fn read(&self, buf: &mut [u8]) -> io::Result<usize>;
    fn write(&self, buf: &[u8]) -> io::Result<usize>;
    /// How long a read or write may wait (None: forever).
    fn set_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
    /// Aborts any blocked I/O on this link so teardown does not leave a
    /// background replay worker pinned indefinitely.
    fn cancel(&self) {}
}

/// Makes connections to the agent.
pub(crate) trait Dial: Send + Sync {
    fn dial(&self, port: u32, timeout: Duration) -> io::Result<Box<dyn Link>>;
    /// Which restore of a snapshot the machine is (0: it booted): an agent
    /// whose `Hello` names another generation reseeds first.
    fn generation(&self) -> u64 {
        0
    }
}

impl Link for VsockStream {
    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        Read::read(&mut &*self, buf)
    }
    fn write(&self, buf: &[u8]) -> io::Result<usize> {
        Write::write(&mut &*self, buf)
    }
    fn set_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(timeout)?;
        self.set_write_timeout(timeout)
    }
    fn cancel(&self) {
        let _ = self.shutdown(std::net::Shutdown::Both);
    }
}

impl Dial for Vsock {
    fn dial(&self, port: u32, timeout: Duration) -> io::Result<Box<dyn Link>> {
        Ok(Box::new(self.connect(port, timeout)?))
    }
    fn generation(&self) -> u64 {
        Vsock::generation(self)
    }
}

/// How much host entropy a reseed gives the guest: as much as its CRNG's
/// key, twice over.
const RESEED_BYTES: usize = 64;

/// `Read` and `Write` over a link.
struct Io<'a>(&'a dyn Link);

impl Read for Io<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for Io<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// `Read` and `Write` over a link that re-checks an absolute `deadline` before
/// every underlying read or write so a trickling peer making partial progress
/// cannot renew its timeout budget (review 367 #2162).
struct DeadlineIo<'a> {
    link: &'a dyn Link,
    default_timeout: Option<Duration>,
    deadline: Option<Instant>,
}

impl DeadlineIo<'_> {
    fn enforce(&self) -> io::Result<()> {
        if let Some(dl) = self.deadline {
            let left = dl.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"));
            }
            let timeout = Some(self.default_timeout.map_or(left, |t| t.min(left)));
            self.link.set_timeout(timeout)?;
        }
        Ok(())
    }
}

impl Read for DeadlineIo<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.enforce()?;
        self.link.read(buf)
    }
}

impl Write for DeadlineIo<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.enforce()?;
        self.link.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A request ID for a command: random, so that no two hosts or runs of one
/// (a machine restored from a snapshot in another process) pick the same.
fn request_id() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    // Each RandomState has keys from the OS's random source.
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    h.finish()
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A command to run in the guest, built like `std::process::Command`.
///
/// Its environment is exactly what is set here, `PATH` being
/// [`DEFAULT_PATH`] unless set or cleared; a program without a slash is
/// looked up in that `PATH`.
#[derive(Debug, Clone)]
pub struct Command {
    program: OsString,
    args: Vec<OsString>,
    env: Vec<(OsString, OsString)>,
    cwd: Option<OsString>,
    stdin: Option<Vec<u8>>,
}

impl Command {
    pub fn new(program: impl AsRef<OsStr>) -> Self {
        Self {
            program: program.as_ref().to_owned(),
            args: Vec::new(),
            env: vec![("PATH".into(), DEFAULT_PATH.into())],
            cwd: None,
            stdin: None,
        }
    }

    pub fn arg(&mut self, arg: impl AsRef<OsStr>) -> &mut Self {
        self.args.push(arg.as_ref().to_owned());
        self
    }

    pub fn args<I: IntoIterator<Item = S>, S: AsRef<OsStr>>(&mut self, args: I) -> &mut Self {
        self.args.extend(args.into_iter().map(|a| a.as_ref().to_owned()));
        self
    }

    /// Sets (or replaces) one environment variable.
    pub fn env(&mut self, key: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> &mut Self {
        let key = key.as_ref().to_owned();
        self.env.retain(|(k, _)| *k != key);
        self.env.push((key, value.as_ref().to_owned()));
        self
    }

    /// Clears the environment, `PATH` included.
    pub fn env_clear(&mut self) -> &mut Self {
        self.env.clear();
        self
    }

    /// The working directory (the agent's, `/`, by default).
    pub fn current_dir(&mut self, dir: impl AsRef<OsStr>) -> &mut Self {
        self.cwd = Some(dir.as_ref().to_owned());
        self
    }

    /// What [`Agent::exec`] feeds the command's stdin (else /dev/null).
    /// [`Agent::spawn`] ignores it: its process's stdin is streamed.
    pub fn stdin(&mut self, data: impl Into<Vec<u8>>) -> &mut Self {
        self.stdin = Some(data.into());
        self
    }

    fn request(&self, stdin: bool) -> ExecRequest {
        let b = |s: &OsStr| s.as_bytes().to_vec();
        ExecRequest {
            program: b(&self.program),
            args: self.args.iter().map(|a| b(a)).collect(),
            env: self.env.iter().map(|(k, v)| (b(k), b(v))).collect(),
            cwd: self.cwd.as_deref().map(b),
            stdin,
        }
    }
}

/// How a command ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitStatus {
    /// Its exit status, if it exited.
    pub code: Option<i32>,
    /// The signal that killed it, if one did.
    pub signal: Option<i32>,
}

impl ExitStatus {
    /// It exited with status 0.
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }
}

impl From<Exit> for ExitStatus {
    fn from(exit: Exit) -> Self {
        match exit {
            Exit::Code(c) => Self { code: Some(c), signal: None },
            Exit::Signal(s) => Self { code: None, signal: Some(s) },
        }
    }
}

/// A finished command's output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// What a running [`Process`] did next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    /// It ended, after all its output: the last event.
    Exit(ExitStatus),
}

/// How an attempt at an exchange failed.
enum Failure {
    /// The connection was refused or reset: connect again, the request
    /// being safe to send again.
    Reset(io::Error),
    /// The guest stopped, or its machine is gone: nothing will answer.
    Gone(io::Error),
    Fatal(Error),
}

/// How [`Agent::retrying`] gave up.
enum GaveUp {
    /// Resets until the retry budget ran out: nobody answered.
    NoAnswer(Error),
    /// For good.
    Failed(Error),
}

impl GaveUp {
    fn error(self) -> Error {
        match self {
            GaveUp::NoAnswer(e) | GaveUp::Failed(e) => e,
        }
    }
}

fn is_reset(e: &io::Error) -> bool {
    use io::ErrorKind::*;
    // NotConnected is not among them: the vsock says that of a machine
    // that is gone.
    matches!(
        e.kind(),
        ConnectionRefused | ConnectionReset | ConnectionAborted | BrokenPipe | UnexpectedEof
    )
}

/// The guest will not answer again: it stopped, or its machine is gone.
fn is_gone(e: &io::Error) -> bool {
    is_guest_stopped(e) || e.kind() == io::ErrorKind::NotConnected
}

fn failure(what: &str) -> impl Fn(io::Error) -> Failure + '_ {
    move |e| {
        if is_gone(&e) {
            Failure::Gone(e)
        } else if is_reset(&e) {
            Failure::Reset(e)
        } else if e.kind() == io::ErrorKind::TimedOut {
            Failure::Fatal(Error::TimedOut(format!("{what}: {e}")))
        } else {
            Failure::Fatal(Error::Agent(format!("{what}: {e}")))
        }
    }
}

fn gone(what: &str, e: &io::Error) -> Error {
    Error::GuestGone(format!("{what}: {e}"))
}

fn guest_error(what: &str, errno: i32, message: String) -> Failure {
    Failure::Fatal(Error::Guest {
        what: format!("{what}: {message}"),
        source: io::Error::from_raw_os_error(errno),
    })
}

fn unexpected(what: &str, frame: &Frame) -> Failure {
    Failure::Fatal(Error::Agent(format!("{what}: the agent sent {} unexpectedly", frame.name())))
}

/// One connection to the agent, past the preambles and the agent's hello.
struct Session {
    link: Box<dyn Link>,
    /// The agent's instance: another one means it restarted.
    instance: u64,
    /// The restore generation the agent last reseeded for.
    generation: u64,
}

impl Session {
    fn send(&self, what: &str, frame: &Frame) -> std::result::Result<(), Failure> {
        write_frame(Io(&*self.link), frame).map_err(failure(what))
    }

    fn send_with_deadline(
        &self,
        what: &str,
        frame: &Frame,
        default_timeout: Option<Duration>,
        deadline: Option<Instant>,
    ) -> std::result::Result<(), Failure> {
        let io = DeadlineIo { link: &*self.link, default_timeout, deadline };
        write_frame(io, frame).map_err(failure(what))
    }

    /// The agent's next frame; the connection ending is a reset (the answer
    /// is not all in).
    fn recv(&self, what: &str) -> std::result::Result<Frame, Failure> {
        recv(&*self.link, what)
    }

    fn recv_with_deadline(
        &self,
        what: &str,
        default_timeout: Option<Duration>,
        deadline: Option<Instant>,
    ) -> std::result::Result<Frame, Failure> {
        recv_with_deadline(&*self.link, what, default_timeout, deadline)
    }
}

fn recv(link: &dyn Link, what: &str) -> std::result::Result<Frame, Failure> {
    recv_with_deadline(link, what, None, None)
}

fn recv_with_deadline(
    link: &dyn Link,
    what: &str,
    default_timeout: Option<Duration>,
    deadline: Option<Instant>,
) -> std::result::Result<Frame, Failure> {
    let io = DeadlineIo { link, default_timeout, deadline };
    match read_frame(io) {
        Ok(Some(f)) => Ok(f),
        Ok(None) => Err(failure(what)(io::ErrorKind::UnexpectedEof.into())),
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            Err(Failure::Fatal(Error::Agent(format!("{what}: {e}"))))
        }
        Err(e) => Err(failure(what)(e)),
    }
}

/// The guest agent, reached over a machine's vsock. Cheap to clone; usable
/// from any thread, including while another runs the machine (which it
/// must be, for the guest to answer).
#[derive(Clone)]
pub struct Agent {
    dial: Arc<dyn Dial>,
    port: u32,
    retry_for: Duration,
    timeout: Option<Duration>,
    max_file_size: usize,
}

impl std::fmt::Debug for Agent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Agent")
            .field("port", &self.port)
            .field("retry_for", &self.retry_for)
            .field("timeout", &self.timeout)
            .field("max_file_size", &self.max_file_size)
            .finish_non_exhaustive()
    }
}

fn remaining_until(
    what: &str,
    deadline: Option<Instant>,
) -> std::result::Result<Option<Duration>, Failure> {
    let Some(dl) = deadline else {
        return Ok(None);
    };
    let left = dl.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(Failure::Fatal(Error::TimedOut(format!("{what}: timed out"))));
    }
    Ok(Some(left))
}

impl Agent {
    /// The agent on `vsock`'s guest, at [`DEFAULT_PORT`].
    pub fn new(vsock: Vsock) -> Self {
        Self::with_dial(Arc::new(vsock))
    }

    pub(crate) fn with_dial(dial: Arc<dyn Dial>) -> Self {
        Self {
            dial,
            port: DEFAULT_PORT,
            retry_for: Duration::from_secs(1),
            timeout: None,
            max_file_size: DEFAULT_MAX_FILE_SIZE,
        }
    }

    /// The largest file [`read_file`](Self::read_file) takes
    /// ([`DEFAULT_MAX_FILE_SIZE`] by default): a larger one fails with
    /// [`Error::Guest`] (`EFBIG`), the client holding no more of it than
    /// this.
    pub fn max_file_size(mut self, bytes: usize) -> Self {
        self.max_file_size = bytes;
        self
    }

    /// The agent listens on `port` instead.
    pub fn port(mut self, port: u32) -> Self {
        self.port = port;
        self
    }

    /// For how long resets are met by connecting again (about a second by
    /// default, as cladefs's rules have it); for a command at most
    /// [`MAX_RECONNECT`].
    pub fn retry_for(mut self, duration: Duration) -> Self {
        self.retry_for = duration;
        self
    }

    /// The longest any one wait for the guest may take (a connect, the next
    /// output of a command, room for its stdin): past it the exchange fails
    /// with [`Error::TimedOut`]. None (the default) waits for as long as it
    /// takes, which is forever if nothing runs the machine; a connect then
    /// still gives up after 10 seconds.
    pub fn timeout(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }

    /// Connects, exchanges preambles and takes the agent's hello; a reset
    /// in that is never after a request was sent. An agent that has not
    /// reseeded the guest's RNG for this machine's generation (a machine
    /// restored from a snapshot) does so first, on a connection of its own,
    /// so that whatever the session carries runs after the reseed.
    fn open(&self, what: &str) -> std::result::Result<Session, Failure> {
        self.open_with_deadline(what, None)
    }

    fn open_with_deadline(
        &self,
        what: &str,
        deadline: Option<Instant>,
    ) -> std::result::Result<Session, Failure> {
        let generation = self.dial.generation();
        let session = self.connect_with_deadline(what, deadline)?;
        if session.generation == generation {
            return Ok(session);
        }
        let mut entropy = vec![0; RESEED_BYTES];
        crate::sys::getrandom(&mut entropy);
        let reseed = Frame::Reseed { generation, entropy };
        session.send_with_deadline(what, &reseed, self.timeout, deadline)?;
        match session.recv_with_deadline(what, self.timeout, deadline)? {
            Frame::Done => {}
            Frame::Error { errno, message } => {
                return Err(Failure::Fatal(Error::Agent(format!(
                    "{what}: the agent could not reseed the guest's RNG after a restore \
                     (errno {errno}): {message}"
                ))));
            }
            other => return Err(unexpected(what, &other)),
        }
        drop(session);
        let session = self.connect_with_deadline(what, deadline)?;
        if session.generation != generation {
            return Err(Failure::Fatal(Error::Agent(format!(
                "{what}: the agent reseeded for generation {generation:#x} but says {:#x}",
                session.generation
            ))));
        }
        Ok(session)
    }

    /// Connects, exchanges preambles and takes the agent's hello.
    fn connect_with_deadline(
        &self,
        what: &str,
        deadline: Option<Instant>,
    ) -> std::result::Result<Session, Failure> {
        let connect_timeout = match remaining_until(what, deadline)? {
            Some(left) => left.min(self.timeout.unwrap_or(CONNECT_TIMEOUT)),
            None => self.timeout.unwrap_or(CONNECT_TIMEOUT),
        };
        let link = self.dial.dial(self.port, connect_timeout).map_err(failure(what))?;
        if deadline.is_none() {
            link.set_timeout(self.timeout).map_err(failure(what))?;
        }
        let mut io = DeadlineIo { link: &*link, default_timeout: self.timeout, deadline };
        io.write_all(&preamble()).map_err(failure(what))?;
        let mut theirs = [0; 8];
        io.read_exact(&mut theirs).map_err(failure(what))?;
        check_preamble(&theirs).map_err(|e| {
            Failure::Fatal(Error::Agent(format!(
                "{what}: the agent on vsock port {}: {e}",
                self.port
            )))
        })?;
        match recv_with_deadline(&*link, what, self.timeout, deadline)? {
            Frame::Hello { instance, generation } => Ok(Session { link, instance, generation }),
            other => Err(unexpected(what, &other)),
        }
    }

    /// Runs `attempt` until it succeeds or fails for good, connecting again
    /// a few milliseconds after each reset, for at most `budget`.
    fn retrying<T>(
        &self,
        what: &str,
        budget: Duration,
        mut attempt: impl FnMut() -> std::result::Result<T, Failure>,
    ) -> std::result::Result<T, GaveUp> {
        let deadline = Instant::now() + budget;
        let mut delay = FIRST_RETRY_DELAY;
        loop {
            match attempt() {
                Ok(v) => return Ok(v),
                Err(Failure::Fatal(e)) => return Err(GaveUp::Failed(e)),
                Err(Failure::Gone(e)) => return Err(GaveUp::Failed(gone(what, &e))),
                Err(Failure::Reset(source)) => {
                    if Instant::now() + delay > deadline {
                        return Err(GaveUp::NoAnswer(Error::Agent(format!(
                            "{what}: no answer from the agent on vsock port {} \
                             within {budget:?}: {source}",
                            self.port
                        ))));
                    }
                    std::thread::sleep(delay);
                    delay = (delay * 2).min(MAX_RETRY_DELAY);
                }
            }
        }
    }

    /// An exchange safe to make again after any reset, on a new session
    /// each time.
    fn exchange<T>(
        &self,
        what: &str,
        mut attempt: impl FnMut(Session) -> std::result::Result<T, Failure>,
    ) -> Result<T> {
        self.retrying(what, self.retry_for, || attempt(self.open(what)?)).map_err(GaveUp::error)
    }

    fn ping_within(&self, budget: Duration) -> std::result::Result<(), GaveUp> {
        self.retrying("ping", budget, || {
            let s = self.open("ping")?;
            s.send("ping", &Frame::Ping)?;
            match s.recv("ping")? {
                Frame::Pong => Ok(()),
                other => Err(unexpected("ping", &other)),
            }
        })
    }

    /// Checks that the agent answers.
    pub fn ping(&self) -> Result<()> {
        self.ping_within(self.retry_for).map_err(GaveUp::error)
    }

    /// Waits until the agent answers, at most `timeout`: while the guest
    /// boots, nothing listens yet. Any other failure (another protocol
    /// version, a guest that is gone) is returned at once.
    pub fn wait_ready(&self, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.ping_within(left.min(self.retry_for)) {
                Ok(()) => return Ok(()),
                Err(GaveUp::NoAnswer(_)) if !left.is_zero() => {}
                Err(GaveUp::NoAnswer(e)) => {
                    return Err(Error::TimedOut(format!(
                        "the agent did not answer within {timeout:?}: {e}"
                    )));
                }
                Err(GaveUp::Failed(e)) => return Err(e),
            }
        }
    }

    /// The budget for sending a command's request again, or taking up its
    /// process again.
    fn reconnect_budget(&self) -> Duration {
        self.retry_for.min(MAX_RECONNECT)
    }

    /// Starts `cmd`, its stdin a pipe the caller feeds through the
    /// [`Process`].
    pub fn spawn(&self, cmd: &Command) -> Result<Process> {
        self.start(cmd, true)
    }

    /// Starts `cmd`, its stdin a pipe if `stdin`, else /dev/null.
    pub(crate) fn start(&self, cmd: &Command, stdin: bool) -> Result<Process> {
        let what = format!("exec {}", cmd.program.to_string_lossy());
        let id = request_id();
        let request = Frame::Exec { id, request: cmd.request(stdin) };
        // The agent the request may have reached: sent again only to it.
        let mut reached: Option<u64> = None;
        let (session, pid) = self
            .retrying(&what, self.reconnect_budget(), || {
                let s = self.open(&what)?;
                if reached.is_some_and(|i| i != s.instance) {
                    return Err(Failure::Fatal(Error::ConnectionReset(format!(
                        "{what}: the agent restarted after the request was sent; \
                         the command may have run"
                    ))));
                }
                // Once all of it is out (a part is no request), it may have
                // reached this agent.
                let answer = s.send(&what, &request).and_then(|()| {
                    reached = Some(s.instance);
                    s.recv(&what)
                });
                match answer {
                    Ok(Frame::Started { pid }) => Ok((s, pid)),
                    Ok(Frame::Error { errno, message }) if errno == ESRCH => {
                        Err(Failure::Fatal(Error::ConnectionReset(format!(
                            "{what}: {message}; the command may have run"
                        ))))
                    }
                    Ok(Frame::Error { errno, message }) => Err(guest_error(&what, errno, message)),
                    Ok(other) => Err(unexpected(&what, &other)),
                    // The request went out: the command may run, and the
                    // guest is gone.
                    Err(Failure::Gone(e)) => Err(Failure::Fatal(Error::GuestGone(format!(
                        "{what}: {e}; the command may have run"
                    )))),
                    Err(f) => Err(f),
                }
            })
            .map_err(GaveUp::error)?;
        Ok(Process {
            agent: self.clone(),
            id,
            instance: session.instance,
            pid,
            what,
            reading: Mutex::new(()),
            stdin_send: Mutex::new(()),
            writing: Mutex::new(Writing::default()),
            next_signal: AtomicU64::new(1),
            current: Mutex::new(Current {
                link: Some(Arc::from(session.link)),
                generation: 0,
                stdout: 0,
                stderr: 0,
                stdin_written: 0,
                stdin_acked: 0,
                buffered_events: VecDeque::new(),
                buffered_output_bytes: 0,
                exit: None,
                failed: None,
            }),
            relinked: Condvar::new(),
        })
    }

    /// Runs `cmd` to its end: its output and how it ended. Its stdin is what
    /// [`Command::stdin`] gave, else /dev/null.
    pub fn exec(&self, cmd: &Command) -> Result<Output> {
        let process = self.start(cmd, cmd.stdin.is_some())?;
        std::thread::scope(|s| {
            if let Some(data) = &cmd.stdin {
                let process = &process;
                s.spawn(move || {
                    // The command may end without reading it all.
                    if process.write_stdin(data).is_ok() {
                        let _ = process.close_stdin();
                    }
                });
            }
            process.wait()
        })
    }

    /// The contents of the guest's file `path`: at most
    /// [`max_file_size`](Self::max_file_size) bytes, else it fails with
    /// [`Error::Guest`] (`EFBIG`).
    pub fn read_file(&self, path: impl AsRef<OsStr>) -> Result<Vec<u8>> {
        let path = path.as_ref();
        let what = format!("read {}", path.to_string_lossy());
        let request = Frame::ReadFile { path: path.as_bytes().to_vec() };
        self.exchange(&what, |s| {
            s.send(&what, &request)?;
            let mut data = Vec::new();
            loop {
                match s.recv(&what)? {
                    Frame::Data(d) if d.is_empty() => return Ok(data),
                    // Refused before it is held: the guest's sizes are its own.
                    Frame::Data(d) if d.len() > self.max_file_size - data.len() => {
                        return Err(Failure::Fatal(Error::Guest {
                            what: format!(
                                "{what}: the file is larger than the {} bytes a read takes",
                                self.max_file_size
                            ),
                            source: io::Error::from_raw_os_error(libc::EFBIG),
                        }));
                    }
                    Frame::Data(d) => data.extend_from_slice(&d),
                    Frame::Error { errno, message } => {
                        return Err(guest_error(&what, errno, message));
                    }
                    other => return Err(unexpected(&what, &other)),
                }
            }
        })
    }

    /// Makes the guest's file `path` hold `data`, with permissions `mode`:
    /// whole, or not at all (it is written beside and renamed over `path`).
    pub fn write_file(&self, path: impl AsRef<OsStr>, data: &[u8], mode: u32) -> Result<()> {
        let path = path.as_ref();
        let what = format!("write {}", path.to_string_lossy());
        let request = Frame::WriteFile { path: path.as_bytes().to_vec(), mode };
        self.exchange(&what, |s| {
            let sent = (|| {
                s.send(&what, &request)?;
                for chunk in data.chunks(CHUNK) {
                    s.send(&what, &Frame::Data(chunk.to_vec()))?;
                }
                s.send(&what, &Frame::Data(Vec::new()))
            })();
            // The agent may have refused early and closed: its answer says
            // why, if it is there.
            let answer = s.recv(&what);
            match (answer, sent) {
                (Ok(Frame::Done), Ok(())) => Ok(()),
                (Ok(Frame::Error { errno, message }), _) => Err(guest_error(&what, errno, message)),
                (_, Err(failed)) => Err(failed),
                (Ok(other), Ok(())) => Err(unexpected(&what, &other)),
                (Err(failed), Ok(())) => Err(failed),
            }
        })
    }

    /// Copies the host's file `from` to the guest's `to`, with its
    /// permissions.
    pub fn copy_to_guest(&self, from: impl AsRef<Path>, to: impl AsRef<OsStr>) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let from = from.as_ref();
        let io_err = |source| Error::Io { path: from.to_owned(), source };
        let data = std::fs::read(from).map_err(io_err)?;
        let mode = std::fs::metadata(from).map_err(io_err)?.permissions().mode() & 0o7777;
        self.write_file(to, &data, mode)
    }

    /// Copies the guest's file `from` to the host's `to`.
    pub fn copy_from_guest(&self, from: impl AsRef<OsStr>, to: impl AsRef<Path>) -> Result<()> {
        let data = self.read_file(from)?;
        let to = to.as_ref();
        std::fs::write(to, data).map_err(|source| Error::Io { path: to.to_owned(), source })
    }
}

/// What a [`Process`] wrote to its command, kept to send again what a
/// reset may have lost.
#[derive(Default)]
struct Writing {
    /// The last [`STDIN_KEPT`] bytes of stdin written.
    stdin: VecDeque<u8>,
    /// Bytes of stdin written, ever.
    stdin_written: u64,
    /// Stdin was closed.
    closed: bool,
    /// What a reconnect sends again, while it is being sent: frames written
    /// after wait for it, so that they follow it.
    replaying: Option<Arc<Replay>>,
}

/// The frames a reconnect sends again, sent by a thread of their own while
/// the process's reader goes on reading the new connection. Sending them
/// with the reader parked, as before, could not finish when the command's
/// output was backed up: the command waits for its output to be read
/// before it reads more stdin, and the agent takes stdin only as the command
/// reads it, so a replay larger than the guest's buffers waited for a
/// reader that waited for the replay (found under board 13131's reset storms,
/// made frequent by board 13177's faster reconnects).
struct Replay {
    link: Mutex<Option<Arc<dyn Link>>>,
    done: Mutex<bool>,
    finished: Condvar,
}

impl Replay {
    /// Sends `frames` on `link` from a thread of its own (on this one if
    /// the thread cannot start).
    fn start(link: Arc<dyn Link>, frames: Vec<Frame>) -> Option<Arc<Self>> {
        if frames.is_empty() {
            return None;
        }
        let replay = Arc::new(Self {
            link: Mutex::new(Some(link)),
            done: Mutex::new(false),
            finished: Condvar::new(),
        });
        let frames = Arc::new(frames);
        let spawned = {
            let (replay, frames) = (replay.clone(), frames.clone());
            std::thread::Builder::new()
                .name("libmachine-replay".into())
                .stack_size(64 << 10)
                .spawn(move || replay.send(&frames))
        };
        if spawned.is_err() {
            replay.send(&frames);
        }
        Some(replay)
    }

    fn send(&self, frames: &[Frame]) {
        let link = lock(&self.link).clone();
        if let Some(link) = link {
            for frame in frames {
                // A reset ends it: whoever meets the reset next takes the
                // command up again, and sends again what the agent has not
                // taken.
                if write_frame(Io(&*link), frame).is_err() {
                    break;
                }
            }
            drop(link);
        }
        // Release the replay's own `Arc<dyn Link>` BEFORE marking `done` so
        // `cancel_within` guarantees the connection handle is dropped before
        // `release_oob` dials `ReleaseJob` at full vsock capacity (review 455
        // #2913).
        let _ = lock(&self.link).take();
        *lock(&self.done) = true;
        self.finished.notify_all();
    }

    /// Waits until it is sent (or ended by a reset).
    fn wait(&self) {
        let mut done = lock(&self.done);
        while !*done {
            done = self.finished.wait(done).unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Cancels an in-flight replay and waits (within `deadline`) for the worker
    /// to release its `Arc<dyn Link>` so the vsock transport can reclaim its
    /// slot before `ReleaseJob` dials (review 455 #2913).
    fn cancel_within(&self, deadline: Instant) {
        if let Some(link) = lock(&self.link).clone() {
            link.cancel();
        }
        let mut done = lock(&self.done);
        while !*done {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return;
            };
            if remaining.is_zero() {
                return;
            }
            let (guard, _) =
                self.finished.wait_timeout(done, remaining).unwrap_or_else(|e| e.into_inner());
            done = guard;
        }
    }
}

impl Writing {
    /// Waits until a replay being sent is out, so that what is written next
    /// follows it.
    fn after_replay(&mut self) {
        if let Some(replay) = self.replaying.take() {
            replay.wait();
        }
    }

    fn record_stdin(&mut self, data: &[u8]) {
        self.stdin.extend(data);
        self.stdin_written += data.len() as u64;
        let over = self.stdin.len().saturating_sub(STDIN_KEPT);
        self.stdin.drain(..over);
    }

    /// What to send again on a new connection to an agent that has taken
    /// `stdin` bytes: None if it lacks stdin no longer kept, or claims more
    /// than was sent.
    fn replay(&self, stdin: u64) -> Option<Vec<Frame>> {
        let kept_from = self.stdin_written - self.stdin.len() as u64;
        if stdin < kept_from || stdin > self.stdin_written {
            return None;
        }
        let missing: Vec<u8> = self.stdin.range((stdin - kept_from) as usize..).copied().collect();
        let mut frames: Vec<Frame> =
            missing.chunks(CHUNK).map(|c| Frame::Stdin(c.to_vec())).collect();
        if self.closed {
            frames.push(Frame::Stdin(Vec::new()));
        }
        Some(frames)
    }
}

/// Maximum guest output bytes buffered in `Current::buffered_events` while a
/// single-threaded `write_stdin` pumps the connection waiting for `StdinAck`
/// (review 473 #2990). Bounds host memory when a guest floods stdout/stderr
/// without draining stdin.
const MAX_BUFFERED_OUTPUT: usize = 4 << 20;
const MAX_BUFFERED_EVENTS: usize = 4096;

/// The connection a [`Process`] uses now, and what it has read.
struct Current {
    /// None while a reset connection is being replaced (or after that
    /// failed).
    link: Option<Arc<dyn Link>>,
    /// Counts the connections: frames read from an older one, which a new
    /// one sends again, are dropped.
    generation: u64,
    /// Bytes of output taken, by stream: where a new connection resumes.
    stdout: u64,
    stderr: u64,
    /// Cumulative stdin bytes recorded for transmission (mirrored from
    /// `Writing::stdin_written` so readers can validate `Frame::StdinAck` and
    /// `wait_stdin_window` can check credit without holding `writing`; review
    /// 473 #2989, #2991).
    stdin_written: u64,
    /// Cumulative stdin bytes acknowledged by the agent via `Frame::StdinAck`
    /// or `Frame::Attached` (board 13639).
    stdin_acked: u64,
    /// Events read while `write_stdin` pumped the connection awaiting a
    /// `Frame::StdinAck` (for single-threaded callers writing > `STDIN_KEPT`).
    buffered_events: VecDeque<Event>,
    /// Total stdout/stderr payload bytes currently held in `buffered_events`
    /// (bounded by [`MAX_BUFFERED_OUTPUT`], review 473 #2990).
    buffered_output_bytes: usize,
    exit: Option<ExitStatus>,
    /// Taking up the command again failed: every call fails so.
    failed: Option<Failed>,
}

/// Why a [`Process`] can no longer reach its command (or its `Exec` stream).
#[derive(Clone)]
enum Failed {
    /// The guest VM itself stopped.
    Gone(String),
    /// The agent restarted or definitively forgot the command (`ESRCH`).
    CommandGone(String),
    /// Only the `Exec`/`Attach` stream failed (e.g. reattach retry exhaustion
    /// or dropped stdin/output buffer); the command may still be running in the
    /// guest, so out-of-band `Signal` and `ReleaseJob` still dial and check
    /// (review 449 #2867).
    StreamLost(String),
}

impl Failed {
    fn stream(e: &Error) -> Self {
        match e {
            Error::GuestGone(m) => Failed::Gone(m.clone()),
            Error::ConnectionReset(m) => Failed::StreamLost(m.clone()),
            other => Failed::StreamLost(other.to_string()),
        }
    }

    fn command_gone(e: &Error) -> Self {
        match e {
            Error::GuestGone(m) => Failed::Gone(m.clone()),
            Error::ConnectionReset(m) => Failed::CommandGone(m.clone()),
            other => Failed::CommandGone(other.to_string()),
        }
    }

    fn blocks_oob(&self) -> bool {
        matches!(self, Failed::Gone(_) | Failed::CommandGone(_))
    }

    fn error(&self) -> Error {
        match self.clone() {
            Failed::Gone(m) => Error::GuestGone(m),
            Failed::CommandGone(m) | Failed::StreamLost(m) => Error::ConnectionReset(m),
        }
    }
}

/// A command running in the guest. Its methods take `&self`, so one thread
/// can feed its stdin while another takes its output. A reset of its
/// connection is met by taking up the command again on a new one (see the
/// [module docs](self)). Dropping it releases the command: the agent kills
/// it if it still runs.
pub struct Process {
    agent: Agent,
    id: u64,
    instance: u64,
    pid: u32,
    what: String,
    /// Held while reading a frame.
    reading: Mutex<()>,
    /// Serializes `write_stdin`/`close_stdin` callers relative to each other
    /// without blocking `reset_seen` from acquiring `writing` while a writer
    /// waits for stdin credit (review 473 #2989).
    stdin_send: Mutex<()>,
    /// Held while writing a frame, and while taking up the command again.
    writing: Mutex<Writing>,
    /// Monotonic nonzero sequence number for out-of-band `Frame::Signal`
    /// requests so signals never wait behind `writing` or unread stdin and
    /// retry idempotently across resets (board 13561).
    next_signal: AtomicU64,
    current: Mutex<Current>,
    /// Signalled when `current`'s link goes, is replaced, or replacing it
    /// failed: the reader waits for that, never for the writing lock, which
    /// a writer holds while it waits for a replay that waits for the reader
    /// (board 13193).
    relinked: Condvar,
}

impl std::fmt::Debug for Process {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Process")
            .field("pid", &self.pid)
            .field("what", &self.what)
            .finish_non_exhaustive()
    }
}

/// What a read or write on the current link found.
enum Step<T> {
    Done(T),
    /// A frame of a connection given up on, which the new one sends again.
    Stale,
    /// The link of `generation` was reset: take the command up again.
    Reset(u64, io::Error),
}

impl Process {
    /// Its process ID in the guest (also its process group's).
    pub fn pid(&self) -> u32 {
        self.pid
    }

    fn lost(&self, e: io::Error) -> Error {
        if is_gone(&e) {
            gone(&self.what, &e)
        } else if e.kind() == io::ErrorKind::TimedOut {
            Error::TimedOut(format!("{}: {e}", self.what))
        } else {
            Error::Agent(format!("{}: {e}", self.what))
        }
    }

    /// The current link, or why there is none. With the writing lock held
    /// there is always one unless taking up the command failed.
    fn link(&self) -> Result<Option<(Arc<dyn Link>, u64)>> {
        let c = lock(&self.current);
        if let Some(failed) = &c.failed {
            return Err(failed.error());
        }
        Ok(c.link.clone().map(|l| (l, c.generation)))
    }

    /// Replaces the link of `generation`, which was reset, with a new
    /// connection that takes up the command where this side is, and sends
    /// again what the agent had not taken. Holds the writing lock.
    fn reconnect(&self, w: &mut Writing, generation: u64, cause: io::Error) -> Result<()> {
        let (stdout, stderr) = {
            let mut c = lock(&self.current);
            if let Some(failed) = &c.failed {
                return Err(failed.error());
            }
            if c.generation != generation {
                // Another thread did it.
                return Ok(());
            }
            if is_gone(&cause) {
                let e = gone(&self.what, &cause);
                c.failed = Some(Failed::stream(&e));
                c.link = None;
                return Err(e);
            }
            // From here, what the old link still gives is dropped: the new
            // one sends it again from these offsets.
            c.generation += 1;
            c.link = None;
            (c.stdout, c.stderr)
        };
        self.relinked.notify_all();
        let what = &self.what;
        let command_gone = std::sync::atomic::AtomicBool::new(false);
        let attached = self.agent.retrying(what, self.agent.reconnect_budget(), || {
            let s = self.agent.open(what)?;
            if s.instance != self.instance {
                command_gone.store(true, Ordering::Relaxed);
                return Err(Failure::Fatal(Error::ConnectionReset(format!(
                    "{what}: the agent restarted, and with it the command's result is lost"
                ))));
            }
            s.send(what, &Frame::Attach { id: self.id, stdout, stderr })?;
            let (attached_stdin, replay) = match s.recv(what)? {
                Frame::Attached { stdin } => (
                    stdin,
                    w.replay(stdin).ok_or_else(|| {
                        Failure::Fatal(Error::ConnectionReset(format!(
                            "{what}: the agent took {stdin} bytes of stdin; this side wrote {} \
                             and kept the last {} bytes",
                            w.stdin_written,
                            w.stdin.len()
                        )))
                    })?,
                ),
                Frame::Error { errno, message } if errno == ESRCH => {
                    command_gone.store(true, Ordering::Relaxed);
                    return Err(Failure::Fatal(Error::ConnectionReset(format!(
                        "{what}: {message}"
                    ))));
                }
                Frame::Error { errno, message } if errno == ENOBUFS => {
                    return Err(Failure::Fatal(Error::ConnectionReset(format!(
                        "{what}: {message}"
                    ))));
                }
                Frame::Error { errno, message } => return Err(guest_error(what, errno, message)),
                other => return Err(unexpected(what, &other)),
            };
            Ok((s.link, attached_stdin, replay))
        });
        let mut c = lock(&self.current);
        match attached {
            Ok((link, attached_stdin, replay)) => {
                // The new connection first, so that its output is read while
                // the replay goes out (see Replay).
                let link: Arc<dyn Link> = Arc::from(link);
                c.link = Some(link.clone());
                c.stdin_acked = c.stdin_acked.max(attached_stdin);
                drop(c);
                self.relinked.notify_all();
                w.replaying = Replay::start(link, replay);
                Ok(())
            }
            Err(gave_up) => {
                let e = match gave_up {
                    GaveUp::Failed(e) => e,
                    GaveUp::NoAnswer(e) => Error::ConnectionReset(format!(
                        "{what}: {cause}, and taking it up again failed: {e}"
                    )),
                };
                c.failed = Some(if command_gone.load(Ordering::Relaxed) {
                    Failed::command_gone(&e)
                } else {
                    Failed::stream(&e)
                });
                drop(c);
                self.relinked.notify_all();
                Err(e)
            }
        }
    }

    /// The reader found the link of `generation` reset: takes the command
    /// up again, unless another thread has or is doing so. That is a writer
    /// whose send the reset failed too: it holds the writing lock while it
    /// waits for its replay to go out, and the replay may wait for this
    /// reader to read the command's output (board 13193).
    fn reset_seen(&self, generation: u64, cause: io::Error) -> Result<()> {
        loop {
            {
                let c = lock(&self.current);
                if let Some(failed) = &c.failed {
                    return Err(failed.error());
                }
                if c.generation != generation {
                    return Ok(());
                }
            }
            match self.writing.try_lock() {
                Ok(mut w) => return self.reconnect(&mut w, generation, cause),
                Err(TryLockError::Poisoned(p)) => {
                    return self.reconnect(&mut p.into_inner(), generation, cause);
                }
                Err(TryLockError::WouldBlock) => {
                    let c = lock(&self.current);
                    if c.generation == generation && c.failed.is_none() {
                        drop(self.relinked.wait_timeout(c, RELINK_POLL));
                    }
                }
            }
        }
    }

    /// Waits a little for the link another thread is replacing (or for
    /// that to fail), without the writing lock it holds.
    fn await_relink(&self) {
        let c = lock(&self.current);
        if c.link.is_none() && c.failed.is_none() {
            drop(self.relinked.wait_timeout(c, RELINK_POLL));
        }
    }

    /// Writes `frame`, which `w` records, taking up the command again if
    /// the connection was reset (which sends what was recorded).
    fn send(&self, w: &mut Writing, frame: &Frame) -> Result<()> {
        w.after_replay();
        let Some((link, generation)) = self.link()? else {
            return Err(Error::ConnectionReset(format!("{}: no connection", self.what)));
        };
        match write_frame(Io(&*link), frame) {
            Ok(()) => Ok(()),
            Err(e) if is_reset(&e) || is_gone(&e) => self.reconnect(w, generation, e),
            Err(e) => Err(self.lost(e)),
        }
    }

    /// Waits until writing `need` more bytes of stdin keeps total unacknowledged
    /// stdin within `STDIN_KEPT`, so a connection reset can always replay every
    /// unacknowledged byte without overflowing the replay buffer (board 13639).
    ///
    /// Called WITHOUT holding `self.writing` so a concurrent reader in
    /// `next_event -> reset_seen` can acquire `self.writing` and reconnect
    /// without deadlocking (review 473 #2989).
    fn wait_stdin_window(&self, need: usize) -> Result<()> {
        loop {
            {
                let c = lock(&self.current);
                if let Some(failed) = &c.failed {
                    return Err(failed.error());
                }
                if c.exit.is_some()
                    || c.stdin_written.saturating_sub(c.stdin_acked).saturating_add(need as u64)
                        <= STDIN_KEPT as u64
                {
                    return Ok(());
                }
            }
            // If no reader thread currently holds `self.reading`, pump frames
            // ourselves so single-threaded callers writing > `STDIN_KEPT` before
            // calling `next_event()`/`wait()` still receive `StdinAck` (and
            // reconnect on resets) without deadlocking. Bound buffered output
            // bytes and event count so a noisy guest (even sending empty stdout
            // frames) cannot exhaust host memory (review 473 #2990, review 477
            // #3016).
            let reading = match self.reading.try_lock() {
                Ok(guard) => Some(guard),
                Err(TryLockError::Poisoned(p)) => Some(p.into_inner()),
                Err(TryLockError::WouldBlock) => None,
            };
            if let Some(_reading) = reading {
                // Review 477 #3015: recheck credit, exit, failure, and buffer
                // caps AFTER acquiring `self.reading` so we never block inside
                // `read_one()` after a concurrent `next_event()` already
                // consumed an ACK and restored credit.
                {
                    let c = lock(&self.current);
                    if let Some(failed) = &c.failed {
                        return Err(failed.error());
                    }
                    if c.exit.is_some()
                        || c.stdin_written.saturating_sub(c.stdin_acked).saturating_add(need as u64)
                            <= STDIN_KEPT as u64
                    {
                        return Ok(());
                    }
                    if c.buffered_output_bytes >= MAX_BUFFERED_OUTPUT
                        || c.buffered_events.len() >= MAX_BUFFERED_EVENTS
                    {
                        return Err(Error::Agent(format!(
                            "{}: guest output buffer ({MAX_BUFFERED_OUTPUT} bytes / \
                             {MAX_BUFFERED_EVENTS} events) full while waiting for stdin credit; \
                             drain output concurrently with next_event/wait",
                            self.what
                        )));
                    }
                }
                match self.read_one()? {
                    Step::Done(Some(event)) => {
                        let is_exit = matches!(event, Event::Exit(_));
                        let event_bytes = match &event {
                            Event::Stdout(d) | Event::Stderr(d) => d.len(),
                            Event::Exit(_) => 0,
                        };
                        let mut c = lock(&self.current);
                        c.buffered_output_bytes =
                            c.buffered_output_bytes.saturating_add(event_bytes);
                        c.buffered_events.push_back(event);
                        if is_exit {
                            return Ok(());
                        }
                    }
                    Step::Done(None) => return Ok(()),
                    Step::Stale => {}
                    Step::Reset(generation, cause) => self.reset_seen(generation, cause)?,
                }
            } else {
                let c = lock(&self.current);
                if c.failed.is_none()
                    && c.exit.is_none()
                    && c.stdin_written.saturating_sub(c.stdin_acked).saturating_add(need as u64)
                        > STDIN_KEPT as u64
                {
                    drop(self.relinked.wait_timeout(c, RELINK_POLL));
                }
            }
        }
    }

    /// Feeds `data` to its stdin; waits while the guest has no room for it or
    /// unacknowledged stdin would exceed `STDIN_KEPT` (board 13639).
    pub fn write_stdin(&self, data: &[u8]) -> Result<()> {
        let _send = lock(&self.stdin_send);
        for chunk in data.chunks(CHUNK) {
            self.wait_stdin_window(chunk.len())?;
            let mut w = lock(&self.writing);
            w.record_stdin(chunk);
            lock(&self.current).stdin_written = w.stdin_written;
            self.send(&mut w, &Frame::Stdin(chunk.to_vec()))?;
        }
        Ok(())
    }

    /// Closes its stdin (once what was written has reached it).
    pub fn close_stdin(&self) -> Result<()> {
        let _send = lock(&self.stdin_send);
        let mut w = lock(&self.writing);
        w.closed = true;
        self.send(&mut w, &Frame::Stdin(Vec::new()))
    }

    /// Sends `signal` to its process group out of band on a connection of its
    /// own (at most once across resets, never waiting behind unread stdin or
    /// `self.writing`; board 13561). A stream-only reattach failure does not
    /// block out-of-band signalling while the guest may still hold the job
    /// (review 449 #2867).
    pub fn signal(&self, signal: i32) -> Result<()> {
        {
            let c = lock(&self.current);
            if let Some(failed) = &c.failed
                && failed.blocks_oob()
            {
                return Err(failed.error());
            }
            if c.exit.is_some() {
                return Ok(());
            }
        }
        let assigned = AtomicU64::new(0);
        let what = format!("signal {signal} ({})", self.what);
        self.agent
            .retrying(&what, self.agent.reconnect_budget(), || {
                let s = self.agent.open(&what)?;
                if s.instance != self.instance {
                    let e = Error::ConnectionReset(format!(
                        "{what}: the agent restarted, and with it the command is gone"
                    ));
                    lock(&self.current).failed = Some(Failed::command_gone(&e));
                    return Err(Failure::Fatal(e));
                }
                let seq = match assigned.load(Ordering::Relaxed) {
                    0 => {
                        let next = self.next_signal.fetch_add(1, Ordering::Relaxed);
                        assigned.store(next, Ordering::Relaxed);
                        next
                    }
                    existing => existing,
                };
                let request = Frame::Signal { id: self.id, seq, signal };
                s.send(&what, &request)?;
                match s.recv(&what)? {
                    Frame::Done => Ok(()),
                    Frame::Error { errno, .. }
                        if errno == ESRCH && lock(&self.current).exit.is_some() =>
                    {
                        Ok(())
                    }
                    Frame::Error { errno, message } if errno == ESRCH => {
                        let e = Error::ConnectionReset(format!("{what}: {message}"));
                        lock(&self.current).failed = Some(Failed::command_gone(&e));
                        Err(Failure::Fatal(e))
                    }
                    Frame::Error { errno, message } => Err(guest_error(&what, errno, message)),
                    other => Err(unexpected(&what, &other)),
                }
            })
            .map_err(GaveUp::error)
    }

    /// Kills its process group (SIGKILL).
    pub fn kill(&self) -> Result<()> {
        self.signal(9)
    }

    /// Reads one frame of the current connection.
    fn read_one(&self) -> Result<Step<Option<Event>>> {
        let (link, generation) = loop {
            {
                let c = lock(&self.current);
                if c.exit.is_some() {
                    return Ok(Step::Done(None));
                }
            }
            match self.link()? {
                Some(current) => break current,
                // Being replaced: wait for that to end.
                None => self.await_relink(),
            }
        };
        let frame = match read_frame(Io(&*link)) {
            Ok(Some(f)) => f,
            Ok(None) => return Ok(Step::Reset(generation, io::ErrorKind::UnexpectedEof.into())),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                return Err(Error::Agent(format!("{}: {e}", self.what)));
            }
            Err(e) if is_reset(&e) || is_gone(&e) => return Ok(Step::Reset(generation, e)),
            Err(e) => return Err(self.lost(e)),
        };
        let mut c = lock(&self.current);
        if c.generation != generation {
            return Ok(Step::Stale);
        }
        Ok(Step::Done(Some(match frame {
            Frame::Stdout(d) => {
                c.stdout += d.len() as u64;
                Event::Stdout(d)
            }
            Frame::Stderr(d) => {
                c.stderr += d.len() as u64;
                Event::Stderr(d)
            }
            Frame::StdinAck { taken } => {
                // Review 473 #2991: reject out-of-bounds ACKs so a buggy or
                // hostile guest cannot credit bytes never written.
                if taken > c.stdin_written {
                    let written = c.stdin_written;
                    drop(c);
                    return Err(Error::Agent(format!(
                        "{}: the agent acknowledged {taken} bytes of stdin, past the {written} \
                         written",
                        self.what
                    )));
                }
                c.stdin_acked = c.stdin_acked.max(taken);
                drop(c);
                self.relinked.notify_all();
                return Ok(Step::Stale);
            }
            Frame::Exit(e) => {
                let status = ExitStatus::from(e);
                c.exit = Some(status);
                drop(c);
                self.relinked.notify_all();
                return Ok(Step::Done(Some(Event::Exit(status))));
            }
            other => {
                return Err(Error::Agent(format!(
                    "{}: the agent sent {} unexpectedly",
                    self.what,
                    other.name()
                )));
            }
        })))
    }

    /// What it does next; `None` once its exit has been returned.
    pub fn next_event(&self) -> Result<Option<Event>> {
        let _reading = lock(&self.reading);
        {
            let mut c = lock(&self.current);
            if let Some(event) = c.buffered_events.pop_front() {
                let event_bytes = match &event {
                    Event::Stdout(d) | Event::Stderr(d) => d.len(),
                    Event::Exit(_) => 0,
                };
                c.buffered_output_bytes = c.buffered_output_bytes.saturating_sub(event_bytes);
                drop(c);
                self.relinked.notify_all();
                return Ok(Some(event));
            }
        }
        loop {
            match self.read_one()? {
                Step::Done(event) => return Ok(event),
                Step::Stale => {}
                Step::Reset(generation, cause) => self.reset_seen(generation, cause)?,
            }
        }
    }

    /// Waits for it to end, collecting the output not taken yet.
    pub fn wait(&self) -> Result<Output> {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        loop {
            match self.next_event()? {
                Some(Event::Stdout(d)) => stdout.extend(d),
                Some(Event::Stderr(d)) => stderr.extend(d),
                Some(Event::Exit(status)) => {
                    return Ok(Output { status, stdout, stderr });
                }
                None => {
                    let status = lock(&self.current).exit.expect("None comes after the exit");
                    return Ok(Output { status, stdout, stderr });
                }
            }
        }
    }

    /// Releases the command out of band on a fresh connection when its
    /// `Exec` connection is blocked on stdin backpressure (board 13561).
    fn release_oob(&self, deadline: Instant) -> Result<()> {
        let what = format!("release {}", self.what);
        let budget =
            deadline.saturating_duration_since(Instant::now()).min(self.agent.reconnect_budget());
        let request = Frame::ReleaseJob { id: self.id };
        self.agent
            .retrying(&what, budget, || {
                let s = self.agent.open_with_deadline(&what, Some(deadline))?;
                if s.instance != self.instance {
                    return Ok(());
                }
                s.send_with_deadline(&what, &request, self.agent.timeout, Some(deadline))?;
                match s.recv_with_deadline(&what, self.agent.timeout, Some(deadline))? {
                    Frame::Done => Ok(()),
                    Frame::Error { errno, message } => Err(guest_error(&what, errno, message)),
                    other => Err(unexpected(&what, &other)),
                }
            })
            .map_err(GaveUp::error)
    }

    /// Tells the agent the command is done with: it kills it if it runs,
    /// and forgets it. For a command whose exit has not been observed, uses
    /// the acknowledged out-of-band `Frame::ReleaseJob` exchange under one
    /// total `RELEASE_TIMEOUT` budget so release never queues behind unread
    /// `STDIN_BUFFER` or stalls behind a failed `Exec` stream (board 13561,
    /// review 449 #2865, #2867, #2868). A finished command sends best-effort
    /// in-band `Frame::Release` (the agent forgets it in time anyway).
    fn release(&self) -> Result<()> {
        const RELEASE_TIMEOUT: Duration = Duration::from_secs(1);
        let deadline = Instant::now() + RELEASE_TIMEOUT;
        let (finished, blocks_oob) = {
            let c = lock(&self.current);
            (c.exit.is_some(), c.failed.as_ref().is_some_and(Failed::blocks_oob))
        };
        // Cancel any in-flight replay worker so dropping `Process` wakes it and
        // waits (within the same single `RELEASE_TIMEOUT` budget) for the worker
        // to release its `Arc<dyn Link>` before `release_oob` dials at full
        // vsock capacity (board 15122, review 449 #2868, review 455 #2913).
        // Never cancel a completed replay on a finished process: its link is the
        // healthy connection we still need for `Frame::Release` (review 454 #2908).
        let writing = match self.writing.try_lock() {
            Ok(w) => Some(w),
            Err(TryLockError::Poisoned(p)) => Some(p.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        };
        let replay = writing.map(|mut w| w.replaying.take());
        if finished {
            let Some(replay) = replay else {
                return Ok(());
            };
            if let Some(replay) = replay
                && !*lock(&replay.done)
            {
                replay.cancel_within(deadline);
                return Ok(());
            }
            if !blocks_oob {
                let link = lock(&self.current).link.clone();
                if let Some(link) = link {
                    let _ = write_frame(
                        DeadlineIo {
                            link: &*link,
                            default_timeout: None,
                            deadline: Some(deadline),
                        },
                        &Frame::Release,
                    );
                }
            }
            return Ok(());
        }
        // Release our own Exec connection AND wait for any cancelled replay
        // worker to drop its link clone before dialing `ReleaseJob`, so the
        // vsock transport can reclaim its slot even at `MAX_CONNECTIONS`
        // (review 454 #2907, review 455 #2913).
        let old_link = lock(&self.current).link.take();
        drop(old_link);
        if let Some(Some(replay)) = replay {
            replay.cancel_within(deadline);
            drop(replay);
        }
        if blocks_oob {
            return Ok(());
        }
        self.release_oob(deadline)
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;

    /// What the fake agent does with one connection.
    #[derive(Clone)]
    enum Plan {
        /// The connect fails.
        Refuse(fn() -> io::Error),
        /// The connection reads `bytes` (the agent's side), then fails with
        /// `then` if given, else ends; writes fail (a reset) after
        /// `writable` bytes if given.
        Talk { bytes: Vec<u8>, then: Option<fn() -> io::Error>, writable: Option<usize> },
        /// The connection reads `bytes`, then ends; a write past the first
        /// `free` bytes waits until the client has read `read` bytes (at
        /// most 2 s, then fails with a reset): a guest that takes stdin
        /// only once its command's output was read.
        Gated { bytes: Vec<u8>, free: usize, read: usize },
    }

    fn reset() -> io::Error {
        io::ErrorKind::ConnectionReset.into()
    }

    fn refused() -> io::Error {
        io::ErrorKind::ConnectionRefused.into()
    }

    /// The agent says `frames` after its preamble and hello, then the
    /// connection ends.
    fn talk(frames: &[Frame]) -> Plan {
        Plan::Talk { bytes: says(frames), then: None, writable: None }
    }

    /// The same, then the connection is reset.
    fn talk_then_reset(frames: &[Frame]) -> Plan {
        Plan::Talk { bytes: says(frames), then: Some(reset), writable: None }
    }

    const INSTANCE: u64 = 0x1157;

    fn says(frames: &[Frame]) -> Vec<u8> {
        says_as(INSTANCE, frames)
    }

    fn says_as(instance: u64, frames: &[Frame]) -> Vec<u8> {
        says_from(instance, 0, frames)
    }

    /// What an agent that last reseeded for `generation` says.
    fn says_from(instance: u64, generation: u64, frames: &[Frame]) -> Vec<u8> {
        let mut b = preamble().to_vec();
        b.extend(Frame::Hello { instance, generation }.encode());
        for f in frames {
            b.extend(f.encode());
        }
        b
    }

    struct FakeLink {
        bytes: Vec<u8>,
        pos: Mutex<usize>,
        then: Option<fn() -> io::Error>,
        writable: Option<usize>,
        written: Arc<Mutex<Vec<u8>>>,
        /// Writes past `.0` bytes wait until `.1` bytes were read.
        gate: Option<(usize, usize)>,
        was_read: Condvar,
    }

    impl Link for FakeLink {
        fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
            let mut pos = self.pos.lock().unwrap();
            if *pos == self.bytes.len() {
                return match self.then {
                    Some(error) => Err(error()),
                    None => Ok(0),
                };
            }
            let n = buf.len().min(self.bytes.len() - *pos);
            buf[..n].copy_from_slice(&self.bytes[*pos..*pos + n]);
            *pos += n;
            self.was_read.notify_all();
            Ok(n)
        }

        fn write(&self, buf: &[u8]) -> io::Result<usize> {
            if let Some((free, read)) = self.gate
                && self.written.lock().unwrap().len() >= free
            {
                let pos = self.pos.lock().unwrap();
                let (pos, _) = self
                    .was_read
                    .wait_timeout_while(pos, Duration::from_secs(2), |p| *p < read)
                    .unwrap();
                if *pos < read {
                    return Err(reset());
                }
            }
            let mut written = self.written.lock().unwrap();
            if self.writable.is_some_and(|w| written.len() + buf.len() > w) {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            written.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn set_timeout(&self, _: Option<Duration>) -> io::Result<()> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct FakeDial {
        /// The machine's restore generation.
        generation: u64,
        plans: Mutex<VecDeque<Plan>>,
        dials: AtomicUsize,
        /// What the client wrote on each connection.
        written: Mutex<Vec<Arc<Mutex<Vec<u8>>>>>,
    }

    impl Dial for FakeDial {
        fn dial(&self, port: u32, _: Duration) -> io::Result<Box<dyn Link>> {
            assert_eq!(port, DEFAULT_PORT);
            self.dials.fetch_add(1, Ordering::SeqCst);
            let plan = self.plans.lock().unwrap().pop_front();
            match plan.expect("no more connections planned") {
                Plan::Refuse(error) => Err(error()),
                Plan::Talk { bytes, then, writable } => {
                    let written = Arc::new(Mutex::new(Vec::new()));
                    self.written.lock().unwrap().push(written.clone());
                    Ok(Box::new(FakeLink {
                        bytes,
                        pos: Mutex::new(0),
                        then,
                        writable,
                        written,
                        gate: None,
                        was_read: Condvar::new(),
                    }))
                }
                Plan::Gated { bytes, free, read } => {
                    let written = Arc::new(Mutex::new(Vec::new()));
                    self.written.lock().unwrap().push(written.clone());
                    Ok(Box::new(FakeLink {
                        bytes,
                        pos: Mutex::new(0),
                        then: None,
                        writable: None,
                        written,
                        gate: Some((free, read)),
                        was_read: Condvar::new(),
                    }))
                }
            }
        }

        fn generation(&self) -> u64 {
            self.generation
        }
    }

    impl FakeDial {
        /// The frames the client sent on connection `i`, after its preamble.
        fn sent(&self, i: usize) -> Vec<Frame> {
            let written = self.written.lock().unwrap()[i].lock().unwrap().clone();
            assert_eq!(&written[..8], &preamble(), "the client's preamble");
            let mut r = &written[8..];
            let mut frames = Vec::new();
            while let Some(f) = read_frame(&mut r).unwrap() {
                frames.push(f);
            }
            frames
        }

        fn dials(&self) -> usize {
            self.dials.load(Ordering::SeqCst)
        }
    }

    fn agent(plans: Vec<Plan>) -> (Agent, Arc<FakeDial>) {
        let dial = Arc::new(FakeDial { plans: Mutex::new(plans.into()), ..Default::default() });
        (Agent::with_dial(dial.clone()), dial)
    }

    fn exit(code: i32) -> Frame {
        Frame::Exit(Exit::Code(code))
    }

    fn exec_id(frame: &Frame) -> u64 {
        match frame {
            Frame::Exec { id, .. } => *id,
            other => panic!("not an exec: {other:?}"),
        }
    }

    fn talk_from(generation: u64, frames: &[Frame]) -> Plan {
        Plan::Talk { bytes: says_from(INSTANCE, generation, frames), then: None, writable: None }
    }

    fn restored_agent(generation: u64, plans: Vec<Plan>) -> (Agent, Arc<FakeDial>) {
        let dial = Arc::new(FakeDial {
            generation,
            plans: Mutex::new(plans.into()),
            ..Default::default()
        });
        (Agent::with_dial(dial.clone()), dial)
    }

    /// A machine restored from a snapshot has its agent reseed the guest's
    /// RNG, with fresh host entropy, before any request (here a command):
    /// once per generation, each with entropy of its own.
    #[test]
    fn a_restored_machine_reseeds_before_anything_else() {
        let (a, dial) = restored_agent(
            0x5eed,
            vec![
                talk_from(0, &[Frame::Done]),
                talk_from(0x5eed, &[Frame::Started { pid: 7 }, exit(0)]),
                talk_from(0x5eed, &[Frame::Done]),
                talk_from(0x5eed, &[Frame::Pong]),
            ],
        );
        let p = a.spawn(&Command::new("true")).unwrap();
        assert_eq!(p.pid(), 7);
        drop(p);
        a.ping().unwrap();
        let reseeds: Vec<Frame> = dial.sent(0);
        let [Frame::Reseed { generation, entropy }] = &reseeds[..] else {
            panic!("expected one reseed first, got {reseeds:?}");
        };
        assert_eq!(*generation, 0x5eed);
        assert_eq!(entropy.len(), RESEED_BYTES);
        let id = exec_id(&dial.sent(1)[0]);
        assert_eq!(dial.sent(2), vec![Frame::ReleaseJob { id }]);
        assert_eq!(dial.sent(3), vec![Frame::Ping], "no second reseed");

        // Another clone's reseed carries other entropy.
        let (b, other) = restored_agent(
            0x5eed,
            vec![talk_from(0, &[Frame::Done]), talk_from(0x5eed, &[Frame::Pong])],
        );
        b.ping().unwrap();
        assert_ne!(other.sent(0), reseeds, "fresh entropy each time");
    }

    /// A guest that cannot reseed gets nothing run: the request fails for
    /// good, never sent.
    #[test]
    fn an_agent_that_cannot_reseed_gets_no_request() {
        let refusal = Frame::Error { errno: 1, message: "EPERM".into() };
        let (a, dial) = restored_agent(9, vec![talk_from(0, &[refusal])]);
        let err = a.exec(&Command::new("true")).unwrap_err();
        assert!(matches!(&err, Error::Agent(m) if m.contains("reseed")), "{err}");
        assert_eq!(dial.dials(), 1);
        // An agent still behind after its reseed is refused too.
        let (a, _) =
            restored_agent(9, vec![talk_from(0, &[Frame::Done]), talk_from(0, &[Frame::Pong])]);
        assert!(matches!(a.ping(), Err(Error::Agent(_))));
    }

    #[test]
    fn refused_connects_are_tried_again() {
        let (a, dial) =
            agent(vec![Plan::Refuse(refused), Plan::Refuse(reset), talk(&[Frame::Pong])]);
        a.ping().unwrap();
        assert_eq!(dial.dials(), 3);
        assert_eq!(dial.sent(0), vec![Frame::Ping]);
    }

    #[test]
    fn a_read_reset_inside_the_answer_is_read_again() {
        let answer = [
            Frame::Data(b"first ".to_vec()),
            Frame::Data(b"second".to_vec()),
            Frame::Data(Vec::new()),
        ];
        let whole = says(&answer);
        let (a, dial) = agent(vec![
            Plan::Talk {
                bytes: whole[..whole.len() - 3].to_vec(),
                then: Some(reset),
                writable: None,
            },
            // A connection that ends (EOF) inside the agent's hello.
            Plan::Talk { bytes: whole[..12].to_vec(), then: None, writable: None },
            talk(&answer),
        ]);
        assert_eq!(a.read_file("/f").unwrap(), b"first second");
        assert_eq!(dial.dials(), 3);
        assert!(dial.sent(1).is_empty(), "no request before the hello");
    }

    #[test]
    fn writes_are_made_again_whole() {
        let (a, dial) = agent(vec![talk_then_reset(&[]), talk(&[Frame::Done])]);
        let data = vec![5u8; CHUNK + 10];
        a.write_file("/f", &data, 0o640).unwrap();
        for i in 0..2 {
            let sent = dial.sent(i);
            assert_eq!(sent[0], Frame::WriteFile { path: b"/f".to_vec(), mode: 0o640 });
            assert_eq!(sent.len(), 4, "request, two chunks, the end");
            assert_eq!(sent[3], Frame::Data(Vec::new()));
        }
    }

    /// The request went out and the connection was reset: it is sent
    /// again with the same ID, which the agent runs once.
    #[test]
    fn a_command_is_sent_again_with_its_id_after_a_reset() {
        let (a, dial) = agent(vec![
            talk_then_reset(&[]),
            talk_then_reset(&[Frame::Started { pid: 7 }]),
            // Taken up again from where it was.
            talk(&[Frame::Attached { stdin: 0 }, Frame::Stdout(b"out".to_vec()), exit(0)]),
        ]);
        let out = a.exec(&Command::new("true")).unwrap();
        assert_eq!(out.stdout, b"out");
        assert!(out.status.success());
        let id = exec_id(&dial.sent(0)[0]);
        assert_eq!(dial.sent(0).len(), 1);
        assert_eq!(exec_id(&dial.sent(1)[0]), id, "the same request");
        assert_eq!(dial.sent(2), [Frame::Attach { id, stdout: 0, stderr: 0 }, Frame::Release]);
        // Every command has its own ID.
        let (b, dial) = agent(vec![talk(&[Frame::Started { pid: 1 }, exit(0)]); 2]);
        b.exec(&Command::new("true")).unwrap();
        b.exec(&Command::new("true")).unwrap();
        assert_ne!(exec_id(&dial.sent(0)[0]), exec_id(&dial.sent(1)[0]));
    }

    #[test]
    fn a_command_is_sent_again_if_reset_before_its_request() {
        // Reset inside the agent's preamble: the client had not sent the
        // request yet.
        let (a, dial) = agent(vec![
            Plan::Talk { bytes: preamble()[..4].to_vec(), then: Some(reset), writable: None },
            talk(&[
                Frame::Started { pid: 7 },
                Frame::Stdout(b"out".to_vec()),
                Frame::Stderr(b"err".to_vec()),
                exit(3),
            ]),
        ]);
        let out = a.exec(Command::new("sh").args(["-c", "x"])).unwrap();
        assert_eq!(out.stdout, b"out");
        assert_eq!(out.stderr, b"err");
        assert_eq!(out.status, ExitStatus { code: Some(3), signal: None });
        assert!(!out.status.success());
        assert!(dial.sent(0).is_empty(), "nothing but the preamble");
        let sent = dial.sent(1);
        let Frame::Exec { request: req, .. } = &sent[0] else { panic!() };
        assert_eq!(req.program, b"sh");
        assert_eq!(req.args, [b"-c".to_vec(), b"x".to_vec()]);
        assert_eq!(req.env, [(b"PATH".to_vec(), DEFAULT_PATH.as_bytes().to_vec())]);
        assert!(!req.stdin);
        assert_eq!(sent[1..], [Frame::Release], "released once done");
    }

    /// An agent that restarted forgot what it ran: a request that may have
    /// reached the one before is not sent to it, nor is a process taken up.
    #[test]
    fn an_agent_that_restarted_is_not_sent_a_command_again() {
        let (a, dial) = agent(vec![
            talk_then_reset(&[]),
            Plan::Talk {
                bytes: says_as(INSTANCE + 1, &[Frame::Started { pid: 1 }]),
                then: None,
                writable: None,
            },
        ]);
        let err = a.exec(&Command::new("true")).unwrap_err();
        assert!(matches!(&err, Error::ConnectionReset(m) if m.contains("restarted")), "{err}");
        assert!(dial.sent(1).is_empty(), "not sent to the new agent");

        // Before its request went out, any agent will do.
        let (a, _) = agent(vec![
            Plan::Talk { bytes: says_as(1, &[]), then: Some(refused), writable: Some(8) },
            Plan::Talk {
                bytes: says_as(2, &[Frame::Started { pid: 1 }, exit(0)]),
                then: None,
                writable: None,
            },
        ]);
        a.exec(&Command::new("true")).unwrap();

        // A process whose agent restarted.
        let (a, dial) = agent(vec![
            talk_then_reset(&[Frame::Started { pid: 1 }]),
            Plan::Talk { bytes: says_as(INSTANCE + 1, &[]), then: None, writable: None },
        ]);
        let p = a.spawn(&Command::new("cat")).unwrap();
        let err = p.wait().unwrap_err();
        assert!(matches!(&err, Error::ConnectionReset(m) if m.contains("restarted")), "{err}");
        assert!(dial.sent(1).is_empty());
        // Every call fails so from then on, without connecting again.
        assert!(matches!(p.write_stdin(b"x"), Err(Error::ConnectionReset(_))));
        assert!(matches!(p.next_event(), Err(Error::ConnectionReset(_))));
        drop(p);
        assert_eq!(dial.dials(), 2);
    }

    #[test]
    fn a_command_the_agent_forgot_is_not_run_again() {
        let forgot = Frame::Error {
            errno: ESRCH,
            message: "command 0x1 ended and its result was forgotten".into(),
        };
        let (a, _) = agent(vec![talk_then_reset(&[]), talk(std::slice::from_ref(&forgot))]);
        let err = a.exec(&Command::new("true")).unwrap_err();
        assert!(matches!(&err, Error::ConnectionReset(m) if m.contains("forgotten")), "{err}");
        // Attaching again: forgotten (`ESRCH`, no release dial needed), or
        // output no longer kept (`ENOBUFS`, command still live so drop sends
        // out-of-band `ReleaseJob`; review 449 #2867).
        for (answer, expects_release) in [
            (forgot, false),
            (Frame::Error { errno: ENOBUFS, message: "no output kept".into() }, true),
        ] {
            let mut plans = vec![talk_then_reset(&[Frame::Started { pid: 1 }]), talk(&[answer])];
            if expects_release {
                plans.push(talk(&[Frame::Done]));
            }
            let (a, dial) = agent(plans);
            let p = a.spawn(&Command::new("cat")).unwrap();
            let id = exec_id(&dial.sent(0)[0]);
            assert!(matches!(p.wait(), Err(Error::ConnectionReset(_))));
            drop(p);
            if expects_release {
                assert_eq!(dial.sent(2), [Frame::ReleaseJob { id }]);
            } else {
                assert_eq!(dial.dials(), 2);
            }
        }
    }

    /// A reset in the middle of the output: the client takes the command up
    /// again from what it has.
    #[test]
    fn a_process_takes_up_its_command_again_from_its_output_offsets() {
        let (a, dial) = agent(vec![
            talk_then_reset(&[
                Frame::Started { pid: 1 },
                Frame::Stdout(b"ab".to_vec()),
                Frame::Stderr(b"E".to_vec()),
                Frame::Stdout(b"c".to_vec()),
            ]),
            // Refused once (the guest is taking a transport reset).
            Plan::Refuse(refused),
            talk_then_reset(&[Frame::Attached { stdin: 0 }, Frame::Stdout(b"d".to_vec())]),
            talk(&[Frame::Attached { stdin: 0 }, Frame::Stderr(b"F".to_vec()), exit(0)]),
        ]);
        let p = a.spawn(&Command::new("sh")).unwrap();
        let out = p.wait().unwrap();
        assert_eq!((&out.stdout[..], &out.stderr[..]), (&b"abcd"[..], &b"EF"[..]));
        let id = exec_id(&dial.sent(0)[0]);
        let attach = |stdout, stderr| Frame::Attach { id, stdout, stderr };
        assert_eq!(dial.sent(1), [attach(3, 1)]);
        assert_eq!(dial.sent(2), [attach(4, 1)]);
        drop(p);
        assert_eq!(dial.sent(2).last(), Some(&Frame::Release));
    }

    /// Stdin written that the agent had not taken when the connection was
    /// reset is sent again, once; signals go out of band on their own
    /// connection (board 13561).
    #[test]
    fn stdin_and_signals_are_sent_again_from_what_the_agent_took() {
        let started = says(&[Frame::Started { pid: 1 }]);
        // What the client writes on the first connection before stdin: its
        // preamble and the exec.
        let exec =
            8 + Frame::Exec { id: 0, request: Command::new("cat").request(true) }.encode().len();
        let (a, dial) = agent(Vec::new());
        let first = exec + Frame::Stdin(b"ab".to_vec()).encode().len();
        dial.plans.lock().unwrap().extend([
            // Room for the exec and the first write only.
            Plan::Talk { bytes: started, then: None, writable: Some(first) },
            // The agent took "a" of "ab".
            talk(&[Frame::Attached { stdin: 1 }]),
            // Out-of-band signal on its own connection.
            talk(&[Frame::Done]),
            // Out-of-band ReleaseJob when unfinished Process drops.
            talk(&[Frame::Done]),
        ]);
        let p = a.spawn(&Command::new("cat")).unwrap();
        p.write_stdin(b"ab").unwrap();
        p.write_stdin(b"cd").unwrap();
        p.signal(15).unwrap();
        p.close_stdin().unwrap();
        let id = exec_id(&dial.sent(0)[0]);
        assert_eq!(dial.sent(0)[1..], [Frame::Stdin(b"ab".to_vec())]);
        assert_eq!(
            dial.sent(1),
            [
                Frame::Attach { id, stdout: 0, stderr: 0 },
                Frame::Stdin(b"bcd".to_vec()),
                Frame::Stdin(Vec::new()),
            ]
        );
        assert_eq!(dial.sent(2), [Frame::Signal { id, seq: 1, signal: 15 }]);
    }

    /// A reconnect's replay goes out while the process's output is read:
    /// a guest whose command waits for its output to be read before it
    /// reads more stdin takes the replay only then. Before, the replay was
    /// sent with the reader parked, and could not finish: under board 13131's
    /// reset storms, a process's reconnects failed for their whole budget
    /// (each ended by the next reset), and with no reset to end it the
    /// replay would have waited for good.
    #[test]
    fn a_replay_goes_out_while_the_output_is_read() {
        // The client's preamble and its Attach, then the replay waits for
        // the output to have been read.
        let attach = 8 + Frame::Attach { id: 0, stdout: 0, stderr: 0 }.encode().len();
        let attached = says(&[Frame::Attached { stdin: 0 }, Frame::Stdout(b"out".to_vec())]);
        let read = attached.len();
        let mut bytes = attached;
        bytes.extend(exit(0).encode());
        let (a, dial) = agent(vec![
            Plan::Talk {
                bytes: says(&[Frame::Started { pid: 1 }]),
                then: Some(reset),
                writable: Some(usize::MAX),
            },
            Plan::Gated { bytes, free: attach, read },
        ]);
        let p = a.spawn(&Command::new("cat")).unwrap();
        p.write_stdin(b"in").unwrap();
        // The reader meets the reset, takes the command up again and must
        // read the output while "in" is sent again.
        let out = p.wait().unwrap();
        assert_eq!(out.stdout, b"out");
        p.close_stdin().unwrap();
        let id = exec_id(&dial.sent(0)[0]);
        assert_eq!(
            dial.sent(1),
            [
                Frame::Attach { id, stdout: 0, stderr: 0 },
                Frame::Stdin(b"in".to_vec()),
                Frame::Stdin(Vec::new()),
            ]
        );
        assert_eq!(dial.dials(), 2, "one reconnect");
    }

    #[test]
    fn what_is_sent_again() {
        let mut w = Writing::default();
        assert_eq!(w.replay(0), Some(vec![]));
        w.record_stdin(b"hello");
        assert_eq!(w.replay(2), Some(vec![Frame::Stdin(b"llo".to_vec())]));
        w.closed = true;
        assert_eq!(w.replay(5), Some(vec![Frame::Stdin(Vec::new())]));
        assert_eq!(w.replay(6), None, "more stdin than was written");
        // Only the last STDIN_KEPT bytes are kept.
        let mut w = Writing::default();
        for _ in 0..3 {
            w.record_stdin(&vec![1; STDIN_KEPT]);
        }
        let kept_from = 2 * STDIN_KEPT as u64;
        assert_eq!(w.replay(kept_from - 1), None);
        let frames = w.replay(kept_from).unwrap();
        assert_eq!(frames.len(), STDIN_KEPT / CHUNK);
        assert!(frames.iter().all(|f| *f == Frame::Stdin(vec![1; CHUNK])));
    }

    #[test]
    fn dropping_a_process_releases_its_command() {
        // An unfinished process always uses the acknowledged out-of-band
        // ReleaseJob exchange so release never queues behind unread stdin
        // (board 13561, review 449 #2865).
        let (a, dial) = agent(vec![talk(&[Frame::Started { pid: 1 }]), talk(&[Frame::Done])]);
        let p = a.spawn(&Command::new("sleep")).unwrap();
        let id = exec_id(&dial.sent(0)[0]);
        drop(p);
        assert_eq!(dial.sent(0).len(), 1, "no unacknowledged in-band Release queued");
        assert_eq!(dial.sent(1), [Frame::ReleaseJob { id }]);
        // If the Exec connection was reset, drop still releases via ReleaseJob.
        let (a, dial) = agent(Vec::new());
        let exec =
            8 + Frame::Exec { id: 0, request: Command::new("sleep").request(true) }.encode().len();
        dial.plans.lock().unwrap().extend([
            Plan::Talk {
                bytes: says(&[Frame::Started { pid: 1 }]),
                then: None,
                writable: Some(exec),
            },
            talk(&[Frame::Done]),
        ]);
        let p = a.spawn(&Command::new("sleep")).unwrap();
        let id = exec_id(&dial.sent(0)[0]);
        drop(p);
        assert_eq!(dial.sent(1), [Frame::ReleaseJob { id }]);
    }

    #[test]
    fn the_retry_budget_runs_out() {
        let plans = (0..1000).map(|_| Plan::Refuse(refused)).collect();
        let (a, dial) = agent(plans);
        let a = a.retry_for(Duration::from_millis(30));
        let start = Instant::now();
        let err = a.ping().unwrap_err();
        assert!(matches!(err, Error::Agent(ref m) if m.contains("no answer")), "{err}");
        assert!(start.elapsed() < Duration::from_secs(1));
        let dials = dial.dials();
        assert!((2..20).contains(&dials), "{dials} tries, backing off");
    }

    #[test]
    fn another_protocol_version_is_refused_without_retrying() {
        let mut bytes = preamble().to_vec();
        bytes[4] = 1;
        let (a, dial) = agent(vec![Plan::Talk { bytes, then: None, writable: None }]);
        let err = a.ping().unwrap_err();
        assert!(
            matches!(
                err,
                Error::Agent(ref m)
                    if m.contains("version 1") && m.contains(&format!("version {PROTOCOL_VERSION}"))
            ),
            "{err}"
        );
        assert_eq!(dial.dials(), 1);
    }

    #[test]
    fn a_file_past_the_bound_is_refused_before_it_is_held() {
        let chunk = Frame::Data(vec![7; 8]);
        let (a, _) = agent(vec![talk(&[chunk.clone(), chunk, Frame::Data(Vec::new())])]);
        let a = a.max_file_size(15);
        let err = a.read_file("/big").unwrap_err();
        let Error::Guest { what, source } = &err else { panic!("{err}") };
        assert_eq!(source.raw_os_error(), Some(libc::EFBIG), "{err}");
        assert!(what.contains("/big"), "{what}");

        // At the bound exactly, it is read.
        let chunk = Frame::Data(vec![7; 8]);
        let (a, _) = agent(vec![talk(&[chunk.clone(), chunk, Frame::Data(Vec::new())])]);
        assert_eq!(a.max_file_size(16).read_file("/big").unwrap(), vec![7; 16]);
    }

    #[test]
    fn guest_errors_carry_the_errno() {
        let (a, _) = agent(vec![talk(&[Frame::Error {
            errno: 2,
            message: "/nope: No such file or directory".into(),
        }])]);
        let err = a.read_file("/nope").unwrap_err();
        let Error::Guest { what, source } = &err else { panic!("{err}") };
        assert_eq!(source.kind(), io::ErrorKind::NotFound);
        assert!(what.contains("/nope"), "{what}");
    }

    #[test]
    fn an_early_refusal_of_a_write_is_its_answer() {
        // The agent refuses at once and closes: the client's writes fail,
        // but the refusal is there to read, and is not retried.
        let (a, dial) = agent(vec![Plan::Talk {
            bytes: says(&[Frame::Error { errno: 13, message: "/ro: Permission denied".into() }]),
            then: None,
            writable: Some(100),
        }]);
        let err = a.write_file("/ro", &[0; 1000], 0o644).unwrap_err();
        assert!(
            matches!(&err, Error::Guest { source, .. } if source.kind() == io::ErrorKind::PermissionDenied),
            "{err}"
        );
        assert_eq!(dial.dials(), 1);
    }

    fn stopped() -> io::Error {
        crate::devices::virtio::vsock::guest_stopped()
    }

    fn not_connected() -> io::Error {
        io::ErrorKind::NotConnected.into()
    }

    /// A guest that stopped, or a machine that is gone, fails every call at
    /// once with GuestGone: nothing is tried again.
    #[test]
    fn a_gone_guest_fails_at_once() {
        for gone in [stopped as fn() -> io::Error, not_connected] {
            let (a, dial) = agent(vec![Plan::Refuse(gone)]);
            assert!(matches!(a.ping(), Err(Error::GuestGone(_))));
            assert_eq!(dial.dials(), 1);
            // A request out when it stopped.
            let (a, dial) =
                agent(vec![Plan::Talk { bytes: says(&[]), then: Some(gone), writable: None }]);
            let err = a.exec(&Command::new("true")).unwrap_err();
            assert!(matches!(&err, Error::GuestGone(m) if m.contains("may have run")), "{err}");
            assert_eq!(dial.dials(), 1);
            // A process waiting when it stopped.
            let (a, dial) = agent(vec![Plan::Talk {
                bytes: says(&[Frame::Started { pid: 1 }, Frame::Stdout(b"x".to_vec())]),
                then: Some(gone),
                writable: None,
            }]);
            let p = a.spawn(&Command::new("cat")).unwrap();
            assert_eq!(p.next_event().unwrap(), Some(Event::Stdout(b"x".to_vec())));
            assert!(matches!(p.wait(), Err(Error::GuestGone(_))));
            assert!(matches!(p.wait(), Err(Error::GuestGone(_))), "and again");
            assert!(matches!(p.kill(), Err(Error::GuestGone(_))));
            drop(p);
            assert_eq!(dial.dials(), 1);
        }
    }

    /// wait_ready waits only while nobody answers: any other failure ends
    /// it at once (before, a gone machine or another protocol version made
    /// it spin until its timeout).
    #[test]
    fn wait_ready_returns_other_failures_at_once() {
        let mut v1 = preamble().to_vec();
        v1[4] = 1;
        type Expected = fn(&Error) -> bool;
        let cases: Vec<(Plan, Expected)> = vec![
            (Plan::Refuse(not_connected), |e| matches!(e, Error::GuestGone(_))),
            (Plan::Refuse(stopped), |e| matches!(e, Error::GuestGone(_))),
            (
                Plan::Talk { bytes: v1, then: None, writable: None },
                |e| matches!(e, Error::Agent(m) if m.contains("version")),
            ),
        ];
        for (plan, expected) in cases {
            let (a, dial) = agent(vec![plan]);
            let start = Instant::now();
            let err = a.wait_ready(Duration::from_secs(30)).unwrap_err();
            assert!(expected(&err), "{err}");
            assert_eq!(dial.dials(), 1);
            assert!(start.elapsed() < Duration::from_secs(1));
        }
        // While refused, it waits.
        let mut plans: Vec<Plan> = (0..5).map(|_| Plan::Refuse(refused)).collect();
        plans.push(talk(&[Frame::Pong]));
        let (a, dial) = agent(plans);
        a.wait_ready(Duration::from_secs(30)).unwrap();
        assert_eq!(dial.dials(), 6);
        // And it times out.
        let plans = (0..10_000).map(|_| Plan::Refuse(refused)).collect();
        let (a, _) = agent(plans);
        let a = a.retry_for(Duration::from_millis(10));
        let err = a.wait_ready(Duration::from_millis(50)).unwrap_err();
        assert!(matches!(err, Error::TimedOut(_)), "{err}");
    }

    #[test]
    fn process_events_in_order_then_none() {
        let (a, dial) = agent(vec![
            talk(&[
                Frame::Started { pid: 42 },
                Frame::Stdout(b"a".to_vec()),
                Frame::Exit(Exit::Signal(9)),
            ]),
            talk(&[Frame::Done]),
        ]);
        let p = a.spawn(&Command::new("cat")).unwrap();
        assert_eq!(p.pid(), 42);
        p.write_stdin(b"in").unwrap();
        p.close_stdin().unwrap();
        p.kill().unwrap();
        assert_eq!(p.next_event().unwrap(), Some(Event::Stdout(b"a".to_vec())));
        let killed = ExitStatus { code: None, signal: Some(9) };
        assert_eq!(p.next_event().unwrap(), Some(Event::Exit(killed)));
        assert_eq!(p.next_event().unwrap(), None);
        assert_eq!(p.wait().unwrap().status, killed);
        let sent = dial.sent(0);
        assert!(matches!(&sent[0], Frame::Exec { request, .. } if request.stdin));
        let id = exec_id(&sent[0]);
        assert_eq!(sent[1..], [Frame::Stdin(b"in".to_vec()), Frame::Stdin(Vec::new())]);
        assert_eq!(dial.sent(1), [Frame::Signal { id, seq: 1, signal: 9 }]);
    }

    /// Board 13561 / review 449 #2871: `Process::signal` and `Process::kill`
    /// must succeed immediately out of band while another thread holds
    /// `self.writing` and is deterministically parked inside `write_stdin`.
    /// The simulated guest exit is withheld until `Frame::Signal { signal: 9 }`
    /// is actually received out of band.
    #[test]
    fn signal_and_kill_bypass_blocked_stdin() {
        struct GateState {
            write_blocked: bool,
            killed: bool,
            written: Vec<u8>,
            read_pos: usize,
            initial: Vec<u8>,
            after_kill: Vec<u8>,
        }
        struct ExecGatedLink(Arc<(Mutex<GateState>, Condvar)>);
        impl Link for ExecGatedLink {
            fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
                let mut st = self.0.0.lock().unwrap();
                loop {
                    let available = if st.killed {
                        st.initial.len() + st.after_kill.len()
                    } else {
                        st.initial.len()
                    };
                    if st.read_pos < available {
                        let mut n = 0;
                        while n < buf.len() && st.read_pos < available {
                            let b = if st.read_pos < st.initial.len() {
                                st.initial[st.read_pos]
                            } else {
                                st.after_kill[st.read_pos - st.initial.len()]
                            };
                            buf[n] = b;
                            st.read_pos += 1;
                            n += 1;
                        }
                        return Ok(n);
                    }
                    if st.killed {
                        return Ok(0);
                    }
                    let (guard, timed) = self.0.1.wait_timeout(st, Duration::from_secs(2)).unwrap();
                    st = guard;
                    if timed.timed_out() {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                }
            }
            fn write(&self, buf: &[u8]) -> io::Result<usize> {
                let mut st = self.0.0.lock().unwrap();
                // Allow preamble + Exec frame, then park on stdin write until killed.
                let exec_len =
                    8 + Frame::Exec { id: 0, request: Command::new("sleep").request(true) }
                        .encode()
                        .len();
                if st.written.len() >= exec_len {
                    st.write_blocked = true;
                    self.0.1.notify_all();
                    while !st.killed {
                        let (guard, timed) =
                            self.0.1.wait_timeout(st, Duration::from_secs(2)).unwrap();
                        st = guard;
                        if timed.timed_out() {
                            return Err(io::ErrorKind::TimedOut.into());
                        }
                    }
                }
                st.written.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn set_timeout(&self, _: Option<Duration>) -> io::Result<()> {
                Ok(())
            }
        }
        struct OobSignalLink {
            gate: Arc<(Mutex<GateState>, Condvar)>,
            reply: Vec<u8>,
            pos: Mutex<usize>,
            written: Arc<Mutex<Vec<u8>>>,
        }
        impl Link for OobSignalLink {
            fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
                let mut pos = self.pos.lock().unwrap();
                let n = buf.len().min(self.reply.len() - *pos);
                buf[..n].copy_from_slice(&self.reply[*pos..*pos + n]);
                *pos += n;
                Ok(n)
            }
            fn write(&self, buf: &[u8]) -> io::Result<usize> {
                let mut w = self.written.lock().unwrap();
                w.extend_from_slice(buf);
                // Decode frames past the 8-byte preamble; once SIGKILL arrives, emit Exit
                // and unblock the parked stdin writer.
                if w.len() > 8 {
                    let mut cur = io::Cursor::new(&w[8..]);
                    while let Ok(Some(frame)) = read_frame(&mut cur) {
                        if matches!(frame, Frame::Signal { signal: 9, .. }) {
                            let mut st = self.gate.0.lock().unwrap();
                            st.killed = true;
                            self.gate.1.notify_all();
                        }
                    }
                }
                Ok(buf.len())
            }
            fn set_timeout(&self, _: Option<Duration>) -> io::Result<()> {
                Ok(())
            }
        }
        struct BackpressureDial {
            gate: Arc<(Mutex<GateState>, Condvar)>,
            dials: AtomicUsize,
            oob_written: Mutex<Vec<Arc<Mutex<Vec<u8>>>>>,
        }
        impl Dial for BackpressureDial {
            fn dial(&self, _: u32, _: Duration) -> io::Result<Box<dyn Link>> {
                let idx = self.dials.fetch_add(1, Ordering::SeqCst);
                if idx == 0 {
                    Ok(Box::new(ExecGatedLink(self.gate.clone())))
                } else {
                    let written = Arc::new(Mutex::new(Vec::new()));
                    self.oob_written.lock().unwrap().push(written.clone());
                    Ok(Box::new(OobSignalLink {
                        gate: self.gate.clone(),
                        reply: says(&[Frame::Done]),
                        pos: Mutex::new(0),
                        written,
                    }))
                }
            }
        }

        let gate = Arc::new((
            Mutex::new(GateState {
                write_blocked: false,
                killed: false,
                written: Vec::new(),
                read_pos: 0,
                initial: says(&[Frame::Started { pid: 77 }]),
                after_kill: Frame::Exit(Exit::Signal(9)).encode(),
            }),
            Condvar::new(),
        ));
        let dial = Arc::new(BackpressureDial {
            gate: gate.clone(),
            dials: AtomicUsize::new(0),
            oob_written: Mutex::new(Vec::new()),
        });
        let a = Agent::with_dial(dial.clone());
        let p = Arc::new(a.spawn(&Command::new("sleep")).unwrap());
        let writer = {
            let p = p.clone();
            std::thread::spawn(move || p.write_stdin(b"blocked-stdin-payload"))
        };
        // Deterministically wait until the writer thread owns `self.writing`
        // and is parked inside `ExecGatedLink::write`.
        {
            let mut st = gate.0.lock().unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            while !st.write_blocked {
                let rem = deadline.saturating_duration_since(Instant::now());
                assert!(!rem.is_zero(), "writer never reached stdin backpressure gate");
                st = gate.1.wait_timeout(st, rem).unwrap().0;
            }
        }

        // Signal and kill MUST succeed immediately while `write_stdin` is parked.
        let start = Instant::now();
        p.signal(15).unwrap();
        assert!(!gate.0.lock().unwrap().killed, "SIGTERM must not trigger SIGKILL exit");
        p.kill().unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "signal/kill waited behind blocked stdin"
        );

        // Exit only became readable once SIGKILL was delivered out of band.
        let output = p.wait().unwrap();
        assert_eq!(output.status, ExitStatus { code: None, signal: Some(9) });
        writer.join().unwrap().unwrap();

        let id = {
            let st = gate.0.lock().unwrap();
            let mut cur = io::Cursor::new(&st.written[8..]);
            exec_id(&read_frame(&mut cur).unwrap().unwrap())
        };
        let decode_oob = |i: usize| -> Vec<Frame> {
            let bytes = dial.oob_written.lock().unwrap()[i].lock().unwrap().clone();
            let mut cur = io::Cursor::new(&bytes[8..]);
            let mut out = Vec::new();
            while let Ok(Some(f)) = read_frame(&mut cur) {
                out.push(f);
            }
            out
        };
        assert_eq!(decode_oob(0), [Frame::Signal { id, seq: 1, signal: 15 }]);
        assert_eq!(decode_oob(1), [Frame::Signal { id, seq: 2, signal: 9 }]);
    }

    /// Board 13561: an out-of-band signal whose connection resets retries with
    /// the same `(id, seq, signal)` so the agent delivers it at most once.
    #[test]
    fn signal_retries_idempotently_across_reset_with_same_seq() {
        let (a, dial) = agent(vec![
            talk(&[Frame::Started { pid: 9 }]),
            // First signal dial resets before replying Done.
            talk_then_reset(&[]),
            talk(&[Frame::Done]),
            // Drop releases unfinished process out of band.
            talk(&[Frame::Done]),
        ]);
        let p = a.spawn(&Command::new("sleep")).unwrap();
        p.signal(15).unwrap();
        let id = exec_id(&dial.sent(0)[0]);
        assert_eq!(dial.sent(1), [Frame::Signal { id, seq: 1, signal: 15 }]);
        assert_eq!(dial.sent(2), [Frame::Signal { id, seq: 1, signal: 15 }]);
        drop(p);
        assert_eq!(dial.sent(3), [Frame::ReleaseJob { id }]);
    }

    /// Review 449 #2867: when `Exec` stream reattach exhausts its retry budget
    /// (`Failed::StreamLost`), connectivity recovering before orphan cleanup
    /// must still allow out-of-band `kill()` and `Drop` (`ReleaseJob`) to reach
    /// the live job.
    #[test]
    fn signal_and_release_succeed_after_stream_reattach_exhausted() {
        let mut plans = vec![
            // Exec starts, then connection resets before any output/exit.
            Plan::Talk {
                bytes: says(&[Frame::Started { pid: 55 }]),
                then: Some(reset),
                writable: None,
            },
        ];
        // Enough Refused plans to exhaust the short reconnect budget during wait().
        for _ in 0..20 {
            plans.push(Plan::Refuse(refused));
        }
        let (a, dial) = agent(plans);
        let a = a.retry_for(Duration::from_millis(20));
        let p = a.spawn(&Command::new("sleep")).unwrap();
        let id = exec_id(&dial.sent(0)[0]);

        let err = p.wait().unwrap_err();
        assert!(matches!(err, Error::ConnectionReset(_)), "{err}");

        // Connectivity recovers: replace remaining plans with healthy OOB answers.
        {
            let mut q = dial.plans.lock().unwrap();
            q.clear();
            q.push_back(talk(&[Frame::Done]));
            q.push_back(talk(&[Frame::Done]));
        }
        p.kill().unwrap();
        drop(p);

        let total = dial.written.lock().unwrap().len();
        assert_eq!(dial.sent(total - 2), [Frame::Signal { id, seq: 1, signal: 9 }]);
        assert_eq!(dial.sent(total - 1), [Frame::ReleaseJob { id }]);
    }

    /// Review 449 #2868: when a replay is stalled AND the out-of-band
    /// `ReleaseJob` handshake stalls, `Process::drop` must stay within one
    /// single `RELEASE_TIMEOUT` (1s) budget rather than taking 2s.
    #[test]
    fn dropping_process_with_stalled_replay_and_stalled_release_keeps_single_budget() {
        struct ThreeStepDial {
            first: Mutex<Option<Box<dyn Link>>>,
            second: Mutex<Option<Arc<StallingWriteLink>>>,
            third: Arc<QuietHandshakeLink>,
        }
        impl Dial for ThreeStepDial {
            fn dial(&self, _: u32, _: Duration) -> io::Result<Box<dyn Link>> {
                if let Some(first) = self.first.lock().unwrap().take() {
                    return Ok(first);
                }
                if let Some(second) = self.second.lock().unwrap().take() {
                    return Ok(Box::new(ArcLink(second)));
                }
                Ok(Box::new(QuietArcLink(self.third.clone())))
            }
        }
        let conn0 = FakeLink {
            bytes: says(&[Frame::Started { pid: 7 }]),
            pos: Mutex::new(0),
            then: Some(reset),
            writable: None,
            written: Arc::new(Mutex::new(Vec::new())),
            gate: None,
            was_read: Condvar::new(),
        };
        let conn1 = Arc::new(StallingWriteLink {
            bytes: says(&[Frame::Attached { stdin: 0 }, Frame::Stdout(b"hi".to_vec())]),
            pos: Mutex::new(0),
            block_after: 8 + Frame::Attach { id: 0, stdout: 0, stderr: 0 }.encode().len(),
            written: Mutex::new(0),
            state: Mutex::new((None, false)),
            changed: Condvar::new(),
        });
        let quiet = Arc::new(QuietHandshakeLink {
            state: Mutex::new((None, false)),
            changed: Condvar::new(),
        });
        let dial = Arc::new(ThreeStepDial {
            first: Mutex::new(Some(Box::new(conn0))),
            second: Mutex::new(Some(conn1.clone())),
            third: quiet.clone(),
        });
        let a = Agent::with_dial(dial);
        let p = a.spawn(&Command::new("cat")).unwrap();
        p.write_stdin(b"hello").unwrap();
        assert_eq!(p.next_event().unwrap(), Some(Event::Stdout(b"hi".to_vec())));

        let start = Instant::now();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let dropper = std::thread::spawn(move || {
            drop(p);
            let _ = done_tx.send(());
        });
        let dropped_in_time = done_rx.recv_timeout(Duration::from_millis(1600)).is_ok();
        if !dropped_in_time {
            conn1.state.lock().unwrap().1 = true;
            conn1.changed.notify_all();
            quiet.cancel();
            panic!("Process::drop exceeded single 1s RELEASE_TIMEOUT budget");
        }
        assert!(start.elapsed() < Duration::from_millis(1600));
        dropper.join().unwrap();
    }

    #[test]
    fn command_environment() {
        let mut c = Command::new("env");
        c.env("A", "1").env("PATH", "/bin").env("A", "2");
        let r = c.request(false);
        assert_eq!(r.env, [(b"PATH".to_vec(), b"/bin".to_vec()), (b"A".to_vec(), b"2".to_vec())]);
        c.env_clear().current_dir("/tmp");
        let r = c.request(true);
        assert!(r.env.is_empty());
        assert_eq!(r.cwd.as_deref(), Some(&b"/tmp"[..]));
    }

    /// A `Link` whose writes block once `block_after` bytes have been written until either a
    /// write timeout is set via `set_timeout` (matching `VsockStream::write`) or the test's
    /// cleanup flag is raised.
    struct StallingWriteLink {
        bytes: Vec<u8>,
        pos: Mutex<usize>,
        block_after: usize,
        written: Mutex<usize>,
        state: Mutex<(Option<Duration>, bool)>,
        changed: Condvar,
    }

    impl Link for StallingWriteLink {
        fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
            let mut pos = self.pos.lock().unwrap();
            if *pos == self.bytes.len() {
                return Ok(0);
            }
            let n = buf.len().min(self.bytes.len() - *pos);
            buf[..n].copy_from_slice(&self.bytes[*pos..*pos + n]);
            *pos += n;
            Ok(n)
        }

        fn write(&self, buf: &[u8]) -> io::Result<usize> {
            let mut written = self.written.lock().unwrap();
            if *written < self.block_after {
                *written += buf.len();
                return Ok(buf.len());
            }
            drop(written);
            let mut st = self.state.lock().unwrap();
            loop {
                if st.1 {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                if let Some(t) = st.0 {
                    let (guard, res) = self.changed.wait_timeout(st, t).unwrap();
                    st = guard;
                    if res.timed_out() {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                } else {
                    st = self.changed.wait(st).unwrap();
                }
            }
        }

        fn set_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
            self.state.lock().unwrap().0 = timeout;
            self.changed.notify_all();
            Ok(())
        }

        fn cancel(&self) {
            self.state.lock().unwrap().1 = true;
            self.changed.notify_all();
        }
    }

    struct StallingDial {
        first: Mutex<Option<Box<dyn Link>>>,
        second: Mutex<Option<Arc<StallingWriteLink>>>,
    }

    struct ArcLink(Arc<StallingWriteLink>);

    impl Link for ArcLink {
        fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
        fn write(&self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }
        fn set_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
            self.0.set_timeout(timeout)
        }
        fn cancel(&self) {
            self.0.cancel();
        }
    }

    impl Dial for StallingDial {
        fn dial(&self, _: u32, _: Duration) -> io::Result<Box<dyn Link>> {
            if let Some(first) = self.first.lock().unwrap().take() {
                return Ok(first);
            }
            let Some(second) = self.second.lock().unwrap().take() else {
                return Err(io::ErrorKind::NotConnected.into());
            };
            Ok(Box::new(ArcLink(second)))
        }
    }

    #[test]
    fn dropping_process_during_stalled_replay_does_not_deadlock() {
        let conn0 = FakeLink {
            bytes: says(&[Frame::Started { pid: 7 }]),
            pos: Mutex::new(0),
            then: Some(reset),
            writable: None,
            written: Arc::new(Mutex::new(Vec::new())),
            gate: None,
            was_read: Condvar::new(),
        };
        // Connection 1 accepts preamble (8 bytes) + Attach frame (29 bytes), then blocks on
        // the replayed Stdin frame until a timeout is set (just as VsockStream blocks on 0 credit).
        let conn1 = Arc::new(StallingWriteLink {
            bytes: says(&[Frame::Attached { stdin: 0 }, Frame::Stdout(b"hi".to_vec())]),
            pos: Mutex::new(0),
            block_after: 8 + Frame::Attach { id: 0, stdout: 0, stderr: 0 }.encode().len(),
            written: Mutex::new(0),
            state: Mutex::new((None, false)),
            changed: Condvar::new(),
        });
        let dial = Arc::new(StallingDial {
            first: Mutex::new(Some(Box::new(conn0))),
            second: Mutex::new(Some(conn1.clone())),
        });
        let a = Agent::with_dial(dial);
        let p = a.spawn(&Command::new("cat")).unwrap();
        p.write_stdin(b"hello").unwrap();
        // Triggers reconnect (conn0 resets), starts Replay on conn1, and returns Stdout("hi")
        // while the replay thread is blocked writing Stdin("hello") on conn1.
        assert_eq!(p.next_event().unwrap(), Some(Event::Stdout(b"hi".to_vec())));

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let dropper = std::thread::spawn(move || {
            drop(p);
            let _ = done_tx.send(());
        });
        let dropped_in_time = done_rx.recv_timeout(Duration::from_millis(1500)).is_ok();
        if !dropped_in_time {
            // Unblock so the test process exits cleanly before failing.
            conn1.state.lock().unwrap().1 = true;
            conn1.changed.notify_all();
        }
        let _ = dropper.join();
        assert!(
            dropped_in_time,
            "Process::drop deadlocked waiting for stalled Replay before setting release timeout"
        );
        // The replay worker must terminate and drop its reference to conn1.
        let wait_start = Instant::now();
        while Arc::strong_count(&conn1) > 1 && wait_start.elapsed() < Duration::from_millis(500) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            Arc::strong_count(&conn1),
            1,
            "replay worker still holds conn1 after Process::drop"
        );
    }

    /// A real `VsockStream::write` blocked on 0 peer credit must wake when
    /// `set_write_timeout` or `Link::cancel` is called from another thread
    /// (review 366 #2149).
    #[test]
    fn vsock_stream_blocked_write_wakes_on_timeout_and_cancel() {
        use crate::devices::virtio::VirtioDevice;
        use crate::devices::virtio::test_driver::Driver;
        use crate::devices::virtio::vsock::packet::{HEADER_LEN, Header, Op, TYPE_STREAM};
        use crate::devices::virtio::vsock::{GUEST_CID, VsockDevice};

        let (mut dev, vsock) = VsockDevice::new(GUEST_CID).unwrap();
        dev.activate(0);
        let mut d = Driver::new(3, false);
        let listener = vsock.listen(7100).unwrap();
        let req = Header {
            src_cid: GUEST_CID,
            dst_cid: 2,
            src_port: 5000,
            dst_port: 7100,
            len: 0,
            socket_type: TYPE_STREAM,
            op: Op::Request,
            flags: 0,
            buf_alloc: 4096,
            fwd_cnt: 0,
        };
        d.post(1, &[(req.encode().to_vec(), false)]);
        dev.process_queue(1, &mut d.queues, &d.mem);
        let stream = Arc::new(listener.accept(Some(Duration::from_secs(1))).unwrap());
        d.post(0, &[(vec![0; HEADER_LEN + 64], true)]);
        dev.process_queue(0, &mut d.queues, &d.mem);

        // Fill the host TX queue (256 KiB) with 0 guest drain so the next write blocks.
        let fill = vec![0xaa; 64 << 10];
        for _ in 0..4 {
            (&*stream).write_all(&fill).unwrap();
        }

        // 1. In-flight write without a timeout wakes and times out when set_write_timeout is set.
        let (tx1, rx1) = std::sync::mpsc::channel();
        let s1 = stream.clone();
        let writer = std::thread::spawn(move || {
            let _ = tx1.send((&*s1).write(&[1u8; 16]));
        });
        std::thread::sleep(Duration::from_millis(20));
        stream.set_write_timeout(Some(Duration::from_millis(40))).unwrap();
        let res1 = rx1.recv_timeout(Duration::from_secs(2));
        let Ok(write1) = res1 else {
            stream.cancel();
            panic!("blocked write timed out waiting for set_write_timeout");
        };
        writer.join().unwrap();
        let err = write1.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        // 2. In-flight write with no timeout wakes immediately on Link::cancel (shutdown).
        stream.set_write_timeout(None).unwrap();
        let (tx2, rx2) = std::sync::mpsc::channel();
        let s2 = stream.clone();
        let writer2 = std::thread::spawn(move || {
            let _ = tx2.send((&*s2).write(&[2u8; 16]));
        });
        std::thread::sleep(Duration::from_millis(20));
        stream.cancel();
        let Ok(write2) = rx2.recv_timeout(Duration::from_secs(2)) else {
            panic!("blocked write timed out waiting for cancel");
        };
        writer2.join().unwrap();
        let err2 = write2.unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::BrokenPipe);
    }

    /// A `Link` whose `read` blocks until a timeout is set or `cancel` is called,
    /// simulating a replacement connection that goes quiet during handshake.
    struct QuietHandshakeLink {
        state: Mutex<(Option<Duration>, bool)>,
        changed: Condvar,
    }

    impl Link for QuietHandshakeLink {
        fn read(&self, _buf: &mut [u8]) -> io::Result<usize> {
            let mut st = self.state.lock().unwrap();
            loop {
                if st.1 {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                if let Some(t) = st.0 {
                    let (guard, res) = self.changed.wait_timeout(st, t).unwrap();
                    st = guard;
                    if res.timed_out() {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                } else {
                    st = self.changed.wait(st).unwrap();
                }
            }
        }

        fn write(&self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn set_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
            self.state.lock().unwrap().0 = timeout;
            self.changed.notify_all();
            Ok(())
        }

        fn cancel(&self) {
            self.state.lock().unwrap().1 = true;
            self.changed.notify_all();
        }
    }

    struct QuietReconnectDial {
        first: Mutex<Option<Box<dyn Link>>>,
        second: Arc<QuietHandshakeLink>,
    }

    struct QuietArcLink(Arc<QuietHandshakeLink>);

    impl Link for QuietArcLink {
        fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
        fn write(&self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }
        fn set_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
            self.0.set_timeout(timeout)
        }
        fn cancel(&self) {
            self.0.cancel();
        }
    }

    impl Dial for QuietReconnectDial {
        fn dial(&self, _: u32, _: Duration) -> io::Result<Box<dyn Link>> {
            if let Some(first) = self.first.lock().unwrap().take() {
                return Ok(first);
            }
            Ok(Box::new(QuietArcLink(self.second.clone())))
        }
    }

    /// When `Process::release` hits a reset and reconnects, a replacement link
    /// that stops answering during preamble/hello/attach must still respect the
    /// release deadline instead of blocking Drop forever (review 366 #2150).
    #[test]
    fn release_reconnect_stalling_in_handshake_is_bounded() {
        let exec_len =
            8 + Frame::Exec { id: 0, request: Command::new("cat").request(true) }.encode().len();
        let conn0 = FakeLink {
            bytes: says(&[Frame::Started { pid: 9 }]),
            pos: Mutex::new(0),
            then: None,
            // Accept preamble + Exec, then reset on Frame::Release.
            writable: Some(exec_len),
            written: Arc::new(Mutex::new(Vec::new())),
            gate: None,
            was_read: Condvar::new(),
        };
        let quiet = Arc::new(QuietHandshakeLink {
            state: Mutex::new((None, false)),
            changed: Condvar::new(),
        });
        let dial = Arc::new(QuietReconnectDial {
            first: Mutex::new(Some(Box::new(conn0))),
            second: quiet.clone(),
        });
        let a = Agent::with_dial(dial);
        let p = a.spawn(&Command::new("cat")).unwrap();

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let dropper = std::thread::spawn(move || {
            drop(p);
            let _ = done_tx.send(());
        });
        let dropped_in_time = done_rx.recv_timeout(Duration::from_millis(1600)).is_ok();
        if !dropped_in_time {
            quiet.cancel();
            panic!("Process::drop blocked indefinitely in release reconnect");
        }
        dropper.join().unwrap();
    }

    /// A `Link` that trickles one byte every `delay` (unless the active per-op timeout
    /// expires sooner or `cancel` is called), modeling a slow peer that makes partial
    /// progress during handshake (review 367 #2162).
    struct TrickleHandshakeLink {
        bytes: Vec<u8>,
        delay: Duration,
        state: Mutex<(usize, Option<Duration>, bool)>,
        changed: Condvar,
    }

    impl Link for TrickleHandshakeLink {
        fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
            let mut st = self.state.lock().unwrap();
            let timeout = st.1;
            let start = Instant::now();
            loop {
                if st.2 {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                let elapsed = start.elapsed();
                if let Some(t) = timeout
                    && elapsed >= t
                {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                if elapsed >= self.delay {
                    if st.0 >= self.bytes.len() {
                        return Ok(0);
                    }
                    buf[0] = self.bytes[st.0];
                    st.0 += 1;
                    return Ok(1);
                }
                let until_byte = self.delay.saturating_sub(elapsed);
                let wait = match timeout {
                    Some(t) => until_byte.min(t.saturating_sub(elapsed)),
                    None => until_byte,
                };
                st = self.changed.wait_timeout(st, wait).unwrap().0;
            }
        }

        fn write(&self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn set_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
            self.state.lock().unwrap().1 = timeout;
            self.changed.notify_all();
            Ok(())
        }

        fn cancel(&self) {
            self.state.lock().unwrap().2 = true;
            self.changed.notify_all();
        }
    }

    struct TrickleArcLink(Arc<TrickleHandshakeLink>);

    impl Link for TrickleArcLink {
        fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
        fn write(&self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }
        fn set_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
            self.0.set_timeout(timeout)
        }
        fn cancel(&self) {
            self.0.cancel();
        }
    }

    struct TrickleReconnectDial {
        first: Mutex<Option<Box<dyn Link>>>,
        second: Arc<TrickleHandshakeLink>,
    }

    impl Dial for TrickleReconnectDial {
        fn dial(&self, _: u32, _: Duration) -> io::Result<Box<dyn Link>> {
            if let Some(first) = self.first.lock().unwrap().take() {
                return Ok(first);
            }
            Ok(Box::new(TrickleArcLink(self.second.clone())))
        }
    }

    /// A replacement connection trickling 1 byte every 200ms (8 preamble + hello > 3s total)
    /// must not renew the release budget on partial reads (review 367 #2162).
    #[test]
    fn release_reconnect_trickling_handshake_is_bounded() {
        let exec_len =
            8 + Frame::Exec { id: 0, request: Command::new("cat").request(true) }.encode().len();
        let conn0 = FakeLink {
            bytes: says(&[Frame::Started { pid: 9 }]),
            pos: Mutex::new(0),
            then: None,
            writable: Some(exec_len),
            written: Arc::new(Mutex::new(Vec::new())),
            gate: None,
            was_read: Condvar::new(),
        };
        let trickle = Arc::new(TrickleHandshakeLink {
            bytes: says(&[Frame::Attached { stdin: 0 }]),
            delay: Duration::from_millis(200),
            state: Mutex::new((0, None, false)),
            changed: Condvar::new(),
        });
        let dial = Arc::new(TrickleReconnectDial {
            first: Mutex::new(Some(Box::new(conn0))),
            second: trickle.clone(),
        });
        let a = Agent::with_dial(dial);
        let p = a.spawn(&Command::new("cat")).unwrap();

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let dropper = std::thread::spawn(move || {
            drop(p);
            let _ = done_tx.send(());
        });
        let dropped_in_time = done_rx.recv_timeout(Duration::from_millis(1600)).is_ok();
        if !dropped_in_time {
            trickle.cancel();
            panic!("trickling handshake renewed Process::drop budget past 1s");
        }
        assert!(dropped_in_time);
        dropper.join().unwrap();
    }

    /// Review 454 #2907: dropping an unfinished `Process` must release its own
    /// `Exec` link before dialing `ReleaseJob` so teardown succeeds even when
    /// the vsock transport is at its connection limit (1 slot available).
    #[test]
    fn dropping_process_releases_exec_link_before_dialing_release_job() {
        struct SlotLink {
            active: Arc<AtomicUsize>,
            bytes: Vec<u8>,
            pos: Mutex<usize>,
            written: Arc<Mutex<Vec<u8>>>,
        }
        impl Drop for SlotLink {
            fn drop(&mut self) {
                self.active.fetch_sub(1, Ordering::SeqCst);
            }
        }
        impl Link for SlotLink {
            fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
                let mut pos = self.pos.lock().unwrap();
                let n = buf.len().min(self.bytes.len() - *pos);
                buf[..n].copy_from_slice(&self.bytes[*pos..*pos + n]);
                *pos += n;
                Ok(n)
            }
            fn write(&self, buf: &[u8]) -> io::Result<usize> {
                self.written.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn set_timeout(&self, _: Option<Duration>) -> io::Result<()> {
                Ok(())
            }
        }
        struct OneSlotDial {
            active: Arc<AtomicUsize>,
            dials: AtomicUsize,
            written: Mutex<Vec<Arc<Mutex<Vec<u8>>>>>,
        }
        impl Dial for OneSlotDial {
            fn dial(&self, _: u32, _: Duration) -> io::Result<Box<dyn Link>> {
                if self.active.fetch_add(1, Ordering::SeqCst) >= 1 {
                    self.active.fetch_sub(1, Ordering::SeqCst);
                    return Err(io::Error::other("too many vsock connections"));
                }
                let idx = self.dials.fetch_add(1, Ordering::SeqCst);
                let bytes = if idx == 0 {
                    says(&[Frame::Started { pid: 11 }])
                } else {
                    says(&[Frame::Done])
                };
                let written = Arc::new(Mutex::new(Vec::new()));
                self.written.lock().unwrap().push(written.clone());
                Ok(Box::new(SlotLink {
                    active: self.active.clone(),
                    bytes,
                    pos: Mutex::new(0),
                    written,
                }))
            }
        }

        let dial = Arc::new(OneSlotDial {
            active: Arc::new(AtomicUsize::new(0)),
            dials: AtomicUsize::new(0),
            written: Mutex::new(Vec::new()),
        });
        let a = Agent::with_dial(dial.clone());
        let p = a.spawn(&Command::new("sleep")).unwrap();
        assert_eq!(dial.active.load(Ordering::SeqCst), 1);
        drop(p);
        assert_eq!(dial.dials.load(Ordering::SeqCst), 2, "ReleaseJob must dial after freeing slot");
        let decode = |i: usize| -> Vec<Frame> {
            let bytes = dial.written.lock().unwrap()[i].lock().unwrap().clone();
            let mut cur = io::Cursor::new(&bytes[8..]);
            let mut out = Vec::new();
            while let Ok(Some(f)) = read_frame(&mut cur) {
                out.push(f);
            }
            out
        };
        let id = exec_id(&decode(0)[0]);
        assert_eq!(decode(1), [Frame::ReleaseJob { id }]);
    }

    /// Review 454 #2908: after a reconnect whose stdin replay finishes and the
    /// host reads `Exit` without another write, dropping `Process` must NOT
    /// cancel the healthy link and must deliver `Frame::Release` on it.
    #[test]
    fn dropping_finished_process_after_completed_replay_sends_release() {
        struct CancelAwareLink {
            bytes: Vec<u8>,
            pos: Mutex<usize>,
            written: Arc<Mutex<Vec<u8>>>,
            cancelled: Arc<std::sync::atomic::AtomicBool>,
        }
        impl Link for CancelAwareLink {
            fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
                let mut pos = self.pos.lock().unwrap();
                let n = buf.len().min(self.bytes.len() - *pos);
                buf[..n].copy_from_slice(&self.bytes[*pos..*pos + n]);
                *pos += n;
                Ok(n)
            }
            fn write(&self, buf: &[u8]) -> io::Result<usize> {
                if self.cancelled.load(Ordering::SeqCst) {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                self.written.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn set_timeout(&self, _: Option<Duration>) -> io::Result<()> {
                Ok(())
            }
            fn cancel(&self) {
                self.cancelled.store(true, Ordering::SeqCst);
            }
        }
        struct ReplayFinishDial {
            first: Mutex<Option<Box<dyn Link>>>,
            second: Mutex<Option<Box<dyn Link>>>,
        }
        impl Dial for ReplayFinishDial {
            fn dial(&self, _: u32, _: Duration) -> io::Result<Box<dyn Link>> {
                if let Some(l) = self.first.lock().unwrap().take() {
                    return Ok(l);
                }
                self.second.lock().unwrap().take().ok_or_else(|| io::ErrorKind::NotConnected.into())
            }
        }

        let conn0 = FakeLink {
            bytes: says(&[Frame::Started { pid: 12 }]),
            pos: Mutex::new(0),
            then: Some(reset),
            writable: None,
            written: Arc::new(Mutex::new(Vec::new())),
            gate: None,
            was_read: Condvar::new(),
        };
        let written1 = Arc::new(Mutex::new(Vec::new()));
        let cancelled1 = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let conn1 = CancelAwareLink {
            bytes: says(&[Frame::Attached { stdin: 0 }, exit(0)]),
            pos: Mutex::new(0),
            written: written1.clone(),
            cancelled: cancelled1.clone(),
        };
        let dial = Arc::new(ReplayFinishDial {
            first: Mutex::new(Some(Box::new(conn0))),
            second: Mutex::new(Some(Box::new(conn1))),
        });
        let a = Agent::with_dial(dial);
        let p = a.spawn(&Command::new("cat")).unwrap();
        p.write_stdin(b"hello").unwrap();
        // Reconnects on conn1, replays "hello", and observes Exit(0) without another write.
        let out = p.wait().unwrap();
        assert!(out.status.success());
        // Wait briefly for the background replay worker to mark itself done (as in normal
        // operation after a small stdin write).
        let attach_end = 8 + Frame::Attach { id: 0, stdout: 0, stderr: 0 }.encode().len();
        let deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < deadline {
            if written1.lock().unwrap().len() > attach_end {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        // Let the replay thread finish setting `done = true` before Drop.
        std::thread::sleep(Duration::from_millis(10));
        drop(p);

        assert!(
            !cancelled1.load(Ordering::SeqCst),
            "completed replay must not cancel the healthy link on Drop"
        );
        let bytes = written1.lock().unwrap().clone();
        let mut cur = io::Cursor::new(&bytes[8..]);
        let mut frames = Vec::new();
        while let Ok(Some(f)) = read_frame(&mut cur) {
            frames.push(f);
        }
        assert_eq!(
            frames.last(),
            Some(&Frame::Release),
            "finished process must deliver Frame::Release on conn1: {frames:?}"
        );
    }

    /// Review 455 #2913: at full vsock capacity (1 slot), dropping an
    /// unfinished `Process` with a blocked stdin replay must wait for the
    /// cancelled replay worker to drop its `Arc<dyn Link>` (freeing the slot)
    /// BEFORE dialing `ReleaseJob`.
    #[test]
    fn dropping_process_with_active_replay_at_vsock_limit_frees_slot_before_release_job() {
        struct DelayedCancelReplayLink {
            active: Arc<AtomicUsize>,
            bytes: Vec<u8>,
            pos: Mutex<usize>,
            block_after: usize,
            written: Mutex<usize>,
            cancelled: Mutex<bool>,
            changed: Condvar,
        }
        impl Drop for DelayedCancelReplayLink {
            fn drop(&mut self) {
                self.active.fetch_sub(1, Ordering::SeqCst);
            }
        }
        impl Link for DelayedCancelReplayLink {
            fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
                let mut pos = self.pos.lock().unwrap();
                let n = buf.len().min(self.bytes.len() - *pos);
                buf[..n].copy_from_slice(&self.bytes[*pos..*pos + n]);
                *pos += n;
                Ok(n)
            }
            fn write(&self, buf: &[u8]) -> io::Result<usize> {
                let mut written = self.written.lock().unwrap();
                if *written < self.block_after {
                    *written += buf.len();
                    return Ok(buf.len());
                }
                drop(written);
                let mut cancelled = self.cancelled.lock().unwrap();
                while !*cancelled {
                    cancelled = self.changed.wait(cancelled).unwrap();
                }
                drop(cancelled);
                // Deliberately delay unwinding so a Drop that does NOT wait for
                // the replay worker to drop its link would race ahead and hit
                // the 1-slot vsock connection limit.
                std::thread::sleep(Duration::from_millis(25));
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn set_timeout(&self, _: Option<Duration>) -> io::Result<()> {
                Ok(())
            }
            fn cancel(&self) {
                *self.cancelled.lock().unwrap() = true;
                self.changed.notify_all();
            }
        }
        struct CountingDoneLink {
            active: Arc<AtomicUsize>,
            bytes: Vec<u8>,
            pos: Mutex<usize>,
            written: Arc<Mutex<Vec<u8>>>,
        }
        impl Drop for CountingDoneLink {
            fn drop(&mut self) {
                self.active.fetch_sub(1, Ordering::SeqCst);
            }
        }
        impl Link for CountingDoneLink {
            fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
                let mut pos = self.pos.lock().unwrap();
                let n = buf.len().min(self.bytes.len() - *pos);
                buf[..n].copy_from_slice(&self.bytes[*pos..*pos + n]);
                *pos += n;
                Ok(n)
            }
            fn write(&self, buf: &[u8]) -> io::Result<usize> {
                self.written.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn set_timeout(&self, _: Option<Duration>) -> io::Result<()> {
                Ok(())
            }
        }
        struct OneSlotReplayDial {
            active: Arc<AtomicUsize>,
            step: AtomicUsize,
            exec_written: Arc<Mutex<Vec<u8>>>,
            release_written: Arc<Mutex<Vec<u8>>>,
        }
        impl Dial for OneSlotReplayDial {
            fn dial(&self, _: u32, _: Duration) -> io::Result<Box<dyn Link>> {
                let step = self.step.fetch_add(1, Ordering::SeqCst);
                if step == 0 {
                    self.active.fetch_add(1, Ordering::SeqCst);
                    struct CountingExec {
                        active: Arc<AtomicUsize>,
                        inner: FakeLink,
                    }
                    impl Drop for CountingExec {
                        fn drop(&mut self) {
                            self.active.fetch_sub(1, Ordering::SeqCst);
                        }
                    }
                    impl Link for CountingExec {
                        fn read(&self, b: &mut [u8]) -> io::Result<usize> {
                            self.inner.read(b)
                        }
                        fn write(&self, b: &[u8]) -> io::Result<usize> {
                            self.inner.write(b)
                        }
                        fn set_timeout(&self, t: Option<Duration>) -> io::Result<()> {
                            self.inner.set_timeout(t)
                        }
                    }
                    return Ok(Box::new(CountingExec {
                        active: self.active.clone(),
                        inner: FakeLink {
                            bytes: says(&[Frame::Started { pid: 13 }]),
                            pos: Mutex::new(0),
                            then: Some(reset),
                            writable: None,
                            written: self.exec_written.clone(),
                            gate: None,
                            was_read: Condvar::new(),
                        },
                    }));
                }
                if self.active.fetch_add(1, Ordering::SeqCst) >= 1 {
                    self.active.fetch_sub(1, Ordering::SeqCst);
                    return Err(io::Error::other("too many vsock connections"));
                }
                if step == 1 {
                    Ok(Box::new(DelayedCancelReplayLink {
                        active: self.active.clone(),
                        bytes: says(&[Frame::Attached { stdin: 0 }, Frame::Stdout(b"hi".to_vec())]),
                        pos: Mutex::new(0),
                        block_after: 8 + Frame::Attach { id: 0, stdout: 0, stderr: 0 }
                            .encode()
                            .len(),
                        written: Mutex::new(0),
                        cancelled: Mutex::new(false),
                        changed: Condvar::new(),
                    }))
                } else {
                    Ok(Box::new(CountingDoneLink {
                        active: self.active.clone(),
                        bytes: says(&[Frame::Done]),
                        pos: Mutex::new(0),
                        written: self.release_written.clone(),
                    }))
                }
            }
        }

        let dial = Arc::new(OneSlotReplayDial {
            active: Arc::new(AtomicUsize::new(0)),
            step: AtomicUsize::new(0),
            exec_written: Arc::new(Mutex::new(Vec::new())),
            release_written: Arc::new(Mutex::new(Vec::new())),
        });
        let a = Agent::with_dial(dial.clone());
        let p = a.spawn(&Command::new("cat")).unwrap();
        p.write_stdin(b"hello").unwrap();
        // Reconnects on step 1 (dropping step 0), starts Replay blocked in write(), returns "hi".
        assert_eq!(p.next_event().unwrap(), Some(Event::Stdout(b"hi".to_vec())));
        assert_eq!(dial.active.load(Ordering::SeqCst), 1);

        // Drop MUST wait for the cancelled replay worker to drop step 1 before dialing ReleaseJob.
        drop(p);
        assert_eq!(dial.active.load(Ordering::SeqCst), 0);
        assert_eq!(dial.step.load(Ordering::SeqCst), 3, "ReleaseJob must dial cleanly on step 2");
        let id = {
            let bytes = dial.exec_written.lock().unwrap().clone();
            let mut cur = io::Cursor::new(&bytes[8..]);
            exec_id(&read_frame(&mut cur).unwrap().unwrap())
        };
        let release_frames = {
            let bytes = dial.release_written.lock().unwrap().clone();
            let mut cur = io::Cursor::new(&bytes[8..]);
            let mut out = Vec::new();
            while let Ok(Some(f)) = read_frame(&mut cur) {
                out.push(f);
            }
            out
        };
        assert_eq!(release_frames, [Frame::ReleaseJob { id }]);
    }

    /// Board 13639: `write_stdin` enforces `STDIN_KEPT` flow control using `Frame::StdinAck` and
    /// `Frame::Attached { stdin }` so streaming > `STDIN_KEPT` bytes into a slow agent across
    /// multiple connection resets never outruns the replay buffer, for both single-threaded and
    /// concurrent reader+writer callers.
    #[test]
    fn slow_stdin_streams_past_stdin_kept_across_resets_without_overflowing_replay() {
        struct SlowStdinState {
            /// Bytes received and taken by the mock agent so far (unique stream).
            received: Vec<u8>,
            /// Connection index (resets every 3 chunks on the first 6 connections).
            conns: usize,
            /// Whether stdin EOF was received.
            closed: bool,
            /// Peak unacked in-flight bytes observed across all connections.
            max_in_flight: u64,
        }

        /// Shared lock-protected state for [`SlowStdinLink`] so readers and writers synchronize
        /// `out`, `pending`, `eof_pending`, and `is_reset` with [`Condvar`] without lost wakeups
        /// (review 473 #2992).
        struct SlowStdinLinkInner {
            out: VecDeque<u8>,
            pending: VecDeque<Vec<u8>>,
            eof_pending: bool,
            is_reset: bool,
        }

        struct SlowStdinLink {
            state: Arc<Mutex<SlowStdinState>>,
            inner: Mutex<SlowStdinLinkInner>,
            in_buf: Mutex<Vec<u8>>,
            preamble_skipped: Mutex<bool>,
            chunks_this_conn: Mutex<usize>,
            reset_after_chunks: Option<usize>,
            changed: Condvar,
        }

        impl SlowStdinLink {
            fn push_frame(&self, f: &Frame) {
                let mut inner = self.inner.lock().unwrap();
                inner.out.extend(f.encode());
                self.changed.notify_all();
            }

            /// Drains up to `max_chunks` buffered chunks into `state.received` under `inner`'s
            /// lock (simulating a slow guest consumer) and emits `StdinAck`, or completes EOF once
            /// `pending` is empty.
            fn drain_pending_locked(
                &self,
                inner: &mut SlowStdinLinkInner,
                max_chunks: usize,
            ) -> bool {
                let mut drained = 0usize;
                let mut taken = None;
                let mut finish_eof = None;
                {
                    let mut st = self.state.lock().unwrap();
                    while drained < max_chunks
                        && let Some(chunk) = inner.pending.pop_front()
                    {
                        st.received.extend_from_slice(&chunk);
                        drained += 1;
                        taken = Some(st.received.len() as u64);
                    }
                    if inner.pending.is_empty() && inner.eof_pending && !st.closed {
                        st.closed = true;
                        finish_eof = Some(format!("len={}", st.received.len()));
                    }
                }
                if let Some(taken) = taken {
                    inner.out.extend(Frame::StdinAck { taken }.encode());
                }
                if let Some(summary) = finish_eof {
                    inner.out.extend(Frame::Stdout(summary.into_bytes()).encode());
                    inner.out.extend(exit(0).encode());
                    return true;
                }
                drained > 0
            }
        }

        impl Link for SlowStdinLink {
            fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
                let mut inner = self.inner.lock().unwrap();
                loop {
                    if !inner.out.is_empty() {
                        let n = buf.len().min(inner.out.len());
                        for b in &mut buf[..n] {
                            *b = inner.out.pop_front().unwrap();
                        }
                        return Ok(n);
                    }
                    if inner.is_reset {
                        return Err(io::Error::from(io::ErrorKind::ConnectionReset));
                    }
                    // Slow consumer: drain at most 4 chunks (256 KiB) when the host polls for
                    // output/acks.
                    if self.drain_pending_locked(&mut inner, 4) {
                        continue;
                    }
                    inner = self.changed.wait(inner).unwrap();
                }
            }

            fn write(&self, buf: &[u8]) -> io::Result<usize> {
                if self.inner.lock().unwrap().is_reset {
                    return Err(io::Error::from(io::ErrorKind::ConnectionReset));
                }
                let mut in_buf = self.in_buf.lock().unwrap();
                in_buf.extend_from_slice(buf);
                let mut skipped = self.preamble_skipped.lock().unwrap();
                if !*skipped {
                    if in_buf.len() < 8 {
                        return Ok(buf.len());
                    }
                    in_buf.drain(..8);
                    *skipped = true;
                }
                loop {
                    if in_buf.len() < 4 {
                        break;
                    }
                    let len = u32::from_le_bytes(in_buf[..4].try_into().unwrap()) as usize;
                    if in_buf.len() < 4 + len {
                        break;
                    }
                    let frame_bytes: Vec<u8> = in_buf.drain(..4 + len).collect();
                    let mut cur = io::Cursor::new(&frame_bytes);
                    let frame = read_frame(&mut cur).unwrap().unwrap();
                    match frame {
                        Frame::Exec { .. } => {
                            self.push_frame(&Frame::Started { pid: 42 });
                        }
                        Frame::Attach { .. } => {
                            let taken = self.state.lock().unwrap().received.len() as u64;
                            self.push_frame(&Frame::Attached { stdin: taken });
                        }
                        Frame::Stdin(data) => {
                            if data.is_empty() {
                                let mut inner = self.inner.lock().unwrap();
                                inner.eof_pending = true;
                                self.changed.notify_all();
                            } else {
                                let mut chunks = self.chunks_this_conn.lock().unwrap();
                                *chunks += 1;
                                if let Some(limit) = self.reset_after_chunks
                                    && *chunks > limit
                                {
                                    // Reset with unread bytes still buffered in `pending` (lost
                                    // across the reset, so the host must replay from `taken`).
                                    let mut inner = self.inner.lock().unwrap();
                                    inner.is_reset = true;
                                    self.changed.notify_all();
                                    return Err(io::Error::from(io::ErrorKind::ConnectionReset));
                                }
                                let mut inner = self.inner.lock().unwrap();
                                inner.pending.push_back(data);
                                let in_flight: u64 =
                                    inner.pending.iter().map(|c| c.len() as u64).sum();
                                let mut st = self.state.lock().unwrap();
                                st.max_in_flight = st.max_in_flight.max(in_flight);
                                drop(st);
                                self.changed.notify_all();
                            }
                        }
                        Frame::Release | Frame::ReleaseJob { .. } => {
                            self.push_frame(&Frame::Done);
                        }
                        _ => {}
                    }
                }
                Ok(buf.len())
            }

            fn set_timeout(&self, _t: Option<Duration>) -> io::Result<()> {
                Ok(())
            }
        }

        struct SlowStdinDial {
            state: Arc<Mutex<SlowStdinState>>,
        }

        impl Dial for SlowStdinDial {
            fn dial(&self, _port: u32, _timeout: Duration) -> io::Result<Box<dyn Link>> {
                let mut st = self.state.lock().unwrap();
                let idx = st.conns;
                st.conns += 1;
                drop(st);
                let mut out = VecDeque::new();
                out.extend(preamble());
                out.extend(Frame::Hello { instance: 1, generation: 0 }.encode());
                Ok(Box::new(SlowStdinLink {
                    state: self.state.clone(),
                    inner: Mutex::new(SlowStdinLinkInner {
                        out,
                        pending: VecDeque::new(),
                        eof_pending: false,
                        is_reset: false,
                    }),
                    in_buf: Mutex::new(Vec::new()),
                    preamble_skipped: Mutex::new(false),
                    chunks_this_conn: Mutex::new(0),
                    // Trigger resets on the first 6 connections after 20 chunks (1.25 MiB >
                    // STDIN_KEPT) each, forcing flow control to wait for StdinAck before every
                    // reset while discarding buffered un-taken chunks across each reconnect.
                    reset_after_chunks: (idx < 6).then_some(20),
                    changed: Condvar::new(),
                }))
            }
        }

        // 8 MiB payload (8x STDIN_KEPT = 128 chunks) with distinct byte pattern per chunk so even
        // when the concurrent reader drains aggressively, all 6 resets fire before EOF.
        let total = 8 * STDIN_KEPT;
        let payload: Vec<u8> =
            (0..total).map(|i| ((i / CHUNK) as u8).wrapping_mul(31) ^ (i as u8)).collect();

        // 1. Single-threaded caller: writes full 8 MiB before calling `wait()`.
        let state1 = Arc::new(Mutex::new(SlowStdinState {
            received: Vec::new(),
            conns: 0,
            closed: false,
            max_in_flight: 0,
        }));
        let agent1 = Agent::with_dial(Arc::new(SlowStdinDial { state: state1.clone() }));
        let proc1 = agent1.spawn(&Command::new("cat")).unwrap();
        proc1.write_stdin(&payload).unwrap();
        proc1.close_stdin().unwrap();
        let out1 = proc1.wait().unwrap();
        assert_eq!(out1.status.code, Some(0));
        assert_eq!(out1.stdout, format!("len={total}").into_bytes());
        assert_eq!(state1.lock().unwrap().received, payload);
        assert!(
            state1.lock().unwrap().max_in_flight <= STDIN_KEPT as u64,
            "unacked in-flight stdin {} exceeded STDIN_KEPT {}",
            state1.lock().unwrap().max_in_flight,
            STDIN_KEPT,
        );
        assert!(state1.lock().unwrap().conns >= 6, "expected multiple resets");

        // 2. Concurrent writer + reader threads: writer streams 8 MiB while reader drives `wait()`.
        let state2 = Arc::new(Mutex::new(SlowStdinState {
            received: Vec::new(),
            conns: 0,
            closed: false,
            max_in_flight: 0,
        }));
        let agent2 = Agent::with_dial(Arc::new(SlowStdinDial { state: state2.clone() }));
        let proc2 = Arc::new(agent2.spawn(&Command::new("cat")).unwrap());
        let writer_proc = proc2.clone();
        let writer_payload = payload.clone();
        let writer = std::thread::spawn(move || {
            writer_proc.write_stdin(&writer_payload).unwrap();
            writer_proc.close_stdin().unwrap();
        });
        let out2 = proc2.wait().unwrap();
        writer.join().unwrap();
        assert_eq!(out2.status.code, Some(0));
        assert_eq!(out2.stdout, format!("len={total}").into_bytes());
        assert_eq!(state2.lock().unwrap().received, payload);
        assert!(
            state2.lock().unwrap().max_in_flight <= STDIN_KEPT as u64,
            "unacked in-flight stdin {} exceeded STDIN_KEPT {}",
            state2.lock().unwrap().max_in_flight,
            STDIN_KEPT,
        );
        assert!(state2.lock().unwrap().conns >= 6, "expected multiple resets");
    }

    /// Review 473 #2989: when `write_stdin` blocks on a full `STDIN_KEPT` window while a
    /// concurrent `next_event` reader hits a connection reset, `reset_seen` must acquire
    /// `writing` and reconnect without deadlocking against `wait_stdin_window`.
    #[test]
    fn reader_driven_reset_does_not_deadlock_full_stdin_window() {
        struct ResetState {
            received: Vec<u8>,
            conns: usize,
            conn0_full_tx: Option<std::sync::mpsc::Sender<()>>,
            conn0_reset_rx: Option<std::sync::mpsc::Receiver<()>>,
        }
        struct ResetLinkInner {
            out: VecDeque<u8>,
            in_buf: Vec<u8>,
            preamble_skipped: bool,
            is_reset: bool,
        }
        struct ResetLink {
            conn_idx: usize,
            state: Arc<Mutex<ResetState>>,
            inner: Mutex<ResetLinkInner>,
            changed: Condvar,
        }
        impl Link for ResetLink {
            fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
                let mut inner = self.inner.lock().unwrap();
                loop {
                    if !inner.out.is_empty() {
                        let n = buf.len().min(inner.out.len());
                        for b in &mut buf[..n] {
                            *b = inner.out.pop_front().unwrap();
                        }
                        return Ok(n);
                    }
                    if inner.is_reset {
                        return Err(io::Error::from(io::ErrorKind::ConnectionReset));
                    }
                    if self.conn_idx == 0 {
                        let rx = self.state.lock().unwrap().conn0_reset_rx.take();
                        if let Some(rx) = rx {
                            drop(inner);
                            let _ = rx.recv();
                            let mut inner = self.inner.lock().unwrap();
                            inner.is_reset = true;
                            self.changed.notify_all();
                            return Err(io::Error::from(io::ErrorKind::ConnectionReset));
                        }
                    }
                    inner = self.changed.wait(inner).unwrap();
                }
            }
            fn write(&self, buf: &[u8]) -> io::Result<usize> {
                let mut inner = self.inner.lock().unwrap();
                if inner.is_reset {
                    return Err(io::Error::from(io::ErrorKind::ConnectionReset));
                }
                inner.in_buf.extend_from_slice(buf);
                if !inner.preamble_skipped {
                    if inner.in_buf.len() < 8 {
                        return Ok(buf.len());
                    }
                    inner.in_buf.drain(..8);
                    inner.preamble_skipped = true;
                }
                loop {
                    if inner.in_buf.len() < 4 {
                        break;
                    }
                    let len = u32::from_le_bytes(inner.in_buf[..4].try_into().unwrap()) as usize;
                    if inner.in_buf.len() < 4 + len {
                        break;
                    }
                    let frame_bytes: Vec<u8> = inner.in_buf.drain(..4 + len).collect();
                    let mut cur = io::Cursor::new(&frame_bytes);
                    match read_frame(&mut cur).unwrap().unwrap() {
                        Frame::Exec { .. } => {
                            inner.out.extend(Frame::Started { pid: 7 }.encode());
                            self.changed.notify_all();
                        }
                        Frame::Attach { .. } => {
                            let taken = self.state.lock().unwrap().received.len() as u64;
                            inner.out.extend(Frame::Attached { stdin: taken }.encode());
                            self.changed.notify_all();
                        }
                        Frame::Stdin(data) => {
                            let mut st = self.state.lock().unwrap();
                            if data.is_empty() {
                                inner.out.extend(exit(0).encode());
                                self.changed.notify_all();
                            } else {
                                st.received.extend_from_slice(&data);
                                let taken = st.received.len() as u64;
                                if self.conn_idx == 0 {
                                    // Never send StdinAck on conn 0; signal once STDIN_KEPT is
                                    // full so the reader hits reset while writer waits.
                                    if taken >= STDIN_KEPT as u64
                                        && let Some(tx) = st.conn0_full_tx.take()
                                    {
                                        let _ = tx.send(());
                                    }
                                } else {
                                    inner.out.extend(Frame::StdinAck { taken }.encode());
                                    self.changed.notify_all();
                                }
                            }
                        }
                        Frame::Release | Frame::ReleaseJob { .. } => {
                            inner.out.extend(Frame::Done.encode());
                            self.changed.notify_all();
                        }
                        _ => {}
                    }
                }
                Ok(buf.len())
            }
            fn set_timeout(&self, _t: Option<Duration>) -> io::Result<()> {
                Ok(())
            }
        }
        struct ResetDial(Arc<Mutex<ResetState>>);
        impl Dial for ResetDial {
            fn dial(&self, _port: u32, _timeout: Duration) -> io::Result<Box<dyn Link>> {
                let mut st = self.0.lock().unwrap();
                let conn_idx = st.conns;
                st.conns += 1;
                drop(st);
                let mut out = VecDeque::new();
                out.extend(preamble());
                out.extend(Frame::Hello { instance: 1, generation: 0 }.encode());
                Ok(Box::new(ResetLink {
                    conn_idx,
                    state: self.0.clone(),
                    inner: Mutex::new(ResetLinkInner {
                        out,
                        in_buf: Vec::new(),
                        preamble_skipped: false,
                        is_reset: false,
                    }),
                    changed: Condvar::new(),
                }))
            }
        }

        let (full_tx, full_rx) = std::sync::mpsc::channel();
        let (reset_tx, reset_rx) = std::sync::mpsc::channel();
        let state = Arc::new(Mutex::new(ResetState {
            received: Vec::new(),
            conns: 0,
            conn0_full_tx: Some(full_tx),
            conn0_reset_rx: Some(reset_rx),
        }));
        let agent = Agent::with_dial(Arc::new(ResetDial(state.clone())));
        let proc = Arc::new(agent.spawn(&Command::new("cat")).unwrap());

        let reader_proc = proc.clone();
        let reader = std::thread::spawn(move || reader_proc.wait().unwrap());

        let payload = vec![0x42u8; STDIN_KEPT + 2 * CHUNK];
        let writer_proc = proc.clone();
        let writer_payload = payload.clone();
        let writer = std::thread::spawn(move || {
            writer_proc.write_stdin(&writer_payload).unwrap();
            writer_proc.close_stdin().unwrap();
        });

        full_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        // Give the writer a brief moment to block in `wait_stdin_window`, then trigger reader reset.
        std::thread::sleep(Duration::from_millis(20));
        let _ = reset_tx.send(());

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            writer.join().unwrap();
            let out = reader.join().unwrap();
            let _ = done_tx.send(out);
        });
        let out = done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("reader-driven reset deadlocked against full stdin window");
        waiter.join().unwrap();
        assert_eq!(out.status.code, Some(0));
        assert_eq!(state.lock().unwrap().received, payload);
        assert!(state.lock().unwrap().conns >= 2);
    }

    /// Review 473 #2990 & #2991: (a) a single-threaded `write_stdin` waiting for stdin credit
    /// bounds buffered guest output at `MAX_BUFFERED_OUTPUT` instead of growing unboundedly, and
    /// (b) an out-of-bounds `Frame::StdinAck { taken > stdin_written }` is rejected as a protocol
    /// error.
    #[test]
    fn stdin_wait_bounds_output_and_rejects_out_of_bounds_ack() {
        // (a) Guest floods stdout without ever acknowledging stdin.
        let mut flood = vec![Frame::Started { pid: 1 }];
        let chunk_out = vec![b'x'; CHUNK];
        for _ in 0..=(MAX_BUFFERED_OUTPUT / CHUNK + 2) {
            flood.push(Frame::Stdout(chunk_out.clone()));
        }
        let (a, _) = agent(vec![talk(&flood), talk(&[Frame::Done])]);
        let proc = a.spawn(&Command::new("flood")).unwrap();
        let err = proc
            .write_stdin(&vec![b'a'; STDIN_KEPT + CHUNK])
            .expect_err("unbounded guest output during stdin wait must fail at buffer cap");
        assert!(
            matches!(err, Error::Agent(ref m) if m.contains("guest output buffer")),
            "expected output buffer error, got {err:?}"
        );

        // (b) Guest sends StdinAck beyond what the host ever wrote.
        let (a2, _) = agent(vec![
            talk(&[Frame::Started { pid: 2 }, Frame::StdinAck { taken: (10 * CHUNK) as u64 }]),
            talk(&[Frame::Done]),
        ]);
        let proc2 = a2.spawn(&Command::new("bad-ack")).unwrap();
        proc2.write_stdin(&vec![b'b'; CHUNK]).unwrap();
        let err2 = proc2
            .next_event()
            .expect_err("out-of-bounds StdinAck must be rejected as protocol error");
        assert!(
            matches!(err2, Error::Agent(ref m) if m.contains("past the")),
            "expected out-of-bounds StdinAck error, got {err2:?}"
        );

        // (c) Review 477 #3016: empty stdout events must also hit the buffered event count cap.
        let mut empty_flood = vec![Frame::Started { pid: 3 }];
        for _ in 0..=(MAX_BUFFERED_EVENTS + 2) {
            empty_flood.push(Frame::Stdout(Vec::new()));
        }
        let (a3, _) = agent(vec![talk(&empty_flood), talk(&[Frame::Done])]);
        let proc3 = a3.spawn(&Command::new("empty-flood")).unwrap();
        let err3 = proc3
            .write_stdin(&vec![b'c'; STDIN_KEPT + CHUNK])
            .expect_err("unbounded empty stdout events must fail at event count cap");
        assert!(
            matches!(err3, Error::Agent(ref m) if m.contains("guest output buffer")),
            "expected output buffer cap error on empty events, got {err3:?}"
        );
    }
}
