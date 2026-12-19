// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! What a refused call does. The filter traps it (`SECCOMP_RET_TRAP`): the call does not run, and
//! the thread takes a `SIGSYS` whose handler, here, writes [`crate::REFUSAL_MARKER`], the
//! call's number and its first two arguments to standard error (once for each number), then
//! makes the call return `EPERM`, or, strict ([`crate::STRICT_ENV`]), kills the process with
//! the signal. The handler makes only
//! calls every role allows (`write`, and strict: `rt_sigaction`, `rt_sigprocmask`, `getpid`,
//! `gettid`, `tgkill` of itself). A process that ignores or blocks `SIGSYS` is killed by a
//! refused call, as the kernel then delivers it with its default action: refusing stays closed.
//! The C library's own opens of [`EXPECTED_OPENS`], whose refusal it handles, are refused
//! quietly, unreported and strict or not.

#![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// `si_code` of a `SIGSYS` the seccomp filter raised.
const SYS_SECCOMP: libc::c_int = 1;

/// How a process killed by a refused call exits if the signal somehow did not kill it.
const DIED: libc::c_int = 128 + libc::SIGSYS;

/// What a refused call returns.
const REFUSED: libc::c_long = -(libc::EPERM as libc::c_long);

/// The head of a `SIGSYS`'s `siginfo_t` (`_sigsys`), which `libc` does not spell out.
#[repr(C)]
struct SigsysInfo {
    _signo: libc::c_int,
    _errno: libc::c_int,
    code: libc::c_int,
    _pad: libc::c_int,
    _call_addr: *mut libc::c_void,
    syscall: libc::c_int,
    _arch: libc::c_uint,
}

const _: () = assert!(std::mem::size_of::<SigsysInfo>() <= std::mem::size_of::<libc::siginfo_t>());

/// The call numbers already reported, one bit each (numbers from 512 on are reported each time).
// The process's own record of what its filter refused: a fact of the process, outside the
// simulation (no confined process runs under madsim).
static REPORTED: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];

/// Whether a refused call kills the process ([`crate::STRICT_ENV`]).
// The process's own confinement's mode, as above.
static STRICT: AtomicBool = AtomicBool::new(false);

/// Installs the `SIGSYS` handler, on the process's every thread: a refused call reports itself
/// and fails with `EPERM`, or kills the process when `strict`.
pub(crate) fn install(strict: bool) -> io::Result<()> {
    STRICT.store(strict, Ordering::Release);
    // SAFETY: A zeroed `sigaction` is a valid value to fill in; `on_sigsys` is async-signal-safe.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = on_sigsys as *const () as libc::sighandler_t;
        action.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
        if libc::sigemptyset(&mut action.sa_mask) != 0
            || libc::sigaction(libc::SIGSYS, &action, std::ptr::null_mut()) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

extern "C" fn on_sigsys(_sig: libc::c_int, info: *mut libc::siginfo_t, context: *mut libc::c_void) {
    // SAFETY: The kernel hands an `SA_SIGINFO` handler its `siginfo_t`, whose head a `SIGSYS`
    // fills in as `SigsysInfo` lays out.
    let info = unsafe { &*info.cast::<SigsysInfo>() };
    // A `SIGSYS` another process sent (`kill`) trapped no call: the interrupted thread's
    // registers are its own, not a call's to fail.
    if info.code != SYS_SECCOMP {
        return;
    }
    // SAFETY: As below: the interrupted thread's registers, the call's arguments in them.
    let [first, second] = unsafe { arguments(context.cast()) };
    // SAFETY: `second` is the trapped call's second argument, which `expected` reads as a path
    // only for `openat`, as the kernel would have.
    if unsafe { expected(info.syscall, second) } {
        // SAFETY: As below.
        unsafe { set_result(context.cast(), REFUSED) };
        return;
    }
    if first_refusal(info.syscall) {
        let mut line = Line::default();
        line.push(crate::REFUSAL_MARKER.as_bytes());
        line.push_decimal(info.syscall);
        line.push(b" (");
        line.push_hex(first);
        line.push(b", ");
        line.push_hex(second);
        line.push(b")\n");
        line.write_to_stderr();
    }
    if STRICT.load(Ordering::Acquire) {
        die();
    }
    // SAFETY: `context` is the interrupted thread's `ucontext_t`, which the kernel restores from
    // when the handler returns: the trapped call then returns `-EPERM`.
    unsafe { set_result(context.cast(), REFUSED) };
}

/// The paths the C library opens for itself, whose refusal it expects and carries on past:
/// refused quietly, strict or not, as no allowlist names a path.
/// - `/proc/sys/vm/overcommit_memory`: glibc's `malloc` reads it the first time a thread's heap
///   shrinks (`check_may_shrink_heap`), and keeps the heap's pages mapped when it can't.
/// - `/sys/devices/system/cpu/online` and `/proc/stat`: glibc's `malloc` (`arena_get2` →
///   `__get_nprocs`) probes them when concurrent allocations across 4+ threads create arenas,
///   falling back to `sched_getaffinity` / a default arena cap when refused.
pub(crate) const EXPECTED_OPENS: &[&std::ffi::CStr] = &[
    c"/proc/sys/vm/overcommit_memory",
    c"/sys/devices/system/cpu/online",
    c"/proc/stat",
];

/// Whether trapped call `nr`, its second argument `second`, is one the C library expects
/// refused: an `openat` of one of [`EXPECTED_OPENS`], compared byte for byte, its NUL included.
///
/// # Safety
/// `second` must be the trapped call's second argument: for `openat`, a path the caller handed
/// the kernel, which reads it up to its NUL. A caller handing a bad pointer faults here, as the
/// kernel would have failed it: only a process already taken over does so, and it dies.
unsafe fn expected(nr: libc::c_int, second: u64) -> bool {
    if libc::c_long::from(nr) != libc::SYS_openat {
        return false;
    }
    let path = second as usize as *const u8;
    EXPECTED_OPENS.iter().any(|known| {
        let mut at = path;
        for &want in known.to_bytes_with_nul() {
            // SAFETY: Within the caller's path, up to the first byte that differs or its NUL.
            if unsafe { at.read() } != want {
                return false;
            }
            // SAFETY: As above: a byte matched and was not the NUL, so the path goes on.
            at = unsafe { at.add(1) };
        }
        true
    })
}

/// Whether call `nr` is refused for the first time (always, from 512 on). Async-signal-safe.
fn first_refusal(nr: libc::c_int) -> bool {
    let Ok(nr) = u32::try_from(nr) else { return true };
    let (Some(word), Some(bit)) = (
        nr.checked_div(64).and_then(|w| REPORTED.get(w as usize)),
        nr.checked_rem(64).and_then(|b| 1u64.checked_shl(b)),
    ) else {
        return true;
    };
    // Relaxed: the bit dedupes reports, which order nothing else.
    word.fetch_or(bit, Ordering::Relaxed) & bit == 0
}

/// A line built without allocating, in a signal handler.
struct Line {
    bytes: [u8; 128],
    len: usize,
}

impl Default for Line {
    fn default() -> Self {
        Self { bytes: [0; 128], len: 0 }
    }
}

impl Line {
    fn push(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if let Some(slot) = self.bytes.get_mut(self.len) {
                *slot = b;
                self.len = self.len.saturating_add(1);
            }
        }
    }

    fn push_decimal(&mut self, n: libc::c_int) {
        if n < 0 {
            self.push(b"-");
        }
        let mut digits = [0u8; 10];
        let mut left = n.unsigned_abs();
        let mut at = digits.len();
        while let Some(next) = at.checked_sub(1) {
            at = next;
            let digit = left.checked_rem(10).unwrap_or(0) as u8;
            if let Some(d) = digits.get_mut(at) {
                *d = b'0'.saturating_add(digit);
            }
            left = left.checked_div(10).unwrap_or(0);
            if left == 0 {
                break;
            }
        }
        self.push(digits.get(at..).unwrap_or_default());
    }

    fn push_hex(&mut self, n: u64) {
        self.push(b"0x");
        let mut started = false;
        for shift in (0..16u32).rev() {
            let nibble = n.checked_shr(shift.saturating_mul(4)).unwrap_or(0) & 0xf;
            if nibble != 0 || started || shift == 0 {
                started = true;
                let digit = b"0123456789abcdef".get(nibble as usize).copied().unwrap_or(b'?');
                self.push(&[digit]);
            }
        }
    }

    fn write_to_stderr(&self) {
        let line = self.bytes.get(..self.len).unwrap_or_default();
        // SAFETY: Writes `line` to standard error. A failed write has nowhere else to go.
        unsafe { libc::write(libc::STDERR_FILENO, line.as_ptr().cast(), line.len()) };
    }
}

/// Kills the process with `SIGSYS`, as the kernel would with no handler. Async-signal-safe.
fn die() -> ! {
    // SAFETY: Plain system calls; the signal is delivered once unblocked, and is fatal.
    unsafe {
        libc::signal(libc::SIGSYS, libc::SIG_DFL);
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGSYS);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        libc::syscall(libc::SYS_tgkill, libc::getpid(), libc::gettid(), libc::SIGSYS);
        // The signal can't be caught or ignored now, and kills: this is not reached.
        libc::_exit(DIED)
    }
}

/// The trapped call's first two arguments, from the interrupted thread's registers (which the
/// kernel restored to the call's on trapping it).
///
/// # Safety
/// `context` must be the `ucontext_t` a signal handler was handed.
#[cfg(target_arch = "x86_64")]
unsafe fn arguments(context: *const libc::ucontext_t) -> [u64; 2] {
    // SAFETY: As the caller promises.
    let gregs = unsafe { &(*context).uc_mcontext.gregs };
    let reg = |r: libc::c_int| gregs.get(r as usize).map_or(0, |&v| v as u64);
    [reg(libc::REG_RDI), reg(libc::REG_RSI)]
}

/// The trapped call's first two arguments, from the interrupted thread's registers.
///
/// # Safety
/// `context` must be the `ucontext_t` a signal handler was handed.
#[cfg(target_arch = "aarch64")]
unsafe fn arguments(context: *const libc::ucontext_t) -> [u64; 2] {
    // SAFETY: As the caller promises.
    let regs = unsafe { &(*context).uc_mcontext.regs };
    [regs.first().copied().unwrap_or(0), regs.get(1).copied().unwrap_or(0)]
}

/// Sets the trapped call's result in the interrupted thread's registers.
///
/// # Safety
/// `context` must be the `ucontext_t` a signal handler was handed.
#[cfg(target_arch = "x86_64")]
unsafe fn set_result(context: *mut libc::ucontext_t, result: libc::c_long) {
    // SAFETY: As the caller promises.
    let gregs = unsafe { &mut (*context).uc_mcontext.gregs };
    if let Some(rax) = gregs.get_mut(libc::REG_RAX as usize) {
        *rax = result;
    }
}

/// Sets the trapped call's result in the interrupted thread's registers.
///
/// # Safety
/// `context` must be the `ucontext_t` a signal handler was handed.
#[cfg(target_arch = "aarch64")]
unsafe fn set_result(context: *mut libc::ucontext_t, result: libc::c_long) {
    // SAFETY: As the caller promises.
    let regs = unsafe { &mut (*context).uc_mcontext.regs };
    if let Some(x0) = regs.get_mut(0) {
        *x0 = result as u64;
    }
}
