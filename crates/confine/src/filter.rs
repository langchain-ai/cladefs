// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A seccomp filter: rules, each a call's number and the tests its arguments must pass, assembled
//! into a classic BPF program, and installed on every thread of the process.

#![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use libc::{
    BPF_ABS, BPF_ALU, BPF_AND, BPF_JEQ, BPF_JMP, BPF_JSET, BPF_K, BPF_LD, BPF_RET, BPF_W,
    sock_filter,
};
use std::io;

/// The architecture every call must be of (`AUDIT_ARCH_*`).
#[cfg(target_arch = "x86_64")]
const ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const ARCH: u32 = 0xc000_00b7;

/// The bit of an x32 call's number, which x86-64's architecture shares (`__X32_SYSCALL_BIT`).
#[cfg(target_arch = "x86_64")]
const X32_BIT: u32 = 0x4000_0000;

/// What the low word of a call's argument must be for its rule to apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Test {
    /// Argument `.0` equals `.1`.
    Is(u8, u32),
    /// Argument `.0` has one of the bits `.1`.
    Has(u8, u32),
    /// Argument `.0` has none of the bits `.1`.
    Lacks(u8, u32),
    /// Argument `.0`'s bits `.1` are `.2`: a field of flags beside it (a socket's type).
    Masked(u8, u32, u32),
}

/// What the filter does with call `nr` when every test holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rule {
    pub(crate) nr: libc::c_long,
    pub(crate) tests: Vec<Test>,
    pub(crate) action: u32,
}

/// The call runs.
pub(crate) const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;
/// The call fails with `errno`, unseen.
pub(crate) const fn fail(errno: libc::c_int) -> u32 {
    libc::SECCOMP_RET_ERRNO | (errno as u32 & libc::SECCOMP_RET_DATA)
}
/// The call is refused: the process takes a `SIGSYS`, whose handler ([`crate::trap`]) reports
/// it and fails it with `EPERM` (or kills the process, strict).
pub(crate) const REFUSE: u32 = libc::SECCOMP_RET_TRAP;

pub(crate) fn allow(nr: libc::c_long) -> Rule {
    Rule { nr, tests: Vec::new(), action: ALLOW }
}

pub(crate) fn allow_if(nr: libc::c_long, tests: &[Test]) -> Rule {
    Rule { nr, tests: tests.to_vec(), action: ALLOW }
}

/// The program of `rules`, in order: the first whose number and tests match decides; a call no
/// rule matches is refused ([`REFUSE`]). A call of another architecture kills the process, as
/// does an x32 call on x86-64.
pub(crate) fn program(rules: &[Rule]) -> io::Result<Vec<sock_filter>> {
    let stmt = |code: u32, k: u32| sock_filter { code: code as u16, jt: 0, jf: 0, k };
    let jump = |code: u32, k: u32, jt: u8, jf: u8| sock_filter { code: code as u16, jt, jf, k };
    let nr = std::mem::offset_of!(libc::seccomp_data, nr) as u32;
    let args = std::mem::offset_of!(libc::seccomp_data, args) as u32;
    let kill = stmt(BPF_RET | BPF_K, libc::SECCOMP_RET_KILL_PROCESS);
    let mut program = vec![
        stmt(BPF_LD | BPF_W | BPF_ABS, std::mem::offset_of!(libc::seccomp_data, arch) as u32),
        jump(BPF_JMP | BPF_JEQ | BPF_K, ARCH, 1, 0),
        kill,
    ];
    #[cfg(target_arch = "x86_64")]
    program.extend([
        stmt(BPF_LD | BPF_W | BPF_ABS, nr),
        jump(BPF_JMP | BPF_JSET | BPF_K, X32_BIT, 0, 1),
        kill,
    ]);
    let too_long =
        || io::Error::new(io::ErrorKind::InvalidInput, "a rule tests too many arguments");
    for rule in rules {
        // A rule is its number's load and test, each argument test (a load, a mask perhaps, and
        // a jump), then its action: each failing test skips what is left of the rule, for the
        // next rule's load. Each test is assembled with a placeholder skip, set once the rule's
        // length is known.
        let mut body: Vec<(sock_filter, bool)> = Vec::new();
        for test in &rule.tests {
            let arg = match *test {
                Test::Is(arg, _) | Test::Has(arg, _) | Test::Lacks(arg, _) => arg,
                Test::Masked(arg, _, _) => arg,
            };
            if arg >= 6 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "a call has six arguments",
                ));
            }
            // The low word of `args[arg]`, little-endian on both architectures.
            let offset = u32::from(arg).checked_mul(8).and_then(|o| o.checked_add(args));
            body.push((stmt(BPF_LD | BPF_W | BPF_ABS, offset.ok_or_else(too_long)?), false));
            // The jump: `true` marks it, its skip taken on failure (`jf`, or `jt` for `Lacks`).
            match *test {
                Test::Is(_, value) => {
                    body.push((jump(BPF_JMP | BPF_JEQ | BPF_K, value, 0, 0), true))
                }
                Test::Has(_, bits) => {
                    body.push((jump(BPF_JMP | BPF_JSET | BPF_K, bits, 0, 0), true))
                }
                Test::Lacks(_, bits) => {
                    body.push((jump(BPF_JMP | BPF_JSET | BPF_K, bits, 0, 0), true));
                }
                Test::Masked(_, mask, value) => {
                    body.push((stmt(BPF_ALU | BPF_AND | BPF_K, mask), false));
                    body.push((jump(BPF_JMP | BPF_JEQ | BPF_K, value, 0, 0), true));
                }
            }
        }
        // After the number's jump: the body, then the action.
        let rest = u8::try_from(body.len()).ok().and_then(|n| n.checked_add(1));
        program.push(stmt(BPF_LD | BPF_W | BPF_ABS, nr));
        program.push(jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            rule.nr as u32,
            0,
            rest.ok_or_else(too_long)?,
        ));
        let mut tests = rule.tests.iter();
        let mut current = tests.next();
        for (at, (mut insn, is_jump)) in body.iter().copied().enumerate() {
            if is_jump {
                // Instructions after this jump: the rest of the body, then the action.
                let skip = body.len().checked_sub(at).and_then(|n| u8::try_from(n).ok());
                let skip = skip.ok_or_else(too_long)?;
                if matches!(current, Some(Test::Lacks(..))) {
                    insn.jt = skip;
                } else {
                    insn.jf = skip;
                }
                current = tests.next();
            }
            program.push(insn);
        }
        program.push(stmt(BPF_RET | BPF_K, rule.action));
    }
    program.push(stmt(BPF_RET | BPF_K, REFUSE));
    Ok(program)
}

/// Sets `PR_SET_NO_NEW_PRIVS` and installs `program` on this process: on every thread of it
/// (`SECCOMP_FILTER_FLAG_TSYNC`) when `all_threads`, else on this thread and those it starts.
pub(crate) fn install(program: &[sock_filter], all_threads: bool) -> io::Result<()> {
    let len =
        u16::try_from(program.len()).map_err(|_| io::Error::from_raw_os_error(libc::E2BIG))?;
    let fprog = libc::sock_fprog { len, filter: program.as_ptr().cast_mut() };
    let flags = if all_threads { libc::SECCOMP_FILTER_FLAG_TSYNC } else { 0 };
    // SAFETY: Plain system calls; the kernel copies `fprog`'s program, which outlives the call.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        let rc = libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, flags, &fprog);
        // With TSYNC, a positive result names a thread that could not be synchronized.
        if rc != 0 {
            return Err(if rc > 0 {
                io::Error::other(format!("thread {rc} could not take the seccomp filter"))
            } else {
                io::Error::last_os_error()
            });
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// Runs `program` as the kernel would on a call of `arch`, number `nr` and arguments `args`.
    fn run(program: &[sock_filter], arch: u32, nr: u32, args: [u64; 6]) -> u32 {
        let mut data = [0u8; std::mem::size_of::<libc::seccomp_data>()];
        data[..4].copy_from_slice(&nr.to_ne_bytes());
        data[4..8].copy_from_slice(&arch.to_ne_bytes());
        for (i, arg) in args.iter().enumerate() {
            let at = std::mem::offset_of!(libc::seccomp_data, args) + 8 * i;
            data[at..at + 8].copy_from_slice(&arg.to_ne_bytes());
        }
        let (mut pc, mut acc) = (0usize, 0u32);
        loop {
            let insn = program[pc];
            let code = u32::from(insn.code);
            pc += 1;
            if code == BPF_LD | BPF_W | BPF_ABS {
                let at = insn.k as usize;
                acc = u32::from_ne_bytes(data[at..at + 4].try_into().unwrap());
            } else if code == BPF_RET | BPF_K {
                return insn.k;
            } else if code == BPF_ALU | BPF_AND | BPF_K {
                acc &= insn.k;
            } else {
                let taken = match code {
                    c if c == BPF_JMP | BPF_JEQ | BPF_K => acc == insn.k,
                    c if c == BPF_JMP | BPF_JSET | BPF_K => acc & insn.k != 0,
                    other => panic!("unexpected instruction {other:#x}"),
                };
                pc += usize::from(if taken { insn.jt } else { insn.jf });
            }
            assert!(pc < program.len(), "ran off the program's end");
        }
    }

    /// Every test of a rule, alone and together, decides it, and a rule that fails falls through
    /// to the next: the edges of each test (the value, its neighbours, the bit, every bit but it,
    /// a value in the high word) and a number no rule names.
    #[test]
    fn each_rule_decides_its_calls_and_no_other() {
        let rules = vec![
            allow_if(10, &[Test::Is(1, 7)]),
            allow_if(11, &[Test::Has(0, 0x100), Test::Lacks(0, 0x6)]),
            Rule { nr: 12, tests: Vec::new(), action: fail(libc::ENOSYS) },
            allow_if(13, &[Test::Is(0, 1), Test::Is(1, 2), Test::Is(2, 3)]),
            allow_if(13, &[Test::Is(5, 9)]),
            allow_if(14, &[Test::Is(0, 1), Test::Masked(1, 0xf, 1)]),
            allow_if(14, &[Test::Is(0, 1), Test::Masked(1, 0xf, 5)]),
        ];
        let program = program(&rules).unwrap();
        let ok = |nr, args| run(&program, ARCH, nr, args);
        let a = |a0: u64, a1: u64, a2: u64, a5: u64| [a0, a1, a2, 0, 0, a5];
        assert_eq!(ok(10, a(0, 7, 0, 0)), ALLOW);
        for other in [0, 6, 8, u64::from(u32::MAX)] {
            assert_eq!(ok(10, a(0, other, 0, 0)), REFUSE, "{other}");
        }
        // Only the low word is tested: a caller can't hide a value in the high one, but nor can
        // a rule refuse by it. Rules test values that fit in it.
        assert_eq!(ok(10, a(0, (1 << 32) | 7, 0, 0)), ALLOW);
        assert_eq!(ok(11, a(0x100, 0, 0, 0)), ALLOW);
        assert_eq!(ok(11, a(0x1ff & !0x6, 0, 0, 0)), ALLOW);
        for flags in [0, 0x2, 0x4, 0x106, 0x102, u64::from(u32::MAX)] {
            assert_eq!(ok(11, a(flags, 0, 0, 0)), REFUSE, "{flags:#x}");
        }
        assert_eq!(ok(12, a(0, 0, 0, 0)), fail(libc::ENOSYS));
        assert_eq!(ok(13, a(1, 2, 3, 0)), ALLOW);
        assert_eq!(ok(13, a(1, 2, 4, 0)), REFUSE);
        assert_eq!(ok(13, a(0, 2, 3, 0)), REFUSE);
        assert_eq!(ok(13, a(0, 0, 0, 9)), ALLOW, "the second rule of a number applies");
        assert_eq!(ok(14, a(0, 0, 0, 0)), REFUSE);
        // A field beside flags: its value with any flags passes, any other value fails, and the
        // second rule of a number still applies after the first's mask.
        for (kind, want) in
            [(1, ALLOW), (5, ALLOW), (2, REFUSE), (3, REFUSE), (0, REFUSE), (0xf, REFUSE)]
        {
            for flags in [0u64, 0x80000, 0x800, 0x80800] {
                assert_eq!(ok(14, a(1, kind | flags, 0, 0)), want, "{kind:#x} | {flags:#x}");
            }
        }
        assert_eq!(ok(14, a(2, 1, 0, 0)), REFUSE);
        assert_eq!(ok(0x3fff_ffff, a(0, 0, 0, 0)), REFUSE);
        assert_eq!(run(&program, ARCH ^ 1, 10, a(0, 7, 0, 0)), libc::SECCOMP_RET_KILL_PROCESS);
        #[cfg(target_arch = "x86_64")]
        assert_eq!(ok(10 | X32_BIT, a(0, 7, 0, 0)), libc::SECCOMP_RET_KILL_PROCESS);
    }

    /// Every jump lands inside the program, and every load inside `seccomp_data`, for any rules:
    /// a miscounted skip would jump into another rule's action.
    #[test]
    fn jumps_and_loads_stay_inside() {
        let mut rules = Vec::new();
        for n in 0..8 {
            let tests: Vec<Test> = (0..n)
                .map(|i| match i % 3 {
                    0 => Test::Is(i % 6, i.into()),
                    1 => Test::Lacks(i % 6, i.into()),
                    _ => Test::Masked(i % 6, 0xff, i.into()),
                })
                .collect();
            rules.push(allow_if(n.into(), &tests));
        }
        let assembled = program(&rules).unwrap();
        let data = std::mem::size_of::<libc::seccomp_data>() as u32;
        for (at, insn) in assembled.iter().enumerate() {
            if u32::from(insn.code) & 0x07 == BPF_JMP {
                for skip in [insn.jt, insn.jf] {
                    assert!(at + 1 + usize::from(skip) < assembled.len(), "insn {at} jumps out");
                }
            }
            if u32::from(insn.code) == BPF_LD | BPF_W | BPF_ABS {
                assert!(insn.k + 4 <= data, "insn {at} loads past seccomp_data");
            }
        }
        assert_eq!(assembled.last().map(|i| i.k), Some(REFUSE));
        assert!(program(&[allow_if(1, &[Test::Is(6, 0)])]).is_err());
    }
}
