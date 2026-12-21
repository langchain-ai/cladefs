// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Prepares a guest program for fusing into an `unkernel` kernel (a **fused guest**, docs/glossary.md;
//! AGENTS.md: unkernel guests are fused Wasm64, never kwemu).
//!
//! A fused guest is one Wasm module: the Linux `arch/wasm` kernel in its unikernel mode, and the
//! program with its libc linked into it. The program is first linked on its own into one
//! relocatable object (`wasm-ld -r`: program, unkernel's `crt0.o`, musl's `libc.a`, compiler-rt).
//! [`localize`] then readies that object for the final link against the kernel's `vmlinux.o`:
//!
//! - **Every symbol it defines becomes local**, except the entry the kernel calls
//!   (`kw_unikernel_entry`): musl's `memcpy`, `strlen` or `open` would otherwise collide with the
//!   kernel's own.
//! - **Its constructors are deferred.** A module's init functions run when the module is
//!   instantiated, before Linux has booted, so a constructor that allocates or makes a system call
//!   would run with no kernel under it. They are taken out of the object's init list and given
//!   names of their own, and [`constructors_runner_asm`] writes the function that calls them in
//!   order, which unkernel's `crt0` calls (`__uk_run_user_ctors`) once the kernel runs it.
//! - **Its non-standard data segments are renamed** into `.data.uk_*`, which the kit's linker
//!   script places before the kernel's `_end` (`unkernel_kit_lds.py`), so that Linux never hands
//!   their pages out as free memory.
//!
//! This is rekernel's `wasm_obj.zig` (`localizeWasmObject`), for one program per guest: no
//! multicall dispatcher, so `main` keeps its name (`crt0` calls it), and no `fork()`, so no
//! copy-on-write segments. The object comes from cladefs's own build, not from a tenant; a malformed
//! one is still refused with an error, never a panic.
//!
//! The object format is LLVM's: <https://github.com/WebAssembly/tool-conventions/blob/main/Linking.md>.

#![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::collections::{HashMap, HashSet};
use std::fmt;

const MAGIC: &[u8; 4] = b"\0asm";
const HEADER_LEN: usize = 8;
const CUSTOM_SECTION: u8 = 0;
const LINKING_VERSION: u64 = 2;

const SEGMENT_INFO: u8 = 5;
const INIT_FUNCS: u8 = 6;
const SYMBOL_TABLE: u8 = 8;

const SYM_FUNCTION: u8 = 0;
const SYM_DATA: u8 = 1;
const SYM_GLOBAL: u8 = 2;
const SYM_SECTION: u8 = 3;
const SYM_TAG: u8 = 4;
const SYM_TABLE: u8 = 5;

const BINDING_WEAK: u64 = 0x01;
const BINDING_LOCAL: u64 = 0x02;
const VISIBILITY_HIDDEN: u64 = 0x04;
const UNDEFINED: u64 = 0x10;
const EXPLICIT_NAME: u64 = 0x40;

const SEGMENT_TLS: u64 = 0x02;

/// Why an object can't be localized.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// Not a Wasm binary (no `\0asm` header).
    NotWasm,
    /// A Wasm module with no `linking` section: linked already, not a relocatable object.
    NotRelocatable,
    /// A `linking` section of a version other than 2.
    LinkingVersion(u64),
    /// A symbol table entry of a kind the format doesn't define.
    SymbolKind(u8),
    /// An init function naming a symbol that isn't a function the object defines.
    Constructor(u64),
    /// The object ends inside what it says is there.
    Truncated(&'static str),
    /// A LEB128 value past 64 bits.
    Overflow(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotWasm => write!(f, "not a WebAssembly binary"),
            Error::NotRelocatable => {
                write!(f, "no linking section: not a relocatable object (link it with wasm-ld -r)")
            }
            Error::LinkingVersion(v) => {
                write!(f, "linking section version {v}, want {LINKING_VERSION}")
            }
            Error::SymbolKind(k) => write!(f, "unknown symbol kind {k}"),
            Error::Constructor(i) => {
                write!(f, "init function {i} is not a function this object defines")
            }
            Error::Truncated(what) => write!(f, "truncated {what}"),
            Error::Overflow(what) => write!(f, "{what} does not fit 64 bits"),
        }
    }
}

impl std::error::Error for Error {}

/// A localized object, and the names its constructors now go by, in the order they must run.
#[derive(Debug)]
pub struct Localized {
    pub bytes: Vec<u8>,
    /// Defined symbols made local.
    pub localized: usize,
    /// One name per init function entry, sorted by priority then by their order in the object: a
    /// function listed twice runs twice, as the module would have run it.
    pub constructors: Vec<String>,
}

/// Localizes `object` (a `wasm-ld -r` output) for fusing, keeping the symbols named in `keep`
/// global. Its constructors are renamed `{ctor_prefix}{n}`.
pub fn localize(object: &[u8], keep: &[&str], ctor_prefix: &str) -> Result<Localized, Error> {
    let header = object.get(..HEADER_LEN).ok_or(Error::NotWasm)?;
    if header.get(..4) != Some(MAGIC.as_slice()) {
        return Err(Error::NotWasm);
    }
    let mut out = header.to_vec();
    let mut sections = Cursor::new(object.get(HEADER_LEN..).unwrap_or_default());
    let mut linked = None;
    while !sections.is_empty() {
        let start = sections.pos;
        let id = sections.byte("section id")?;
        let body = sections.bytes_prefixed("section")?;
        let whole = sections.consumed_since(start);
        if id != CUSTOM_SECTION {
            out.extend_from_slice(whole);
            continue;
        }
        let mut c = Cursor::new(body);
        match c.name("custom section name")? {
            // Debug names only; `wasm-ld -r` can emit duplicate indices in it, and the linking
            // section carries the names the link needs.
            "name" => {}
            "linking" => {
                let (section, result) = rewrite_linking(c.rest(), keep, ctor_prefix)?;
                let mut payload = Vec::new();
                put_name(&mut payload, "linking");
                payload.extend_from_slice(&section);
                out.push(CUSTOM_SECTION);
                put_uleb(&mut out, len64(payload.len()));
                out.extend_from_slice(&payload);
                linked = Some(result);
            }
            _ => out.extend_from_slice(whole),
        }
    }
    let (localized, constructors) = linked.ok_or(Error::NotRelocatable)?;
    Ok(Localized { bytes: out, localized, constructors })
}

/// Wasm assembly (for clang's integrated assembler) defining `runner`, which calls each of
/// `constructors` in order.
pub fn constructors_runner_asm(runner: &str, constructors: &[String]) -> String {
    let mut asm = format!(
        "\t.section\t.text.{runner},\"\",@\n\t.globl\t{runner}\n\t.type\t{runner},@function\n"
    );
    let mut declared: Vec<&str> = Vec::new();
    for name in constructors {
        if !declared.contains(&name.as_str()) {
            declared.push(name);
            asm.push_str(&format!("\t.functype\t{name} () -> ()\n"));
        }
    }
    asm.push_str(&format!("{runner}:\n\t.functype\t{runner} () -> ()\n"));
    for name in constructors {
        asm.push_str(&format!("\tcall\t{name}\n"));
    }
    asm.push_str("\tend_function\n");
    asm
}

/// Rewrites a `linking` section's payload (after its name): returns the new payload, the count of
/// symbols localized, and the constructors' names in run order.
fn rewrite_linking(
    payload: &[u8],
    keep: &[&str],
    ctor_prefix: &str,
) -> Result<(Vec<u8>, (usize, Vec<String>)), Error> {
    let mut c = Cursor::new(payload);
    let version = c.uleb("linking version")?;
    if version != LINKING_VERSION {
        return Err(Error::LinkingVersion(version));
    }
    let mut subsections = Vec::new();
    while !c.is_empty() {
        let id = c.byte("linking subsection id")?;
        subsections.push((id, c.bytes_prefixed("linking subsection")?));
    }

    // Init functions, in the order they run: by priority, then as listed.
    let mut inits: Vec<(u64, usize, u64)> = Vec::new();
    for (id, body) in &subsections {
        if *id == INIT_FUNCS {
            let mut s = Cursor::new(body);
            for order in 0..s.count("init functions")? {
                let priority = s.uleb("init function priority")?;
                let symbol = s.uleb("init function symbol")?;
                inits.push((priority, order, symbol));
            }
        }
    }
    inits.sort_by_key(|&(priority, order, _)| (priority, order));
    let mut ctor_names: HashMap<u64, String> = HashMap::new();
    let mut constructors = Vec::with_capacity(inits.len());
    for (_, _, symbol) in &inits {
        let next = ctor_names.len();
        let name = ctor_names.entry(*symbol).or_insert_with(|| format!("{ctor_prefix}{next}"));
        constructors.push(name.clone());
    }

    let mut out = Vec::new();
    put_uleb(&mut out, LINKING_VERSION);
    let mut localized = 0;
    let mut renamed = HashSet::new();
    for (id, body) in subsections {
        let rewritten = match id {
            INIT_FUNCS => continue, // Run by the constructors' runner once the kernel is up.
            SEGMENT_INFO => rename_segments(body)?,
            SYMBOL_TABLE => {
                let (table, n, r) = rewrite_symbols(body, keep, &ctor_names)?;
                localized = n;
                renamed = r;
                table
            }
            _ => body.to_vec(),
        };
        out.push(id);
        put_uleb(&mut out, len64(rewritten.len()));
        out.extend_from_slice(&rewritten);
    }
    // An init function must name a function the table defines.
    if let Some(missing) = ctor_names.keys().filter(|i| !renamed.contains(*i)).min() {
        return Err(Error::Constructor(*missing));
    }
    Ok((out, (localized, constructors)))
}

/// Gives a non-standard data segment a `.data.uk_*` name, which the kit's linker script places
/// before `_end`; TLS segments keep theirs (their relocations name them), marked TLS.
fn rename_segments(body: &[u8]) -> Result<Vec<u8>, Error> {
    let mut c = Cursor::new(body);
    let count = c.count("segment info")?;
    let mut out = Vec::new();
    put_uleb(&mut out, len64(count));
    for _ in 0..count {
        let name = c.name("segment name")?;
        let align = c.uleb("segment alignment")?;
        let flags = c.uleb("segment flags")?;
        let tls =
            flags & SEGMENT_TLS != 0 || is_section(name, ".tdata") || is_section(name, ".tbss");
        let standard = [".data", ".rodata", ".bss"].iter().any(|s| is_section(name, s));
        if tls || standard {
            put_name(&mut out, name);
        } else {
            let clean: String = name
                .chars()
                .map(|ch| if ch.is_ascii_alphanumeric() || ch == '_' { ch } else { '_' })
                .collect();
            put_name(&mut out, &format!(".data.uk_{clean}"));
        }
        put_uleb(&mut out, align);
        put_uleb(&mut out, if tls { flags | SEGMENT_TLS } else { flags });
    }
    Ok(out)
}

fn is_section(name: &str, section: &str) -> bool {
    name.strip_prefix(section).is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
}

/// Localizes every defined symbol but those in `keep`, and renames constructors. Returns the new
/// table, the count localized and the symbol indices of the constructors renamed.
fn rewrite_symbols(
    body: &[u8],
    keep: &[&str],
    ctor_names: &HashMap<u64, String>,
) -> Result<(Vec<u8>, usize, HashSet<u64>), Error> {
    let mut c = Cursor::new(body);
    let count = c.count("symbol table")?;
    let mut out = Vec::new();
    put_uleb(&mut out, len64(count));
    let mut localized = 0usize;
    let mut renamed = HashSet::new();
    for index in 0..count {
        let kind = c.byte("symbol kind")?;
        let flags = c.uleb("symbol flags")?;
        let after_flags = c.pos;
        let undefined = flags & UNDEFINED != 0;
        let mut element = None;
        let name = match kind {
            SYM_FUNCTION | SYM_GLOBAL | SYM_TAG | SYM_TABLE => {
                element = Some(c.uleb("symbol index")?);
                if !undefined || flags & EXPLICIT_NAME != 0 {
                    Some(c.name("symbol name")?)
                } else {
                    None
                }
            }
            SYM_DATA => {
                let name = c.name("symbol name")?;
                if !undefined {
                    for what in ["data symbol segment", "data symbol offset", "data symbol size"] {
                        c.uleb(what)?;
                    }
                }
                Some(name)
            }
            SYM_SECTION => {
                c.uleb("section symbol")?;
                None
            }
            other => return Err(Error::SymbolKind(other)),
        };
        let rest = c.consumed_since(after_flags);

        let ctor = ctor_names.get(&len64(index)).filter(|_| kind == SYM_FUNCTION && !undefined);
        if let (Some(ctor), Some(element)) = (ctor, element) {
            // A constructor keeps its function, under the name its runner calls.
            out.push(kind);
            put_uleb(&mut out, 0);
            put_uleb(&mut out, element);
            put_name(&mut out, ctor);
            renamed.insert(len64(index));
            continue;
        }
        let local = !undefined && kind != SYM_SECTION && !name.is_some_and(|n| keep.contains(&n));
        out.push(kind);
        if local {
            put_uleb(&mut out, (flags & !BINDING_WEAK) | BINDING_LOCAL | VISIBILITY_HIDDEN);
            localized = localized.saturating_add(1);
        } else {
            put_uleb(&mut out, flags);
        }
        out.extend_from_slice(rest);
    }
    Ok((out, localized, renamed))
}

/// Reads LEB128 values, names and length-prefixed byte runs, refusing what runs past its end.
struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Cursor { bytes, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn rest(&self) -> &'a [u8] {
        self.bytes.get(self.pos..).unwrap_or_default()
    }

    fn consumed_since(&self, start: usize) -> &'a [u8] {
        self.bytes.get(start..self.pos).unwrap_or_default()
    }

    fn byte(&mut self, what: &'static str) -> Result<u8, Error> {
        let b = *self.bytes.get(self.pos).ok_or(Error::Truncated(what))?;
        self.pos = self.pos.checked_add(1).ok_or(Error::Truncated(what))?;
        Ok(b)
    }

    /// An unsigned LEB128 value of at most 64 bits. Padded encodings are read; one whose payload
    /// doesn't fit 64 bits is refused rather than cut down to a different value.
    fn uleb(&mut self, what: &'static str) -> Result<u64, Error> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let b = self.byte(what)?;
            // The tenth byte holds bit 63 alone: any higher payload bit would be lost.
            if shift == 63 && b & 0x7e != 0 {
                return Err(Error::Overflow(what));
            }
            value |= u64::from(b & 0x7f).checked_shl(shift).ok_or(Error::Overflow(what))?;
            if b & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(Error::Overflow(what))
    }

    /// A count of entries, each at least a byte long: past what is left, it can't be.
    fn count(&mut self, what: &'static str) -> Result<usize, Error> {
        let n = usize::try_from(self.uleb(what)?).map_err(|_| Error::Truncated(what))?;
        if n > self.bytes.len().saturating_sub(self.pos) {
            return Err(Error::Truncated(what));
        }
        Ok(n)
    }

    fn bytes_prefixed(&mut self, what: &'static str) -> Result<&'a [u8], Error> {
        let len = usize::try_from(self.uleb(what)?).map_err(|_| Error::Truncated(what))?;
        let end = self.pos.checked_add(len).ok_or(Error::Truncated(what))?;
        let run = self.bytes.get(self.pos..end).ok_or(Error::Truncated(what))?;
        self.pos = end;
        Ok(run)
    }

    fn name(&mut self, what: &'static str) -> Result<&'a str, Error> {
        std::str::from_utf8(self.bytes_prefixed(what)?).map_err(|_| Error::Truncated(what))
    }
}

fn len64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn put_uleb(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let b = (value & 0x7f) as u8;
        value = value.checked_shr(7).unwrap_or(0);
        if value == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn put_name(out: &mut Vec<u8>, name: &str) {
    put_uleb(out, len64(name.len()));
    out.extend_from_slice(name.as_bytes());
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    /// A relocatable object holding only a `linking` section with these subsections.
    fn object(subsections: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let mut payload = Vec::new();
        put_name(&mut payload, "linking");
        put_uleb(&mut payload, LINKING_VERSION);
        for (id, body) in subsections {
            payload.push(*id);
            put_uleb(&mut payload, len64(body.len()));
            payload.extend_from_slice(body);
        }
        let mut obj = b"\0asm\x01\0\0\0".to_vec();
        obj.push(CUSTOM_SECTION);
        put_uleb(&mut obj, len64(payload.len()));
        obj.extend_from_slice(&payload);
        obj
    }

    fn function(flags: u64, index: u64, name: &str) -> Vec<u8> {
        let mut s = vec![SYM_FUNCTION];
        put_uleb(&mut s, flags);
        put_uleb(&mut s, index);
        put_name(&mut s, name);
        s
    }

    fn table(symbols: &[Vec<u8>]) -> (u8, Vec<u8>) {
        let mut body = Vec::new();
        put_uleb(&mut body, len64(symbols.len()));
        symbols.iter().for_each(|s| body.extend_from_slice(s));
        (SYMBOL_TABLE, body)
    }

    fn inits(entries: &[(u64, u64)]) -> (u8, Vec<u8>) {
        let mut body = Vec::new();
        put_uleb(&mut body, len64(entries.len()));
        for (priority, symbol) in entries {
            put_uleb(&mut body, *priority);
            put_uleb(&mut body, *symbol);
        }
        (INIT_FUNCS, body)
    }

    /// Each symbol's (flags, name), read back from a localized object.
    fn symbols(obj: &[u8]) -> Vec<(u64, String)> {
        let mut c = Cursor::new(&obj[HEADER_LEN..]);
        c.byte("id").unwrap();
        let mut s = Cursor::new(c.bytes_prefixed("section").unwrap());
        assert_eq!(s.name("name").unwrap(), "linking");
        s.uleb("version").unwrap();
        let mut found = Vec::new();
        while !s.is_empty() {
            let id = s.byte("id").unwrap();
            let body = s.bytes_prefixed("sub").unwrap();
            assert_ne!(id, INIT_FUNCS, "init functions must be gone");
            if id == SYMBOL_TABLE {
                let mut t = Cursor::new(body);
                for _ in 0..t.count("n").unwrap() {
                    assert_eq!(t.byte("kind").unwrap(), SYM_FUNCTION);
                    let flags = t.uleb("flags").unwrap();
                    t.uleb("index").unwrap();
                    found.push((flags, t.name("name").unwrap().to_owned()));
                }
            }
        }
        found
    }

    #[test]
    fn localizes_defined_symbols_but_the_entry_and_leaves_undefined_ones() {
        let obj = object(&[table(&[
            function(0, 0, "kw_unikernel_entry"),
            function(BINDING_WEAK, 1, "memcpy"),
            function(UNDEFINED | EXPLICIT_NAME, 0, "kw_uk_syscall"),
        ])]);
        let out = localize(&obj, &["kw_unikernel_entry"], "__uk_user_ctor_").unwrap();
        assert_eq!(out.localized, 1);
        assert_eq!(
            symbols(&out.bytes),
            [
                (0, "kw_unikernel_entry".to_owned()),
                (BINDING_LOCAL | VISIBILITY_HIDDEN, "memcpy".to_owned()),
                (UNDEFINED | EXPLICIT_NAME, "kw_uk_syscall".to_owned()),
            ]
        );
    }

    #[test]
    fn defers_constructors_by_priority_then_order_and_runs_a_repeat_twice() {
        let obj = object(&[
            table(&[function(0, 0, "late"), function(0, 1, "early"), function(0, 2, "plain")]),
            inits(&[(200, 0), (100, 1), (200, 2), (65535, 1)]),
        ]);
        let out = localize(&obj, &[], "c").unwrap();
        assert_eq!(out.constructors, ["c0", "c1", "c2", "c0"]);
        assert_eq!(
            symbols(&out.bytes),
            [(0, "c1".to_owned()), (0, "c0".to_owned()), (0, "c2".to_owned())]
        );
        let asm = constructors_runner_asm("__uk_run_user_ctors", &out.constructors);
        let calls: Vec<&str> = asm.lines().filter_map(|l| l.strip_prefix("\tcall\t")).collect();
        assert_eq!(calls, ["c0", "c1", "c2", "c0"]);
        assert_eq!(asm.matches(".functype\tc0 ").count(), 1);
    }

    #[test]
    fn refuses_a_constructor_that_is_not_a_defined_function() {
        let obj = object(&[table(&[function(UNDEFINED, 0, "x")]), inits(&[(0, 0)])]);
        assert_eq!(localize(&obj, &[], "c").unwrap_err(), Error::Constructor(0));
        let obj = object(&[table(&[function(0, 0, "x")]), inits(&[(0, 7)])]);
        assert_eq!(localize(&obj, &[], "c").unwrap_err(), Error::Constructor(7));
        // The one missing is named, not the lowest of them all.
        let obj = object(&[table(&[function(0, 0, "x")]), inits(&[(0, 0), (0, 7)])]);
        assert_eq!(localize(&obj, &[], "c").unwrap_err(), Error::Constructor(7));
    }

    #[test]
    fn renames_custom_data_segments_and_keeps_tls_ones() {
        let mut body = Vec::new();
        let segments =
            [(".rodata.x", 0), ("__llvm_prf_cnts", 0), (".tbss.t", 0), ("custom", SEGMENT_TLS)];
        put_uleb(&mut body, len64(segments.len()));
        for (name, flags) in segments {
            put_name(&mut body, name);
            put_uleb(&mut body, 3);
            put_uleb(&mut body, flags);
        }
        let out = rename_segments(&body).unwrap();
        let mut c = Cursor::new(&out);
        let mut got = Vec::new();
        for _ in 0..c.count("n").unwrap() {
            let name = c.name("name").unwrap().to_owned();
            c.uleb("align").unwrap();
            got.push((name, c.uleb("flags").unwrap()));
        }
        assert_eq!(
            got,
            [
                (".rodata.x".to_owned(), 0),
                (".data.uk___llvm_prf_cnts".to_owned(), 0),
                (".tbss.t".to_owned(), SEGMENT_TLS),
                ("custom".to_owned(), SEGMENT_TLS),
            ]
        );
    }

    #[test]
    fn refuses_malformed_objects_without_panicking() {
        let good = object(&[table(&[function(0, 0, "f")]), inits(&[(0, 0)])]);
        assert!(localize(&good, &[], "c").is_ok());
        // Every truncation of a good object, and every single-byte corruption, is refused or
        // read, never a panic.
        for len in 0..good.len() {
            let _ = localize(&good[..len], &[], "c");
        }
        for at in 0..good.len() {
            for b in [0x00, 0x01, 0x7f, 0x80, 0xff] {
                let mut bad = good.clone();
                bad[at] = b;
                let _ = localize(&bad, &[], "c");
            }
        }
        assert_eq!(localize(b"\0asm", &[], "c").unwrap_err(), Error::NotWasm);
        assert_eq!(localize(b"\0asm\x01\0\0\0", &[], "c").unwrap_err(), Error::NotRelocatable);
        // A count past the bytes left, and a LEB128 run with no end.
        let mut huge = Vec::new();
        put_uleb(&mut huge, u64::MAX);
        assert!(localize(&object(&[(SYMBOL_TABLE, huge)]), &[], "c").is_err());
        assert!(localize(&object(&[(SYMBOL_TABLE, vec![0x80; 11])]), &[], "c").is_err());
        // u64::MAX's own encoding is read; one bit past it, or a byte past ten, is refused.
        let mut max = Vec::new();
        put_uleb(&mut max, u64::MAX);
        assert_eq!(Cursor::new(&max).uleb("v"), Ok(u64::MAX));
        let mut past = max.clone();
        past[9] = 0x02;
        assert_eq!(Cursor::new(&past).uleb("v"), Err(Error::Overflow("v")));
        let padded = [0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00];
        assert_eq!(Cursor::new(&padded).uleb("v"), Ok(1));
        assert_eq!(Cursor::new(&[0x80; 10]).uleb("v"), Err(Error::Overflow("v")));
    }
}
