// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Pure-Rust `kwtty` client over `AF_VSOCK` port 1022 (`guest/src/kwtty.c`).
//!
//! Provides:
//! - [`exec_via_stream`]: runs a guest program with stdin/stdout/stderr pipes (`TTY_OPT_PIPES`).
//! - [`connect_tcp_via_stream`]: connects directly to `127.0.0.1:<port>` inside the guest (`TTY_OPT_CONNECT`).

use crate::vsock::VsockStream;
use anyhow::{Context, Result, bail, ensure};
use std::time::Instant;

pub const TTY_PORT: u32 = 1022;
const TTY_VERSION: u16 = 1;
const TTY_HEADER_SIZE: usize = 4;
const TTY_MAX_WRITE: usize = 4096;
const TTY_MAX_PAYLOAD: usize = 0xffff;
const TTY_FLAG_CRITICAL: u8 = 1;
const TTY_OPT_CRITICAL: u8 = 0x80;

const TTY_OPEN: u8 = 1;
const TTY_DATA: u8 = 2;
const TTY_EOF: u8 = 7;

const TTY_OPENED: u8 = 1;
const TTY_EXIT: u8 = 4;
const TTY_ERROR: u8 = 5;
const TTY_STDERR: u8 = 8;

const TTY_OPT_ARG: u8 = 3;
const TTY_OPT_PIPES: u8 = 5;
const TTY_OPT_CONNECT: u8 = 6;
const TTY_OPT_USER: u8 = 7;

const MAX_OUTPUT_BYTES: usize = 64 * 1024 * 1024;

/// Output and exit status from running a command inside the guest via `kwtty`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecOutput {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl ExecOutput {
    pub fn stdout_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    pub fn stderr_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }

    pub fn success(&self) -> bool {
        self.exit_code == Some(0) && self.signal.is_none()
    }
}

pub fn encode_frame(frame_type: u8, flags: u8, payload: &[u8]) -> Result<Vec<u8>> {
    ensure!(payload.len() <= TTY_MAX_PAYLOAD, "kwtty payload too large ({} bytes)", payload.len());
    let mut out = Vec::with_capacity(TTY_HEADER_SIZE + payload.len());
    out.push(frame_type);
    out.push(flags);
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

fn push_tlv(out: &mut Vec<u8>, tag: u8, value: &[u8]) -> Result<()> {
    ensure!(value.len() <= TTY_MAX_PAYLOAD, "kwtty TLV value too large ({} bytes)", value.len());
    out.push(tag);
    out.extend_from_slice(&(value.len() as u16).to_le_bytes());
    out.extend_from_slice(value);
    Ok(())
}

pub fn encode_open_pipes(program: &str, args: &[&str]) -> Result<Vec<u8>> {
    ensure!(!program.is_empty() && !program.contains('\0'), "kwtty program name invalid");
    let mut payload = Vec::new();
    payload.extend_from_slice(&TTY_VERSION.to_le_bytes());
    // rows=24, cols=80, xpixel=0, ypixel=0
    payload.extend_from_slice(&24u16.to_le_bytes());
    payload.extend_from_slice(&80u16.to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes());

    push_tlv(&mut payload, TTY_OPT_ARG | TTY_OPT_CRITICAL, program.as_bytes())?;
    for a in args {
        ensure!(!a.contains('\0'), "kwtty argument contains NUL");
        push_tlv(&mut payload, TTY_OPT_ARG | TTY_OPT_CRITICAL, a.as_bytes())?;
    }
    push_tlv(&mut payload, TTY_OPT_PIPES | TTY_OPT_CRITICAL, &[])?;
    // Request root (empty user on base shell is root; explicit "root" is non-critical).
    push_tlv(&mut payload, TTY_OPT_USER, b"root")?;

    encode_frame(TTY_OPEN, 0, &payload)
}

pub fn encode_open_connect(tcp_port: u16) -> Result<Vec<u8>> {
    ensure!(tcp_port != 0, "kwtty CONNECT port must be non-zero");
    let mut payload = Vec::new();
    payload.extend_from_slice(&TTY_VERSION.to_le_bytes());
    payload.extend_from_slice(&24u16.to_le_bytes());
    payload.extend_from_slice(&80u16.to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes());
    push_tlv(&mut payload, TTY_OPT_CONNECT | TTY_OPT_CRITICAL, &tcp_port.to_le_bytes())?;
    encode_frame(TTY_OPEN, 0, &payload)
}

struct FrameReader {
    buf: Vec<u8>,
    pos: usize,
}

impl FrameReader {
    fn new() -> Self {
        Self { buf: Vec::new(), pos: 0 }
    }

    fn read_frame(
        &mut self,
        stream: &VsockStream,
        deadline: Option<Instant>,
    ) -> Result<Option<(u8, u8, Vec<u8>)>> {
        loop {
            let avail = self.buf.len() - self.pos;
            if avail >= TTY_HEADER_SIZE {
                let hdr = &self.buf[self.pos..self.pos + TTY_HEADER_SIZE];
                let frame_type = hdr[0];
                let flags = hdr[1];
                let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
                if avail >= TTY_HEADER_SIZE + len {
                    let payload = self.buf
                        [self.pos + TTY_HEADER_SIZE..self.pos + TTY_HEADER_SIZE + len]
                        .to_vec();
                    self.pos += TTY_HEADER_SIZE + len;
                    if self.pos >= 4096 && self.pos * 2 >= self.buf.len() {
                        self.buf.drain(..self.pos);
                        self.pos = 0;
                    }
                    return Ok(Some((frame_type, flags, payload)));
                }
            }
            let mut tmp = [0u8; 8192];
            let n = stream.read_timeout(&mut tmp, deadline).context("reading kwtty frame")?;
            if n == 0 {
                if self.buf.len() > self.pos {
                    bail!("kwtty truncated frame at EOF");
                }
                return Ok(None);
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }

    fn into_remaining(self) -> Vec<u8> {
        self.buf[self.pos..].to_vec()
    }
}

/// Runs `program` + `args` over a freshly connected `kwtty` `VsockStream`.
pub fn exec_via_stream(
    stream: VsockStream,
    program: &str,
    args: &[&str],
    input: Option<&[u8]>,
    deadline: Option<Instant>,
) -> Result<ExecOutput> {
    let open = encode_open_pipes(program, args)?;
    stream.write_all_timeout(&open, deadline).context("sending kwtty OPEN")?;

    let mut reader = FrameReader::new();
    // Wait for OPENED or ERROR.
    loop {
        let Some((ftype, flags, payload)) = reader.read_frame(&stream, deadline)? else {
            bail!("kwtty connection closed before OPENED");
        };
        match ftype {
            TTY_OPENED => break,
            TTY_ERROR => {
                bail!("kwtty error: {}", String::from_utf8_lossy(&payload));
            }
            _ if (flags & TTY_FLAG_CRITICAL) != 0 => {
                bail!("kwtty unexpected critical frame {ftype} before OPENED");
            }
            _ => {}
        }
    }

    // Stream stdin (if any) in 4 KiB DATA frames, then send EOF.
    if let Some(bytes) = input {
        for chunk in bytes.chunks(TTY_MAX_WRITE) {
            let frame = encode_frame(TTY_DATA, 0, chunk)?;
            stream.write_all_timeout(&frame, deadline).context("writing kwtty stdin DATA")?;
        }
    }
    let eof = encode_frame(TTY_EOF, 0, &[])?;
    stream.write_all_timeout(&eof, deadline).context("sending kwtty EOF")?;

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    loop {
        let Some((ftype, flags, payload)) = reader.read_frame(&stream, deadline)? else {
            bail!("kwtty connection closed before EXIT");
        };
        match ftype {
            TTY_DATA => {
                ensure!(
                    stdout.len().saturating_add(payload.len()) <= MAX_OUTPUT_BYTES,
                    "kwtty stdout exceeded max buffer"
                );
                stdout.extend_from_slice(&payload);
            }
            TTY_STDERR => {
                ensure!(
                    stderr.len().saturating_add(payload.len()) <= MAX_OUTPUT_BYTES,
                    "kwtty stderr exceeded max buffer"
                );
                stderr.extend_from_slice(&payload);
            }
            TTY_EXIT => {
                ensure!(payload.len() >= 2, "kwtty EXIT payload truncated");
                let how = payload[0];
                let code = i32::from(payload[1]);
                let (exit_code, signal) =
                    if how == 0 { (Some(code), None) } else { (None, Some(code)) };
                stream.close();
                return Ok(ExecOutput { exit_code, signal, stdout, stderr });
            }
            TTY_ERROR => {
                bail!("kwtty remote error: {}", String::from_utf8_lossy(&payload));
            }
            _ if (flags & TTY_FLAG_CRITICAL) != 0 => {
                bail!("kwtty unknown critical frame {ftype}");
            }
            _ => {}
        }
    }
}

/// Switches a freshly connected `kwtty` `VsockStream` into a raw TCP stream to
/// `127.0.0.1:<tcp_port>` inside the guest (`TTY_OPT_CONNECT`).
pub fn connect_tcp_via_stream(
    stream: VsockStream,
    tcp_port: u16,
    deadline: Option<Instant>,
) -> Result<VsockStream> {
    let open = encode_open_connect(tcp_port)?;
    stream.write_all_timeout(&open, deadline).context("sending kwtty CONNECT OPEN")?;

    let mut reader = FrameReader::new();
    loop {
        let Some((ftype, flags, payload)) = reader.read_frame(&stream, deadline)? else {
            bail!("kwtty CONNECT closed before OPENED");
        };
        match ftype {
            TTY_OPENED => {
                let trailing = reader.into_remaining();
                if !trailing.is_empty() {
                    stream.unread_prefix(&trailing);
                }
                return Ok(stream);
            }
            TTY_ERROR => {
                bail!(
                    "kwtty CONNECT 127.0.0.1:{tcp_port} failed: {}",
                    String::from_utf8_lossy(&payload)
                );
            }
            _ if (flags & TTY_FLAG_CRITICAL) != 0 => {
                bail!("kwtty CONNECT unexpected critical frame {ftype}");
            }
            _ => {}
        }
    }
}
