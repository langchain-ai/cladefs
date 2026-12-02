// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Minimal async HTTP/1.1 client over a Unix domain socket for Firecracker's local REST API.
//!
//! Firecracker's `micro_http` server uses HTTP/1.1 keep-alive even when `Connection: close` is
//! sent, so [`send_raw`] frames each response by its status code (`204 No Content`),
//! `Content-Length`, or `Transfer-Encoding: chunked` rather than waiting for EOF.
#![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::io;
use std::path::Path;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;
use tonic::Status;

/// Maximum Firecracker API response size we will buffer (4 MiB).
const MAX_RESPONSE_BYTES: usize = 4 << 20;

/// Response from a Firecracker API request.
#[derive(Debug)]
pub(crate) struct Response {
    pub(crate) status: u16,
    pub(crate) body: Vec<u8>,
}

/// Sends an HTTP/1.1 request (`GET`, `PUT`, or `PATCH`) with an optional JSON body to Firecracker's
/// Unix API socket.
pub(crate) async fn request<T: Serialize + ?Sized>(
    socket: &Path,
    method: &str,
    path: &str,
    body: Option<&T>,
    timeout: Duration,
) -> Result<Option<Value>, Status> {
    let raw_body = match body {
        Some(v) => serde_json::to_vec(v)
            .map_err(|e| Status::internal(format!("encoding Firecracker {method} {path}: {e}")))?,
        None => Vec::new(),
    };
    let resp = tokio::time::timeout(timeout, send_raw(socket, method, path, &raw_body))
        .await
        .map_err(|_| {
            Status::deadline_exceeded(format!(
                "Firecracker {method} {path} timed out after {}s",
                timeout.as_secs()
            ))
        })?
        .map_err(|e| {
            Status::failed_precondition(format!("Firecracker {method} {path} I/O error: {e}"))
        })?;
    if resp.status >= 300 {
        let msg = extract_fault_message(&resp.body);
        let code = match resp.status {
            400 => tonic::Code::InvalidArgument,
            404 => tonic::Code::NotFound,
            409 | 412 => tonic::Code::FailedPrecondition,
            _ => tonic::Code::FailedPrecondition,
        };
        return Err(Status::new(
            code,
            format!("Firecracker {method} {path} returned HTTP {}: {msg}", resp.status),
        ));
    }
    if resp.body.is_empty() {
        return Ok(None);
    }
    let parsed: Value = serde_json::from_slice(&resp.body).map_err(|e| {
        Status::internal(format!(
            "parsing Firecracker {method} {path} response JSON: {e} ({})",
            String::from_utf8_lossy(&resp.body)
        ))
    })?;
    Ok(Some(parsed))
}

fn extract_fault_message(body: &[u8]) -> String {
    if let Ok(val) = serde_json::from_slice::<Value>(body) {
        if let Some(msg) = val.get("fault_message").and_then(Value::as_str) {
            return msg.to_owned();
        }
        if let Some(msg) = val.get("error").and_then(Value::as_str) {
            return msg.to_owned();
        }
    }
    let text = String::from_utf8_lossy(body).trim().to_owned();
    if text.is_empty() { "empty response body".into() } else { text }
}

struct ParsedHeaders {
    status: u16,
    header_end: usize,
    chunked: bool,
    content_length: Option<usize>,
}

fn parse_headers(raw: &[u8]) -> io::Result<Option<ParsedHeaders>> {
    let Some(header_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(None);
    };
    let header_bytes = raw
        .get(..header_end)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "header slice out of bounds"))?;
    let header_str = std::str::from_utf8(header_bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty HTTP status line"))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("bad HTTP status line: {status_line:?}"),
            )
        })?;
    let mut chunked = false;
    let mut content_length = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            } else if k.eq_ignore_ascii_case("content-length") {
                let parsed = v.parse::<usize>().map_err(|e| {
                    io::Error::new(io::ErrorKind::InvalidData, format!("bad Content-Length: {e}"))
                })?;
                if parsed > MAX_RESPONSE_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("Content-Length {parsed} exceeds limit {MAX_RESPONSE_BYTES}"),
                    ));
                }
                content_length = Some(parsed);
            }
        }
    }
    Ok(Some(ParsedHeaders { status, header_end, chunked, content_length }))
}

/// Attempts to decode a complete chunked body; returns `Ok(None)` if more bytes are needed.
fn try_decode_chunked(mut input: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let (len_bytes, after_len) = input
            .split_at_checked(crlf)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "chunk header split"))?;
        let (_, rest) = after_len
            .split_at_checked(2)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "chunk CRLF split"))?;
        let len_str = std::str::from_utf8(len_bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let len = usize::from_str_radix(len_str, 16)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if len > MAX_RESPONSE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("HTTP chunk length {len} exceeds limit {MAX_RESPONSE_BYTES}"),
            ));
        }
        let next_total =
            out.len().checked_add(len).filter(|&n| n <= MAX_RESPONSE_BYTES).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP chunked response exceeds maximum body size",
                )
            })?;
        input = rest;
        if len == 0 {
            let Some((trailer_term, _)) = input.split_at_checked(2) else {
                return Ok(None);
            };
            if trailer_term != b"\r\n" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed HTTP chunked terminator (missing CRLF)",
                ));
            }
            return Ok(Some(out));
        }
        let Some(need) = len.checked_add(2) else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP chunk length overflow"));
        };
        let Some((chunk_and_crlf, remaining)) = input.split_at_checked(need) else {
            return Ok(None);
        };
        let Some((data, delim)) = chunk_and_crlf.split_at_checked(len) else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP chunk slice mismatch"));
        };
        if delim != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed HTTP chunk delimiter (missing CRLF)",
            ));
        }
        out.reserve(next_total.saturating_sub(out.len()));
        out.extend_from_slice(data);
        input = remaining;
    }
}

fn try_finish_response(raw: &[u8], eof: bool) -> io::Result<Option<Response>> {
    let Some(hdrs) = parse_headers(raw)? else {
        if eof {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP response"));
        }
        return Ok(None);
    };
    let body_start = hdrs
        .header_end
        .checked_add(4)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "header offset overflow"))?;
    let rest = raw
        .get(body_start..)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP header end"))?;
    if hdrs.status == 204 || hdrs.status == 304 || (100..200).contains(&hdrs.status) {
        return Ok(Some(Response { status: hdrs.status, body: Vec::new() }));
    }
    if hdrs.chunked {
        if let Some(body) = try_decode_chunked(rest)? {
            return Ok(Some(Response { status: hdrs.status, body }));
        }
        if eof {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated HTTP chunked body"));
        }
        return Ok(None);
    }
    if let Some(len) = hdrs.content_length {
        if let Some(body) = rest.get(..len) {
            return Ok(Some(Response { status: hdrs.status, body: body.to_vec() }));
        }
        if eof {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated HTTP response body",
            ));
        }
        return Ok(None);
    }
    if eof {
        return Ok(Some(Response { status: hdrs.status, body: rest.to_vec() }));
    }
    Ok(None)
}

async fn send_raw(socket: &Path, method: &str, path: &str, body: &[u8]) -> io::Result<Response> {
    let mut stream = UnixStream::connect(socket).await?;
    let mut req = Vec::with_capacity(body.len().saturating_add(256));
    req.extend_from_slice(
        format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nConnection: close\r\n"
        )
        .as_bytes(),
    );
    if !body.is_empty() {
        req.extend_from_slice(
            format!("Content-Type: application/json\r\nContent-Length: {}\r\n", body.len())
                .as_bytes(),
        );
    }
    req.extend_from_slice(b"\r\n");
    req.extend_from_slice(body);
    stream.write_all(&req).await?;
    stream.flush().await?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return try_finish_response(&raw, true)?.ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "empty HTTP response")
            });
        }
        if raw.len().saturating_add(n) > MAX_RESPONSE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Firecracker HTTP response exceeded limit",
            ));
        }
        let read_slice = chunk
            .get(..n)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short read slice"))?;
        raw.extend_from_slice(read_slice);
        if let Some(resp) = try_finish_response(&raw, false)? {
            return Ok(resp);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    #[test]
    fn parses_plain_and_chunked_responses() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
        let r = try_finish_response(plain, false).unwrap().unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, br#"{"ok":true}"#);

        let no_content = b"HTTP/1.1 204 No Content\r\n\r\n";
        let r = try_finish_response(no_content, false).unwrap().unwrap();
        assert_eq!(r.status, 204);
        assert!(r.body.is_empty());

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"a\":\r\n2\r\n1}\r\n0\r\n\r\n";
        let r = try_finish_response(chunked, false).unwrap().unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, br#"{"a":1}"#);
    }

    #[test]
    fn rejects_malformed_and_overflowing_chunks() {
        // Chunk length that would overflow `len + 2`.
        let overflow = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n";
        assert!(try_finish_response(overflow, false).is_err());

        // Chunk length past MAX_RESPONSE_BYTES.
        let huge = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n500000\r\n";
        assert!(try_finish_response(huge, false).is_err());

        // Bad chunk delimiter (missing CRLF after chunk payload).
        let bad_delim = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabXX0\r\n\r\n";
        assert!(try_finish_response(bad_delim, false).is_err());

        // Bad zero-chunk terminator.
        let bad_term = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nXX";
        assert!(try_finish_response(bad_term, false).is_err());

        // Oversized Content-Length.
        let huge_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\n";
        assert!(try_finish_response(huge_cl, false).is_err());
    }

    #[tokio::test]
    async fn does_not_hang_on_keep_alive_204() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("fc.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = conn.read(&mut buf).await;
            conn.write_all(b"HTTP/1.1 204 No Content\r\nServer: Firecracker\r\n\r\n")
                .await
                .unwrap();
            // Intentionally keep connection open (like Firecracker's micro_http).
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let resp = request::<serde_json::Value>(
            &sock,
            "PUT",
            "/machine-config",
            Some(&serde_json::json!({"vcpu_count": 1})),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert!(resp.is_none());
        server.abort();
    }

    #[test]
    fn extracts_firecracker_fault_message() {
        assert_eq!(
            extract_fault_message(br#"{"fault_message":"Invalid kernel"}"#),
            "Invalid kernel"
        );
        assert_eq!(extract_fault_message(br#"{"error":"persist failed"}"#), "persist failed");
    }
}
