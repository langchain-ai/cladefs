// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The DNS messages the VMM's resolver reads and writes (RFC 1035): it
//! takes a standard query with one question from the guest and answers it.
//! The guest writes these bytes, so the parser trusts nothing in them.

use std::net::Ipv4Addr;

pub(crate) const TYPE_A: u16 = 1;
pub(crate) const CLASS_IN: u16 = 1;
const HEADER_LEN: usize = 12;
/// The most a reply over UDP may be without EDNS (RFC 1035, 4.2.1).
const MAX_UDP: usize = 512;
/// An answer: a pointer to the question's name, type, class, TTL, length
/// and an IPv4 address.
const ANSWER_LEN: usize = 16;

/// Response codes (RFC 1035, 4.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Rcode {
    NoError = 0,
    FormErr = 1,
    ServFail = 2,
    NxDomain = 3,
    NotImp = 4,
    Refused = 5,
}

/// A query: its header fields that the reply echoes, and its question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Query {
    pub(crate) id: u16,
    /// Recursion desired, echoed.
    pub(crate) rd: bool,
    /// The name asked, lowercase, without the root's trailing dot.
    pub(crate) name: String,
    pub(crate) qtype: u16,
    pub(crate) qclass: u16,
    /// The question as it came, echoed in the reply.
    question: Vec<u8>,
}

/// Why a message is not a query this server answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Invalid {
    /// Not worth a reply: too short for a header, or itself a response.
    Drop,
    /// Answer with this code and no question.
    Reply { id: u16, rd: bool, rcode: Rcode },
}

/// Parses a query: a standard query (opcode 0) holding exactly one
/// question, whose name is a hostname (letters, digits, `-`, `_`).
/// Additional records (an EDNS OPT) are ignored.
pub(crate) fn parse_query(msg: &[u8]) -> Result<Query, Invalid> {
    if msg.len() < HEADER_LEN {
        return Err(Invalid::Drop);
    }
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if flags & 0x8000 != 0 {
        return Err(Invalid::Drop);
    }
    let rd = flags & 0x0100 != 0;
    let reply = |rcode| Err(Invalid::Reply { id, rd, rcode });
    let opcode = (flags >> 11) & 0xf;
    if opcode != 0 {
        return reply(Rcode::NotImp);
    }
    let count = |i: usize| u16::from_be_bytes([msg[i], msg[i + 1]]);
    let (qdcount, ancount, nscount) = (count(4), count(6), count(8));
    if qdcount != 1 || ancount != 0 || nscount != 0 {
        return reply(Rcode::FormErr);
    }
    let mut at = HEADER_LEN;
    let mut name = String::new();
    loop {
        let Some(&len) = msg.get(at) else {
            return reply(Rcode::FormErr);
        };
        at += 1;
        if len == 0 {
            break;
        }
        // No compression pointers (0xc0) or extended label types in a
        // question: a query has no earlier name to point to.
        if len > 63 {
            return reply(Rcode::FormErr);
        }
        let Some(label) = msg.get(at..at + usize::from(len)) else {
            return reply(Rcode::FormErr);
        };
        at += usize::from(len);
        if !label.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_') {
            return reply(Rcode::Refused);
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.extend(label.iter().map(|b| b.to_ascii_lowercase() as char));
        // A name is at most 255 bytes in wire format (RFC 1035, 2.3.4).
        if at - HEADER_LEN > 255 {
            return reply(Rcode::FormErr);
        }
    }
    let Some(tail) = msg.get(at..at + 4) else {
        return reply(Rcode::FormErr);
    };
    let qtype = u16::from_be_bytes([tail[0], tail[1]]);
    let qclass = u16::from_be_bytes([tail[2], tail[3]]);
    at += 4;
    if name.is_empty() {
        return reply(Rcode::Refused);
    }
    Ok(Query { id, rd, name, qtype, qclass, question: msg[HEADER_LEN..at].to_vec() })
}

fn header(id: u16, rd: bool, rcode: Rcode, qdcount: u16, ancount: u16) -> Vec<u8> {
    // QR (a response), RD echoed, RA (recursion is available).
    let flags: u16 = 0x8000 | if rd { 0x0100 } else { 0 } | 0x0080 | rcode as u16;
    let mut out = Vec::with_capacity(MAX_UDP);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&qdcount.to_be_bytes());
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&[0; 4]);
    out
}

/// The reply to `invalid`, if it gets one.
pub(crate) fn error_reply(invalid: Invalid) -> Option<Vec<u8>> {
    match invalid {
        Invalid::Drop => None,
        Invalid::Reply { id, rd, rcode } => Some(header(id, rd, rcode, 0, 0)),
    }
}

/// The reply to `q`: `rcode`, and with it as many of `addrs` as A records
/// as fit in a UDP message, each with `ttl` seconds.
pub(crate) fn reply(q: &Query, rcode: Rcode, addrs: &[Ipv4Addr], ttl: u32) -> Vec<u8> {
    let room = (MAX_UDP - HEADER_LEN - q.question.len()) / ANSWER_LEN;
    let addrs = &addrs[..addrs.len().min(room)];
    let mut out = header(q.id, q.rd, rcode, 1, addrs.len() as u16);
    out.extend_from_slice(&q.question);
    for addr in addrs {
        // The name: a pointer to the question's, right after the header.
        out.extend_from_slice(&(0xc000 | HEADER_LEN as u16).to_be_bytes());
        out.extend_from_slice(&TYPE_A.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&addr.octets());
    }
    out
}

/// A query as a stub resolver sends it, for tests and fuzz seeds.
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn query_bytes(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&0x0100u16.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&[0; 6]);
    for label in name.split('.') {
        msg.push(label.len() as u8);
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0);
    msg.extend_from_slice(&qtype.to_be_bytes());
    msg.extend_from_slice(&CLASS_IN.to_be_bytes());
    msg
}
