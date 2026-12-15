// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The DNS messages the VMM's resolver reads and writes (RFC 1035): it
//! takes a standard query with one question from the guest and answers it.
//! The guest writes these bytes, so the parser trusts nothing in them.

use std::net::Ipv4Addr;

use super::policy::{MAX_LABEL_LEN, MAX_NAME_LEN, is_label_byte};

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
/// question, whose name is a hostname (letters, digits, `-`, `_`) within
/// the bounds that every name the network holds keeps to
/// ([`normalize_name`](super::policy::normalize_name)). Additional records
/// (an EDNS OPT) are ignored.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub(crate) fn parse_query(msg: &[u8]) -> Result<Query, Invalid> {
    let Some((header, mut rest)) = msg.split_first_chunk::<HEADER_LEN>() else {
        return Err(Invalid::Drop);
    };
    let [id0, id1, flags0, flags1, qd0, qd1, an0, an1, ns0, ns1, _, _] = *header;
    let id = u16::from_be_bytes([id0, id1]);
    let flags = u16::from_be_bytes([flags0, flags1]);
    if flags & 0x8000 != 0 {
        return Err(Invalid::Drop);
    }
    let rd = flags & 0x0100 != 0;
    let reply = |rcode| Err(Invalid::Reply { id, rd, rcode });
    let opcode = (flags >> 11) & 0xf;
    if opcode != 0 {
        return reply(Rcode::NotImp);
    }
    let count = |hi, lo| u16::from_be_bytes([hi, lo]);
    if count(qd0, qd1) != 1 || count(an0, an1) != 0 || count(ns0, ns1) != 0 {
        return reply(Rcode::FormErr);
    }
    let mut name = String::new();
    let mut question = Vec::new();
    loop {
        let Some((&len, after_len)) = rest.split_first() else {
            return reply(Rcode::FormErr);
        };
        question.push(len);
        if len == 0 {
            rest = after_len;
            break;
        }
        // No compression pointers (0xc0) or extended label types in a
        // question: a query has no earlier name to point to.
        if usize::from(len) > MAX_LABEL_LEN {
            return reply(Rcode::FormErr);
        }
        let Some((label, after_label)) = after_len.split_at_checked(usize::from(len)) else {
            return reply(Rcode::FormErr);
        };
        rest = after_label;
        if !label.iter().copied().all(is_label_byte) {
            return reply(Rcode::Refused);
        }
        question.extend_from_slice(label);
        if !name.is_empty() {
            name.push('.');
        }
        name.extend(label.iter().map(|b| char::from(b.to_ascii_lowercase())));
        if name.len() > MAX_NAME_LEN {
            return reply(Rcode::FormErr);
        }
    }
    let Some((&[type0, type1, class0, class1], _)) = rest.split_first_chunk::<4>() else {
        return reply(Rcode::FormErr);
    };
    question.extend_from_slice(&[type0, type1, class0, class1]);
    if name.is_empty() {
        return reply(Rcode::Refused);
    }
    let qtype = u16::from_be_bytes([type0, type1]);
    let qclass = u16::from_be_bytes([class0, class1]);
    Ok(Query { id, rd, name, qtype, qclass, question })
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::normalize_name;

    /// A name of `len` bytes written with dots, in labels of `label` bytes
    /// (the last one shorter), unless a dot would end it.
    fn name_of(len: usize, label: usize) -> Option<String> {
        let name: String = (0..len)
            .map(|i| if i % (label + 1) == label { '.' } else { char::from(b'a' + (i % 26) as u8) })
            .collect();
        (!name.ends_with('.')).then_some(name)
    }

    /// Every name length up to past the limit, in labels of sizes that land
    /// a dot on each length near it: the parser takes a name exactly when
    /// `normalize_name` (and so every rule and host entry) does, as the same
    /// name, refuses the rest as malformed, and its replies fit a UDP
    /// message.
    #[test]
    fn names_at_the_length_limit() {
        let mut tried = std::collections::BTreeSet::new();
        for label in [1, 2, 3, 62, MAX_LABEL_LEN, MAX_LABEL_LEN + 1] {
            for len in 1..=MAX_NAME_LEN + 7 {
                let Some(name) = name_of(len, label) else { continue };
                tried.insert(len);
                let parsed = parse_query(&query_bytes(1, &name, TYPE_A));
                let normalized = normalize_name(&name).ok();
                match (&parsed, normalized) {
                    (Ok(q), Some(normalized)) => {
                        assert_eq!(q.name, normalized);
                        let addrs = [Ipv4Addr::LOCALHOST; 40];
                        assert!(reply(q, Rcode::NoError, &addrs, 1).len() <= MAX_UDP);
                    }
                    (Err(Invalid::Reply { rcode: Rcode::FormErr, .. }), None) => {}
                    _ => panic!("{len} byte name of {label} byte labels: {parsed:?}"),
                }
            }
        }
        assert!(tried.len() == MAX_NAME_LEN + 7 && tried.contains(&(MAX_NAME_LEN + 1)));
    }
}
