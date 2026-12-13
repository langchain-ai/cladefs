// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Bazel-native coverage-guided fuzz tests for `machine_net` guest-facing network parsers and
//! userspace TCP/IP + DNS + egress-policy state machine.

use fuzz_engine::{FuzzConfig, run};

#[global_allocator]
static ALLOCATOR: fuzz_engine::BoundedAlloc = fuzz_engine::BoundedAlloc;

fn build_dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1 standard query
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    for label in name.split('.').filter(|s| !s.is_empty()) {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    out
}

#[test]
fn fuzz_guest_frames() {
    let cfg = FuzzConfig::new("machine_net_guest_frames")
        .max_len(16 * 1024)
        .seeds(machine_net::fuzz::seeds());

    let stats = run(cfg, |input| {
        machine_net::fuzz::guest_frames(input);
    });

    assert!(stats.executions > 0);
    if fuzz_engine::sancov_active() {
        assert!(stats.covered_edges > 0);
    }
}

#[test]
fn fuzz_dns_query() {
    let seeds = vec![
        build_dns_query(1, "www.example.test", 1),
        build_dns_query(2, "a.test", 1),
        build_dns_query(3, "mock.svc", 28),
        build_dns_query(4, "localhost", 16),
        build_dns_query(5, "", 1),
        Vec::new(),
        vec![0u8; 12],
    ];

    let cfg = FuzzConfig::new("machine_net_dns_query").max_len(1024).seeds(seeds).dictionary([
        b"\x04test\x00".to_vec(),
        b"\x03svc\x00".to_vec(),
        b"\x01\x00\x00\x01".to_vec(),
        b"\xc0\x0c".to_vec(),
    ]);

    let stats = run(cfg, |input| {
        machine_net::fuzz::dns_query(input);
    });

    assert!(stats.executions > 0);
    if fuzz_engine::sancov_active() {
        assert!(stats.covered_edges > 0);
    }
}
