// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Coverage-guided fuzz tests for the Linux `sunrpc` cache channel codec and NFSv4 export policy.

use cladefs_nfs_guest::sunrpc::{
    ExportPolicy, FSID_TYPE_NUM, MAX_QWORD_BYTES, MAX_UPCALL_LINE_BYTES, export_flags,
    is_loopback_ip, parse_qwords, qword_encode, qword_encode_hex,
};
use fuzz_engine::FuzzConfig;
use std::time::Duration;

#[global_allocator]
static ALLOCATOR: fuzz_engine::BoundedAlloc = fuzz_engine::BoundedAlloc;

fn nfs_seeds() -> Vec<Vec<u8>> {
    vec![
        Vec::new(),
        b"nfsd 127.0.0.1\n".to_vec(),
        b"nfsd ::1\n".to_vec(),
        b"nfsd ::ffff:127.0.0.1\n".to_vec(),
        b"nfsd ::ffff:7f00:1\n".to_vec(),
        b"nfsd 10.0.0.1\n".to_vec(),
        b"other 127.0.0.1\n".to_vec(),
        b"* 1 \\x00000000\n".to_vec(),
        b"* 1 \\x01000000\n".to_vec(),
        b"* 0 \\x00000000\n".to_vec(),
        b"evil 1 \\x00000000\n".to_vec(),
        b"* /mnt/cell\n".to_vec(),
        b"* /mnt/cell\\040space\n".to_vec(),
        b"* /\n".to_vec(),
        b"* /etc/passwd\n".to_vec(),
        b"* /mnt/cell/../etc\n".to_vec(),
        br"\000\040\134\377 \x00ffdeadbeef".to_vec(),
        br"\400".to_vec(),
        br"\x1".to_vec(),
        br"\xgg".to_vec(),
        br"\x".to_vec(),
        br"\".to_vec(),
    ]
}

fn nfs_dictionary() -> Vec<Vec<u8>> {
    vec![
        b"nfsd".to_vec(),
        b"127.0.0.1".to_vec(),
        b"::1".to_vec(),
        b"::ffff:127.0.0.1".to_vec(),
        b"/mnt/cell".to_vec(),
        b"*".to_vec(),
        b"\\x".to_vec(),
        b"\\x00000000".to_vec(),
        b"\\040".to_vec(),
        b"\\377".to_vec(),
        b"\\134".to_vec(),
        b"1".to_vec(),
        b"0".to_vec(),
        b"\n".to_vec(),
    ]
}

fn verify_reply_well_formed(reply: &str) -> Vec<Vec<u8>> {
    assert!(reply.ends_with('\n'), "sunrpc reply must end with newline: {reply:?}");
    let body = &reply[..reply.len() - 1];
    assert!(
        !body.contains('\n') && !body.contains('\r'),
        "sunrpc reply must never allow newline injection: {reply:?}"
    );
    parse_qwords(reply.as_bytes()).expect("emitted sunrpc reply must parse cleanly")
}

#[test]
fn fuzz_sunrpc_qword_and_upcall_policy() {
    let policy_rw = ExportPolicy::new("/mnt/cell", false);
    let policy_ro = ExportPolicy::new("/mnt/cell", true);

    let cfg = FuzzConfig::new("cladefs_nfs_sunrpc")
        .max_len(MAX_UPCALL_LINE_BYTES + 256)
        .heap_limit_bytes(32 * 1024 * 1024)
        .max_duration(Duration::from_secs(3))
        .seeds(nfs_seeds())
        .dictionary(nfs_dictionary());

    let stats = fuzz_engine::run(cfg, |input| {
        // 1. Direct qword parser on arbitrary untrusted bytes.
        let parsed = parse_qwords(input);
        if let Ok(ref tokens) = parsed {
            for tok in tokens {
                assert!(tok.len() <= MAX_QWORD_BYTES);
            }
        }

        // 2. Roundtrip invariants for `qword_encode` and `qword_encode_hex`.
        if !input.is_empty() && input.len() <= MAX_QWORD_BYTES {
            let enc = qword_encode(input);
            if enc.len() <= MAX_UPCALL_LINE_BYTES {
                let dec = parse_qwords(enc.as_bytes()).expect("qword_encode must always decode");
                assert_eq!(dec.len(), 1);
                assert_eq!(dec[0], input);
            }
            let enc_hex = qword_encode_hex(input);
            if enc_hex.len() <= MAX_UPCALL_LINE_BYTES {
                let dec =
                    parse_qwords(enc_hex.as_bytes()).expect("qword_encode_hex must always decode");
                assert_eq!(dec.len(), 1);
                assert_eq!(dec[0], input);
            }
        }

        // 3. IP loopback classifier on arbitrary UTF-8 slices.
        if let Ok(s) = std::str::from_utf8(input) {
            let _is_lo = is_loopback_ip(s);
        }

        // 4. Derive `now_secs` edge values (`0`, `1`, `i64::MAX`, `u64::MAX`, or fuzz bytes).
        let now_secs = match input.first().copied().unwrap_or(0) % 5 {
            0 => 0,
            1 => 1_700_000_000,
            2 => i64::MAX as u64,
            3 => u64::MAX,
            _ => {
                let mut b = [0u8; 8];
                let n = input.len().min(8);
                b[..n].copy_from_slice(&input[..n]);
                u64::from_le_bytes(b)
            }
        };
        let policy =
            if input.first().copied().unwrap_or(0) & 1 != 0 { &policy_ro } else { &policy_rw };
        let _flags = export_flags(policy.read_only);

        // 5. `auth.unix.ip` upcall confinement oracle.
        if let Some(reply) = policy.handle_ip_upcall(input, now_secs) {
            let rtoks = verify_reply_well_formed(&reply);
            let exp: u64 =
                std::str::from_utf8(&rtoks[2]).expect("expiry utf8").parse().expect("expiry u64");
            assert!(exp <= i64::MAX as u64, "expiry must fit in Linux time64_t");

            let in_toks = parsed.as_ref().expect("handled upcall must have parsed");
            let class = std::str::from_utf8(&in_toks[0]).expect("class utf8");
            let ip = std::str::from_utf8(&in_toks[1]).expect("ip utf8");
            if class == "nfsd" && is_loopback_ip(ip) {
                assert_eq!(rtoks.len(), 4, "loopback nfsd must get positive reply");
                assert_eq!(rtoks[3], policy.domain.as_bytes());
            } else {
                assert_eq!(rtoks.len(), 3, "non-loopback or non-nfsd must get negative reply");
            }
        }

        // 6. `nfsd.fh` upcall confinement oracle.
        if let Some(reply) = policy.handle_fh_upcall(input, now_secs) {
            let rtoks = verify_reply_well_formed(&reply);
            let exp: u64 =
                std::str::from_utf8(&rtoks[3]).expect("expiry utf8").parse().expect("expiry u64");
            assert!(exp <= i64::MAX as u64, "expiry must fit in Linux time64_t");

            let in_toks = parsed.as_ref().expect("handled upcall must have parsed");
            let fsidtype: u8 = std::str::from_utf8(&in_toks[1])
                .expect("fsidtype utf8")
                .parse()
                .expect("fsidtype u8");
            if in_toks[0] == policy.domain.as_bytes()
                && fsidtype == FSID_TYPE_NUM
                && in_toks[2].as_slice() == [0u8; 4]
            {
                assert_eq!(rtoks.len(), 5, "root fsid=0 must resolve to root_path");
                assert_eq!(rtoks[4], policy.root_path.as_bytes());
            } else {
                assert_eq!(rtoks.len(), 4, "non-root fsid must be negative-cached");
            }
        }

        // 7. `nfsd.export` upcall confinement oracle.
        if let Some(reply) = policy.handle_export_upcall(input, now_secs) {
            let rtoks = verify_reply_well_formed(&reply);
            let exp: u64 =
                std::str::from_utf8(&rtoks[2]).expect("expiry utf8").parse().expect("expiry u64");
            assert!(exp <= i64::MAX as u64, "expiry must fit in Linux time64_t");

            let in_toks = parsed.as_ref().expect("handled upcall must have parsed");
            if in_toks[0] == policy.domain.as_bytes() && in_toks[1] == policy.root_path.as_bytes() {
                assert!(rtoks.len() > 3, "exact root_path must receive positive export");
                assert_eq!(reply, policy.seed_export_line(now_secs));
            } else {
                assert_eq!(
                    rtoks.len(),
                    3,
                    "any path other than root_path must be negative-cached: {reply:?}"
                );
            }
        }

        // 8. Pre-seed emitters stay well-formed across extreme `now_secs`.
        for line in policy.seed_ip_lines(now_secs) {
            let _ = verify_reply_well_formed(&line);
        }
        let _ = verify_reply_well_formed(&policy.seed_fh_line(now_secs));
        let _ = verify_reply_well_formed(&policy.seed_export_line(now_secs));
    });

    if fuzz_engine::sancov_active() {
        assert!(stats.total_edges > 0, "expected SanCov edge counters");
        assert!(stats.covered_edges > 0, "expected SanCov edge coverage");
    } else {
        assert!(stats.executions > 0);
    }
}
