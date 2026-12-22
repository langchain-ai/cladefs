// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! AWS-LC's FIPS module, as --config=firecracker-fips links it (BUILD.bazel).

#[test]
fn aws_lc_reports_fips_mode() {
    aws_lc_rs::try_fips_mode().expect("AWS-LC is in FIPS mode");
    assert!(
        aws_lc_rs::fips_version().is_some(),
        "AWS-LC {} is no FIPS module's",
        aws_lc_rs::awslc_version(),
    );
    // The module's first draw from its DRBG, which seeds it from the module's entropy source (and
    // looks for a snapshot-safety device, /dev/sysgenid, as it does).
    let mut random = [0u8; 32];
    aws_lc_rs::rand::fill(&mut random).expect("the module's DRBG draws");
    assert_ne!(random, [0u8; 32], "the module's DRBG drew zeros");
}
