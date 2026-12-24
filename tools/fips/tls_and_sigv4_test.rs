// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! rustls and aws-sigv4 as --config=fips builds them (BUILD.bazel).

use std::time::{Duration, SystemTime};

#[test]
fn rustls_is_on_the_fips_module() {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    for suite in &provider.cipher_suites {
        assert!(
            suite.fips(),
            "{:?} is not a FIPS cipher suite: rustls lacks its `fips` cfg",
            suite.suite()
        );
    }
    assert!(provider.fips(), "rustls's aws-lc-rs provider is not FIPS");
    let config = rustls::ClientConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .expect("the provider's protocol versions")
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    assert!(config.fips(), "a client config on the provider is not FIPS (extended master secret)");
}

/// AWS's own example of a SigV4 signing key (IAM, us-east-1, 2012-02-15), whose four HMAC-SHA256s
/// run on aws-lc-rs once aws-sigv4 is patched.
#[test]
fn sigv4_signs_on_aws_lc() {
    assert!(
        aws_sigv4::sign::v4::AWS_LC,
        "aws-sigv4 signs on RustCrypto: its patch or cfg is missing"
    );
    let day = SystemTime::UNIX_EPOCH + Duration::from_secs(1_329_264_000);
    let key = aws_sigv4::sign::v4::generate_signing_key(
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        day,
        "us-east-1",
        "iam",
    );
    let hex: String = key.as_ref().iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(hex, "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d");
}
