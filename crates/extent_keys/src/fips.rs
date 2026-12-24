// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: AWS-LC's FIPS module, which a `fips` build's cryptography runs on (Bazel's
//! --config=fips): every primitive of this crate's, aws-lc-sys's included, and the TLS and SigV4 of
//! its KMS and bucket clients.

/// The linked AWS-LC FIPS module's version, or why AWS-LC is not in FIPS mode. Initializing
/// AWS-LC runs the module's power-on self-tests and integrity check, which abort the process if
/// they fail.
pub fn module_version() -> Result<&'static str, &'static str> {
    aws_lc_rs::try_fips_mode()?;
    Ok(aws_lc_rs::awslc_version())
}
