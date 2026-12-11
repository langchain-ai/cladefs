// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Generated gRPC stubs of Cloud Storage's API, `google.storage.v2`, and of what it imports
//! (doc-34): the client `bucket_cell::gcs` reaches `gs://` buckets with, and the server the
//! simulated GCS serves. Its modules nest as the packages do, as the generated code's paths to
//! one another (`super::super::...`) need.

#![allow(clippy::all, missing_docs, rustdoc::all)]

pub mod google {
    pub mod rpc {
        tonic::include_proto!("google.rpc");
    }
    pub mod storage {
        pub mod v2 {
            tonic::include_proto!("google.storage.v2");
        }
    }
}
