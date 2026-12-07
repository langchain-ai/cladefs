// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use crate::control;
use crate::control::proto::cladefsd_client::CladefsdClient;
use std::path::Path;
use tonic::transport::Channel;

/// The runtime and channel owned by a synchronous test of a daemon's control API.
pub struct Control {
    runtime: tokio::runtime::Runtime,
    client: CladefsdClient<Channel>,
}

impl Control {
    /// Connects the test to the daemon's control socket.
    pub fn connect(socket: impl AsRef<Path>) -> Result<Self, cladefs_core::Error> {
        let socket = socket.as_ref();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(cladefs_core::Error::new)?;
        let client =
            runtime.block_on(control::connect(socket)).map_err(cladefs_core::Error::new)?;
        Ok(Self { runtime, client })
    }

    /// Drives the test's asynchronous tonic call and returns its response or its daemon errno.
    pub fn call<T>(
        &self,
        call: impl AsyncFnOnce(
            &mut CladefsdClient<Channel>,
        ) -> Result<tonic::Response<T>, tonic::Status>,
    ) -> Result<T, cladefs_core::Error> {
        let mut client = self.client.clone();
        self.runtime
            .block_on(call(&mut client))
            .map(tonic::Response::into_inner)
            .map_err(|status| control::failed("calling the extent daemon".to_owned(), status))
    }
}

/// The runtime and channel owned by a synchronous test of a daemon's CAS (`cladefs.cas.v1`,
/// board 15894), served on its control socket.
pub struct Cas {
    runtime: tokio::runtime::Runtime,
    client: crate::cas::proto::cas_client::CasClient<Channel>,
}

impl Cas {
    /// Connects the test to the CAS of the daemon whose control socket is `socket`, taking
    /// messages as large as the daemon sends.
    pub fn connect(socket: impl AsRef<Path>) -> Result<Self, cladefs_core::Error> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(cladefs_core::Error::new)?;
        let channel =
            runtime.block_on(control::channel(socket)).map_err(cladefs_core::Error::new)?;
        let client = crate::cas::proto::cas_client::CasClient::new(channel)
            .max_decoding_message_size(control::MAX_MESSAGE_BYTES)
            .max_encoding_message_size(control::MAX_MESSAGE_BYTES);
        Ok(Self { runtime, client })
    }

    /// Drives the test's call of the CAS: its answer, or its status.
    pub fn call<T>(
        &self,
        call: impl AsyncFnOnce(
            &mut crate::cas::proto::cas_client::CasClient<Channel>,
        ) -> Result<tonic::Response<T>, tonic::Status>,
    ) -> Result<T, tonic::Status> {
        let mut client = self.client.clone();
        self.runtime.block_on(call(&mut client)).map(tonic::Response::into_inner)
    }

    /// Drives an arbitrary async CAS interaction (such as streaming `PutBlob` / `GetBlob`) inside
    /// the client's runtime.
    pub fn run<T>(
        &self,
        call: impl AsyncFnOnce(&mut crate::cas::proto::cas_client::CasClient<Channel>) -> T,
    ) -> T {
        let mut client = self.client.clone();
        self.runtime.block_on(call(&mut client))
    }
}

/// A fixture's path as a control request names it.
pub fn control_path(path: &Path) -> String {
    path.to_str().expect("a test control path is UTF-8").to_owned()
}
