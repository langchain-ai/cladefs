// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Remote NFSv4 export (`ServeNfs` / `StopNfs` / `ListNfsExports`) integration tests (board 16074).

#![cfg(all(target_os = "linux", not(madsim)))]

mod common;

use cladefs::Errno;
use cladefs::cladefsd::control::proto::{
    ListNfsExportsRequest, ServeNfsRequest, StopNfsRequest,
};
use common::daemon::Daemon;

fn failure(status: tonic::Status) -> (tonic::Code, Errno) {
    let errno = cladefs::cladefsd::control::errno(&status).expect("an errno");
    (status.code(), errno)
}

#[test]
fn unconfigured_serve_nfs_returns_enotsup_and_empty_list() {
    let dir = tempfile::tempdir().unwrap();
    let mut daemon = Daemon::new(dir.path());

    let listed = daemon
        .runtime
        .block_on(daemon.client.list_nfs_exports(ListNfsExportsRequest {}))
        .unwrap()
        .into_inner();
    assert!(listed.exports.is_empty());

    let err = daemon
        .runtime
        .block_on(daemon.client.serve_nfs(ServeNfsRequest {
            tenant: 0,
            cell: 1,
            version: 0,
            read_only: false,
            listen_addr: String::new(),
        }))
        .unwrap_err();
    assert_eq!(failure(err), (tonic::Code::FailedPrecondition, Errno::ENOTSUP));

    let stop_err = daemon
        .runtime
        .block_on(daemon.client.stop_nfs(StopNfsRequest {
            tenant: 0,
            cell: 1,
            version: 0,
            force: false,
        }))
        .unwrap_err();
    assert_eq!(failure(stop_err), (tonic::Code::NotFound, Errno::ENOENT));
}
