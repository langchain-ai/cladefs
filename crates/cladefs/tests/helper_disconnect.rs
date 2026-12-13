// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#![cfg(target_os = "macos")]

#[test]
fn disconnected_controller_cannot_start_a_vm() {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::process::Command;

    let (controller, helper) = UnixStream::pair().unwrap();
    drop(controller);
    let output = Command::new(env!("CARGO_BIN_EXE_machined-vm"))
        .stdin(OwnedFd::from(helper))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("a helper is started first"));
}
