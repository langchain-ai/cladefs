// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use super::*;

#[test]
fn validate_file_request_rejects_reserved_names_escapes_and_oversized_files() {
    let staged = Path::new("/tmp/staged");
    for bad in [
        MigrateFileRequest { path: "store.deleted".into(), ..Default::default() },
        MigrateFileRequest { path: "migrating".into(), ..Default::default() },
        MigrateFileRequest { path: "migrating.new".into(), ..Default::default() },
        MigrateFileRequest { path: "../escape".into(), ..Default::default() },
        MigrateFileRequest { path: "/abs".into(), ..Default::default() },
        MigrateFileRequest { path: "logs/".into(), len: 1, ..Default::default() },
        MigrateFileRequest {
            path: "store".into(),
            len: MAX_METADATA_FILE_BYTES + 1,
            ..Default::default()
        },
        MigrateFileRequest {
            path: "segments/0".into(),
            offset: 10,
            bytes: vec![1, 2, 3],
            len: 12,
            ..Default::default()
        },
        MigrateFileRequest {
            path: "segments/0".into(),
            len: 16,
            holes: vec![Range { offset: 8, len: 16 }],
            ..Default::default()
        },
    ] {
        assert!(validate_file_request(staged, &bad).is_err(), "accepted {bad:?}");
    }

    assert_eq!(
        validate_file_request(
            staged,
            &MigrateFileRequest { path: "segments/".into(), ..Default::default() },
        )
        .unwrap(),
        Some("segments")
    );
    assert_eq!(
        validate_file_request(
            staged,
            &MigrateFileRequest {
                path: "segments/0001".into(),
                offset: 0,
                bytes: vec![1, 2, 3, 4],
                len: 4,
                ..Default::default()
            },
        )
        .unwrap(),
        None
    );
}
