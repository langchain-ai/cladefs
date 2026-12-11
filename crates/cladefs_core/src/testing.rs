// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: what tests share of looking at the host's disk beside cells (the `testing` feature,
//! TASK-463): the files under a directory that hold what a test wrote in the clear, as tests of
//! encrypted cells look for (TASK-411.5), here and in sqlite_cladefs'.

use std::collections::BTreeSet;
use std::io;
use std::path::Path;

/// The paths of the files under `dir`, at every depth, that hold any of `pieces`, all of one
/// length. What keeps files there must be still meanwhile: its cells closed, or their work
/// behind their callers waited for (`Cell::wait_idle`, and their uploaders' `wait_uploaded`). A
/// file listed, then gone before it is read, fails, as a cell working on would.
pub fn files_holding(dir: &Path, pieces: &[&[u8]]) -> Vec<String> {
    let mut held = BTreeSet::new();
    pass(dir, pieces, &mut held, Gone::Fails, &mut |_| {});
    held.into_iter().collect()
}

/// [`files_holding`], beside what works on in `dir` that the test cannot wait for, as a daemon's
/// cells do, behind its API: a file or directory listed, then gone before it is read, ends the
/// pass short, and another walks `dir` again, until one reads everything it lists. Each pass's
/// finds are kept, so a file renamed between passes is found under either name: none is lost
/// for going, which a pass that skipped it and returned would lose.
pub fn files_holding_beside(dir: &Path, pieces: &[&[u8]]) -> Vec<String> {
    beside(dir, pieces, &mut |_| {})
}

/// [`files_holding_beside`], `listed` called with each directory as a pass lists it.
fn beside(dir: &Path, pieces: &[&[u8]], listed: &mut dyn FnMut(&Path)) -> Vec<String> {
    let mut held = BTreeSet::new();
    while !pass(dir, pieces, &mut held, Gone::EndsShort, listed) {}
    held.into_iter().collect()
}

/// What a pass does with a file or directory gone between its listing and its reading.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Gone {
    Fails,
    EndsShort,
}

/// Walks `dir` once, adding to `held` the paths of the files holding any of `pieces`, calling
/// `listed` with each directory once it listed it: returns whether it read every file and
/// directory it listed, those gone meanwhile handled as `gone` says. Any other error fails.
fn pass(
    dir: &Path,
    pieces: &[&[u8]],
    held: &mut BTreeSet<String>,
    gone: Gone,
    listed: &mut dyn FnMut(&Path),
) -> bool {
    let len = pieces.first().expect("pieces to look for").len();
    assert!(pieces.iter().all(|piece| piece.len() == len), "pieces of lengths unlike");
    let mut whole = true;
    let mut went = |at: &Path, error: io::Error| {
        let tolerated = gone == Gone::EndsShort && error.kind() == io::ErrorKind::NotFound;
        assert!(tolerated, "{}: {error}", at.display());
        whole = false;
    };
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(at) = dirs.pop() {
        let entries = std::fs::read_dir(&at).and_then(Iterator::collect::<io::Result<Vec<_>>>);
        let entries = match entries {
            Ok(entries) => entries,
            Err(error) => {
                went(&at, error);
                continue;
            }
        };
        listed(&at);
        for path in entries.into_iter().map(|entry| entry.path()) {
            // As a symbolic link's target is, if it is one.
            match std::fs::metadata(&path) {
                Ok(metadata) if metadata.is_dir() => dirs.push(path),
                Ok(_) => match std::fs::read(&path) {
                    Ok(bytes) if bytes.windows(len).any(|window| pieces.contains(&window)) => {
                        held.insert(path.display().to_string());
                    }
                    Ok(_) => {}
                    Err(error) => went(&path, error),
                },
                Err(error) => went(&path, error),
            }
        }
    }
    whole
}
