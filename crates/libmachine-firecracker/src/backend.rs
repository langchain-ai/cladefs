// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A microVM's memory from cladefsd's memory backend (board 15017), as cladefs's Firecracker has
//! it on Linux (Firecracker's `Mappings` backend, `backend_type: Mappings`), in the protocol both
//! speak (`cladefs::wire::memory_backend`).
//!
//! macOS has no userfaultfd, and the VMM's devices touch guest RAM at the addresses the guest's
//! RAM is mapped from, so nothing of it may be missing: the handshake carries no descriptor, and
//! the backend lists the whole RAM, resolved, before it says the VM may start, each run of its
//! memory cell's image an arena's pages, mapped private, so that every microVM mapping them shares
//! them until it writes one, which the kernel copies; each hole anonymous memory. Nothing comes
//! from the backend while the microVM runs: it maps the RAM anew only at a persist.
//!
//! A persist, the microVM paused, finds the RAM's private pages here (`mincore`), as no process
//! reads another's memory on macOS, and sends them with it; the backend writes them into the cell,
//! makes a version, and maps the RAM there anew from it, shared again, before it answers.

use std::fs::File;
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;

use cladefs::memory_backend::{
    self as protocol, Entry, FromVmm, GuestRegion, ToVmm, write_private,
};
use libmachine::{Backing, GuestRam};
use serde_json::Value;

/// A microVM's memory, which cladefsd's memory backend serves: its RAM, and the backend's socket.
pub(crate) struct BackendMemory {
    ram: Arc<GuestRam>,
    stream: UnixStream,
}

impl BackendMemory {
    /// The memory of `size` bytes the backend listening at `path` serves: its RAM reserved, the
    /// handshake made, and the RAM mapped as the backend lists it, until it says the microVM may
    /// start.
    pub(crate) fn connect(path: &Path, size: usize) -> Result<Self, String> {
        let ram = GuestRam::reserve(size).map_err(|e| e.to_string())?;
        let stream = UnixStream::connect(path)
            .map_err(|e| format!("connecting to the memory backend at {}: {e}", path.display()))?;
        let memory = Self { ram, stream };
        let region = GuestRegion {
            base_host_virt_addr: memory.ram.host().as_ptr() as u64,
            size,
            offset: 0,
            page_size: cladefs::pages::page_size() as usize,
            pmem_id: None,
        };
        let handshake = FromVmm::Handshake { regions: vec![region] };
        protocol::send(&memory.stream, &handshake, &[]).map_err(|e| e.to_string())?;
        match memory.serve_maps()? {
            ToVmm::Ready => Ok(memory),
            other => Err(format!("the memory backend sent {other:?} before it was ready")),
        }
    }

    /// Its RAM.
    pub(crate) fn ram(&self) -> &Arc<GuestRam> {
        &self.ram
    }

    /// Persists the memory, the microVM paused, its devices held: its private pages sent, and the
    /// RAM mapped anew as the backend lists it, until it answers what it made, as Firecracker
    /// answers `/snapshot/create` of a `Mappings` backend.
    pub(crate) fn persist(&self) -> Result<Value, String> {
        let runs = self.ram.private_runs();
        let file = private_file()?;
        let host = self.ram.host().as_ptr();
        let page = cladefs::pages::page_size();
        let pages = write_private(&file, &runs, page, |run| {
            // SAFETY: A run of the RAM's own pages, which the paused microVM doesn't change.
            unsafe {
                std::slice::from_raw_parts(
                    host.add(run.start as usize),
                    (run.end - run.start) as usize,
                )
            }
        })
        .map_err(|e| format!("writing the RAM's private pages: {e}"))?;
        let persist = FromVmm::Persist { private: Some(pages) };
        protocol::send(&self.stream, &persist, &[std::os::fd::AsRawFd::as_raw_fd(&file)])
            .map_err(|e| e.to_string())?;
        drop(file);
        match self.serve_maps()? {
            ToVmm::Persisted { result } if result.get("error").is_some() => {
                Err(format!("the memory backend's persist failed: {result}"))
            }
            ToVmm::Persisted { result } => Ok(result),
            other => Err(format!("the memory backend sent {other:?} in answer to a persist")),
        }
    }

    /// Maps the RAM as each map the backend sends says, answering each, until it sends something
    /// else: what that is.
    fn serve_maps(&self) -> Result<ToVmm, String> {
        loop {
            let (message, fds) =
                protocol::recv::<ToVmm>(&self.stream).map_err(|e| e.to_string())?;
            let ToVmm::Map { id, region, entries } = message else {
                return Ok(message);
            };
            let answer = match self.apply(region, &entries, &fds) {
                Ok(()) => FromVmm::Mapped { id },
                Err(error) => FromVmm::MapRefused { id, error },
            };
            protocol::send(&self.stream, &answer, &[]).map_err(|e| e.to_string())?;
        }
    }

    /// Maps the RAM, region 0, as `entries` say, in order, `fds` the frame's files.
    fn apply(&self, region: usize, entries: &[Entry], fds: &[File]) -> Result<(), String> {
        if region != 0 {
            return Err(format!("a map of region {region}: the RAM is region 0 alone"));
        }
        for entry in entries {
            let (offset, len, backing) = match *entry {
                Entry::File { fd, file_offset, offset, len } => {
                    let file = fds.get(fd).ok_or_else(|| format!("no descriptor {fd}"))?;
                    (offset, len, Backing::File { fd: file.as_fd(), offset: file_offset })
                }
                Entry::Zeros { offset, len } => (offset, len, Backing::Zeros),
                Entry::None { offset, len } => (offset, len, Backing::None),
                Entry::Lazy { .. } => {
                    return Err("a lazy entry, of a VM process with no userfaultfd".into());
                }
            };
            // SAFETY: The backend maps the RAM before the microVM starts, and while it is paused
            // for a persist, anew as what the guest wrote, which it then holds.
            unsafe { self.ram.map(offset, len, backing) }.map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

/// A file for a persist's private pages, of this process alone: unlinked as it is made.
fn private_file() -> Result<File, String> {
    tempfile::tempfile().map_err(|e| format!("a file for the RAM's private pages: {e}"))
}
