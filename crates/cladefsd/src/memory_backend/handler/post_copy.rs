// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Linux userfaultfd adapter for the peer RAM protocol.

use super::*;
pub(super) use crate::post_copy::{Endpoint, Exports, Incoming, Progress};

fn regions(vm: &Vm) -> Vec<GuestRegion> {
    vm.regions.iter().map(|r| r.described.clone()).collect()
}

impl Endpoint {
    pub(super) fn for_vm(vm: &Vm) -> Self {
        let guest = vm.guest.clone();
        Self::new(
            vm.memory().embedded.id(),
            regions(vm),
            move |addr, bytes| guest.read(addr, bytes),
            vm.incoming.as_ref(),
        )
    }
}

impl LiveBackends {
    pub(crate) fn retire(
        &self,
        req: &crate::control::proto::FinishHostMigrationRequest,
    ) -> Result<(), Errno> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if !entries.is_empty() {
            return Err(Errno::EBUSY);
        }
        self.exports.retire(req)
    }

    pub(crate) fn start_copy(&self, path: &std::path::Path) -> Result<Vec<u8>, Errno> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        self.exports.start(&entries.get(path).ok_or(Errno::ENOENT)?.endpoint)
    }

    pub(super) fn revoke(&self, endpoint: &Endpoint) {
        self.exports.revoke(endpoint);
    }

    pub(crate) fn end_copy(&self, path: &std::path::Path, key: &[u8]) -> Result<(), Errno> {
        self.exports.end(&self.get(path).ok_or(Errno::ENOENT)?.endpoint, key)
    }

    pub(crate) async fn wait_copy(
        &self,
        path: &std::path::Path,
        key: &[u8],
    ) -> Result<Vec<u8>, Errno> {
        self.get(path).ok_or(Errno::ENOENT)?.endpoint.wait(key).await
    }
}

impl Incoming {
    pub(super) fn connect(vm: &Vm, source: (String, Vec<u8>)) -> Result<Self, Error> {
        // The dedicated userfaultfd thread runs outside the simulation.
        vm.runtime
            .block_on(Self::bind(
                vm.tenant.daemon(),
                vm.memory().embedded.id().tenant,
                regions(vm),
                source,
            ))
            .map_err(Error::internal)
    }
}

/// Installs a post-copy RAM chunk at `address` through `ops`, coalescing contiguous all-zero runs
/// onto `UFFDIO_ZEROPAGE` and non-zero runs onto `UFFDIO_COPY`. Both paths resume from partial
/// `EAGAIN` progress and drain pending non-cooperative events before retrying.
pub(super) fn install_ram_pages(
    ops: &mut uffd::Ops<'_>,
    address: u64,
    bytes: &[u8],
) -> Result<(), Error> {
    // Keep untouched memory on the shared zero page. Coalesce contiguous
    // runs so entirely empty chunks take only one ioctl.
    let page = page_size() as usize;
    let mut pages = bytes.chunks_exact(page).map(|p| p.iter().all(|&b| b == 0)).peekable();
    let mut pos = 0;
    while let Some(zero) = pages.next() {
        let begin = pos;
        pos += page;
        while pages.next_if_eq(&zero).is_some() {
            pos += page;
        }
        let addr = address + begin as u64;
        if zero {
            ops.zero(addr, (pos - begin) as u64, "installing RAM")?;
        } else {
            ops.copy(
                addr,
                &bytes[begin..pos],
                uffd::Install { protected: false, wake: true },
                "installing RAM",
            )?;
        }
    }
    Ok(())
}

impl Vm {
    pub(super) fn pull_ram(&mut self, index: usize, offset: u64) -> Result<bool, Error> {
        let Some(incoming) = &mut self.incoming else { return Ok(false) };
        // Only the userfaultfd thread blocks here, outside the simulation.
        let Some((start, bytes)) =
            self.runtime.block_on(incoming.demand(index, offset)).map_err(Error::internal)?
        else {
            return Ok(false);
        };
        self.install_ram(index, start, &bytes)?;
        Ok(true)
    }

    fn install_ram(&mut self, index: usize, start: u64, bytes: &[u8]) -> Result<(), Error> {
        let len = bytes.len() as u64;
        let address = self.regions[index].described.base_host_virt_addr + start;
        // Register each materialized node before ordinary faults can remap
        // over private pages. Missing pages after a discard read as zeros
        // from the fresh destination image until the next explicit persist.
        let first = self.node_of(index, start);
        let last = self.node_of(index, start + len - 1);
        let nodes = self.regions[index].nodes_mut().expect("guest RAM");
        for node in first..=last {
            nodes.entry(node).or_default();
        }
        self.with_uffd_ops(|ops| install_ram_pages(ops, address, bytes))?;
        self.incoming.as_mut().expect("one installer").installed(index, start);
        Ok(())
    }

    pub(super) fn advance_copy(&mut self) -> Result<bool, Error> {
        let Some(incoming) = &mut self.incoming else { return Ok(false) };
        // Never wait for speculative network I/O in the fault loop. The
        // bell wakes an idle guest, so even a paused target drains cold RAM.
        while let Some(read) = incoming.background() {
            let bell = self.window_dispatch.bell.clone();
            self.runtime.spawn(async move {
                if read.await {
                    bell.ring();
                }
            });
        }
        match incoming.advance().map_err(Error::internal)? {
            Progress::Pending => Ok(false),
            Progress::Done => {
                self.incoming = None;
                Ok(false)
            }
            Progress::Ready { index, start, bytes } => {
                self.install_ram(index, start, &bytes)?;
                Ok(true)
            }
        }
    }
}
