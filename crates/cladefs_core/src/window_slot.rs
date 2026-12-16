// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! A cell's DAX window and the recent changes reported when it refuses an access.

use crate::dax::{Dax, DaxWindow, WindowChangeKind, WindowChanges};
use crate::error::{Errno, Error, Result};
use crate::halt::{CellMutex, Halt};
use crate::open_cell::{MappingContents, PreparedDax, WindowMapping};
use extent_device::ExtentId;

#[derive(Clone, Copy)]
enum Owner {
    Open,
    ReadOnly,
}

pub(crate) struct WindowSlot {
    owner: Owner,
    pub(crate) dax: CellMutex<Option<Dax>>,
    /// The window's latest changes, which a refused fault's log tells of the page it was
    /// on (TASK-44.12).
    pub(crate) changes: CellMutex<WindowChanges>,
}

impl WindowSlot {
    pub(crate) fn open() -> Self {
        Self::new(Owner::Open, "dax", "changes")
    }

    pub(crate) fn version() -> Self {
        Self::new(Owner::ReadOnly, "version dax", "version window changes")
    }

    pub(crate) fn read_only() -> Self {
        Self::new(Owner::ReadOnly, "readonly dax", "readonly window changes")
    }

    fn new(owner: Owner, dax: &'static str, changes: &'static str) -> Self {
        Self {
            owner,
            dax: CellMutex::new(dax, None),
            changes: CellMutex::new(changes, WindowChanges::default()),
        }
    }

    /// Construct outside the lock. Installation checks again in case another caller won.
    pub(crate) fn prepare(
        &self,
        halt: &Halt,
        create: impl FnOnce() -> Result<(Dax, DaxWindow)>,
    ) -> Result<(PreparedDax, DaxWindow), Error> {
        let dax = self.dax.lock(halt)?;
        if dax.is_some() {
            return Err(Errno::EEXIST.into());
        }
        drop(dax);
        let (new, window) = create()?;
        Ok((PreparedDax(new), window))
    }

    pub(crate) fn install(&self, halt: &Halt, prepared: PreparedDax) -> Result<(), Error> {
        self.install_with(halt, || Ok((prepared.0, ())))
    }

    /// An open cell can also create its non-copying DAX window under the lock.
    pub(crate) fn install_with<T>(
        &self,
        halt: &Halt,
        create: impl FnOnce() -> Result<(Dax, T), Error>,
    ) -> Result<T, Error> {
        let mut dax = self.dax.lock(halt)?;
        if dax.is_some() {
            return Err(Errno::EEXIST.into());
        }
        let (new, result) = create()?;
        *dax = Some(new);
        Ok(result)
    }

    pub(crate) fn check_range(&self, halt: &Halt, offset: u64, len: u64) -> Result<()> {
        match self.owner {
            Owner::Open => {
                let dax = self.dax.lock(halt)?;
                dax.as_ref().ok_or(Errno::ENOSYS)?.check_range(offset, len)
            }
            Owner::ReadOnly => {
                // Read-only cells check alignment before looking for a window and allow
                // an empty range (board 17753).
                let unit = crate::dax::map_unit();
                let end = offset.checked_add(len).ok_or(Errno::EINVAL)?;
                if !offset.is_multiple_of(unit) || !len.is_multiple_of(unit) {
                    return Err(Errno::EINVAL);
                }
                let dax = self.dax.lock(halt)?;
                let size = dax.as_ref().ok_or(Errno::ENOSYS)?.size();
                if end > size {
                    return Err(Errno::EINVAL);
                }
                Ok(())
            }
        }
    }

    pub(crate) fn map_zeros_at(&self, halt: &Halt, offset: u64, len: u64) -> Result<()> {
        self.change(halt, offset, len, WindowChangeKind::Zeros, Dax::map_zeros)
    }

    pub(crate) fn unmap(&self, halt: &Halt, offset: u64, len: u64) -> Result<()> {
        self.change(halt, offset, len, WindowChangeKind::Unmap, Dax::unmap)
    }

    // Keep the order of validation, recording and mapping for each cell. Taking either
    // lock can fail if the cell halts, even after a successful range check.
    fn change(
        &self,
        halt: &Halt,
        offset: u64,
        len: u64,
        kind: WindowChangeKind,
        apply: impl FnOnce(&mut Dax, u64, u64),
    ) -> Result<()> {
        match self.owner {
            Owner::Open => {
                let mut dax = self.dax.lock(halt)?;
                let dax = dax.as_mut().ok_or(Errno::ENOSYS)?;
                dax.check_range(offset, len)?;
                self.changes.lock(halt)?.record(offset, len, kind);
                apply(dax, offset, len);
            }
            Owner::ReadOnly => {
                self.check_range(halt, offset, len)?;
                let mut dax = self.dax.lock(halt)?;
                let dax = dax.as_mut().ok_or(Errno::ENOSYS)?;
                apply(dax, offset, len);
                self.changes.lock(halt)?.record(offset, len, kind);
            }
        }
        Ok(())
    }

    pub(crate) fn mappings(&self, halt: &Halt) -> Result<Vec<WindowMapping>> {
        let dax = self.dax.lock(halt)?;
        Ok(dax.as_ref().map_or_else(Vec::new, Dax::mappings))
    }

    pub(crate) fn refused(
        &self,
        halt: &Halt,
        window_offset: u64,
        what: &str,
        mappings: Result<Vec<WindowMapping>>,
        describe: impl FnOnce(ExtentId) -> String,
    ) -> String {
        let halted = match self.owner {
            Owner::Open => "the open cell is halted",
            Owner::ReadOnly => "the read-only cell is halted",
        };
        let mapped = match mappings {
            Ok(mappings) => Self::describe_mapping(mappings, window_offset, describe),
            Err(_) => halted.into(), // A refusal log still reports the halt.
        };
        let Ok(mut changes) = self.changes.lock(halt) else {
            return format!("{mapped}; {halted}");
        };
        let history = changes.of(window_offset);
        changes.refuse(window_offset, what, mapped.clone());
        format!("{mapped}; the page's latest MAPs and UNMAPs: {history:#?}")
    }

    fn describe_mapping(
        mappings: Vec<WindowMapping>,
        window_offset: u64,
        describe: impl FnOnce(ExtentId) -> String,
    ) -> String {
        let mapping = mappings.into_iter().find(|mapping| {
            (mapping.window_offset..mapping.window_offset + mapping.len).contains(&window_offset)
        });
        let Some(mapping) = mapping else {
            return "nothing mapped".into();
        };
        let MappingContents::Extent { extent, offset } = mapping.contents else {
            return format!("zeros, {:#x} bytes from {:#x}", mapping.len, mapping.window_offset);
        };
        format!(
            "{extent:?} from {offset:#x}, {:#x} bytes from {:#x}; {}",
            mapping.len,
            mapping.window_offset,
            describe(extent),
        )
    }
}
