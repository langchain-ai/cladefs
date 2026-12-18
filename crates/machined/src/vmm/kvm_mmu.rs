// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! What the host's KVM MMU costs for a VM's DAX windows, outside every budget (board 17371).
//!
//! KVM's shadow MMU keeps a reverse map and a write-tracking count for every page of every
//! memslot (`rmap` and `write_count`, ~10 bytes a 4 KiB page), allocated with `__vcalloc` for
//! all of a VM's memslots at once: neither cladefsd's governor nor the VM's cgroup (no
//! `memory.max`) bounds it, and a 10 TiB window costs ~26 GiB of it. With the TDP MMU, a VM
//! has no shadow MMU until its guest runs a nested guest, which machined hides by default
//! (`cpu_template::no_nested_x86_template`). Without the TDP MMU (`kvm.tdp_mmu` off, or
//! two-dimensional paging off, which it needs), KVM allocates them as each memslot is
//! registered. Either way, a VM past [`EAGER_RMAP_WINDOWS`] of windows is refused where KVM could
//! allocate them: on such a host, and for a guest that sees VMX or SVM.

use serde::{Deserialize, Serialize};
use tonic::Status;

/// The most bytes of DAX windows a VM may have where KVM could allocate their rmaps: the 512
/// GiB windows were capped at before they reached 16 TiB, ~1.25 GiB of rmaps.
const EAGER_RMAP_WINDOWS: u64 = 512 << 30;

/// What decides what a VM's windows may cost its host's KVM, which its snapshots record
/// (`SnapshotMeta`) so that a restore checks it before Firecracker registers their memslots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Exposure {
    /// All of the VM's DAX windows, in bytes.
    pub(crate) dax_window_bytes: u64,
    /// False for explicit nesting and for snapshots predating the VMX/SVM mask.
    pub(crate) nesting_hidden: bool,
}

impl Exposure {
    pub(crate) fn boot(dax_window_bytes: u64, nested: bool) -> Result<Self, Status> {
        let exposure = Self { dax_window_bytes, nesting_hidden: !nested };
        exposure.check_nesting()?;
        Ok(exposure)
    }

    /// Before the sidecar recorded exposure, x86 guests could see VMX or SVM.
    pub(crate) fn snapshot_nested(recorded: Option<Self>) -> bool {
        past_any_bound() && recorded.is_none_or(|exposure| !exposure.nesting_hidden)
    }

    pub(crate) fn nested(self) -> bool {
        Self::snapshot_nested(Some(self))
    }

    fn check_nesting(self) -> Result<(), Status> {
        if self.nested() && self.dax_window_bytes > EAGER_RMAP_WINDOWS {
            return Err(Status::failed_precondition(format!(
                "{} bytes of DAX windows exceed the {EAGER_RMAP_WINDOWS} byte limit for nested \
                 virtualization: KVM may allocate ~10 bytes of host memory per page",
                self.dax_window_bytes
            )));
        }
        Ok(())
    }
}

/// A host's KVM, its module parameters read by `param(module, name)` (`None`: the module or the
/// parameter is not there).
pub(crate) struct Kvm<P>(P);

type Param = fn(&str, &str) -> std::io::Result<Option<String>>;

/// This host's KVM.
pub(crate) fn host() -> Kvm<Param> {
    Kvm(sysfs_param)
}

impl<P: Fn(&str, &str) -> std::io::Result<Option<String>>> Kvm<P> {
    /// Refuses a snapshot to restore whose sidecar records `recorded` (`None`: a sidecar from
    /// before board 17371), before Firecracker loads it.
    pub(crate) fn check_snapshot(&self, recorded: Option<Exposure>) -> Result<(), Status> {
        if let Some(exposure) = recorded {
            return self.check(exposure);
        }
        // Its windows are known once it is loaded, and too late then on such a host.
        if past_any_bound() && self.eager_rmaps()? {
            return Err(Status::failed_precondition(
                "the snapshot's sidecar predates board 17371 and does not say how large its DAX \
                 windows are, and this host's KVM has no TDP MMU (kvm.tdp_mmu, kvm_intel.ept or \
                 kvm_amd.npt off), so loading it could allocate ~10 bytes of host kernel memory \
                 for each of their pages, outside every budget: restore it on a host with the TDP \
                 MMU on",
            ));
        }
        Ok(())
    }

    /// Refuses a snapshot Firecracker loaded with `windows` bytes of DAX windows, its sidecar
    /// having recorded `recorded`, before its vCPUs run; else what the restored VM's own
    /// snapshots record.
    pub(crate) fn check_loaded(
        &self,
        recorded: Option<Exposure>,
        windows: u64,
    ) -> Result<Exposure, Status> {
        let exposure = match recorded {
            Some(exposure) if exposure.dax_window_bytes != windows => {
                return Err(Status::failed_precondition(format!(
                    "the snapshot has {windows} bytes of DAX windows, its sidecar says {}",
                    exposure.dax_window_bytes
                )));
            }
            Some(exposure) => exposure,
            // A machine booted before board 17371, whose guest saw VMX or SVM.
            None => Exposure { dax_window_bytes: windows, nesting_hidden: false },
        };
        self.check(exposure)?;
        Ok(exposure)
    }

    pub(crate) fn check(&self, exposure: Exposure) -> Result<(), Status> {
        let windows = exposure.dax_window_bytes;
        if !past_any_bound() || windows <= EAGER_RMAP_WINDOWS {
            return Ok(());
        }
        exposure.check_nesting()?;
        if self.eager_rmaps()? {
            return Err(Status::failed_precondition(format!(
                "{windows} bytes of DAX windows: this host's KVM has no TDP MMU (kvm.tdp_mmu, \
                 kvm_intel.ept or kvm_amd.npt off), so it would allocate ~10 bytes of host kernel \
                 memory for each of their pages as they are registered, outside every budget; at \
                 most {EAGER_RMAP_WINDOWS} bytes here, or turn the TDP MMU on"
            )));
        }
        Ok(())
    }

    /// Whether this host's KVM allocates a VM's rmaps as its memslots are registered: it has no
    /// `kvm.tdp_mmu` (before Linux 5.10), or it is off, or the loaded vendor module's
    /// two-dimensional paging (`kvm_intel.ept`, `kvm_amd.npt`), without which KVM uses no TDP
    /// MMU, is.
    fn eager_rmaps(&self) -> Result<bool, Status> {
        let flag = |module: &str, name: &str| -> Result<Option<bool>, Status> {
            let what = format!("/sys/module/{module}/parameters/{name}");
            let value = (self.0)(module, name)
                .map_err(|e| Status::failed_precondition(format!("reading {what}: {e}")))?;
            value
                .map(|v| match v.trim() {
                    "Y" | "1" => Ok(true),
                    "N" | "0" => Ok(false),
                    other => Err(Status::failed_precondition(format!(
                        "{what}: {other:?} is not a boolean"
                    ))),
                })
                .transpose()
        };
        if flag("kvm", "tdp_mmu")? != Some(true) {
            return Ok(true);
        }
        // A host has one vendor's module loaded; the other's parameters are not there.
        let tdp = [flag("kvm_intel", "ept")?, flag("kvm_amd", "npt")?];
        Ok(tdp.contains(&Some(false)) || tdp == [None, None])
    }
}

/// Whether a VM's windows can pass [`EAGER_RMAP_WINDOWS`] here: only x86_64's KVM keeps rmaps,
/// and arm64's windows end at 512 GiB anyway.
const fn past_any_bound() -> bool {
    cfg!(target_arch = "x86_64")
}

fn sysfs_param(module: &str, name: &str) -> std::io::Result<Option<String>> {
    match std::fs::read_to_string(format!("/sys/module/{module}/parameters/{name}")) {
        Ok(value) => Ok(Some(value)),
        // Not there: the module is not loaded, or the kernel predates the parameter.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Param = (&'static str, &'static str, &'static str);

    /// A host whose KVM parameters are `params` (`module`, `name`, value).
    fn kvm(
        params: &'static [Param],
    ) -> Kvm<impl Fn(&str, &str) -> std::io::Result<Option<String>>> {
        Kvm(move |module: &str, name: &str| {
            Ok(params.iter().find(|p| p.0 == module && p.1 == name).map(|p| p.2.to_owned()))
        })
    }

    const EAGER: &[Param] = &[("kvm", "tdp_mmu", "N\n"), ("kvm_amd", "npt", "1\n")];
    const LAZY: &[Param] = &[("kvm", "tdp_mmu", "Y\n"), ("kvm_amd", "npt", "1\n")];

    #[test]
    fn eager_rmaps_follow_the_tdp_mmu() {
        let cases: &[(&'static [Param], bool)] = &[
            (LAZY, false),
            (&[("kvm", "tdp_mmu", "Y\n"), ("kvm_intel", "ept", "Y\n")], false),
            (EAGER, true),
            (&[("kvm", "tdp_mmu", "0\n"), ("kvm_intel", "ept", "Y\n")], true),
            (&[("kvm", "tdp_mmu", "Y\n"), ("kvm_amd", "npt", "0\n")], true),
            (&[("kvm", "tdp_mmu", "Y\n"), ("kvm_intel", "ept", "N\n")], true),
            // A kernel before the TDP MMU, and a host with no vendor module.
            (&[("kvm_intel", "ept", "Y\n")], true),
            (&[("kvm", "tdp_mmu", "Y\n")], true),
        ];
        for &(params, eager) in cases {
            assert_eq!(kvm(params).eager_rmaps().unwrap(), eager, "{params:?}");
        }
        let garbled = kvm(&[("kvm", "tdp_mmu", "maybe")]);
        assert_eq!(garbled.eager_rmaps().unwrap_err().code(), tonic::Code::FailedPrecondition);
        let unreadable = Kvm(|_: &str, _: &str| -> std::io::Result<Option<String>> {
            Err(std::io::Error::other("EIO"))
        });
        assert_eq!(unreadable.eager_rmaps().unwrap_err().code(), tonic::Code::FailedPrecondition);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn windows_past_512_gib_need_lazy_rmaps_and_no_nesting() {
        let refused = Some(tonic::Code::FailedPrecondition);
        let code = |r: Result<(), Status>| r.err().map(|e| e.code());
        let (eager, lazy) = (kvm(EAGER), kvm(LAZY));
        let small = [0, 1, EAGER_RMAP_WINDOWS];
        let large = [EAGER_RMAP_WINDOWS + 1, 10 << 40, u64::MAX];
        let exposure = |w, nesting_hidden| Some(Exposure { dax_window_bytes: w, nesting_hidden });
        for w in small {
            let nested = Exposure::boot(w, true).unwrap();
            for recorded in [None, exposure(w, false), exposure(w, true)] {
                assert_eq!(
                    Exposure::snapshot_nested(recorded),
                    lazy.check_loaded(recorded, w).unwrap().nested()
                );
            }
            assert_eq!(Some(nested), exposure(w, false));
            for host in [&eager, &lazy] {
                assert_eq!(host.check_loaded(Some(nested), w).unwrap(), nested);
                assert_eq!(code(host.check(Exposure::boot(w, false).unwrap())), None, "{w}");
                assert_eq!(code(host.check_snapshot(exposure(w, false))), None, "{w}");
                assert_eq!(
                    host.check_loaded(None, w).unwrap(),
                    Exposure { dax_window_bytes: w, nesting_hidden: false },
                    "{w}"
                );
            }
        }
        for w in large {
            assert_eq!(code(Exposure::boot(w, true).map(drop)), refused, "{w}");
            // With nesting hidden: only a host without the TDP MMU refuses.
            assert_eq!(code(eager.check(Exposure::boot(w, false).unwrap())), refused, "{w}");
            assert_eq!(code(lazy.check(Exposure::boot(w, false).unwrap())), None, "{w}");
            assert_eq!(code(eager.check_snapshot(exposure(w, true))), refused, "{w}");
            assert_eq!(code(lazy.check_snapshot(exposure(w, true))), None, "{w}");
            assert_eq!(
                lazy.check_loaded(exposure(w, true), w).unwrap(),
                exposure(w, true).unwrap()
            );
            // A guest that sees VMX or SVM: every host refuses, before loading if it can.
            assert_eq!(code(lazy.check_snapshot(exposure(w, false))), refused, "{w}");
            assert_eq!(code(lazy.check_loaded(None, w).map(drop)), refused, "{w}");
            assert_eq!(code(lazy.check_loaded(exposure(w, false), w).map(drop)), refused, "{w}");
        }
        // A sidecar that says nothing of the windows: refused before loading where loading them
        // could cost, then checked once loaded.
        assert_eq!(code(eager.check_snapshot(None)), refused);
        assert_eq!(code(lazy.check_snapshot(None)), None);
        // A sidecar whose windows aren't the snapshot's.
        assert_eq!(code(lazy.check_loaded(exposure(1 << 30, true), 2 << 30).map(drop)), refused);
    }
}
