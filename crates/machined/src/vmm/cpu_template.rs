// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Portable Firecracker CPU templates, host capability probing, and snapshot CPU compatibility
//! checks on Linux.
//!
//! When `MachineSpec.cpu_template` is empty (`""`), `machined` boots Firecracker in host
//! passthrough mode and enforces an exact raw host CPU fingerprint match on `RestoreMachine`.
//! When a portable template is selected (e.g. `"auto"`, `"x86-64-v3"`, `"x86-64-v2"`, `"armv8.0"`,
//! or a Firecracker static template such as `"T2A"` / `"V1N1"`), `machined`:
//!
//! 1. Verifies the host CPU (via `/proc/cpuinfo` and KVM `KVM_GET_SUPPORTED_CPUID` on x86_64)
//!    supports every feature exposed by the template.
//! 2. Configures Firecracker via `PUT /cpu-config` (custom portable baseline) or
//!    `PUT /machine-config` (`cpu_template` for Firecracker static templates).
//! 3. Records a template-scoped `cpu_fingerprint` (`linux-x86_64:vendor_id=<vendor>:template=<name>`
//!    or `linux-aarch64:template=<name>`) on the VM and in `<snapshot>.machined-meta.json`.
//! 4. On `RestoreMachine`, validates that the target host supports the recorded template (same
//!    architecture, same CPU vendor on x86_64, and all baseline features present) instead of
//!    requiring identical raw host family/model/stepping, and preserves the template-scoped
//!    fingerprint on the restored VM for multi-hop live migration.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use tonic::Status;

/// Validated CPU template selector decoded once from `MachineSpec.cpu_template`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum CpuTemplate {
    /// Empty / unset: host passthrough with strict raw host CPU fingerprint matching.
    #[default]
    None,
    /// Recommended portable baseline for the host architecture (`x86-64-v3` on x86_64,
    /// `armv8.0` on aarch64).
    Auto,
    /// Portable x86-64-v3 custom CPU template (`PUT /cpu-config`).
    X86_64V3,
    /// Conservative portable x86-64-v2 custom CPU template (`PUT /cpu-config`).
    X86_64V2,
    /// Portable ARMv8.0-A custom CPU template (`PUT /cpu-config` on aarch64).
    Armv8_0,
    /// Firecracker built-in static templates (deprecated upstream; model-restricted on x86_64).
    T2A,
    T2CL,
    T2S,
    T2,
    C3,
    V1N1,
}

impl CpuTemplate {
    /// Parses a `MachineSpec.cpu_template` string (case-sensitive canonical names).
    pub(crate) fn parse(raw: &str) -> Result<Self, Status> {
        match raw {
            "" => Ok(Self::None),
            "auto" => Ok(Self::Auto),
            "x86-64-v3" => Ok(Self::X86_64V3),
            "x86-64-v2" => Ok(Self::X86_64V2),
            "armv8.0" => Ok(Self::Armv8_0),
            "T2A" => Ok(Self::T2A),
            "T2CL" => Ok(Self::T2CL),
            "T2S" => Ok(Self::T2S),
            "T2" => Ok(Self::T2),
            "C3" => Ok(Self::C3),
            "V1N1" => Ok(Self::V1N1),
            other => Err(Status::invalid_argument(format!(
                "unknown cpu_template {other:?}: expected \"\", \"auto\", \"x86-64-v3\", \
                 \"x86-64-v2\", \"armv8.0\", or a Firecracker static template (T2A, T2CL, T2S, \
                 T2, C3, V1N1)"
            ))),
        }
    }

    /// Parses a canonical (already-resolved) template name stored in snapshot metadata or a
    /// template-scoped fingerprint (never `""` or `"auto"`).
    pub(crate) fn parse_canonical(raw: &str) -> Result<Self, Status> {
        match Self::parse(raw) {
            Ok(Self::None | Self::Auto) | Err(_) => Err(Status::failed_precondition(format!(
                "snapshot names unsupported or non-canonical cpu_template {raw:?}"
            ))),
            Ok(t) => Ok(t),
        }
    }

    /// Resolves `Auto` to the concrete portable baseline for `arch`, and checks that the template
    /// targets `arch`.
    pub(crate) fn resolve_for_arch(self, arch: &str) -> Result<Self, Status> {
        let resolved = match (self, arch) {
            (Self::None, _) => Self::None,
            (Self::Auto, "x86_64") => Self::X86_64V3,
            (Self::Auto, "aarch64") => Self::Armv8_0,
            (Self::Auto, other) => {
                return Err(Status::unimplemented(format!(
                    "cpu_template \"auto\" is not supported on architecture {other:?}"
                )));
            }
            (
                t @ (Self::X86_64V3
                | Self::X86_64V2
                | Self::T2A
                | Self::T2CL
                | Self::T2S
                | Self::T2
                | Self::C3),
                "x86_64",
            ) => t,
            (t @ (Self::Armv8_0 | Self::V1N1), "aarch64") => t,
            (t, other) => {
                return Err(Status::failed_precondition(format!(
                    "cpu_template {:?} is not supported on architecture {other:?}",
                    t.canonical_name()
                )));
            }
        };
        Ok(resolved)
    }

    /// Canonical wire/fingerprint name (`""` for `None`, `"auto"` for unresolved `Auto`).
    pub(crate) const fn canonical_name(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Auto => "auto",
            Self::X86_64V3 => "x86-64-v3",
            Self::X86_64V2 => "x86-64-v2",
            Self::Armv8_0 => "armv8.0",
            Self::T2A => "T2A",
            Self::T2CL => "T2CL",
            Self::T2S => "T2S",
            Self::T2 => "T2",
            Self::C3 => "C3",
            Self::V1N1 => "V1N1",
        }
    }
}

/// How Firecracker should apply a resolved CPU template before `InstanceStart`.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum FirecrackerCpuConfig {
    /// Host passthrough: omit `cpu_template` from `PUT /machine-config` and skip `PUT /cpu-config`.
    Passthrough,
    /// Static Firecracker template passed via `PUT /machine-config` (`"cpu_template": name`).
    Static(&'static str),
    /// Custom Firecracker CPU template JSON passed via `PUT /cpu-config`.
    Custom(Value),
}

/// Resolved CPU configuration and fingerprint for a VM start.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ResolvedCpu {
    /// Fingerprint exposed on `Machine.cpu_fingerprint` and saved in `SnapshotMeta`.
    pub(crate) fingerprint: String,
    /// Canonical template name (`None` for host passthrough).
    pub(crate) template_name: Option<String>,
    /// Firecracker API configuration to apply before `InstanceStart`.
    pub(crate) fc_config: FirecrackerCpuConfig,
}

/// One KVM `KVM_GET_SUPPORTED_CPUID` leaf/subleaf entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct KvmCpuidEntry {
    pub(crate) flags: u32,
    pub(crate) eax: u32,
    pub(crate) ebx: u32,
    pub(crate) ecx: u32,
    pub(crate) edx: u32,
}

/// Host CPU identity and KVM-supported CPUID table on Linux.
#[derive(Debug, Clone)]
pub(crate) struct HostCpu {
    pub(crate) arch: String,
    pub(crate) raw_fingerprint: String,
    pub(crate) vendor_id: Option<String>,
    /// `(cpu_family, model, stepping)` on x86_64.
    pub(crate) fms: Option<(u32, u32, u32)>,
    /// KVM-supported CPUID leaves keyed by `(leaf, subleaf)` on x86_64.
    pub(crate) kvm_cpuid: BTreeMap<(u32, u32), KvmCpuidEntry>,
}

/// Minimum physical address width (bits) exposed by `x86-64-v3` and `x86-64-v2`.
///
/// 42 bits = 4 TiB, which comfortably covers Firecracker's `[512 GiB, 1 TiB)` 64-bit MMIO/DAX
/// aperture while remaining `<=` AMD Zen+ mobile/APU (43 bits), Intel Xeon (46 bits), AMD Zen 4
/// (48 bits), and AMD Zen 5 (52 bits).
const PORTABLE_X86_PHYS_BITS: u32 = 42;
const PORTABLE_X86_VIRT_BITS: u32 = 48;
/// Canonical x86_64 leaf 0x1 / 0x80000001 EAX signature (Family 6, Model 63, Stepping 2), matching
/// Firecracker's T2A/T2CL/T2S templates so guest kernels do not probe host-generation-specific
/// errata or MSRs.
const PORTABLE_X86_SIGNATURE_EAX: u32 = 0x0003_06f2;

/// `x86-64-v3` CPUID feature bits kept on leaf 0x1 ECX (and required from host KVM, excluding
/// Firecracker-synthesized `TSC_DEADLINE[24]` and `HYPERVISOR[31]`).
const V3_LEAF1_ECX_KEEP: u32 = 0xf7f8_3203;
const V3_LEAF1_ECX_REQUIRED: u32 = V3_LEAF1_ECX_KEEP & !((1 << 24) | (1 << 27) | (1 << 31));
/// `x86-64-v2` CPUID feature bits kept on leaf 0x1 ECX (`SSE3 | SSSE3 | CX16 | SSE4_1 | SSE4_2 |
/// X2APIC | POPCNT | TSC_DEADLINE | HYPERVISOR`).
const V2_LEAF1_ECX_KEEP: u32 = 0x81b8_2201;
const V2_LEAF1_ECX_REQUIRED: u32 = V2_LEAF1_ECX_KEEP & !((1 << 24) | (1 << 31));

/// Leaf 0x1 EDX feature bits kept by both `x86-64-v3` and `x86-64-v2` (excluding `HTT[28]`, which
/// Firecracker normalizes based on `vcpu_count`).
const PORTABLE_LEAF1_EDX_KEEP: u32 = 0x178b_fbff;
const PORTABLE_LEAF1_EDX_REQUIRED: u32 = PORTABLE_LEAF1_EDX_KEEP & !(1 << 28);

/// `x86-64-v3` leaf 0x7:0 EBX bits: `FSGSBASE(0) | TSC_ADJUST(1) | BMI1(3) | AVX2(5) | SMEP(7) |
/// BMI2(8)`. Masks out `ERMS(9)`, `INVPCID(10)`, `AVX512*(16,17,21,26-28,30,31)`, `RDSEED(18)`,
/// `ADX(19)`, `SMAP(20)`, `CLFLUSHOPT(23)`, `CLWB(24)`, `SHA(29)`, etc.
const V3_LEAF7_EBX_KEEP: u32 = 0x0000_01ab;
const V3_LEAF7_EBX_REQUIRED: u32 = V3_LEAF7_EBX_KEEP;
/// `x86-64-v2` leaf 0x7:0 EBX bits: `TSC_ADJUST(1)` only.
const V2_LEAF7_EBX_KEEP: u32 = 0x0000_0002;

/// Leaf 0x80000001 ECX bits kept by `x86-64-v3`: `LAHF_LM(0) | ABM/LZCNT(5) | PREFETCHW(8)`.
/// Firecracker's AMD normalizer sets `TOPOEXT(22)` after template application.
const V3_EXT1_ECX_KEEP: u32 = 0x0000_0121;
const V3_EXT1_ECX_REQUIRED: u32 = V3_EXT1_ECX_KEEP;
/// Leaf 0x80000001 ECX bits kept by `x86-64-v2`: `LAHF_LM(0)`.
const V2_EXT1_ECX_KEEP: u32 = 0x0000_0001;
const V2_EXT1_ECX_REQUIRED: u32 = V2_EXT1_ECX_KEEP;

/// Leaf 0x80000001 EDX bits kept by both `x86-64-v3` and `x86-64-v2` (masks `MMXEXT(22)`,
/// `FFXSR(25)`, `PDPE1GB(26)`).
const PORTABLE_EXT1_EDX_KEEP: u32 = 0x2993_fbff;
/// Minimum required bits on leaf 0x80000001 EDX (`SYSCALL(11) | NX(20) | RDTSCP(27) | LM(29)`).
const PORTABLE_EXT1_EDX_REQUIRED: u32 = (1 << 11) | (1 << 20) | (1 << 27) | (1 << 29);

/// Firecracker-permitted `(cpu_family, model, stepping)` triples for static x86_64 templates
/// (matching `vendor/firecracker/src/vmm/src/arch/x86_64/cpu_model.rs`).
const SKYLAKE_FMS: (u32, u32, u32) = (6, 85, 4);
const CASCADE_LAKE_FMS: (u32, u32, u32) = (6, 85, 7);
const ICE_LAKE_FMS: (u32, u32, u32) = (6, 106, 6);
const MILAN_FMS: (u32, u32, u32) = (25, 1, 1);

impl HostCpu {
    /// Reads host CPU identity from `/proc/cpuinfo` (without opening `/dev/kvm`).
    pub(crate) fn probe_cpuinfo_only() -> Result<Self, Status> {
        let arch = std::env::consts::ARCH;
        let cpuinfo = std::fs::read_to_string("/proc/cpuinfo")
            .map_err(|e| Status::failed_precondition(format!("reading /proc/cpuinfo: {e}")))?;
        Self::from_cpuinfo(arch, &cpuinfo, BTreeMap::new())
    }

    /// Reads host CPU identity from `/proc/cpuinfo` and queries KVM `KVM_GET_SUPPORTED_CPUID` on
    /// x86_64.
    pub(crate) fn probe_with_kvm() -> Result<Self, Status> {
        let arch = std::env::consts::ARCH;
        let cpuinfo = std::fs::read_to_string("/proc/cpuinfo")
            .map_err(|e| Status::failed_precondition(format!("reading /proc/cpuinfo: {e}")))?;
        let kvm_cpuid = probe_kvm_cpuid()?;
        Self::from_cpuinfo(arch, &cpuinfo, kvm_cpuid)
    }

    /// Parses `/proc/cpuinfo` text for `arch` and attaches `kvm_cpuid`.
    pub(crate) fn from_cpuinfo(
        arch: &str,
        cpuinfo: &str,
        kvm_cpuid: BTreeMap<(u32, u32), KvmCpuidEntry>,
    ) -> Result<Self, Status> {
        let wanted: &[&str] = match arch {
            "x86_64" => &["vendor_id", "cpu family", "model", "stepping"],
            "aarch64" => {
                &["CPU implementer", "CPU architecture", "CPU variant", "CPU part", "CPU revision"]
            }
            _ => {
                return Err(Status::unimplemented(format!(
                    "unsupported Linux architecture {arch:?} for CPU fingerprinting"
                )));
            }
        };
        let mut fields = Vec::with_capacity(wanted.len());
        let mut parts = Vec::with_capacity(wanted.len().saturating_add(1));
        parts.push(format!("linux-{arch}"));
        for key in wanted {
            let val = cpuinfo
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    (k.trim() == *key).then(|| v.trim())
                })
                .filter(|v| !v.is_empty())
                .ok_or_else(|| {
                    Status::failed_precondition(format!(
                        "/proc/cpuinfo missing required CPU fingerprint field {key:?}"
                    ))
                })?;
            fields.push(val);
            parts.push(format!("{}={val}", key.replace(' ', "_")));
        }

        let (vendor_id, fms) = if arch == "x86_64" {
            let vendor = fields.first().copied().unwrap_or_default().to_owned();
            let parse_u32 = |idx: usize, label: &str| -> Result<u32, Status> {
                let raw = fields.get(idx).copied().unwrap_or_default();
                raw.parse::<u32>().map_err(|e| {
                    Status::failed_precondition(format!(
                        "/proc/cpuinfo invalid {label} {raw:?}: {e}"
                    ))
                })
            };
            let family = parse_u32(1, "cpu family")?;
            let model = parse_u32(2, "model")?;
            let stepping = parse_u32(3, "stepping")?;
            (Some(vendor), Some((family, model, stepping)))
        } else {
            (None, None)
        };

        Ok(Self {
            arch: arch.to_owned(),
            raw_fingerprint: parts.join(":"),
            vendor_id,
            fms,
            kvm_cpuid,
        })
    }

    /// Formats the template-scoped fingerprint for a concrete (already resolved) `template`.
    pub(crate) fn template_fingerprint(&self, template: CpuTemplate) -> Result<String, Status> {
        let name = template.canonical_name();
        if self.arch == "x86_64" {
            let vendor =
                self.vendor_id.as_deref().filter(|v| !v.is_empty()).ok_or_else(|| {
                    Status::failed_precondition("x86_64 host CPU missing vendor_id")
                })?;
            Ok(format!("linux-x86_64:vendor_id={vendor}:template={name}"))
        } else {
            Ok(format!("linux-{}:template={name}", self.arch))
        }
    }

    /// Resolves `requested` against this host, validates host compatibility, and builds the
    /// Firecracker CPU configuration and fingerprint.
    pub(crate) fn resolve_and_check(&self, requested: CpuTemplate) -> Result<ResolvedCpu, Status> {
        let template = requested.resolve_for_arch(&self.arch)?;
        if template == CpuTemplate::None {
            return Ok(ResolvedCpu {
                fingerprint: self.raw_fingerprint.clone(),
                template_name: None,
                fc_config: FirecrackerCpuConfig::Passthrough,
            });
        }

        self.check_supports(template)?;
        let fingerprint = self.template_fingerprint(template)?;
        let fc_config = match template {
            CpuTemplate::X86_64V3 => {
                FirecrackerCpuConfig::Custom(self.build_x86_custom_template(true)?)
            }
            CpuTemplate::X86_64V2 => {
                FirecrackerCpuConfig::Custom(self.build_x86_custom_template(false)?)
            }
            CpuTemplate::Armv8_0 => FirecrackerCpuConfig::Custom(build_armv8_0_custom_template()),
            CpuTemplate::T2A => FirecrackerCpuConfig::Static("T2A"),
            CpuTemplate::T2CL => FirecrackerCpuConfig::Static("T2CL"),
            CpuTemplate::T2S => FirecrackerCpuConfig::Static("T2S"),
            CpuTemplate::T2 => FirecrackerCpuConfig::Static("T2"),
            CpuTemplate::C3 => FirecrackerCpuConfig::Static("C3"),
            CpuTemplate::V1N1 => FirecrackerCpuConfig::Static("V1N1"),
            CpuTemplate::None | CpuTemplate::Auto => unreachable!("resolved above"),
        };

        Ok(ResolvedCpu {
            fingerprint,
            template_name: Some(template.canonical_name().to_owned()),
            fc_config,
        })
    }

    /// Verifies that this host CPU and KVM support all requirements of a concrete `template`.
    pub(crate) fn check_supports(&self, template: CpuTemplate) -> Result<(), Status> {
        let template = template.resolve_for_arch(&self.arch)?;
        match template {
            CpuTemplate::None => Ok(()),
            CpuTemplate::X86_64V3 => self.check_x86_portable(true),
            CpuTemplate::X86_64V2 => self.check_x86_portable(false),
            CpuTemplate::Armv8_0 | CpuTemplate::V1N1 => Ok(()),
            CpuTemplate::T2A
            | CpuTemplate::T2CL
            | CpuTemplate::T2S
            | CpuTemplate::T2
            | CpuTemplate::C3 => self.check_x86_static(template),
            CpuTemplate::Auto => unreachable!("resolved above"),
        }
    }

    fn check_x86_static(&self, template: CpuTemplate) -> Result<(), Status> {
        let vendor = self.vendor_id.as_deref().unwrap_or("");
        let (want_vendor, models): (&str, &[(u32, u32, u32)]) = match template {
            CpuTemplate::T2A => ("AuthenticAMD", &[MILAN_FMS]),
            CpuTemplate::T2CL => ("GenuineIntel", &[CASCADE_LAKE_FMS, ICE_LAKE_FMS]),
            CpuTemplate::T2S => ("GenuineIntel", &[SKYLAKE_FMS, CASCADE_LAKE_FMS]),
            CpuTemplate::T2 | CpuTemplate::C3 => {
                ("GenuineIntel", &[SKYLAKE_FMS, CASCADE_LAKE_FMS, ICE_LAKE_FMS])
            }
            _ => unreachable!(),
        };
        if vendor != want_vendor {
            return Err(Status::failed_precondition(format!(
                "cpu_template {:?} requires CPU vendor {want_vendor:?}, but this host has \
                 {vendor:?}",
                template.canonical_name()
            )));
        }
        let fms = self.fms.ok_or_else(|| {
            Status::failed_precondition("x86_64 host CPU missing family/model/stepping")
        })?;
        if !models.contains(&fms) {
            return Err(Status::failed_precondition(format!(
                "Firecracker static cpu_template {:?} is restricted to specific AWS EC2 CPU \
                 models and does not permit host family={} model={} stepping={}; use \
                 \"x86-64-v3\" or \"auto\" for portable cross-generation migration",
                template.canonical_name(),
                fms.0,
                fms.1,
                fms.2
            )));
        }
        Ok(())
    }

    fn check_x86_portable(&self, is_v3: bool) -> Result<(), Status> {
        let name = if is_v3 { "x86-64-v3" } else { "x86-64-v2" };
        let vendor = self.vendor_id.as_deref().unwrap_or("");
        if vendor != "AuthenticAMD" && vendor != "GenuineIntel" {
            return Err(Status::failed_precondition(format!(
                "cpu_template {name:?} requires AuthenticAMD or GenuineIntel host CPU, got \
                 {vendor:?}"
            )));
        }

        let need_leaf = |leaf: u32, subleaf: u32| -> Result<KvmCpuidEntry, Status> {
            self.kvm_cpuid.get(&(leaf, subleaf)).copied().ok_or_else(|| {
                Status::failed_precondition(format!(
                    "host KVM_GET_SUPPORTED_CPUID missing leaf {leaf:#x} subleaf {subleaf:#x} \
                     required by cpu_template {name:?}"
                ))
            })
        };

        let leaf0 = need_leaf(0x0, 0x0)?;
        let min_std_leaf = if is_v3 { 0xd } else { 0x1 };
        if leaf0.eax < min_std_leaf {
            return Err(Status::failed_precondition(format!(
                "host max standard CPUID leaf {:#x} < {min_std_leaf:#x} required by cpu_template \
                 {name:?}",
                leaf0.eax
            )));
        }

        let leaf1 = need_leaf(0x1, 0x0)?;
        let req_ecx = if is_v3 { V3_LEAF1_ECX_REQUIRED } else { V2_LEAF1_ECX_REQUIRED };
        if (leaf1.ecx & req_ecx) != req_ecx {
            return Err(Status::failed_precondition(format!(
                "host CPUID.01h:ECX ({:#010x}) lacks required {name} features (missing {:#010x})",
                leaf1.ecx,
                req_ecx & !leaf1.ecx
            )));
        }
        if (leaf1.edx & PORTABLE_LEAF1_EDX_REQUIRED) != PORTABLE_LEAF1_EDX_REQUIRED {
            return Err(Status::failed_precondition(format!(
                "host CPUID.01h:EDX ({:#010x}) lacks required {name} features (missing {:#010x})",
                leaf1.edx,
                PORTABLE_LEAF1_EDX_REQUIRED & !leaf1.edx
            )));
        }

        if is_v3 {
            let leaf7 = need_leaf(0x7, 0x0)?;
            if (leaf7.ebx & V3_LEAF7_EBX_REQUIRED) != V3_LEAF7_EBX_REQUIRED {
                return Err(Status::failed_precondition(format!(
                    "host CPUID.07h:EBX ({:#010x}) lacks required {name} features (missing \
                     {:#010x}); try \"x86-64-v2\" on pre-Haswell/pre-Zen CPUs",
                    leaf7.ebx,
                    V3_LEAF7_EBX_REQUIRED & !leaf7.ebx
                )));
            }

            let leafd0 = need_leaf(0xd, 0x0)?;
            if (leafd0.eax & 0x7) != 0x7 {
                return Err(Status::failed_precondition(format!(
                    "host CPUID.0Dh(0):EAX ({:#010x}) lacks required XSTATE mask 0x7 for {name}",
                    leafd0.eax
                )));
            }
            let leafd1 = need_leaf(0xd, 0x1)?;
            if (leafd1.eax & 0x1) == 0 {
                return Err(Status::failed_precondition(format!(
                    "host CPUID.0Dh(1):EAX ({:#010x}) lacks XSAVEOPT required by {name}",
                    leafd1.eax
                )));
            }
        }

        let ext0 = need_leaf(0x8000_0000, 0x0)?;
        let min_ext = if vendor == "AuthenticAMD" { 0x8000_001e } else { 0x8000_0008 };
        if ext0.eax < min_ext {
            return Err(Status::failed_precondition(format!(
                "host max extended CPUID leaf {:#x} < {min_ext:#x} required by {name}",
                ext0.eax
            )));
        }

        let ext1 = need_leaf(0x8000_0001, 0x0)?;
        let req_ext1_ecx = if is_v3 { V3_EXT1_ECX_REQUIRED } else { V2_EXT1_ECX_REQUIRED };
        if (ext1.ecx & req_ext1_ecx) != req_ext1_ecx {
            return Err(Status::failed_precondition(format!(
                "host CPUID.80000001h:ECX ({:#010x}) lacks required {name} features (missing \
                 {:#010x})",
                ext1.ecx,
                req_ext1_ecx & !ext1.ecx
            )));
        }
        if (ext1.edx & PORTABLE_EXT1_EDX_REQUIRED) != PORTABLE_EXT1_EDX_REQUIRED {
            return Err(Status::failed_precondition(format!(
                "host CPUID.80000001h:EDX ({:#010x}) lacks required {name} features (missing \
                 {:#010x})",
                ext1.edx,
                PORTABLE_EXT1_EDX_REQUIRED & !ext1.edx
            )));
        }

        let ext8 = need_leaf(0x8000_0008, 0x0)?;
        let phys_bits = ext8.eax & 0xff;
        let virt_bits = (ext8.eax >> 8) & 0xff;
        if phys_bits < PORTABLE_X86_PHYS_BITS || virt_bits < PORTABLE_X86_VIRT_BITS {
            return Err(Status::failed_precondition(format!(
                "host address widths ({phys_bits}-bit phys, {virt_bits}-bit virt) are smaller \
                 than {name} baseline ({PORTABLE_X86_PHYS_BITS}-bit phys, \
                 {PORTABLE_X86_VIRT_BITS}-bit virt)"
            )));
        }

        Ok(())
    }

    fn build_x86_custom_template(&self, is_v3: bool) -> Result<Value, Status> {
        let is_amd = self.vendor_id.as_deref() == Some("AuthenticAMD");
        let mut mods: Vec<Value> = Vec::new();
        let mut push_if_present = |leaf: u32, subleaf: u32, flags: u32, regs: &[(&str, String)]| {
            if self.kvm_cpuid.contains_key(&(leaf, subleaf)) {
                let reg_mods: Vec<Value> = regs
                    .iter()
                    .map(|(register, bitmap)| json!({ "register": register, "bitmap": bitmap }))
                    .collect();
                mods.push(json!({
                    "leaf": format!("{leaf:#x}"),
                    "subleaf": format!("{subleaf:#x}"),
                    "flags": flags,
                    "modifiers": reg_mods,
                }));
            }
        };

        // Clamp max standard leaf to 0xd (hides generation-specific leaves 0x10..0x24).
        push_if_present(0x0, 0x0, 0, &[("eax", fixed_bitmap32(0x0000_000d))]);

        // Leaf 0x1: canonical processor version + portable feature masks (clears PCID, MONITOR,
        // VMX, PDCM, etc.).
        let leaf1_ecx = if is_v3 { V3_LEAF1_ECX_KEEP } else { V2_LEAF1_ECX_KEEP };
        push_if_present(
            0x1,
            0x0,
            0,
            &[
                ("eax", fixed_bitmap32(PORTABLE_X86_SIGNATURE_EAX)),
                ("ecx", keep_mask_bitmap32(leaf1_ecx)),
                ("edx", keep_mask_bitmap32(PORTABLE_LEAF1_EDX_KEEP)),
            ],
        );

        // Leaf 0x7: clamp max subleaf to 0, keep only baseline EBX bits, zero ECX and EDX.
        let leaf7_ebx = if is_v3 { V3_LEAF7_EBX_KEEP } else { V2_LEAF7_EBX_KEEP };
        push_if_present(
            0x7,
            0x0,
            1,
            &[
                ("eax", fixed_bitmap32(0)),
                ("ebx", keep_mask_bitmap32(leaf7_ebx)),
                ("ecx", fixed_bitmap32(0)),
                ("edx", fixed_bitmap32(0)),
            ],
        );
        for (&(leaf, subleaf), entry) in &self.kvm_cpuid {
            if leaf == 0x7 && subleaf >= 1 {
                push_if_present(
                    leaf,
                    subleaf,
                    entry.flags,
                    &[
                        ("eax", fixed_bitmap32(0)),
                        ("ebx", fixed_bitmap32(0)),
                        ("ecx", fixed_bitmap32(0)),
                        ("edx", fixed_bitmap32(0)),
                    ],
                );
            }
        }

        // Leaf 0xd: cap XSTATE to x87+SSE+AVX (0x7, 832 bytes) for v3 or x87+SSE (0x3, 576 bytes)
        // for v2; disable XSAVEC/XGETBV1/XSAVES and zero XSS/CET (0xd:1 ECX) and higher subleaves.
        let (xcr0_keep, xsave_max_size, leafd1_eax_keep, zero_from_subleaf) = if is_v3 {
            (0x0000_0007, 0x0000_0340, 0x0000_0001, 3u32)
        } else {
            (0x0000_0003, 0x0000_0240, 0x0000_0000, 2u32)
        };
        push_if_present(
            0xd,
            0x0,
            1,
            &[
                ("eax", keep_mask_bitmap32(xcr0_keep)),
                ("ecx", fixed_bitmap32(xsave_max_size)),
                ("edx", fixed_bitmap32(0)),
            ],
        );
        push_if_present(
            0xd,
            0x1,
            1,
            &[
                ("eax", keep_mask_bitmap32(leafd1_eax_keep)),
                ("ebx", fixed_bitmap32(0)),
                ("ecx", fixed_bitmap32(0)),
                ("edx", fixed_bitmap32(0)),
            ],
        );
        for (&(leaf, subleaf), entry) in &self.kvm_cpuid {
            if leaf == 0xd && subleaf >= zero_from_subleaf {
                push_if_present(
                    leaf,
                    subleaf,
                    entry.flags,
                    &[
                        ("eax", fixed_bitmap32(0)),
                        ("ebx", fixed_bitmap32(0)),
                        ("ecx", fixed_bitmap32(0)),
                        ("edx", fixed_bitmap32(0)),
                    ],
                );
            }
        }

        // Extended leaves: clamp max extended leaf so generation-specific AMD leaves
        // (0x80000021/0x80000022) are hidden while retaining Firecracker's 0x8000001d/1e topology
        // on AMD.
        let max_ext = if is_amd { 0x8000_001e } else { 0x8000_0008 };
        push_if_present(0x8000_0000, 0x0, 0, &[("eax", fixed_bitmap32(max_ext))]);

        let ext1_ecx = if is_v3 { V3_EXT1_ECX_KEEP } else { V2_EXT1_ECX_KEEP };
        push_if_present(
            0x8000_0001,
            0x0,
            0,
            &[
                ("eax", fixed_bitmap32(PORTABLE_X86_SIGNATURE_EAX)),
                ("ebx", fixed_bitmap32(0)),
                ("ecx", keep_mask_bitmap32(ext1_ecx)),
                ("edx", keep_mask_bitmap32(PORTABLE_EXT1_EDX_KEEP)),
            ],
        );

        let addr_eax = (PORTABLE_X86_VIRT_BITS << 8) | PORTABLE_X86_PHYS_BITS;
        push_if_present(
            0x8000_0008,
            0x0,
            0,
            &[("eax", fixed_bitmap32(addr_eax)), ("ebx", fixed_bitmap32(0))],
        );

        for leaf in [0x8000_000a, 0x8000_0019, 0x8000_001a, 0x8000_0021, 0x8000_0022] {
            push_if_present(
                leaf,
                0x0,
                0,
                &[
                    ("eax", fixed_bitmap32(0)),
                    ("ebx", fixed_bitmap32(0)),
                    ("ecx", fixed_bitmap32(0)),
                    ("edx", fixed_bitmap32(0)),
                ],
            );
        }

        Ok(json!({ "cpuid_modifiers": mods }))
    }
}

/// ARMv8.0-A portable baseline custom CPU template (`PUT /cpu-config` on aarch64), masking
/// ARMv8.1+ optional ID register extensions (same register IDs and masks as Firecracker's V1N1
/// baseline: SVE, DIT, SHA3/SHA512, SM3/SM4, FHM, FlagM, RNG, DPB2, JSCVT, FCMA, LRCPC2, BF16,
/// DGH, I8MM, USCAT).
fn build_armv8_0_custom_template() -> Value {
    json!({
        "reg_modifiers": [
            {
                // ID_AA64PFR0_EL1: disable SVE [35:32] and DIT [51:48]
                "addr": "0x603000000013c020",
                "bitmap": mask64_to_bitmap(0x000f_000f_0000_0000, 0x0000_0000_0000_0000),
            },
            {
                // ID_AA64ISAR0_EL1: disable SHA3, SM3, SM4, FHM, FlagM, RNG; cap SHA2 to 0b0001
                "addr": "0x603000000013c030",
                "bitmap": mask64_to_bitmap(0xf0ff_0fff_0000_f000, 0x0000_0000_0000_1000),
            },
            {
                // ID_AA64ISAR1_EL1: disable JSCVT, FCMA, BF16, DGH, I8MM; cap DPB and LRCPC to 0b0001
                "addr": "0x603000000013c031",
                "bitmap": mask64_to_bitmap(0x00ff_f000_00ff_f00f, 0x0000_0000_0010_0001),
            },
            {
                // ID_AA64MMFR2_EL1: disable USCAT [35:32]
                "addr": "0x603000000013c03a",
                "bitmap": mask64_to_bitmap(0x0000_000f_0000_0000, 0x0000_0000_0000_0000),
            },
        ]
    })
}

/// Returns true if `cpu_fingerprint` or `cpu_template` indicates a template-scoped snapshot
/// (requiring KVM capability verification on restore).
pub(crate) fn is_template_snapshot(cpu_fingerprint: &str, cpu_template: Option<&str>) -> bool {
    cpu_template.is_some_and(|t| !t.is_empty()) || cpu_fingerprint.contains(":template=")
}

/// Parsed template-scoped CPU fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedTemplateFingerprint<'a> {
    arch: &'a str,
    vendor_id: Option<&'a str>,
    template_name: &'a str,
}

#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn parse_template_fingerprint(fp: &str) -> Result<Option<ParsedTemplateFingerprint<'_>>, Status> {
    if !fp.contains(":template=") {
        return Ok(None);
    }
    let mut parts = fp.split(':');
    let first = parts.next().ok_or_else(|| {
        Status::failed_precondition(format!("malformed snapshot cpu_fingerprint {fp:?}"))
    })?;
    let arch = first.strip_prefix("linux-").ok_or_else(|| {
        Status::failed_precondition(format!(
            "snapshot cpu_fingerprint {fp:?} is not a Linux fingerprint"
        ))
    })?;
    match arch {
        "x86_64" => {
            let vendor_kv = parts.next().ok_or_else(|| {
                Status::failed_precondition(format!(
                    "malformed x86_64 template cpu_fingerprint {fp:?}: missing vendor_id"
                ))
            })?;
            let vendor_id = vendor_kv
                .strip_prefix("vendor_id=")
                .filter(|v| !v.is_empty())
                .ok_or_else(|| {
                    Status::failed_precondition(format!(
                        "malformed x86_64 template cpu_fingerprint {fp:?}: invalid vendor_id"
                    ))
                })?;
            let tpl_kv = parts.next().ok_or_else(|| {
                Status::failed_precondition(format!(
                    "malformed x86_64 template cpu_fingerprint {fp:?}: missing template"
                ))
            })?;
            let template_name =
                tpl_kv.strip_prefix("template=").filter(|v| !v.is_empty()).ok_or_else(|| {
                    Status::failed_precondition(format!(
                        "malformed x86_64 template cpu_fingerprint {fp:?}: invalid template"
                    ))
                })?;
            if parts.next().is_some() {
                return Err(Status::failed_precondition(format!(
                    "malformed x86_64 template cpu_fingerprint {fp:?}: unexpected trailing fields"
                )));
            }
            Ok(Some(ParsedTemplateFingerprint { arch, vendor_id: Some(vendor_id), template_name }))
        }
        "aarch64" => {
            let tpl_kv = parts.next().ok_or_else(|| {
                Status::failed_precondition(format!(
                    "malformed aarch64 template cpu_fingerprint {fp:?}: missing template"
                ))
            })?;
            let template_name =
                tpl_kv.strip_prefix("template=").filter(|v| !v.is_empty()).ok_or_else(|| {
                    Status::failed_precondition(format!(
                        "malformed aarch64 template cpu_fingerprint {fp:?}: invalid template"
                    ))
                })?;
            if parts.next().is_some() {
                return Err(Status::failed_precondition(format!(
                    "malformed aarch64 template cpu_fingerprint {fp:?}: unexpected trailing fields"
                )));
            }
            Ok(Some(ParsedTemplateFingerprint { arch, vendor_id: None, template_name }))
        }
        other => Err(Status::failed_precondition(format!(
            "unsupported architecture {other:?} in snapshot cpu_fingerprint {fp:?}"
        ))),
    }
}

/// Validates that `host` can restore a snapshot with `snap_fingerprint` and optional
/// `snap_template` metadata sidecar field, returning the canonical template name (`None` for raw
/// host passthrough).
pub(crate) fn validate_restore(
    host: &HostCpu,
    snap_fingerprint: &str,
    snap_template: Option<&str>,
) -> Result<Option<String>, Status> {
    let snap_template = snap_template.filter(|t| !t.is_empty());
    match parse_template_fingerprint(snap_fingerprint)? {
        None => {
            if let Some(tpl) = snap_template {
                return Err(Status::failed_precondition(format!(
                    "snapshot metadata cpu_template {tpl:?} conflicts with raw host \
                     cpu_fingerprint {snap_fingerprint:?}"
                )));
            }
            if snap_fingerprint != host.raw_fingerprint {
                return Err(Status::failed_precondition(format!(
                    "snapshot cpu_fingerprint {snap_fingerprint:?} does not match this host {:?}",
                    host.raw_fingerprint
                )));
            }
            Ok(None)
        }
        Some(parsed) => {
            if let Some(meta_tpl) = snap_template
                && meta_tpl != parsed.template_name
            {
                return Err(Status::failed_precondition(format!(
                    "snapshot metadata cpu_template {meta_tpl:?} does not match cpu_fingerprint \
                     template {:?}",
                    parsed.template_name
                )));
            }
            if parsed.arch != host.arch {
                return Err(Status::failed_precondition(format!(
                    "snapshot cpu_fingerprint {snap_fingerprint:?} targets architecture {:?}, but \
                     this host is {:?}",
                    parsed.arch, host.arch
                )));
            }
            if let Some(snap_vendor) = parsed.vendor_id {
                let host_vendor = host.vendor_id.as_deref().unwrap_or("");
                if snap_vendor != host_vendor {
                    return Err(Status::failed_precondition(format!(
                        "snapshot cpu_fingerprint {snap_fingerprint:?} requires CPU vendor \
                         {snap_vendor:?}, but this host has {host_vendor:?}"
                    )));
                }
            }
            let template = CpuTemplate::parse_canonical(parsed.template_name)?;
            host.check_supports(template)?;
            let expected_fp = host.template_fingerprint(template)?;
            if snap_fingerprint != expected_fp {
                return Err(Status::failed_precondition(format!(
                    "snapshot cpu_fingerprint {snap_fingerprint:?} does not match expected \
                     template fingerprint {expected_fp:?}"
                )));
            }
            Ok(Some(template.canonical_name().to_owned()))
        }
    }
}

fn fixed_bitmap32(val: u32) -> String {
    format!("0b{val:032b}")
}

/// Keeps bits in `keep_mask` as `'x'` (host pass-through) and forces all other bits to `'0'`.
fn keep_mask_bitmap32(keep_mask: u32) -> String {
    let mut s = String::with_capacity(34);
    s.push_str("0b");
    for bit in (0..32u32).rev() {
        if (keep_mask & (1u32 << bit)) != 0 {
            s.push('x');
        } else {
            s.push('0');
        }
    }
    s
}

fn mask64_to_bitmap(filter: u64, value: u64) -> String {
    let mut s = String::with_capacity(66);
    s.push_str("0b");
    for bit in (0..64u32).rev() {
        let m = 1u64 << bit;
        if (filter & m) == 0 {
            s.push('x');
        } else if (value & m) != 0 {
            s.push('1');
        } else {
            s.push('0');
        }
    }
    s
}

#[cfg(target_arch = "x86_64")]
fn probe_kvm_cpuid() -> Result<BTreeMap<(u32, u32), KvmCpuidEntry>, Status> {
    use std::os::fd::AsRawFd as _;

    // `_IOWR(KVMIO=0xAE, 0x05, struct kvm_cpuid2 { u32 nent; u32 padding; })`
    const KVM_GET_SUPPORTED_CPUID: u32 = (3 << 30) | (8 << 16) | (0xAE << 8) | 0x05;
    const HEADER_WORDS: usize = 2;
    const ENTRY_WORDS: usize = 10;

    let kvm = std::fs::OpenOptions::new().read(true).write(true).open("/dev/kvm").map_err(|e| {
        Status::failed_precondition(format!("opening /dev/kvm to probe CPU capabilities: {e}"))
    })?;

    let mut cap: usize = 256;
    while cap <= 4096 {
        let mut buf = vec![0u32; HEADER_WORDS + cap * ENTRY_WORDS];
        buf[0] = u32::try_from(cap).expect("cap <= 4096 fits in u32");
        // SAFETY: `buf` is 4-byte aligned with exact layout `struct kvm_cpuid2` followed by `cap`
        // `struct kvm_cpuid_entry2` structs, and `buf[0] == cap`.
        let rc = unsafe {
            libc::ioctl(kvm.as_raw_fd(), KVM_GET_SUPPORTED_CPUID as libc::Ioctl, buf.as_mut_ptr())
        };
        if rc == 0 {
            let nent = usize::try_from(buf[0]).unwrap_or(0).min(cap);
            let mut map = BTreeMap::new();
            for chunk in
                buf[HEADER_WORDS..HEADER_WORDS + nent * ENTRY_WORDS].as_chunks::<ENTRY_WORDS>().0
            {
                let leaf = chunk[0];
                let subleaf = chunk[1];
                map.insert(
                    (leaf, subleaf),
                    KvmCpuidEntry {
                        flags: chunk[2],
                        eax: chunk[3],
                        ebx: chunk[4],
                        ecx: chunk[5],
                        edx: chunk[6],
                    },
                );
            }
            return Ok(map);
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::E2BIG) {
            cap *= 2;
            continue;
        }
        return Err(Status::failed_precondition(format!(
            "KVM_GET_SUPPORTED_CPUID ioctl failed: {err}"
        )));
    }
    Err(Status::failed_precondition("KVM_GET_SUPPORTED_CPUID exceeded 4096 entries"))
}

#[cfg(not(target_arch = "x86_64"))]
fn probe_kvm_cpuid() -> Result<BTreeMap<(u32, u32), KvmCpuidEntry>, Status> {
    Ok(BTreeMap::new())
}

#[cfg(test)]
mod tests {
    use tonic::Code;

    use super::*;

    fn amd_cpuid_zen_plus() -> BTreeMap<(u32, u32), KvmCpuidEntry> {
        // Representative AMD Zen+ (family 23, model 24, stepping 1 — Ryzen 5 3500U / Picasso):
        // has AVX2/BMI1/BMI2/FMA/F16C/MOVBE/ABM/FSGSBASE/SMEP/XSAVEOPT, 43-bit phys / 48-bit virt;
        // lacks PCID, INVPCID, ERMS, FSRM, AVX-512, LA57, CLWB, WBNOINVD, PKU, UMIP, RDPID,
        // leaf 0x7:1, leaf 0x80000021.
        BTreeMap::from([
            (
                (0x0, 0x0),
                KvmCpuidEntry {
                    flags: 0,
                    eax: 0x0d,
                    ebx: 0x6874_7541,
                    ecx: 0x444d_4163,
                    edx: 0x6974_6e65,
                },
            ),
            (
                (0x1, 0x0),
                KvmCpuidEntry {
                    flags: 0,
                    eax: 0x0081_0f81,
                    ebx: 0x0008_0800,
                    ecx: 0xf7f8_3203,
                    edx: 0x078b_fbff,
                },
            ),
            (
                (0x7, 0x0),
                KvmCpuidEntry { flags: 1, eax: 0x0, ebx: 0x209c_01ab, ecx: 0x0, edx: 0x0 },
            ),
            ((0xd, 0x0), KvmCpuidEntry { flags: 1, eax: 0x7, ebx: 0x340, ecx: 0x340, edx: 0x0 }),
            ((0xd, 0x1), KvmCpuidEntry { flags: 1, eax: 0xf, ebx: 0x340, ecx: 0x0, edx: 0x0 }),
            ((0xd, 0x2), KvmCpuidEntry { flags: 1, eax: 0x100, ebx: 0x240, ecx: 0x0, edx: 0x0 }),
            (
                (0x8000_0000, 0x0),
                KvmCpuidEntry { flags: 0, eax: 0x8000_001f, ebx: 0, ecx: 0, edx: 0 },
            ),
            (
                (0x8000_0001, 0x0),
                KvmCpuidEntry {
                    flags: 0,
                    eax: 0x0081_0f81,
                    ebx: 0x2000_0000,
                    ecx: 0x00c0_03f7,
                    edx: 0x2fd3_fbff,
                },
            ),
            (
                (0x8000_0008, 0x0),
                KvmCpuidEntry {
                    flags: 0,
                    eax: 0x0000_302b,
                    ebx: 0x0300_d005,
                    ecx: 0x0000_4007,
                    edx: 0x0,
                },
            ),
            (
                (0x8000_000a, 0x0),
                KvmCpuidEntry { flags: 0, eax: 0x1, ebx: 0x8, ecx: 0, edx: 0x0001_147b },
            ),
        ])
    }

    fn amd_cpuid_zen4() -> BTreeMap<(u32, u32), KvmCpuidEntry> {
        // Observed from `ubu1` (AMD Zen 4, family 25, model 117, stepping 2).
        BTreeMap::from([
            (
                (0x0, 0x0),
                KvmCpuidEntry {
                    flags: 0,
                    eax: 0x10,
                    ebx: 0x6874_7541,
                    ecx: 0x444d_4163,
                    edx: 0x6974_6e65,
                },
            ),
            (
                (0x1, 0x0),
                KvmCpuidEntry {
                    flags: 0,
                    eax: 0x00a7_0f52,
                    ebx: 0x0108_0800,
                    ecx: 0xf7f8_3203,
                    edx: 0x078b_fbff,
                },
            ),
            (
                (0x7, 0x0),
                KvmCpuidEntry {
                    flags: 1,
                    eax: 0x1,
                    ebx: 0xf1bf_07ab,
                    ecx: 0x0040_5fce,
                    edx: 0xb800_0010,
                },
            ),
            ((0x7, 0x1), KvmCpuidEntry { flags: 1, eax: 0x20, ebx: 0, ecx: 0, edx: 0 }),
            ((0xd, 0x0), KvmCpuidEntry { flags: 1, eax: 0x2e7, ebx: 0x988, ecx: 0x988, edx: 0x0 }),
            ((0xd, 0x1), KvmCpuidEntry { flags: 1, eax: 0xf, ebx: 0x9b0, ecx: 0x1800, edx: 0x0 }),
            ((0xd, 0x2), KvmCpuidEntry { flags: 1, eax: 0x100, ebx: 0x240, ecx: 0x0, edx: 0x0 }),
            ((0xd, 0x5), KvmCpuidEntry { flags: 1, eax: 0x40, ebx: 0x340, ecx: 0x0, edx: 0x0 }),
            ((0xd, 0xb), KvmCpuidEntry { flags: 1, eax: 0x10, ebx: 0x0, ecx: 0x1, edx: 0x0 }),
            (
                (0x8000_0000, 0x0),
                KvmCpuidEntry { flags: 0, eax: 0x8000_0022, ebx: 0, ecx: 0, edx: 0 },
            ),
            (
                (0x8000_0001, 0x0),
                KvmCpuidEntry {
                    flags: 0,
                    eax: 0x00a7_0f52,
                    ebx: 0x5000_0000,
                    ecx: 0x00c0_03f7,
                    edx: 0x2fd3_fbff,
                },
            ),
            (
                (0x8000_0008, 0x0),
                KvmCpuidEntry {
                    flags: 0,
                    eax: 0x0030_3030,
                    ebx: 0x130a_d205,
                    ecx: 0x0000_7007,
                    edx: 0x0,
                },
            ),
            (
                (0x8000_0021, 0x0),
                KvmCpuidEntry { flags: 0, eax: 0x1800_0367, ebx: 0, ecx: 0x6, edx: 0 },
            ),
        ])
    }

    fn amd_cpuid_zen5() -> BTreeMap<(u32, u32), KvmCpuidEntry> {
        // Observed from `vultr-cdg-e019` (AMD Zen 5 EPYC 9255, family 26, model 2, stepping 1):
        // adds PCID, LA57, MOVDIRI, MOVDIR64B, AVX_VNNI, 52-bit phys / 57-bit virt, drops RDSEED.
        let mut map = amd_cpuid_zen4();
        map.insert(
            (0x1, 0x0),
            KvmCpuidEntry {
                flags: 0,
                eax: 0x00b0_0f21,
                ebx: 0x1a20_0800,
                ecx: 0xf7fa_3203,
                edx: 0x078b_fbff,
            },
        );
        map.insert(
            (0x7, 0x0),
            KvmCpuidEntry {
                flags: 1,
                eax: 0x1,
                ebx: 0xf1bb_07ab,
                ecx: 0x1841_5fce,
                edx: 0xbc00_0110,
            },
        );
        map.insert((0x7, 0x1), KvmCpuidEntry { flags: 1, eax: 0x30, ebx: 0, ecx: 0, edx: 0 });
        map.insert(
            (0x8000_0008, 0x0),
            KvmCpuidEntry {
                flags: 0,
                eax: 0x0030_3934,
                ebx: 0x530a_d205,
                ecx: 0x0000_701f,
                edx: 0x0,
            },
        );
        map.insert(
            (0x8000_0021, 0x0),
            KvmCpuidEntry { flags: 0, eax: 0x5810_0347, ebx: 0, ecx: 0x6, edx: 0 },
        );
        map
    }

    fn intel_cpuid_sapphire_rapids() -> BTreeMap<(u32, u32), KvmCpuidEntry> {
        BTreeMap::from([
            (
                (0x0, 0x0),
                KvmCpuidEntry {
                    flags: 0,
                    eax: 0x20,
                    ebx: 0x756e_6547,
                    ecx: 0x6c65_746e,
                    edx: 0x4965_6e69,
                },
            ),
            (
                (0x1, 0x0),
                KvmCpuidEntry {
                    flags: 0,
                    eax: 0x0008_06f8,
                    ebx: 0x0010_0800,
                    ecx: 0xf7fa_3203,
                    edx: 0x178b_fbff,
                },
            ),
            (
                (0x7, 0x0),
                KvmCpuidEntry {
                    flags: 1,
                    eax: 0x2,
                    ebx: 0xf1bf_07ab,
                    ecx: 0x1841_5fce,
                    edx: 0xbc00_0110,
                },
            ),
            ((0x7, 0x1), KvmCpuidEntry { flags: 1, eax: 0x30, ebx: 0, ecx: 0, edx: 0 }),
            ((0xd, 0x0), KvmCpuidEntry { flags: 1, eax: 0x2e7, ebx: 0x988, ecx: 0x988, edx: 0x0 }),
            ((0xd, 0x1), KvmCpuidEntry { flags: 1, eax: 0xf, ebx: 0x9b0, ecx: 0x1800, edx: 0x0 }),
            ((0xd, 0x2), KvmCpuidEntry { flags: 1, eax: 0x100, ebx: 0x240, ecx: 0x0, edx: 0x0 }),
            (
                (0x8000_0000, 0x0),
                KvmCpuidEntry { flags: 0, eax: 0x8000_0008, ebx: 0, ecx: 0, edx: 0 },
            ),
            (
                (0x8000_0001, 0x0),
                KvmCpuidEntry { flags: 0, eax: 0, ebx: 0, ecx: 0x0000_0121, edx: 0x2c10_0800 },
            ),
            (
                (0x8000_0008, 0x0),
                KvmCpuidEntry { flags: 0, eax: 0x0000_392e, ebx: 0x0000_0200, ecx: 0, edx: 0 },
            ),
        ])
    }

    fn make_host(
        vendor: &str,
        f: u32,
        m: u32,
        s: u32,
        cpuid: BTreeMap<(u32, u32), KvmCpuidEntry>,
    ) -> HostCpu {
        let txt =
            format!("vendor_id\t: {vendor}\ncpu family\t: {f}\nmodel\t: {m}\nstepping\t: {s}\n");
        HostCpu::from_cpuinfo("x86_64", &txt, cpuid).unwrap()
    }

    #[test]
    fn portable_x86_64_v3_migrates_across_amd_zen_plus_zen4_and_zen5() {
        let zen_plus = make_host("AuthenticAMD", 23, 24, 1, amd_cpuid_zen_plus());
        let zen4 = make_host("AuthenticAMD", 25, 117, 2, amd_cpuid_zen4());
        let zen5 = make_host("AuthenticAMD", 26, 2, 1, amd_cpuid_zen5());
        let intel = make_host("GenuineIntel", 6, 143, 8, intel_cpuid_sapphire_rapids());

        // Auto resolves to x86-64-v3 with identical template-scoped fingerprint across AMD gens.
        let r_plus = zen_plus.resolve_and_check(CpuTemplate::Auto).unwrap();
        let r_z4 = zen4.resolve_and_check(CpuTemplate::X86_64V3).unwrap();
        let r_z5 = zen5.resolve_and_check(CpuTemplate::Auto).unwrap();
        assert_eq!(r_plus.fingerprint, "linux-x86_64:vendor_id=AuthenticAMD:template=x86-64-v3");
        assert_eq!(r_plus.fingerprint, r_z4.fingerprint);
        assert_eq!(r_z4.fingerprint, r_z5.fingerprint);
        assert_eq!(r_plus.template_name.as_deref(), Some("x86-64-v3"));

        // Every pair of AMD generations accepts restore of the portable snapshot.
        for target in [&zen_plus, &zen4, &zen5] {
            let tpl =
                validate_restore(target, &r_z5.fingerprint, r_z5.template_name.as_deref()).unwrap();
            assert_eq!(tpl.as_deref(), Some("x86-64-v3"));
        }

        // Cross-vendor restore (AMD -> Intel) is rejected.
        let err = validate_restore(&intel, &r_z5.fingerprint, Some("x86-64-v3")).unwrap_err();
        assert_eq!(err.code(), Code::FailedPrecondition);
        assert!(err.message().contains("AuthenticAMD"), "{err}");

        // Host passthrough (no template) still rejects cross-generation restore.
        let raw_z5 = zen5.resolve_and_check(CpuTemplate::None).unwrap();
        assert_eq!(raw_z5.fc_config, FirecrackerCpuConfig::Passthrough);
        assert_eq!(
            validate_restore(&zen4, &raw_z5.fingerprint, None).unwrap_err().code(),
            Code::FailedPrecondition
        );
        assert_eq!(validate_restore(&zen5, &raw_z5.fingerprint, None).unwrap(), None);

        // Tampered sidecar where cpu_template disagrees with cpu_fingerprint is rejected.
        assert_eq!(
            validate_restore(&zen4, &r_z5.fingerprint, Some("x86-64-v2")).unwrap_err().code(),
            Code::FailedPrecondition
        );
        assert_eq!(
            validate_restore(&zen5, &raw_z5.fingerprint, Some("x86-64-v3")).unwrap_err().code(),
            Code::FailedPrecondition
        );
    }

    #[test]
    fn zen_plus_template_omits_absent_leaves_and_zen5_zeroes_newer_leaves() {
        let zen_plus = make_host("AuthenticAMD", 23, 24, 1, amd_cpuid_zen_plus());
        let zen5 = make_host("AuthenticAMD", 26, 2, 1, amd_cpuid_zen5());

        let FirecrackerCpuConfig::Custom(plus_cfg) =
            zen_plus.resolve_and_check(CpuTemplate::X86_64V3).unwrap().fc_config
        else {
            panic!("expected custom template");
        };
        let plus_leaves: Vec<(&str, &str)> = plus_cfg["cpuid_modifiers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| (m["leaf"].as_str().unwrap(), m["subleaf"].as_str().unwrap()))
            .collect();
        // Zen+ does not have leaf 0x7:1 or 0x80000021; emitting them would cause Firecracker
        // `CpuidFeatureNotSupported` on boot.
        assert!(!plus_leaves.contains(&("0x7", "0x1")));
        assert!(!plus_leaves.contains(&("0x80000021", "0x0")));

        let FirecrackerCpuConfig::Custom(z5_cfg) =
            zen5.resolve_and_check(CpuTemplate::X86_64V3).unwrap().fc_config
        else {
            panic!("expected custom template");
        };
        let z5_leaves: Vec<(&str, &str)> = z5_cfg["cpuid_modifiers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| (m["leaf"].as_str().unwrap(), m["subleaf"].as_str().unwrap()))
            .collect();
        // Zen 5 DOES have leaf 0x7:1, 0xd:5, 0xd:b, and 0x80000021, so they must be zeroed.
        assert!(z5_leaves.contains(&("0x7", "0x1")));
        assert!(z5_leaves.contains(&("0xd", "0x5")));
        assert!(z5_leaves.contains(&("0xd", "0xb")));
        assert!(z5_leaves.contains(&("0x80000021", "0x0")));
    }

    #[test]
    fn host_lacking_avx2_rejects_v3_but_accepts_v2() {
        let mut old_cpuid = amd_cpuid_zen_plus();
        // Clear AVX2(5), BMI1(3), BMI2(8), AVX(28), FMA(12), F16C(29), MOVBE(22), ABM(5)
        old_cpuid.get_mut(&(0x1, 0x0)).unwrap().ecx &=
            !((1 << 12) | (1 << 22) | (1 << 28) | (1 << 29));
        old_cpuid.get_mut(&(0x7, 0x0)).unwrap().ebx &= !((1 << 3) | (1 << 5) | (1 << 8));
        old_cpuid.get_mut(&(0xd, 0x0)).unwrap().eax = 0x3;
        old_cpuid.get_mut(&(0x8000_0001, 0x0)).unwrap().ecx &= !(1 << 5);
        let old_host = make_host("AuthenticAMD", 21, 2, 0, old_cpuid);

        let err = old_host.resolve_and_check(CpuTemplate::X86_64V3).unwrap_err();
        assert_eq!(err.code(), Code::FailedPrecondition);

        let v2 = old_host.resolve_and_check(CpuTemplate::X86_64V2).unwrap();
        assert_eq!(v2.fingerprint, "linux-x86_64:vendor_id=AuthenticAMD:template=x86-64-v2");
        assert_eq!(
            validate_restore(&old_host, &v2.fingerprint, Some("x86-64-v2")).unwrap().as_deref(),
            Some("x86-64-v2")
        );
        // Restoring a v3 snapshot onto the v2-only host fails.
        assert_eq!(
            validate_restore(
                &old_host,
                "linux-x86_64:vendor_id=AuthenticAMD:template=x86-64-v3",
                Some("x86-64-v3")
            )
            .unwrap_err()
            .code(),
            Code::FailedPrecondition
        );
    }

    #[test]
    fn static_t2a_permits_only_milan_and_aarch64_armv8_0_works() {
        let zen4 = make_host("AuthenticAMD", 25, 117, 2, amd_cpuid_zen4());
        let err = zen4.resolve_and_check(CpuTemplate::T2A).unwrap_err();
        assert_eq!(err.code(), Code::FailedPrecondition);
        assert!(err.message().contains("x86-64-v3"), "{err}");

        let milan = make_host("AuthenticAMD", 25, 1, 1, amd_cpuid_zen4());
        let res = milan.resolve_and_check(CpuTemplate::T2A).unwrap();
        assert_eq!(res.fc_config, FirecrackerCpuConfig::Static("T2A"));
        assert_eq!(res.fingerprint, "linux-x86_64:vendor_id=AuthenticAMD:template=T2A");

        let arm_info = "CPU implementer\t: 0x41\nCPU architecture: 8\nCPU variant\t: 0x1\nCPU part\t: 0xd40\nCPU revision\t: 0x1\n";
        let arm_v1 = HostCpu::from_cpuinfo("aarch64", arm_info, BTreeMap::new()).unwrap();
        let arm_n1_info = "CPU implementer\t: 0x41\nCPU architecture: 8\nCPU variant\t: 0x3\nCPU part\t: 0xd0c\nCPU revision\t: 0x1\n";
        let arm_n1 = HostCpu::from_cpuinfo("aarch64", arm_n1_info, BTreeMap::new()).unwrap();

        let arm_res = arm_v1.resolve_and_check(CpuTemplate::Auto).unwrap();
        assert_eq!(arm_res.fingerprint, "linux-aarch64:template=armv8.0");
        assert!(matches!(arm_res.fc_config, FirecrackerCpuConfig::Custom(_)));
        assert_eq!(
            validate_restore(&arm_n1, &arm_res.fingerprint, Some("armv8.0")).unwrap().as_deref(),
            Some("armv8.0")
        );
        // x86 template rejected on aarch64 and vice versa.
        assert_eq!(
            arm_v1.resolve_and_check(CpuTemplate::X86_64V3).unwrap_err().code(),
            Code::FailedPrecondition
        );
        assert_eq!(
            zen4.resolve_and_check(CpuTemplate::Armv8_0).unwrap_err().code(),
            Code::FailedPrecondition
        );
    }

    #[test]
    fn parse_rejects_unknown_and_malformed_fingerprints() {
        assert_eq!(CpuTemplate::parse("bogus").unwrap_err().code(), Code::InvalidArgument);
        assert_eq!(CpuTemplate::parse("t2a").unwrap_err().code(), Code::InvalidArgument);
        let zen4 = make_host("AuthenticAMD", 25, 117, 2, amd_cpuid_zen4());
        for bad_fp in [
            "linux-x86_64:template=x86-64-v3",
            "linux-x86_64:vendor_id=:template=x86-64-v3",
            "linux-x86_64:vendor_id=AuthenticAMD:template=auto",
            "linux-x86_64:vendor_id=AuthenticAMD:template=x86-64-v3:extra=1",
            "hvf-arm64:template=armv8.0",
        ] {
            assert_eq!(
                validate_restore(&zen4, bad_fp, None).unwrap_err().code(),
                Code::FailedPrecondition,
                "bad_fp={bad_fp:?}"
            );
        }
    }
}
