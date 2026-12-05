// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! What Hypervisor.framework does with guest RAM whose host mapping changes under it, which given
//! RAM (`ram::GuestRam`) and a memory cell's window over it (cladefs's `dax::hvf::ram`) rely on
//! (board 13994): a bare guest reads and writes pages while the host maps them anew between its
//! runs, each read reported as an MMIO write's value.
//!
//! - The framework binds a guest page to the host's page as it maps it, and follows no later
//!   `mmap(MAP_FIXED)` of the host's there: the range is mapped into the guest anew after each
//!   ([`GuestRam::rebind`](cladefs::GuestRam::rebind)).
//! - A private (copy-on-write) file mapping, so mapped, stays coherent both ways: the guest's
//!   write copies the page, which the host reads; the host's write after the guest's read copies
//!   it too, which the guest reads. `mincore` says a page so copied is anonymous, not before.

use super::*;
use crate::arch::aarch64::layout::RAM_ADDR;
use dynasmrt::dynasm;

/// Where the guest reports what it read: an address nothing backs.
const REPORT: u64 = 0x0804_0000;
/// `mincore`'s bit for a page of an anonymous object, a copy on write of a file's among them.
const MINCORE_ANONYMOUS: u8 = 0x80;

/// The vCPU's run to its next report: the value it wrote there.
fn report(vcpu: &mut Vcpu) -> u64 {
    loop {
        match vcpu.run_once().expect("run") {
            Exit::MmioWrite { addr, data } => {
                assert_eq!(addr, REPORT);
                return u64::from_le_bytes(data.try_into().expect("a 64-bit store"));
            }
            Exit::Handled(_) | Exit::Interrupted => {}
            Exit::Done(reason) => panic!("the guest stopped: {reason:?}"),
            _ => panic!("an unexpected exit"),
        }
    }
}

/// A file of one host page of `byte`s, mapped privately over `at`, a host page of RAM.
fn map_file_over(at: *mut u8, byte: u8) {
    use std::io::Write as _;
    let page = crate::sys::page_size();
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(&vec![byte; page]).unwrap();
    // SAFETY: Replaces a page of the VM's RAM, which only this test's guest uses.
    let mapped = unsafe {
        libc::mmap(
            at.cast(),
            page,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_FIXED,
            std::os::fd::AsRawFd::as_raw_fd(&file),
            0,
        )
    };
    assert_eq!(mapped, at.cast());
}

/// Maps the host page of RAM at `host` into the guest at `guest_addr` anew.
fn rebind(host: *mut u8, guest_addr: u64) {
    let page = crate::sys::page_size();
    // SAFETY: A page of the VM's RAM, mapped anew from what the host maps there now.
    unsafe {
        check("unmap", hv_vm_unmap(guest_addr, page)).unwrap();
        let flags = HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC;
        check("map", hv_vm_map(host.cast(), guest_addr, page, flags)).unwrap();
    }
}

fn mincore(at: *mut u8) -> u8 {
    let mut bits = [0u8; 1];
    // SAFETY: One page of this process's, a byte for it.
    let ret =
        unsafe { libc::mincore(at.cast(), crate::sys::page_size(), bits.as_mut_ptr().cast()) };
    assert_eq!(ret, 0);
    bits[0]
}

#[test]
fn guest_ram_follows_its_host_mapping_once_mapped_anew() {
    let (vm, vcpus) = Vm::new(64 << 20, Platform::Bare, 1, Ram::Anonymous).expect("the VM");
    let page = |i: u64| RAM_ADDR + (1 << 20) + i * crate::sys::page_size() as u64;
    let host = |i: u64| {
        vm.guest_memory()
            .with_mapped(|m| m.get_host_address(GuestAddress(page(i))).unwrap())
            .unwrap()
    };
    let mut ops =
        dynasmrt::VecAssembler::<dynasmrt::aarch64::Aarch64Relocation>::new(RAM_ADDR as usize);
    // x0: the report's address; x1: page A, x2: page B.
    dynasm!(ops
        ; .arch aarch64
        // A, read; read again once a file is mapped over it; again once mapped anew.
        ; ldr x4, [x1]
        ; str x4, [x0]
        ; ldr x4, [x1]
        ; str x4, [x0]
        ; ldr x4, [x1]
        ; str x4, [x0]
        // Again, once the host wrote it.
        ; ldr x4, [x1]
        ; str x4, [x0]
        // B, a file's, read, then written, then read once the host wrote it.
        ; ldr x4, [x2]
        ; str x4, [x0]
        ; movz x5, 0x55
        ; str x5, [x2, 8]
        ; str x5, [x0]
        ; ldr x4, [x2]
        ; str x4, [x0]
        ; b 0
    );
    vm.write_memory(RAM_ADDR, &ops.finalize().unwrap()).unwrap();
    let byte = |b: u8| u64::from_le_bytes([b; 8]);
    // SAFETY: The VM's RAM, which only its guest uses.
    unsafe { host(0).write_bytes(0x11, crate::sys::page_size()) };
    map_file_over(host(1), 0x66);
    rebind(host(1), page(1));
    // The vCPU's thread, which destroys it as it ends, before the VM goes.
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut vcpus = vcpus;
            let vcpu = &mut vcpus[0];
            let boot = BootCpu { pc: RAM_ADDR, x: [REPORT, page(0), page(1), 0] };
            vcpu.set_boot_cpu(&boot).unwrap();
            assert_eq!(report(vcpu), byte(0x11));
            map_file_over(host(0), 0x33);
            assert_eq!(report(vcpu), byte(0x11), "the guest follows no remap of the host's");
            rebind(host(0), page(0));
            assert_eq!(report(vcpu), byte(0x33), "mapped anew, the guest reads the file");
            assert_eq!(mincore(host(0)) & MINCORE_ANONYMOUS, 0, "the file's page, read");
            // SAFETY: As above.
            unsafe { host(0).cast::<u64>().write(0x88) };
            assert_ne!(mincore(host(0)) & MINCORE_ANONYMOUS, 0, "copied as the host wrote it");
            assert_eq!(report(vcpu), 0x88, "the guest reads the host's copy");

            assert_eq!(report(vcpu), byte(0x66));
            report(vcpu);
            // SAFETY: As above.
            assert_eq!(unsafe { host(1).add(8).cast::<u64>().read() }, 0x55);
            assert_ne!(mincore(host(1)) & MINCORE_ANONYMOUS, 0, "copied as the guest wrote it");
            // SAFETY: As above.
            unsafe { host(1).cast::<u64>().write(0x77) };
            assert_eq!(report(vcpu), 0x77);
        });
    });
}

/// Mapping a range of `GuestRam` with `Backing::None` (`PROT_NONE`, as `BackendMemory::apply`
/// does for `ToVmm::Map` `Entry::None`) while bound to an HVF VM must neither panic inside
/// `GuestRam::rebind` nor wedge the vCPU in an infinite `ExitKind::AccessRetried` loop when
/// accessed by the guest.
#[test]
fn guest_ram_backing_none_must_not_panic_or_hang_vcpu() {
    let size = 64 << 20;
    let page_size = crate::sys::page_size() as u64;
    let ram = ram::GuestRam::reserve(size).expect("reserve");
    // SAFETY: VM not yet started.
    unsafe { ram.map(0, size as u64, ram::Backing::Zeros) }.expect("zeros");
    let (vm, vcpus) = Vm::new(size, Platform::Bare, 1, Ram::Given(&ram)).expect("the VM");

    let target_offset = 1 << 20;
    let target_ipa = RAM_ADDR + target_offset;
    let mut ops =
        dynasmrt::VecAssembler::<dynasmrt::aarch64::Aarch64Relocation>::new(RAM_ADDR as usize);
    dynasm!(ops
        ; .arch aarch64
        ; movz x5, 0x42
        ; str x5, [x1]
        ; ldr x4, [x1]
        ; str x4, [x0]
        ; b 0
    );
    vm.write_memory(RAM_ADDR, &ops.finalize().unwrap()).unwrap();

    // Map target page as Backing::None (PROT_NONE) while bound to HVF.
    // SAFETY: vCPU is not running yet.
    unsafe { ram.map(target_offset, page_size, ram::Backing::None) }.expect("map Backing::None");

    // Host reads/writes to the Backing::None hole must fail cleanly rather than crashing with SIGSEGV
    // (review 366 #2153).
    let mut probe = [0u8; 8];
    assert!(
        vm.read_memory(target_ipa, &mut probe).is_err(),
        "host read of Backing::None must fail"
    );
    assert!(vm.write_memory(target_ipa, &probe).is_err(), "host write of Backing::None must fail");

    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut vcpus = vcpus;
            let vcpu = &mut vcpus[0];
            let boot = BootCpu { pc: RAM_ADDR, x: [REPORT, target_ipa, 0, 0] };
            vcpu.set_boot_cpu(&boot).unwrap();
            let target_hex = format!("{target_ipa:#x}");
            let mut retries = 0u32;
            for _ in 0..100 {
                match vcpu.run_once() {
                    Ok(Exit::Handled(ExitKind::AccessRetried)) => {
                        retries += 1;
                    }
                    Ok(Exit::Interrupted) => {}
                    Err(Error::AccessRefused(msg)) => {
                        assert!(
                            msg.contains(&target_hex),
                            "AccessRefused should name {target_hex}, got: {msg}"
                        );
                        return;
                    }
                    Ok(Exit::MmioWrite { addr, data }) if addr == REPORT => {
                        let got = u64::from_le_bytes(data.try_into().expect("8 bytes"));
                        panic!(
                            "guest wrote and read back {got:#x} on Backing::None (PROT_NONE) page \
                             instead of faulting!"
                        );
                    }
                    other => {
                        panic!(
                            "expected Error::AccessRefused for {target_hex}, got: {:?}",
                            other.map(|_| "Ok(Exit)")
                        );
                    }
                }
            }
            panic!("vCPU wedged in infinite AccessRetried loop ({retries} consecutive retries)");
        });
    });
}

/// A read-only `virtio-pmem` device (`Pmem { read_only: true }`) maps its host file `PROT_READ`,
/// yet `hvf::Vm::map_memory` always maps device memory with `HV_MEMORY_READ | HV_MEMORY_WRITE`.
/// Creating the device must succeed and a guest write must not silently corrupt the file or wedge.
#[test]
fn read_only_pmem_must_map_and_enforce_read_only() {
    use crate::arch::aarch64::layout::PMEM_ADDR;
    use crate::devices::virtio::pmem::{Pmem, PmemDevice};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ro.pmem");
    std::fs::write(&path, vec![0xAAu8; 2 << 20]).unwrap();

    let (vm, vcpus) = Vm::new(64 << 20, Platform::Bare, 1, Ram::Anonymous).expect("the VM");
    let pmem = Pmem { path: path.clone(), read_only: true };
    let _dev = PmemDevice::new(&pmem, &vm, PMEM_ADDR)
        .expect("creating a read-only virtio-pmem device must succeed");

    // Guest reads byte 0 of read-only pmem (must observe 0xAA), reports it to REPORT, then
    // attempts to write 0xBB to PMEM_ADDR, reads PMEM_ADDR back, and reports it to REPORT + 8.
    // With `HV_MEMORY_READ` enforced in stage-2, the store to PMEM_ADDR traps instead of silently
    // modifying a private copy (board 15103, review 282 finding 1628).
    let mut ops =
        dynasmrt::VecAssembler::<dynasmrt::aarch64::Aarch64Relocation>::new(RAM_ADDR as usize);
    dynasm!(ops
        ; .arch aarch64
        ; ldrb w4, [x1]
        ; str w4, [x0]
        ; movz x5, 0xBB
        ; strb w5, [x1]
        ; ldrb w6, [x1]
        ; str w6, [x0, #8]
        ; b 0
    );
    vm.write_memory(RAM_ADDR, &ops.finalize().unwrap()).unwrap();

    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut vcpus = vcpus;
            let vcpu = &mut vcpus[0];
            let boot = BootCpu { pc: RAM_ADDR, x: [REPORT, PMEM_ADDR, 0, 0] };
            vcpu.set_boot_cpu(&boot).unwrap();
            let mut handled = 0u32;
            let mut saw_initial_read = false;
            for _ in 0..50 {
                match vcpu.run_once() {
                    Ok(Exit::MmioWrite { addr, data, .. }) if addr == REPORT => {
                        assert_eq!(
                            data.first().copied(),
                            Some(0xAA),
                            "initial guest read from read-only pmem must observe 0xAA, got {data:x?}"
                        );
                        saw_initial_read = true;
                    }
                    Ok(Exit::MmioWrite { addr, data, .. }) if addr == PMEM_ADDR => {
                        assert!(
                            saw_initial_read,
                            "expected initial read report before write trap at PMEM_ADDR"
                        );
                        assert_eq!(
                            data,
                            &[0xBB],
                            "write trap at PMEM_ADDR must carry our guest store byte 0xBB, got {data:x?}"
                        );
                        let on_disk = std::fs::read(&path).unwrap();
                        assert_eq!(
                            on_disk[0], 0xAA,
                            "guest write mutated read-only pmem backing file! byte[0]={:#x}",
                            on_disk[0]
                        );
                        return;
                    }
                    Ok(Exit::MmioWrite { addr, data, .. }) if addr == REPORT + 8 => {
                        panic!(
                            "guest store to read-only pmem was NOT trapped by HVF stage-2 \
                             (read back {data:x?})"
                        );
                    }
                    Ok(Exit::Handled(_)) => handled += 1,
                    Err(e) => {
                        panic!(
                            "unexpected vCPU error instead of stage-2 write trap at PMEM_ADDR \
                             (saw_initial_read={saw_initial_read}): {e}"
                        );
                    }
                    Ok(Exit::Done(reason)) => {
                        panic!(
                            "unexpected Exit::Done({reason:?}) during read-only pmem test \
                             (saw_initial_read={saw_initial_read})"
                        );
                    }
                    Ok(_) => {
                        panic!(
                            "unexpected vCPU exit during read-only pmem test \
                             (saw_initial_read={saw_initial_read})"
                        );
                    }
                }
            }
            panic!("vCPU wedged on read-only pmem write ({handled} handled exits)");
        });
    });
}

/// Board 15776: `HvfSecondStage` receives an `O_RDONLY` arena descriptor (board 13541) and maps
/// runs through `Shared::map_window` (`hv_vm_map`). On macOS Hypervisor.framework, `hv_vm_map`
/// returns `HV_ERROR` (`0xfae94001`) if the arena is mapped `MAP_SHARED`, so `HvfSecondStage` must
/// use `PROT_READ | MAP_PRIVATE` — which maps cleanly at both 16 KiB-aligned and 4 KiB-offset
/// addresses, reads newly written sibling 4 KiB pages on subsequent `StageOp::Map`, and traps guest
/// stores without mutating the arena file.
#[test]
fn read_only_arena_dax_window_maps_and_reads_under_hvf() {
    use crate::arch::aarch64::layout::PCI_MMIO64_ADDR;
    use cladefs::SecondStage as _;
    use cladefs::pages::{ArenaId, PhysLocation};
    use std::io::Write as _;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::FileExt as _;

    struct WindowGuest {
        vm: Arc<Shared>,
        start: u64,
    }

    impl cladefs::GuestMemory for WindowGuest {
        unsafe fn map(
            &self,
            offset: u64,
            host: std::ptr::NonNull<u8>,
            len: u64,
            write: bool,
        ) -> std::io::Result<()> {
            // SAFETY: As `HvfSecondStage` promises; unmapped before the backing `HostRun` drops.
            unsafe { self.vm.map_window(self.start + offset, host, len, write) }
        }

        fn unmap(&self, offset: u64, len: u64) -> std::io::Result<()> {
            self.vm.unmap_window(self.start + offset, len)
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("arena");
    let mut rw =
        std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(&path).unwrap();
    let mut initial = vec![0x11u8; 4096];
    initial.extend(std::iter::repeat_n(0x22u8, 4096));
    initial.extend(std::iter::repeat_n(0x33u8, 56 << 10));
    rw.write_all(&initial).unwrap();
    let ro = std::fs::OpenOptions::new().read(true).open(&path).unwrap();
    std::fs::remove_file(&path).unwrap();

    let (vm, mut vcpus) = Vm::new(64 << 20, Platform::Bare, 1, Ram::Anonymous).expect("the VM");
    let guest = Arc::new(WindowGuest { vm: vm.shared().clone(), start: PCI_MMIO64_ADDR });
    let stage =
        cladefs::HvfSecondStage::new(1 << 20, vec![(ArenaId::DEFAULT, OwnedFd::from(ro))], guest)
            .expect("HvfSecondStage::new");

    // Map a 16 KiB-aligned 4 KiB run (window 0 -> phys 0) and a 4 KiB-offset 4 KiB run
    // (window 0x1_0000 -> phys 0x1000) from the read-only arena fd. Then write a sibling 4 KiB
    // page in the same 16 KiB host page (phys 0x2000) via the daemon's writable fd and map it
    // (window 0x2000 -> phys 0x2000), matching cladefs's write-before-StageOp::Map contract.
    stage.map(0, PhysLocation { arena: ArenaId::DEFAULT, offset: 0 }, 0x1000);
    stage.map(0x1_0000, PhysLocation { arena: ArenaId::DEFAULT, offset: 0x1000 }, 0x1000);
    rw.write_all_at(&[0x44u8; 4096], 0x2000).unwrap();
    stage.map(0x2000, PhysLocation { arena: ArenaId::DEFAULT, offset: 0x2000 }, 0x1000);

    // Guest reads window+0 (0x11), window+0x2000 (0x44), window+0x10000 (0x22), reports each to
    // REPORT, then attempts a store to window+0 which must trap on stage-2 read-only permissions.
    let mut ops =
        dynasmrt::VecAssembler::<dynasmrt::aarch64::Aarch64Relocation>::new(RAM_ADDR as usize);
    dynasm!(ops
        ; .arch aarch64
        ; ldrb w4, [x1]
        ; str w4, [x0]
        ; ldrb w5, [x2]
        ; str w5, [x0]
        ; ldrb w6, [x3]
        ; str w6, [x0]
        ; movz x7, 0xEE
        ; strb w7, [x1]
        ; b 0
    );
    vm.write_memory(RAM_ADDR, &ops.finalize().unwrap()).unwrap();

    std::thread::scope(|scope| {
        scope.spawn(|| {
            let vcpu = &mut vcpus[0];
            let boot = BootCpu {
                pc: RAM_ADDR,
                x: [REPORT, PCI_MMIO64_ADDR, PCI_MMIO64_ADDR + 0x2000, PCI_MMIO64_ADDR + 0x1_0000],
            };
            vcpu.set_boot_cpu(&boot).unwrap();
            let mut seen = Vec::new();
            let mut trapped_write = false;
            for _ in 0..50 {
                match vcpu.run_once().expect("vcpu run") {
                    Exit::MmioWrite { addr, data } if addr == REPORT => {
                        seen.push(data[0]);
                    }
                    Exit::MmioWrite { addr, data } if addr == PCI_MMIO64_ADDR => {
                        assert_eq!(data, &[0xEE]);
                        trapped_write = true;
                        break;
                    }
                    Exit::Handled(_) | Exit::Interrupted => {}
                    Exit::Done(reason) => panic!("unexpected Exit::Done({reason:?})"),
                    _ => panic!("unexpected vCPU exit"),
                }
            }
            assert_eq!(seen, vec![0x11, 0x44, 0x22]);
            assert!(trapped_write, "guest store to read-only DAX page must trap");
        });
    });

    let mut check_byte = [0u8; 1];
    rw.read_exact_at(&mut check_byte, 0).unwrap();
    assert_eq!(check_byte[0], 0x11, "arena backing file must remain unmodified");
    stage.release();
    drop(vm);
}

/// Board 14210: a real HVF vCPU parked inside `Vcpu::exception` -> `virtio_extent::window_fault_until`
/// -> `HvfSecondStage::fault_until` on a stalled daemon fault must be unblocked promptly by
/// `StopHandle::stop()`, allowing `Vcpus::wait` to return `ExitReason::Stopped` instead of hanging.
#[test]
fn stop_unblocks_vcpu_parked_in_stalled_dax_fault() {
    use crate::arch::aarch64::layout::PCI_MMIO64_ADDR;
    use crate::devices::pci::BarAllocator;
    use crate::devices::virtio::VirtioDevice as _;
    use crate::devices::virtio::extent::{ExtentDevice, ExtentVm, Failing};
    use crate::extent::{ExtentCell, ExtentDaemon, ExtentDaemonConfig, ExtentStore};
    use crate::stop::{StopHandle, StopShared};
    use crate::vcpus::{RunControl, VcpuLoop, Vcpus};
    use std::ops::ControlFlow;
    use std::os::fd::AsRawFd as _;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    /// Forwards one `recvmsg` message (including `SCM_RIGHTS` fds) from `src` to `dst`.
    /// When `stall` is `Some((flag, entered, release))` and `flag` is true, holds the message
    /// without forwarding after signalling `entered`. Returns `Ok(false)` on EOF.
    #[allow(clippy::type_complexity)]
    fn forward_with_fds(
        src: &UnixStream,
        dst: &UnixStream,
        stall: Option<(&AtomicBool, &mpsc::Sender<()>, &mpsc::Receiver<()>)>,
    ) -> std::io::Result<bool> {
        let mut buf = [0u8; 64 << 10];
        let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
        // Room for up to 4 fds in SCM_RIGHTS.
        let mut cmsg_buf = [0u8; 128];
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_buf.len() as _;
        // SAFETY: `msg` points to live stack buffers; `src` is a valid open Unix socket.
        let n = unsafe { libc::recvmsg(src.as_raw_fd(), &raw mut msg, 0) };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if n == 0 {
            return Ok(false);
        }
        let mut received_fds = Vec::new();
        if msg.msg_controllen > 0 {
            // Collect received fds so we close our duplicates after forwarding (or stalling).
            // SAFETY: Walking validated `cmsg` entries populated by `recvmsg`.
            unsafe {
                let mut cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
                while !cmsg.is_null() {
                    if (*cmsg).cmsg_level == libc::SOL_SOCKET
                        && (*cmsg).cmsg_type == libc::SCM_RIGHTS
                    {
                        let data = libc::CMSG_DATA(cmsg);
                        let len = (*cmsg).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                        let count = len / size_of::<libc::c_int>();
                        for i in 0..count {
                            let fd = std::ptr::read_unaligned(data.cast::<libc::c_int>().add(i));
                            received_fds.push(fd);
                        }
                    }
                    cmsg = libc::CMSG_NXTHDR(&raw const msg, cmsg);
                }
            }
        }
        if let Some((flag, entered, release)) = stall
            && flag.load(Ordering::SeqCst)
        {
            let _ = entered.send(());
            let _ = release.recv_timeout(Duration::from_secs(10));
            for fd in received_fds {
                // SAFETY: Closing fds duplicated into our process by `recvmsg`.
                unsafe { libc::close(fd) };
            }
            return Ok(false);
        }
        let mut send_iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: n as usize };
        let mut send_msg: libc::msghdr = unsafe { std::mem::zeroed() };
        send_msg.msg_iov = &raw mut send_iov;
        send_msg.msg_iovlen = 1;
        if msg.msg_controllen > 0 {
            send_msg.msg_control = cmsg_buf.as_mut_ptr().cast();
            send_msg.msg_controllen = msg.msg_controllen;
        }
        // SAFETY: `send_msg` points to live buffers and open fds; `dst` is a valid Unix socket.
        let sent = unsafe { libc::sendmsg(dst.as_raw_fd(), &raw const send_msg, 0) };
        for fd in received_fds {
            // SAFETY: Closing fds duplicated into our process by `recvmsg`.
            unsafe { libc::close(fd) };
        }
        if sent < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(true)
    }

    struct FaultVcpu(Vcpu);

    impl VcpuLoop for FaultVcpu {
        fn kick_target(&mut self) -> crate::backend::kick::KickTarget {
            self.0.kick_target()
        }

        fn run(&mut self, ctl: &RunControl<'_>) -> Option<crate::Result<ExitReason>> {
            loop {
                self.0.clear_immediate_exit();
                if let ControlFlow::Break(outcome) = ctl.check() {
                    return outcome;
                }
                match self.0.run_once() {
                    Ok(Exit::Handled(_) | Exit::Interrupted) => {}
                    Ok(Exit::Done(reason)) => return Some(Ok(reason)),
                    Ok(_) => return Some(Ok(ExitReason::Other("unexpected exit".into()))),
                    Err(e) => return Some(Err(e)),
                }
            }
        }
    }

    let dir = tempfile::Builder::new().prefix("cladefs-hvf-").tempdir_in("/tmp").unwrap();
    let proxy_sock = dir.path().join("proxy.sock");
    let daemon = ExtentDaemon::start(
        ExtentDaemonConfig::local(dir.path()).memory(64 << 20).disk_headroom(1 << 20),
    )
    .expect("start embedded daemon");
    let real_sock = daemon.vm_socket().expect("serve vm processes");

    let stall = Arc::new(AtomicBool::new(false));
    let (fault_entered_tx, fault_entered_rx) = mpsc::channel::<()>();
    let (release_proxy_tx, release_proxy_rx) = mpsc::channel::<()>();
    let listener = UnixListener::bind(&proxy_sock).unwrap();
    let proxy = std::thread::spawn({
        let stall = Arc::clone(&stall);
        move || {
            let (client, _) = listener.accept().unwrap();
            let real = UnixStream::connect(&real_sock).unwrap();
            let client_w = client.try_clone().unwrap();
            let real_r = real.try_clone().unwrap();
            let s2c = std::thread::spawn(move || {
                while let Ok(true) = forward_with_fds(&real_r, &client_w, None) {}
            });
            while let Ok(true) = forward_with_fds(
                &client,
                &real,
                Some((&stall, &fault_entered_tx, &release_proxy_rx)),
            ) {}
            let _ = client.shutdown(std::net::Shutdown::Both);
            let _ = real.shutdown(std::net::Shutdown::Both);
            let _ = s2c.join();
        }
    });

    let (vm, mut vcpus) = Vm::new(64 << 20, Platform::Bare, 1, Ram::Anonymous).expect("the VM");
    let stop = Arc::new(StopShared::default());
    let stop_handle = StopHandle::new(stop.clone());
    let mut bars = BarAllocator::new();
    let mut store = ExtentStore::new("root", ExtentCell::New { tenant: 1 }, 4 << 20);
    store.dax_window_size = Some(4 << 20);
    let mut device = ExtentDevice::new(
        &store,
        &ExtentDaemon::at_socket(&proxy_sock),
        &mut bars,
        |at| Arc::new(ExtentVm { vm: vm.shared().clone(), at }),
        None,
        Failing::new(&stop),
        None,
        virtio_extent::StreamConfig {
            port: 5000,
            listener: dir.path().join("stream.sock").display().to_string(),
        },
    )
    .expect("ExtentDevice::new");
    let window_gpa = device.placed_shm().expect("placed DAX window").guest_addr;
    assert!(window_gpa >= PCI_MMIO64_ADDR);
    let features = device.features() | (1u64 << 32); // VIRTIO_F_VERSION_1
    device.activate_with_config(features, None).expect("activate ExtentDevice");

    // Now stall all subsequent client -> daemon traffic so the guest's first DAX load parks in
    // `HvfSecondStage::fault_until`.
    stall.store(true, Ordering::SeqCst);

    let mut ops =
        dynasmrt::VecAssembler::<dynasmrt::aarch64::Aarch64Relocation>::new(RAM_ADDR as usize);
    dynasm!(ops
        ; .arch aarch64
        ; ldr w4, [x1]
        ; b 0
    );
    vm.write_memory(RAM_ADDR, &ops.finalize().unwrap()).unwrap();
    vcpus[0].set_boot_cpu(&BootCpu { pc: RAM_ADDR, x: [0, window_gpa, 0, 0] }).unwrap();

    let mut running =
        Vcpus::spawn(vcpus.into_iter().map(FaultVcpu).collect(), stop).expect("spawn vcpu");
    assert!(running.start(None).is_none());

    fault_entered_rx.recv_timeout(Duration::from_secs(5)).expect("guest did not issue a DAX fault");

    let stop_start = Instant::now();
    stop_handle.stop();
    let outcome = running
        .wait(Some(Instant::now() + Duration::from_secs(5)))
        .expect("StopHandle::stop failed to unblock vCPU parked in stalled DAX fault");
    assert_eq!(outcome.unwrap(), ExitReason::Stopped);
    assert!(
        stop_start.elapsed() < Duration::from_secs(2),
        "stopping a vCPU parked in a stalled DAX fault took {:?}",
        stop_start.elapsed()
    );

    let _ = release_proxy_tx.send(());
    drop(running);
    drop(device);
    drop(vm);
    let _ = proxy.join();
    drop(daemon);
}

/// Board 16110: on Apple Silicon (16 KiB host pages, 4 KiB HVF stage-2 granule), privatizing a
/// 4 KiB sub-page inside a 16 KiB `Unit::Named` run, re-arming it RO via `snapshot_dirty_disk`
/// (`Unit::CleanPrivate`), remapping the surrounding 16 KiB host page with `Private::Keep` to a
/// compacted arena offset, and re-dirtying `CleanPrivate -> Private` must keep every 4 KiB unit
/// coherent to a real HVF vCPU.
#[test]
fn dax_window_4k_subpage_privatize_remap_and_snapshot_under_hvf() {
    use crate::arch::aarch64::layout::PCI_MMIO64_ADDR;
    use cladefs::pages::{ArenaId, PhysLocation};
    use cladefs::{Access, Private, SecondStage as _};
    use cladefs_core::dax::{Anew, Faults};
    use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
    use std::os::fd::OwnedFd;

    struct WindowGuest {
        vm: Arc<Shared>,
        start: u64,
    }

    impl cladefs::GuestMemory for WindowGuest {
        unsafe fn map(
            &self,
            offset: u64,
            host: std::ptr::NonNull<u8>,
            len: u64,
            write: bool,
        ) -> std::io::Result<()> {
            // SAFETY: As `HvfSecondStage` promises; unmapped before the backing `HostRun` drops.
            unsafe { self.vm.map_window(self.start + offset, host, len, write) }
        }

        fn unmap(&self, offset: u64, len: u64) -> std::io::Result<()> {
            self.vm.unmap_window(self.start + offset, len)
        }
    }

    struct NoopFaults;
    impl Faults for NoopFaults {
        fn size(&self) -> u64 {
            1 << 20
        }
        fn fault_page(&self, _: u64) -> futures::future::BoxFuture<'_, cladefs::Result<()>> {
            Box::pin(std::future::ready(Ok(())))
        }
        fn probe(&self, _: u64) -> futures::future::BoxFuture<'_, cladefs::Result<()>> {
            Box::pin(std::future::ready(Ok(())))
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("arena-subpage");
    let mut rw =
        std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(&path).unwrap();
    // Host page 0 (0x0000..0x4000): four distinct 4 KiB units [0xAA, 0xBB, 0xCC, 0xDD].
    // Host page 1 (0x4000..0x8000): four distinct 4 KiB units [0x11, 0x22, 0x33, 0x44].
    for byte in [0xAAu8, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44] {
        rw.write_all(&[byte; 4096]).unwrap();
    }
    let ro = std::fs::OpenOptions::new().read(true).open(&path).unwrap();
    std::fs::remove_file(&path).unwrap();

    let (vm, mut vcpus) = Vm::new(64 << 20, Platform::Bare, 1, Ram::Anonymous).expect("the VM");
    let guest = Arc::new(WindowGuest { vm: vm.shared().clone(), start: PCI_MMIO64_ADDR });
    let stage =
        cladefs::HvfSecondStage::new(1 << 20, vec![(ArenaId::DEFAULT, OwnedFd::from(ro))], guest)
            .expect("HvfSecondStage::new");
    stage.copy_on_write(16).expect("copy_on_write");
    let _serving = stage.serve(Arc::new(NoopFaults)).expect("serve");

    // Map full 16 KiB host page 0 at window offset 0.
    stage.map(0, PhysLocation { arena: ArenaId::DEFAULT, offset: 0 }, 0x4000);

    // Guest script:
    // Phase 1: read bytes at +0x0000, +0x1000, +0x2000, +0x3000 and report packed u32 to REPORT.
    // Phase 2: write 0x77 to +0x1000 (traps RO -> host privatizes unit 1), then report +0x0000..+0x3000.
    //          After reporting, host snapshots dirty disk (CleanPrivate) and remaps host page 0
    //          with Private::Keep to arena offset 0x4000 ([0x11, 0x22, 0x33, 0x44]).
    // Phase 3: read +0x0000..+0x3000 and report (must observe [0x11, 0x77, 0x33, 0x44]).
    // Phase 4: write 0x99 to +0x1000 (traps CleanPrivate RO -> flips RW), read +0x0000..+0x3000
    //          and report (must observe [0x11, 0x99, 0x33, 0x44]).
    let mut ops =
        dynasmrt::VecAssembler::<dynasmrt::aarch64::Aarch64Relocation>::new(RAM_ADDR as usize);
    dynasm!(ops
        ; .arch aarch64
        // Precompute pointers to each 4 KiB unit within host page 0:
        // x1 = +0x0000, x2 = +0x1000, x3 = +0x2000, x7 = +0x3000.
        ; add x2, x1, #1, lsl #12
        ; add x3, x1, #2, lsl #12
        ; add x7, x1, #3, lsl #12
        // Phase 1
        ; ldrb w4, [x1]
        ; ldrb w5, [x2]
        ; orr w4, w4, w5, lsl #8
        ; ldrb w5, [x3]
        ; orr w4, w4, w5, lsl #16
        ; ldrb w5, [x7]
        ; orr w4, w4, w5, lsl #24
        ; str w4, [x0]
        // Phase 2: write 0x77 to unit 1 (+0x1000)
        ; movz w6, #0x77
        ; strb w6, [x2]
        ; ldrb w4, [x1]
        ; ldrb w5, [x2]
        ; orr w4, w4, w5, lsl #8
        ; ldrb w5, [x3]
        ; orr w4, w4, w5, lsl #16
        ; ldrb w5, [x7]
        ; orr w4, w4, w5, lsl #24
        ; str w4, [x0]
        // Phase 3: read after snapshot_dirty_disk + Private::Keep remap
        ; ldrb w4, [x1]
        ; ldrb w5, [x2]
        ; orr w4, w4, w5, lsl #8
        ; ldrb w5, [x3]
        ; orr w4, w4, w5, lsl #16
        ; ldrb w5, [x7]
        ; orr w4, w4, w5, lsl #24
        ; str w4, [x0]
        // Phase 4: re-dirty CleanPrivate unit 1 with 0x99
        ; movz w6, #0x99
        ; strb w6, [x2]
        ; ldrb w4, [x1]
        ; ldrb w5, [x2]
        ; orr w4, w4, w5, lsl #8
        ; ldrb w5, [x3]
        ; orr w4, w4, w5, lsl #16
        ; ldrb w5, [x7]
        ; orr w4, w4, w5, lsl #24
        ; str w4, [x0]
        ; b 0
    );
    vm.write_memory(RAM_ADDR, &ops.finalize().unwrap()).unwrap();

    std::thread::scope(|scope| {
        scope.spawn(|| {
            let vcpu = &mut vcpus[0];
            vcpu.set_boot_cpu(&BootCpu { pc: RAM_ADDR, x: [REPORT, PCI_MMIO64_ADDR, 0, 0] })
                .unwrap();

            let next_report = |vcpu: &mut Vcpu, stage: &Arc<cladefs::HvfSecondStage>| -> [u8; 4] {
                for _ in 0..50 {
                    match vcpu.run_once().expect("vcpu run") {
                        Exit::MmioWrite { addr, data } if addr == REPORT => {
                            return data[..4].try_into().unwrap();
                        }
                        // Unregistered DAX window in standalone Bare VM: handle the stage-2 write
                        // trap by invoking `stage.fault` and rewinding PC (since `data_abort`
                        // advanced PC by 4 bytes).
                        Exit::MmioWrite { addr, .. }
                            if (PCI_MMIO64_ADDR..PCI_MMIO64_ADDR + (1 << 20)).contains(&addr) =>
                        {
                            let id = owned().unwrap();
                            let pc = get_reg(id, HV_REG_PC).unwrap();
                            set_regs(id, &[(HV_REG_PC, pc - 4)]).unwrap();
                            stage.fault(addr - PCI_MMIO64_ADDR, Access::Write).unwrap();
                        }
                        Exit::Handled(_) | Exit::Interrupted => {}
                        Exit::Done(reason) => panic!("unexpected Exit::Done({reason:?})"),
                        _ => panic!("unexpected exit"),
                    }
                }
                panic!("did not receive report");
            };

            // Phase 1: initial read from host page 0.
            assert_eq!(next_report(vcpu, &stage), [0xAA, 0xBB, 0xCC, 0xDD]);
            // Phase 2: after privatizing unit 1 (+0x1000) to 0x77.
            assert_eq!(next_report(vcpu, &stage), [0xAA, 0x77, 0xCC, 0xDD]);

            // Snapshot dirty disk (unit 1 -> CleanPrivate), verify snapshot bytes, then remap
            // 0x0000..0x4000 with Private::Keep to arena offset 0x4000.
            let (count, fd) = stage.snapshot_dirty_disk().unwrap();
            assert_eq!(count, 1);
            let mut snap = std::fs::File::from(fd.unwrap());
            snap.seek(SeekFrom::Start(0)).unwrap();
            let mut buf = Vec::new();
            snap.read_to_end(&mut buf).unwrap();
            assert_eq!(u64::from_le_bytes(buf[..8].try_into().unwrap()), 0x1000);
            assert_eq!(buf[8], 0x77);
            assert_eq!(buf[9], 0xBB);

            stage
                .try_remap(
                    0,
                    0x4000,
                    Private::Keep,
                    &[Anew::Map {
                        offset: 0,
                        phys: PhysLocation { arena: ArenaId::DEFAULT, offset: 0x4000 },
                        len: 0x4000,
                    }],
                )
                .unwrap();

            // Phase 3: units 0, 2, 3 see remapped arena page 1; unit 1 keeps CleanPrivate 0x77.
            assert_eq!(next_report(vcpu, &stage), [0x11, 0x77, 0x33, 0x44]);
            // Phase 4: re-dirtying CleanPrivate unit 1 flips it RW and writes 0x99.
            assert_eq!(next_report(vcpu, &stage), [0x11, 0x99, 0x33, 0x44]);
        });
    });

    stage.release();
    drop(vm);
}
