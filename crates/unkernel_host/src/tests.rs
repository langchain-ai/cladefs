// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use crate::dax::{MemoryDaxDisk, apply_dax_mem_limit};
use crate::tty::{encode_frame, encode_open_connect, encode_open_pipes};
use crate::vsock::{
    VSOCK_GUEST_CID, VSOCK_HOST_CID, VSOCK_OP_REQUEST, VSOCK_TYPE_STREAM, VsockHeader,
};

#[test]
fn vsock_header_roundtrip() {
    let hdr = VsockHeader {
        src_cid: VSOCK_HOST_CID,
        dst_cid: VSOCK_GUEST_CID,
        src_port: 50000,
        dst_port: 5640,
        len: 0,
        sock_type: VSOCK_TYPE_STREAM,
        op: VSOCK_OP_REQUEST,
        flags: 0,
        buf_alloc: 262_144,
        fwd_cnt: 1234,
    };
    let pkt = hdr.encode_packet(b"hello");
    assert_eq!(pkt.len(), 44 + 5);
    let dec = VsockHeader::decode(&pkt).expect("decode");
    assert_eq!(dec.src_cid, VSOCK_HOST_CID);
    assert_eq!(dec.dst_cid, VSOCK_GUEST_CID);
    assert_eq!(dec.src_port, 50000);
    assert_eq!(dec.dst_port, 5640);
    assert_eq!(dec.len, 5);
    assert_eq!(dec.op, VSOCK_OP_REQUEST);
    assert_eq!(dec.buf_alloc, 262_144);
    assert_eq!(dec.fwd_cnt, 1234);
    assert_eq!(&pkt[44..], b"hello");
}

#[test]
fn kwtty_open_frames_encode_valid_headers() {
    let f = encode_open_pipes("sh", &["-c", "echo ok"]).expect("encode_open_pipes");
    assert_eq!(f[0], 1); // TTY_OPEN
    let len = u16::from_le_bytes([f[2], f[3]]) as usize;
    assert_eq!(f.len(), 4 + len);

    let c = encode_open_connect(2049).expect("encode_open_connect");
    assert_eq!(c[0], 1);
    let clen = u16::from_le_bytes([c[2], c[3]]) as usize;
    assert_eq!(c.len(), 4 + clen);

    let d = encode_frame(2, 0, b"abc").expect("encode_frame");
    assert_eq!(&d, &[2, 0, 3, 0, b'a', b'b', b'c']);
}

#[test]
fn apply_dax_mem_limit_prepends_and_rejects_conflict() {
    let out = apply_dax_mem_limit("console=hvc0", 256 * 1024 * 1024).expect("apply");
    assert_eq!(out, "mem=262144K console=hvc0");
    assert!(apply_dax_mem_limit("mem=512M console=hvc0", 256 * 1024 * 1024).is_err());
}

#[test]
fn boot_real_unkernel_exec_and_dax_roundtrip() {
    if !v8_wasm::is_available() {
        return;
    }

    let (wasm_path, initrd_path) = if let Ok(k) = std::env::var("UNKERNEL_KERNEL") {
        let p = std::path::PathBuf::from(&k);
        assert!(p.exists(), "UNKERNEL_KERNEL does not exist: {k}");
        let initrd = std::env::var("UNKERNEL_INITRD")
            .ok()
            .map(std::path::PathBuf::from)
            .filter(|p| p.exists());
        (p, initrd)
    } else if let Ok(dir) = std::env::var("UNKERNEL_E2E_DIR") {
        let base = std::path::PathBuf::from(&dir);
        let k = base.join("vmlinux");
        assert!(k.exists(), "missing vmlinux under UNKERNEL_E2E_DIR: {}", k.display());
        let initrd = base.join("base.cpio");
        (k, initrd.exists().then_some(initrd))
    } else {
        let candidates =
            ["vendor/unkernel/js/unkernel.wasm", "../../vendor/unkernel/js/unkernel.wasm"];
        let Some(p) = candidates.iter().map(std::path::PathBuf::from).find(|p| p.exists()) else {
            eprintln!(
                "skipping boot_real_unkernel_exec_and_dax_roundtrip: set UNKERNEL_KERNEL or UNKERNEL_E2E_DIR"
            );
            return;
        };
        (p, None)
    };
    let kernel_wasm = std::fs::read(&wasm_path).expect("read unkernel.wasm");
    let initrd = initrd_path.map(|p| std::fs::read(&p).expect("read initrd"));

    let disk_size = 8 * 1024 * 1024;
    let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    struct DropWatchDisk {
        inner: MemoryDaxDisk,
        dropped: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }
    impl Drop for DropWatchDisk {
        fn drop(&mut self) {
            self.dropped.store(true, std::sync::atomic::Ordering::Release);
        }
    }
    impl crate::DaxDevice for DropWatchDisk {
        fn window_len(&self) -> u64 {
            self.inner.window_len()
        }
        fn disk_size(&self) -> u64 {
            self.inner.disk_size()
        }
        fn read_only(&self) -> bool {
            self.inner.read_only()
        }
        fn attach_memory(
            &mut self,
            mem: &v8_wasm::WasmMemory,
            layout: crate::DaxMemoryLayout,
        ) -> anyhow::Result<()> {
            self.inner.attach_memory(mem, layout)
        }
        fn commit(&mut self, mem: &v8_wasm::WasmMemory, disk_size: u64) -> anyhow::Result<()> {
            self.inner.commit(mem, disk_size)
        }
        fn unmap(
            &mut self,
            mem: &v8_wasm::WasmMemory,
            offset: u64,
            len: u64,
        ) -> anyhow::Result<()> {
            self.inner.unmap(mem, offset, len)
        }
        fn detach_and_close(
            &mut self,
            mem: &v8_wasm::WasmMemory,
            commit_dirty: bool,
        ) -> anyhow::Result<()> {
            self.inner.detach_and_close(mem, commit_dirty)
        }
    }
    let inner_disk = MemoryDaxDisk::new(disk_size, None, false);
    let committed = inner_disk.committed_handle();
    let disk = DropWatchDisk { inner: inner_disk, dropped: std::sync::Arc::clone(&dropped) };

    let mut cfg = crate::VmConfig::new(kernel_wasm);
    cfg.initrd = initrd;
    cfg.memory_mib = 256;
    cfg.dax.push(Box::new(disk));

    let vm = crate::UnkernelVm::boot(cfg).expect("boot unkernel");
    assert!(
        vm.fingerprint().contains("Linux"),
        "expected Linux banner, got {:?}",
        vm.fingerprint()
    );

    let res = vm
        .exec(
            "sh",
            &["-c", "uname -a && ls -l /dev/kwdax0 && printf 'CLADEFS-RUST-V8' | dd of=/dev/kwdax0 bs=4096 count=1 conv=notrunc 2>/dev/null && sync"],
            None,
            std::time::Duration::from_secs(45),
        )
        .expect("exec in unkernel");
    assert!(
        res.success(),
        "guest command failed: exit={:?} sig={:?} stdout={:?} stderr={:?}",
        res.exit_code,
        res.signal,
        res.stdout_lossy(),
        res.stderr_lossy()
    );
    assert!(
        res.stdout_lossy().contains("Linux"),
        "unexpected uname output: {:?}",
        res.stdout_lossy()
    );

    vm.commit_dax().expect("commit_dax");
    let snap = committed.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(&snap[..15], b"CLADEFS-RUST-V8");
    drop(snap);

    vm.stop(true).expect("clean VM stop");
    assert!(
        vm.stop(true).is_err(),
        "requesting a DAX commit after the VM has already stopped must return Err"
    );
    assert!(vm.stop(false).is_ok(), "idempotent stop(false) after stop must remain Ok");
    drop(vm);
    assert!(
        dropped.load(std::sync::atomic::Ordering::Acquire),
        "DaxDevice was leaked across VmState / V8 isolate teardown"
    );
}
