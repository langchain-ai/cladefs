// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Read through the real export listeners without privilege or kernel client modules.

use super::{control, host};
use crate::export::{self, Protocol};
use cladefs_core::Errno;
use cladefs_core::config::{Serve9pConfig, ServeNfsConfig, UnkernelRuntimeConfig};
use cladefs_fs::import::{DiskFs, DiskImportOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

fn connection(address: &str) -> TcpStream {
    let stream = TcpStream::connect(address).unwrap();
    let timeout = Some(Duration::from_secs(30));
    stream.set_read_timeout(timeout).unwrap();
    stream.set_write_timeout(timeout).unwrap();
    stream
}

fn receive(stream: &mut TcpStream, size: u32) -> Vec<u8> {
    assert!(size <= 65536);
    let mut bytes = vec![0; size as usize];
    stream.read_exact(&mut bytes).unwrap();
    bytes
}

// A 9P2000.L client with one outstanding request at a time.
struct NineP(TcpStream);

impl NineP {
    fn rpc(&mut self, kind: u8, tag: u16, body: &[u8]) -> Vec<u8> {
        let mut msg = (7 + body.len() as u32).to_le_bytes().to_vec();
        msg.push(kind);
        msg.extend(tag.to_le_bytes());
        msg.extend(body);
        self.0.write_all(&msg).unwrap();
        let mut header = [0; 7];
        self.0.read_exact(&mut header).unwrap();
        let len = u32::from_le_bytes(header[..4].try_into().unwrap());
        let reply = receive(&mut self.0, len.checked_sub(7).unwrap());
        assert_eq!(header[4], kind + 1, "9P request {kind} failed: {reply:?}");
        assert_eq!(&header[5..], &tag.to_le_bytes());
        reply
    }

    fn attach(address: &str) -> Self {
        let mut p = Self(connection(address));
        let mut version = 65536u32.to_le_bytes().to_vec();
        version.extend(b"\x08\x009P2000.L");
        let negotiated = p.rpc(100, u16::MAX, &version);
        assert_eq!(&negotiated[4..], &version[4..]);
        // Tattach root fid 1, NOFID, empty username and tree, uid 0.
        let mut attach = 1u32.to_le_bytes().to_vec();
        attach.extend(u32::MAX.to_le_bytes());
        attach.extend([0; 8]);
        p.rpc(104, 1, &attach);
        p
    }

    fn open(&mut self, fid: u32, name: &[u8]) {
        let mut walk = 1u32.to_le_bytes().to_vec();
        walk.extend(fid.to_le_bytes());
        walk.extend(1u16.to_le_bytes());
        walk.extend((name.len() as u16).to_le_bytes());
        walk.extend(name);
        assert_eq!(&self.rpc(110, 2, &walk)[..2], &[1, 0]);
        let mut open = fid.to_le_bytes().to_vec();
        open.extend(0u32.to_le_bytes());
        self.rpc(12, 3, &open);
    }

    fn read(&mut self, fid: u32, offset: u64) -> Vec<u8> {
        let mut read = fid.to_le_bytes().to_vec();
        read.extend(offset.to_le_bytes());
        read.extend(4096u32.to_le_bytes());
        let reply = self.rpc(116, 4, &read);
        assert_eq!(&reply[..4], &4096u32.to_le_bytes());
        reply[4..].to_vec()
    }
}

fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

/// NFSv4.0 COMPOUND with AUTH_SYS, PUTROOTFH, LOOKUP and anonymous READ.
fn nfs_read(stream: &mut TcpStream, xid: u32, offset: u32) -> Vec<u8> {
    let mut call = words(&[xid, 0, 2, 100003, 4, 1]);
    call.extend(words(&[1, 24, 0, 4, u32::from_be_bytes(*b"test"), 0, 0, 0, 0, 0]));
    call.extend(words(&[0, 0, 3, 24, 15, 4, u32::from_be_bytes(*b"data")]));
    call.extend(words(&[25, 0, 0, 0, 0, 0, offset, 4096]));
    stream.write_all(&words(&[0x8000_0000 | call.len() as u32])).unwrap();
    stream.write_all(&call).unwrap();
    let mut marker = [0; 4];
    stream.read_exact(&mut marker).unwrap();
    let record = u32::from_be_bytes(marker);
    assert_ne!(record >> 31, 0, "expected a single RPC fragment");
    let reply = receive(stream, record & 0x7fff_ffff);
    let accepted = words(&[xid, 1, 0, 0, 0, 0, 0, 0, 3, 24, 0, 15, 0, 25, 0]);
    assert!(reply.starts_with(&accepted), "NFS reply: {:?}", &reply[..reply.len().min(64)]);
    let data = &reply[accepted.len()..];
    assert_eq!(&data[4..8], &4096u32.to_be_bytes());
    data[8..].to_vec()
}

#[test]
#[ignore = "requires the V8 guest images from //crates/cladefsd:version_exports_test"]
fn read_after_drop() {
    host();
    let daemon = crate::Daemon::process();
    let dir = tempfile::tempdir().unwrap();
    let root = host_fs::canonicalize(dir.path()).unwrap();
    let cache = root.join("cache");
    host_fs::create_dir_all(&cache).unwrap();
    daemon.configure_part_cache(&[cache], crate::storage::DEFAULT_PART_CACHE_BYTES).unwrap();
    let source = root.join("source");
    host_fs::create_dir_all(&source).unwrap();
    // A single file, with different blocks well beyond the guest readahead
    // and 64 KiB DAX fault window. Neither protocol warms the other's block.
    let mut file = host_fs::File::create(source.join("data")).unwrap();
    for (at, byte) in [(0, 17), (8 << 20, 42), (16 << 20, 73)] {
        file.seek(SeekFrom::Start(at)).unwrap();
        file.write_all(&[byte; 4096]).unwrap();
    }
    drop(file);
    let path = root.join("disk");
    let mut options = DiskImportOptions::new(DiskFs::Xfs);
    options.make_version = true;
    let (cell, version) = control(crate::cells::import_disk(
        daemon,
        path.clone(),
        512 << 20,
        source,
        None,
        0,
        options,
    ))
    .unwrap();
    let version = version.unwrap();
    let artifact = |name: &str| Some(PathBuf::from(std::env::var_os(name).expect(name)));
    let runtime = UnkernelRuntimeConfig {
        kernel: artifact("CLADEFS_EXPORT_KERNEL"),
        initrd: artifact("CLADEFS_EXPORT_INITRD"),
        ..Default::default()
    };
    daemon.exports.configure(
        Serve9pConfig {
            enabled: true,
            guest_9pd_bin: artifact("CLADEFS_9PD_BIN"),
            runtime: runtime.clone(),
            ..Default::default()
        },
        ServeNfsConfig {
            enabled: true,
            guest_nfsd_bin: artifact("CLADEFS_NFSD_BIN"),
            runtime,
            ..Default::default()
        },
    );
    let nine = (cell, version, Protocol::NineP);
    let nfs = (cell, version, Protocol::Nfs4);
    let open = |key| control(export::serve(daemon, key, true, None));
    let mut p = NineP::attach(&open(nine).unwrap().address);
    p.open(2, b"data");
    assert_eq!(p.read(2, 0), vec![17; 4096]);
    let mut n = connection(&open(nfs).unwrap().address);
    assert_eq!(nfs_read(&mut n, 1, 0), vec![17; 4096]);

    control(crate::cells::drop_versions(daemon, path.clone(), [version].into())).unwrap();
    for key in [nine, nfs] {
        assert_eq!(open(key).unwrap_err().errno, Errno::ENOENT);
    }
    control(crate::cells::delete(daemon, path)).unwrap();
    let bucket = crate::storage::daemon_bucket_on(daemon).unwrap();
    control(bucket_cell::collector::collect_cell(&*bucket, cell, 81)).unwrap();
    assert_eq!(p.read(2, 8 << 20), vec![42; 4096]);
    assert_eq!(control(export::stop(daemon, nine, false)), Err(Errno::EBUSY));
    control(export::stop(daemon, nine, true)).unwrap();
    drop(p);
    assert_eq!(nfs_read(&mut n, 2, 16 << 20), vec![73; 4096]);
    control(export::stop(daemon, nfs, true)).unwrap();
    drop(n);
    control(async {
        let released = async {
            while !bucket_cell::lifecycle::referenced_at(&*bucket, cell).await.unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), released).await.unwrap();
        bucket_cell::collector::collect_cell(&*bucket, cell, 82).await.unwrap();
    });
}
