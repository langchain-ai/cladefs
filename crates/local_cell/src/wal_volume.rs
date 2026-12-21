// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Frozen read-only decoder for the retired durable volume superblock (`formats/wal-volume/1/`).
//!
//! EBS/PVC-backed `WalVolume` runtime support was replaced by the distributed Peer WAL
//! (`crate::peer_wal`, `storage` v12 / `bucket layout` v44). This module retains only the
//! frozen format declaration and `VolumeSuperblock` decoder pinned by `formats/wal-volume/1/`.

use anyhow::{Context as _, Error, ensure};
use bucket_cell::layout::format_wal_uuid;

/// Frozen format family of the retired durable volume superblock (`formats/wal-volume/1/`).
pub const FORMAT: formats::Format = formats::Format::new("wal volume", 1, 1);

const MAGIC: &[u8; 8] = b"CLADEVOL";
const SECTOR_SIZE: usize = 4096;

/// On-disk 4 KiB volume superblock carrying a retired durable disk's RFC 9562 UUIDv7 identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, formats::TypeFingerprint)]
pub struct VolumeSuperblock {
    pub volume_id: [u8; 16],
}

impl VolumeSuperblock {
    #[cfg(test)]
    pub fn encode(&self) -> [u8; SECTOR_SIZE] {
        let mut buf = [0u8; SECTOR_SIZE];
        buf[0..8].copy_from_slice(MAGIC);
        buf[8..12].copy_from_slice(&FORMAT.current.to_le_bytes());
        buf[12..28].copy_from_slice(&self.volume_id);
        let crc = extent_frame::crc(&buf[0..SECTOR_SIZE - 4]);
        buf[SECTOR_SIZE - 4..SECTOR_SIZE].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        ensure!(
            bytes.len() == SECTOR_SIZE,
            "volume superblock length {} != {SECTOR_SIZE}",
            bytes.len()
        );
        let magic = bytes.get(0..8).context("short magic")?;
        ensure!(magic == MAGIC, "invalid volume superblock magic");
        let ver_bytes: [u8; 4] = bytes.get(8..12).context("short version")?.try_into()?;
        let version = u32::from_le_bytes(ver_bytes);
        FORMAT.check(version)?;
        let id_bytes: [u8; 16] = bytes.get(12..28).context("short volume_id")?.try_into()?;
        ensure!(
            bucket_cell::layout::is_valid_wal_uuid(id_bytes),
            "invalid volume_id UUIDv7 {}",
            format_wal_uuid(id_bytes)
        );
        let flags_bytes: [u8; 4] = bytes.get(28..32).context("short flags")?.try_into()?;
        let flags = u32::from_le_bytes(flags_bytes);
        ensure!(flags == 0, "unknown volume superblock flags {flags:#x}");
        let reserved = bytes.get(32..SECTOR_SIZE - 4).context("short reserved")?;
        ensure!(reserved.iter().all(|&b| b == 0), "non-zero reserved bytes in volume superblock");
        let crc_bytes: [u8; 4] =
            bytes.get(SECTOR_SIZE - 4..SECTOR_SIZE).context("short crc")?.try_into()?;
        let expected_crc = u32::from_le_bytes(crc_bytes);
        let payload = bytes.get(0..SECTOR_SIZE - 4).context("short payload")?;
        let actual_crc = extent_frame::crc(payload);
        ensure!(
            actual_crc == expected_crc,
            "volume superblock crc mismatch: expected {expected_crc:#x}, got {actual_crc:#x}"
        );
        Ok(Self { volume_id: id_bytes })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bucket_cell::layout::new_wal_uuid_v7;

    struct WalVolumeGolden;

    impl formats::golden::Family for WalVolumeGolden {
        const FORMAT: formats::Format = FORMAT;

        fn write() -> Vec<(&'static str, Vec<u8>)> {
            let volume_id = [
                0x01, 0x95, 0x00, 0x00, 0x00, 0x01, 0x70, 0x00, 0x80, 0x00, 0xde, 0xad, 0xbe, 0xef,
                0x00, 0x01,
            ];
            let sb = VolumeSuperblock { volume_id };
            vec![("superblock", sb.encode().to_vec())]
        }

        fn written(version: u32, case: &str, bytes: &[u8]) -> Result<String, String> {
            if version != 1 {
                return Err(format!("no decoder of version {version}"));
            }
            Self::read_written(case, bytes)
        }

        fn read(case: &str, bytes: &[u8]) -> Result<(), String> {
            Self::read_written(case, bytes).map(drop)
        }

        fn fingerprint(_version: u32) -> Option<String> {
            Some(format!("{}\n", <VolumeSuperblock as formats::TypeFingerprint>::fingerprint()))
        }
    }

    impl WalVolumeGolden {
        fn read_written(case: &str, bytes: &[u8]) -> Result<String, String> {
            match case {
                "superblock" => VolumeSuperblock::decode(bytes)
                    .map(|sb| format!("{sb:#?}"))
                    .map_err(|err| format!("{err:#}")),
                _ => Err(format!("no file {case}")),
            }
        }
    }

    #[test]
    fn every_frozen_wal_volume_version_is_read() {
        formats::golden::check::<WalVolumeGolden>(env!("CARGO_MANIFEST_DIR"));
    }

    #[test]
    fn volume_superblock_roundtrip_and_rejects_corrupt() {
        let id = new_wal_uuid_v7();
        let encoded = VolumeSuperblock { volume_id: id }.encode();
        assert_eq!(VolumeSuperblock::decode(&encoded).unwrap(), VolumeSuperblock { volume_id: id });

        let mut bad_magic = encoded;
        bad_magic[0] ^= 0xff;
        assert!(VolumeSuperblock::decode(&bad_magic).is_err());

        let mut bad_flags = encoded;
        bad_flags[28] = 1;
        let crc = extent_frame::crc(&bad_flags[0..SECTOR_SIZE - 4]);
        bad_flags[SECTOR_SIZE - 4..SECTOR_SIZE].copy_from_slice(&crc.to_le_bytes());
        assert!(VolumeSuperblock::decode(&bad_flags).is_err());

        let mut bad_crc = encoded;
        bad_crc[SECTOR_SIZE - 1] ^= 1;
        assert!(VolumeSuperblock::decode(&bad_crc).is_err());

        assert!(VolumeSuperblock::decode(&encoded[..128]).is_err());
    }
}
