// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs's own: AES-256-XTS (IEEE 1619-2007, without ciphertext stealing), the cipher a cell's
//! raw files are encrypted with a sector at a time (backlog doc-16, TASK-411.5): an open segment's,
//! and a large extent's own, read back by offset until they are framed, need a cipher that keeps
//! lengths and reads any sector alone. Under `feature = "crypto"`, this uses `aws-lc-sys`'s
//! hardware-accelerated `EVP_aes_256_xts()`; otherwise it implements parallel-block AES-256-XTS
//! directly over RustCrypto's `aes` backend.

use crate::{Salt, Secret};
#[cfg(any(not(feature = "crypto"), test))]
use aes::Aes256;
#[cfg(any(not(feature = "crypto"), test))]
use aes::cipher::BlockCipherDecrypt as _;
#[cfg(any(not(feature = "crypto"), test))]
use aes::cipher::array::ArraySize;
#[cfg(any(not(feature = "crypto"), test))]
use aes::cipher::inout::InOut;
#[cfg(any(not(feature = "crypto"), test))]
use aes::cipher::typenum::consts::U16;
#[cfg(any(not(feature = "crypto"), test))]
use aes::cipher::{
    Array, BlockCipherDecBackend, BlockCipherDecClosure, BlockCipherEncBackend,
    BlockCipherEncClosure, BlockCipherEncrypt as _, BlockSizeUser, KeyInit as _,
};
#[cfg(feature = "crypto")]
use zeroize::Zeroizing;

/// The bytes of a sector: what [`Xts::encrypt`] and [`Xts::decrypt`] take whole, each numbered by
/// its place, which is its tweak.
pub const SECTOR: usize = 4096;

/// The bytes of an AES block, which a data unit's length is a multiple of.
#[cfg(any(not(feature = "crypto"), test))]
const BLOCK: usize = 16;

/// Multiplies `tweak` by the primitive element α in GF(2^128) with polynomial x^128 + x^7 + x^2 + x + 1
/// (IEEE 1619-2007, Section 5.1).
#[cfg(any(not(feature = "crypto"), test))]
#[inline]
fn gf128_mul_alpha(tweak: u128) -> u128 {
    (tweak << 1) ^ (((tweak as i128) >> 127) as u128 & 0x87)
}

/// Runs `blocks` in place through a parallel AES backend under IEEE 1619-2007 XTS.
///
/// Processing `N` (`B::ParBlocksSize`) blocks per round keeps AES-NI / VAES-512 pipelines full
/// instead of serializing on single-block latency (TASK-512).
#[cfg(any(not(feature = "crypto"), test))]
fn xts_in_place<N: ArraySize>(
    blocks: &mut [[u8; BLOCK]],
    tweak: &mut u128,
    par: impl Fn(&mut Array<Array<u8, U16>, N>),
    one: impl Fn(&mut Array<u8, U16>),
) {
    let mut par_blocks = Array::<Array<u8, U16>, N>::default();
    let mut tweaks = Array::<u128, N>::default();
    let mut chunks = blocks.chunks_exact_mut(N::USIZE);
    for chunk in &mut chunks {
        for ((src, dst), slot_tweak) in
            chunk.iter().zip(par_blocks.iter_mut()).zip(tweaks.iter_mut())
        {
            let val = u128::from_le_bytes(*src);
            *slot_tweak = *tweak;
            *dst = Array((val ^ *tweak).to_le_bytes());
            *tweak = gf128_mul_alpha(*tweak);
        }
        par(&mut par_blocks);
        for ((dst, out), slot_tweak) in chunk.iter_mut().zip(par_blocks.iter()).zip(tweaks.iter()) {
            *dst = (u128::from_le_bytes(out.0) ^ *slot_tweak).to_le_bytes();
        }
    }
    for block in chunks.into_remainder() {
        let val = u128::from_le_bytes(*block) ^ *tweak;
        let mut arr = Array(val.to_le_bytes());
        one(&mut arr);
        *block = (u128::from_le_bytes(arr.0) ^ *tweak).to_le_bytes();
        *tweak = gf128_mul_alpha(*tweak);
    }
}

#[cfg(any(not(feature = "crypto"), test))]
struct XtsInPlace<'a> {
    tweak: u128,
    blocks: &'a mut [[u8; BLOCK]],
}

#[cfg(any(not(feature = "crypto"), test))]
impl BlockSizeUser for XtsInPlace<'_> {
    type BlockSize = U16;
}

#[cfg(any(not(feature = "crypto"), test))]
impl BlockCipherEncClosure for XtsInPlace<'_> {
    fn call<B: BlockCipherEncBackend<BlockSize = Self::BlockSize>>(self, backend: &B) {
        let Self { mut tweak, blocks } = self;
        xts_in_place::<B::ParBlocksSize>(
            blocks,
            &mut tweak,
            |par| backend.encrypt_par_blocks(InOut::from(par)),
            |one| backend.encrypt_block(InOut::from(one)),
        );
    }
}

#[cfg(any(not(feature = "crypto"), test))]
impl BlockCipherDecClosure for XtsInPlace<'_> {
    fn call<B: BlockCipherDecBackend<BlockSize = Self::BlockSize>>(self, backend: &B) {
        let Self { mut tweak, blocks } = self;
        xts_in_place::<B::ParBlocksSize>(
            blocks,
            &mut tweak,
            |par| backend.decrypt_par_blocks(InOut::from(par)),
            |one| backend.decrypt_block(InOut::from(one)),
        );
    }
}

/// AES-256-XTS under a key of two halves, AES-256's each: one encrypts the data, the other the
/// tweak, each data unit's number (IEEE 1619-2007, 5.1). Its key material is zeroed when dropped.
pub struct Xts {
    #[cfg(feature = "crypto")]
    key: Zeroizing<[u8; 64]>,
    #[cfg(not(feature = "crypto"))]
    data: Aes256,
    #[cfg(not(feature = "crypto"))]
    tweak: Aes256,
}

impl Xts {
    /// AES-256-XTS under `data`, the key that encrypts the data (IEEE 1619's Key1), and `tweak`,
    /// the key that encrypts the tweak (Key2), which must differ.
    pub fn new(data: &Secret, tweak: &Secret) -> Self {
        assert_ne!(data.expose(), tweak.expose(), "XTS's two keys are the same");
        #[cfg(feature = "crypto")]
        {
            let mut key = Zeroizing::new([0u8; 64]);
            key[..32].copy_from_slice(data.expose());
            key[32..].copy_from_slice(tweak.expose());
            Self { key }
        }
        #[cfg(not(feature = "crypto"))]
        Self { data: Aes256::new(data.expose().into()), tweak: Aes256::new(tweak.expose().into()) }
    }

    /// AES-256-XTS under the two subkeys `key` derives from `salt` for `info` ([`Secret::derive`]):
    /// a key of its own for each salt and info.
    pub fn derive(key: &Secret, salt: &Salt, info: &[u8]) -> Self {
        Self::new(&key.derive(salt, &[info, b"data"]), &key.derive(salt, &[info, b"tweak"]))
    }

    /// Encrypts `sectors` in place, whole sectors ([`SECTOR`]), the first of them numbered `first`
    /// and each after it one more: the place of each in its file, which a sector's tweak is.
    pub fn encrypt(&self, first: u64, sectors: &mut [u8]) {
        self.sectors(first, sectors, true);
    }

    /// Decrypts `sectors` in place, as [`Xts::encrypt`] encrypted them.
    pub fn decrypt(&self, first: u64, sectors: &mut [u8]) {
        self.sectors(first, sectors, false);
    }

    #[cfg(feature = "crypto")]
    fn sectors(&self, first: u64, sectors: &mut [u8], encrypt: bool) {
        assert!(
            sectors.len().is_multiple_of(SECTOR),
            "{} bytes are not whole sectors",
            sectors.len()
        );
        if sectors.is_empty() {
            return;
        }
        use aws_lc_sys::{
            EVP_CIPHER_CTX, EVP_CIPHER_CTX_cleanup, EVP_CIPHER_CTX_init, EVP_CipherInit_ex,
            EVP_CipherUpdate, EVP_aes_256_xts,
        };
        use std::ffi::c_int;
        use std::mem::MaybeUninit;

        struct StackCtx(MaybeUninit<EVP_CIPHER_CTX>);
        impl Drop for StackCtx {
            fn drop(&mut self) {
                // SAFETY: initialized by `EVP_CIPHER_CTX_init` before constructing `StackCtx`;
                // `EVP_CIPHER_CTX_cleanup` zeroes and releases internal cipher state once.
                unsafe {
                    EVP_CIPHER_CTX_cleanup(self.0.as_mut_ptr());
                }
            }
        }

        let enc: c_int = c_int::from(encrypt);
        let mut raw = MaybeUninit::<EVP_CIPHER_CTX>::uninit();
        // SAFETY: `raw` is valid stack storage for `EVP_CIPHER_CTX`; `EVP_CIPHER_CTX_init`
        // initializes it before constructing `StackCtx` so `Drop` always cleans up initialized
        // state; `self.key` is 64 bytes as required by `EVP_aes_256_xts()`; each `sector` is
        // `SECTOR` bytes (fits `c_int`, multiple of 16) and `EVP_aes_256_xts` supports in-place
        // encryption/decryption (`out == in`).
        unsafe {
            EVP_CIPHER_CTX_init(raw.as_mut_ptr());
            let mut ctx = StackCtx(raw);
            let ptr = ctx.0.as_mut_ptr();
            let init = EVP_CipherInit_ex(
                ptr,
                EVP_aes_256_xts(),
                std::ptr::null_mut(),
                self.key.as_ptr(),
                std::ptr::null(),
                enc,
            );
            assert_eq!(init, 1, "aws-lc AES-256-XTS key init failed");
            for (at, sector) in sectors.as_chunks_mut::<SECTOR>().0.iter_mut().enumerate() {
                let iv = (u128::from(first) + at as u128).to_le_bytes();
                let iv_ok = EVP_CipherInit_ex(
                    ptr,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    iv.as_ptr(),
                    -1,
                );
                assert_eq!(iv_ok, 1, "aws-lc AES-256-XTS IV init failed");
                let mut out_len: c_int = 0;
                let upd = EVP_CipherUpdate(
                    ptr,
                    sector.as_mut_ptr(),
                    &mut out_len,
                    sector.as_ptr(),
                    SECTOR as c_int,
                );
                assert_eq!(
                    (upd, out_len as usize),
                    (1, SECTOR),
                    "aws-lc AES-256-XTS update failed"
                );
            }
        }
    }

    #[cfg(not(feature = "crypto"))]
    fn sectors(&self, first: u64, sectors: &mut [u8], encrypt: bool) {
        assert!(
            sectors.len().is_multiple_of(SECTOR),
            "{} bytes are not whole sectors",
            sectors.len()
        );
        for (at, sector) in sectors.as_chunks_mut::<SECTOR>().0.iter_mut().enumerate() {
            self.unit(u128::from(first) + at as u128, sector, encrypt);
        }
    }

    /// Encrypts or decrypts `unit`, numbered `number`, in place.
    #[cfg(not(feature = "crypto"))]
    fn unit(&self, number: u128, unit: &mut [u8], encrypt: bool) {
        let (blocks, remainder) = unit.as_chunks_mut::<BLOCK>();
        assert!(remainder.is_empty(), "a unit of {} bytes is not whole blocks", unit.len());
        let mut tweak_bytes = Array(number.to_le_bytes());
        self.tweak.encrypt_block(&mut tweak_bytes);
        let processor = XtsInPlace { tweak: u128::from_le_bytes(tweak_bytes.0), blocks };
        match encrypt {
            true => self.data.encrypt_with_backend(processor),
            false => self.data.decrypt_with_backend(processor),
        }
    }
}

impl std::fmt::Debug for Xts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Xts(..)")
    }
}

#[cfg(all(test, feature = "crypto"))]
mod proptests {
    use super::*;
    use crate::{KEY_LEN, SALT_LEN};
    use proptest::prelude::*;

    /// Pure-Rust AES-256-XTS mirror of the `not(feature = "crypto")` backend so native tests
    /// differentially verify `aws-lc-sys` against `aes` + `xts_in_place` byte for byte.
    struct PureXts {
        data: Aes256,
        tweak: Aes256,
    }

    impl PureXts {
        fn new(data: &Secret, tweak: &Secret) -> Self {
            Self {
                data: Aes256::new(data.expose().into()),
                tweak: Aes256::new(tweak.expose().into()),
            }
        }

        fn derive(key: &Secret, salt: &Salt, info: &[u8]) -> Self {
            let data = crate::pure_crypto::hkdf_sha256(&salt.0, key.expose(), &[info, b"data"]);
            let tweak = crate::pure_crypto::hkdf_sha256(&salt.0, key.expose(), &[info, b"tweak"]);
            Self::new(&Secret::from_bytes(&data), &Secret::from_bytes(&tweak))
        }

        fn sectors(&self, first: u64, sectors: &mut [u8], encrypt: bool) {
            for (at, sector) in sectors.as_chunks_mut::<SECTOR>().0.iter_mut().enumerate() {
                let (blocks, _) = sector.as_chunks_mut::<BLOCK>();
                let mut tweak_bytes = Array((u128::from(first) + at as u128).to_le_bytes());
                self.tweak.encrypt_block(&mut tweak_bytes);
                let processor = XtsInPlace { tweak: u128::from_le_bytes(tweak_bytes.0), blocks };
                match encrypt {
                    true => self.data.encrypt_with_backend(processor),
                    false => self.data.decrypt_with_backend(processor),
                }
            }
        }
    }

    fn edge_sector() -> impl Strategy<Value = u64> {
        prop_oneof![
            1 => Just(0u64),
            1 => Just(1u64),
            1 => Just(2u64),
            2 => (u64::MAX - 32)..=u64::MAX,
            4 => any::<u64>(),
        ]
    }

    #[derive(Clone, Copy, Debug)]
    enum SectorFill {
        Zero,
        Byte(u8),
        Prng(u64),
    }

    fn sector_fill() -> impl Strategy<Value = SectorFill> {
        prop_oneof![
            1 => Just(SectorFill::Zero),
            2 => any::<u8>().prop_map(SectorFill::Byte),
            4 => any::<u64>().prop_map(SectorFill::Prng),
        ]
    }

    fn materialize_sectors(fills: &[SectorFill]) -> Vec<u8> {
        let mut out = vec![0u8; fills.len() * SECTOR];
        for (idx, &fill) in fills.iter().enumerate() {
            let dst = &mut out[idx * SECTOR..(idx + 1) * SECTOR];
            match fill {
                SectorFill::Zero => {}
                SectorFill::Byte(b) => dst.fill(b),
                SectorFill::Prng(seed) => {
                    let mut state = seed | 1;
                    for chunk in dst.chunks_exact_mut(8) {
                        state ^= state << 13;
                        state ^= state >> 7;
                        state ^= state << 17;
                        chunk.copy_from_slice(&state.to_le_bytes());
                    }
                }
            }
        }
        out
    }

    proptest! {
        /// Multi-sector AES-256-XTS roundtrips across edge-weighted sector numbers (including
        /// `u64::MAX` wrap into 128-bit tweak space), matches the pure-Rust `aes` backend byte for
        /// byte, and decrypts any individual sector independently.
        #[test]
        fn xts_roundtrip_and_differential_equivalence(
            key in any::<[u8; KEY_LEN]>(),
            salt in any::<[u8; SALT_LEN]>(),
            info in proptest::collection::vec(any::<u8>(), 0..=48),
            first in edge_sector(),
            fills in proptest::collection::vec(sector_fill(), 1..=16),
        ) {
            let secret = Secret::from_bytes(&key);
            let salt = Salt(salt);
            let native = Xts::derive(&secret, &salt, &info);
            let pure = PureXts::derive(&secret, &salt, &info);

            let plain = materialize_sectors(&fills);
            let mut ct_native = plain.clone();
            let mut ct_pure = plain.clone();
            native.encrypt(first, &mut ct_native);
            pure.sectors(first, &mut ct_pure, true);
            prop_assert_eq!(&ct_native, &ct_pure);

            let mut dec_native = ct_native.clone();
            let mut dec_pure = ct_pure.clone();
            native.decrypt(first, &mut dec_native);
            pure.sectors(first, &mut dec_pure, false);
            prop_assert_eq!(&dec_native, &plain);
            prop_assert_eq!(&dec_pure, &plain);

            // Single-sector random-access decryption matches the multi-sector run.
            for idx in 0..fills.len() {
                if let Some(sector_no) = first.checked_add(idx as u64) {
                    let mut one = ct_native[idx * SECTOR..(idx + 1) * SECTOR].to_vec();
                    native.decrypt(sector_no, &mut one);
                    prop_assert_eq!(&one[..], &plain[idx * SECTOR..(idx + 1) * SECTOR]);
                }
            }
        }

        /// Sector-tweak independence: identical plaintext encrypted at two distinct sector
        /// numbers, or in two consecutive sectors of one call, produces distinct ciphertext.
        #[test]
        fn xts_sector_tweak_independence(
            key in any::<[u8; KEY_LEN]>(),
            salt in any::<[u8; SALT_LEN]>(),
            fill in sector_fill(),
            s1 in edge_sector(),
            raw_s2 in edge_sector(),
        ) {
            let s2 = if raw_s2 == s1 { s1.wrapping_add(1) } else { raw_s2 };
            let xts = Xts::derive(&Secret::from_bytes(&key), &Salt(salt), b"tweak-indep");
            let plain = materialize_sectors(&[fill]);
            let mut ct1 = plain.clone();
            let mut ct2 = plain.clone();
            xts.encrypt(s1, &mut ct1);
            xts.encrypt(s2, &mut ct2);
            prop_assert_ne!(&ct1, &ct2);

            let mut two = materialize_sectors(&[fill, fill]);
            xts.encrypt(s1, &mut two);
            prop_assert_ne!(&two[..SECTOR], &two[SECTOR..]);
        }

        /// Flipping any single bit in ciphertext, data key, tweak key, or sector tweak changes
        /// the decrypted plaintext; a ciphertext bit flip affects only its own sector.
        #[test]
        fn xts_bit_flip_sensitivity(
            data_key in any::<[u8; KEY_LEN]>(),
            mut tweak_key in any::<[u8; KEY_LEN]>(),
            first in edge_sector(),
            fills in proptest::collection::vec(sector_fill(), 1..=4),
            ct_byte in any::<proptest::sample::Index>(),
            bit in 0u8..8,
            key_byte in 0usize..KEY_LEN,
            flip_tweak_key in any::<bool>(),
            tweak_delta in 1u64..=u64::MAX,
        ) {
            if data_key == tweak_key {
                tweak_key[0] ^= 1;
            }
            let xts = Xts::new(&Secret::from_bytes(&data_key), &Secret::from_bytes(&tweak_key));
            let plain = materialize_sectors(&fills);
            let mut ct = plain.clone();
            xts.encrypt(first, &mut ct);

            // 1. Ciphertext bit flip changes its sector's plaintext and leaves other sectors intact.
            let pos = ct_byte.index(ct.len());
            let mut tampered_ct = ct.clone();
            tampered_ct[pos] ^= 1u8 << bit;
            xts.decrypt(first, &mut tampered_ct);
            let flipped_sector = pos / SECTOR;
            let sector_range = flipped_sector * SECTOR..(flipped_sector + 1) * SECTOR;
            prop_assert_ne!(&tampered_ct[sector_range.clone()], &plain[sector_range]);
            for idx in 0..fills.len() {
                if idx != flipped_sector {
                    let r = idx * SECTOR..(idx + 1) * SECTOR;
                    prop_assert_eq!(&tampered_ct[r.clone()], &plain[r]);
                }
            }

            // 2. Key bit flip (data or tweak half) changes decrypted plaintext.
            let mut alt_data = data_key;
            let mut alt_tweak = tweak_key;
            if flip_tweak_key {
                alt_tweak[key_byte] ^= 1u8 << bit;
            } else {
                alt_data[key_byte] ^= 1u8 << bit;
            }
            if alt_data != alt_tweak {
                let wrong_key = Xts::new(&Secret::from_bytes(&alt_data), &Secret::from_bytes(&alt_tweak));
                let mut dec = ct.clone();
                wrong_key.decrypt(first, &mut dec);
                prop_assert_ne!(&dec, &plain);
            }

            // 3. Different sector tweak changes decrypted plaintext (`tweak_delta >= 1`).
            let other_first = first.wrapping_add(tweak_delta);
            let mut dec = ct;
            xts.decrypt(other_first, &mut dec);
            prop_assert_ne!(&dec, &plain);
        }
    }
}
