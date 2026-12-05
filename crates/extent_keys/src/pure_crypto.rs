// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Pure-Rust cryptographic primitives (`AES-256-GCM`, `GMAC`, `AES-256-KW`, `HMAC-SHA256`,
//! `HKDF-SHA256`, `SHA-256`) built solely on workspace crates (`aes`, `sha2`, `zeroize`) so
//! `extent_keys`, `extent_frame`, and `bucket_cell` run full encrypted read/write paths on
//! `wasm32-unknown-unknown` (browser clients and Cloudflare Workers) without C/aws-lc dependencies.
//!
//! Native tests cross-verify every primitive byte-for-byte against `aws-lc-rs`.

use crate::{KEY_LEN, MAC_LEN, TAG_LEN, Unauthentic, WRAPPED_LEN};
use aes::Aes256;
use aes::cipher::{BlockCipherDecrypt as _, BlockCipherEncrypt as _, KeyInit as _};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroize as _;

/// Constant-time equality over equal-length slices.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}

/// SHA-256 over `pieces`, concatenated without intermediate copies.
pub(crate) fn sha256_of(pieces: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for piece in pieces {
        hasher.update(piece);
    }
    hasher.finalize().into()
}

/// HMAC-SHA256 (RFC 2104) under `key` over `pieces`.
pub(crate) fn hmac_sha256(key: &[u8], pieces: &[&[u8]]) -> [u8; MAC_LEN] {
    const BLOCK: usize = 64;
    let mut key_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let hashed = sha256_of(&[key]);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    for piece in pieces {
        inner.update(piece);
    }
    let mut inner_digest: [u8; 32] = inner.finalize().into();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let mac: [u8; MAC_LEN] = outer.finalize().into();

    key_block.zeroize();
    ipad.zeroize();
    opad.zeroize();
    inner_digest.zeroize();
    mac
}

/// HKDF-SHA256 (RFC 5869) producing a 32-byte key from `salt`, `ikm`, and `info` pieces.
pub(crate) fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[&[u8]]) -> [u8; KEY_LEN] {
    let zero_salt = [0u8; 32];
    let extract_salt = if salt.is_empty() { &zero_salt[..] } else { salt };
    let mut prk = hmac_sha256(extract_salt, &[ikm]);

    let mut expand_pieces = Vec::with_capacity(info.len() + 1);
    expand_pieces.extend_from_slice(info);
    let counter = [1u8];
    expand_pieces.push(&counter);
    let okm = hmac_sha256(&prk, &expand_pieces);
    prk.zeroize();
    okm
}

/// RFC 3394 default integrity check value.
const AES_KW_IV: u64 = 0xA6A6_A6A6_A6A6_A6A6;

/// AES-256 Key Wrap (RFC 3394) of a 32-byte key under a 32-byte KEK.
pub(crate) fn aes_kw_wrap(kek: &[u8; KEY_LEN], key: &[u8; KEY_LEN]) -> [u8; WRAPPED_LEN] {
    let cipher = Aes256::new(kek.into());
    let mut a = AES_KW_IV;
    let mut r = [[0u8; 8]; 4];
    for (i, slot) in r.iter_mut().enumerate() {
        slot.copy_from_slice(&key[i * 8..(i + 1) * 8]);
    }
    let mut block = [0u8; 16];
    for j in 0..6u64 {
        for (idx, slot) in r.iter_mut().enumerate() {
            let i = (idx as u64) + 1;
            block[..8].copy_from_slice(&a.to_be_bytes());
            block[8..].copy_from_slice(slot);
            cipher.encrypt_block((&mut block).into());
            let t = 4 * j + i;
            a = u64::from_be_bytes(block[..8].try_into().expect("8 bytes")) ^ t;
            slot.copy_from_slice(&block[8..]);
        }
    }
    block.zeroize();
    let mut out = [0u8; WRAPPED_LEN];
    out[..8].copy_from_slice(&a.to_be_bytes());
    for (i, slot) in r.iter().enumerate() {
        out[8 + i * 8..16 + i * 8].copy_from_slice(slot);
    }
    r.zeroize();
    out
}

/// AES-256 Key Unwrap (RFC 3394) of a wrapped 32-byte key under a 32-byte KEK.
pub(crate) fn aes_kw_unwrap(
    kek: &[u8; KEY_LEN],
    wrapped: &[u8],
) -> Result<[u8; KEY_LEN], Unauthentic> {
    if wrapped.len() != WRAPPED_LEN {
        return Err(Unauthentic("a wrapped key, by its integrity check"));
    }
    let cipher = Aes256::new(kek.into());
    let mut a = u64::from_be_bytes(wrapped[..8].try_into().expect("8 bytes"));
    let mut r = [[0u8; 8]; 4];
    for (i, slot) in r.iter_mut().enumerate() {
        slot.copy_from_slice(&wrapped[8 + i * 8..16 + i * 8]);
    }
    let mut block = [0u8; 16];
    for j in (0..6u64).rev() {
        for idx in (0..4usize).rev() {
            let i = (idx as u64) + 1;
            let t = 4 * j + i;
            block[..8].copy_from_slice(&(a ^ t).to_be_bytes());
            block[8..].copy_from_slice(&r[idx]);
            cipher.decrypt_block((&mut block).into());
            a = u64::from_be_bytes(block[..8].try_into().expect("8 bytes"));
            r[idx].copy_from_slice(&block[8..]);
        }
    }
    block.zeroize();
    let iv_ok = ct_eq(&a.to_be_bytes(), &AES_KW_IV.to_be_bytes());
    let mut out = [0u8; KEY_LEN];
    for (i, slot) in r.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(slot);
    }
    r.zeroize();
    if !iv_ok {
        out.zeroize();
        return Err(Unauthentic("a wrapped key, by its integrity check"));
    }
    Ok(out)
}

/// GF(2^128) 4-bit reduction table for NIST SP 800-38D GHASH (`x^128 + x^7 + x^2 + x + 1`).
const GHASH_REDUCE: [u128; 16] = {
    const R: u128 = 0xe100_0000_0000_0000_0000_0000_0000_0000;
    let mut table = [0u128; 16];
    let mut i = 0usize;
    while i < 16 {
        let mut v = i as u128;
        let mut bit = 0;
        while bit < 4 {
            let lsb = v & 1;
            v = (v >> 1) ^ (if lsb != 0 { R } else { 0 });
            bit += 1;
        }
        table[i] = v;
        i += 1;
    }
    table
};

/// Multiply `v` by `x` in GF(2^128) (MSB = x^0, LSB = x^127).
const fn gf128_mul_x(v: u128) -> u128 {
    const R: u128 = 0xe100_0000_0000_0000_0000_0000_0000_0000;
    let lsb = v & 1;
    (v >> 1) ^ (if lsb != 0 { R } else { 0 })
}

/// Pure-Rust AES-256-GCM / GMAC engine with Shoup 4-bit GHASH acceleration.
pub(crate) struct PureAead {
    cipher: Aes256,
    h_table: [u128; 16],
}

impl PureAead {
    pub(crate) fn new(key: &[u8; KEY_LEN]) -> Self {
        let cipher = Aes256::new(key.into());
        let mut h_block = [0u8; 16];
        cipher.encrypt_block((&mut h_block).into());
        let h = u128::from_be_bytes(h_block);
        h_block.zeroize();

        let h8 = h;
        let h4 = gf128_mul_x(h8);
        let h2 = gf128_mul_x(h4);
        let h1 = gf128_mul_x(h2);
        let mut h_table = [0u128; 16];
        for (i, entry) in h_table.iter_mut().enumerate() {
            let mut acc = 0u128;
            if (i & 8) != 0 {
                acc ^= h8;
            }
            if (i & 4) != 0 {
                acc ^= h4;
            }
            if (i & 2) != 0 {
                acc ^= h2;
            }
            if (i & 1) != 0 {
                acc ^= h1;
            }
            *entry = acc;
        }
        Self { cipher, h_table }
    }

    /// Multiplies `x` by `H` in GF(2^128) using the precomputed 4-bit table.
    #[inline]
    fn ghash_mul(&self, x: u128) -> u128 {
        let bytes = x.to_be_bytes();
        let mut z = 0u128;
        for &b in bytes.iter().rev() {
            let lo = (b & 0x0f) as usize;
            let rem = (z & 0x0f) as usize;
            z = (z >> 4) ^ GHASH_REDUCE[rem] ^ self.h_table[lo];
            let hi = (b >> 4) as usize;
            let rem = (z & 0x0f) as usize;
            z = (z >> 4) ^ GHASH_REDUCE[rem] ^ self.h_table[hi];
        }
        z
    }

    /// Computes GHASH over streaming AAD slices and a ciphertext slice.
    fn ghash(&self, aad_pieces: &[&[u8]], ciphertext: &[u8]) -> [u8; TAG_LEN] {
        let mut y = 0u128;
        let mut buf = [0u8; 16];
        let mut buf_len = 0usize;
        let mut aad_bytes = 0u64;

        for &piece in aad_pieces {
            aad_bytes = aad_bytes.checked_add(piece.len() as u64).expect("AAD length fits u64");
            let mut rest = piece;
            if buf_len > 0 {
                let take = (16 - buf_len).min(rest.len());
                buf[buf_len..buf_len + take].copy_from_slice(&rest[..take]);
                buf_len += take;
                rest = &rest[take..];
                if buf_len == 16 {
                    y = self.ghash_mul(y ^ u128::from_be_bytes(buf));
                    buf_len = 0;
                }
            }
            let (chunks, tail) = rest.as_chunks::<16>();
            for chunk in chunks {
                y = self.ghash_mul(y ^ u128::from_be_bytes(*chunk));
            }
            if !tail.is_empty() {
                buf[..tail.len()].copy_from_slice(tail);
                buf_len = tail.len();
            }
        }
        if buf_len > 0 {
            buf[buf_len..].fill(0);
            y = self.ghash_mul(y ^ u128::from_be_bytes(buf));
        }

        let (ct_chunks, ct_tail) = ciphertext.as_chunks::<16>();
        for chunk in ct_chunks {
            y = self.ghash_mul(y ^ u128::from_be_bytes(*chunk));
        }
        if !ct_tail.is_empty() {
            buf.fill(0);
            buf[..ct_tail.len()].copy_from_slice(ct_tail);
            y = self.ghash_mul(y ^ u128::from_be_bytes(buf));
        }

        let aad_bits = aad_bytes.checked_mul(8).expect("AAD bit length fits u64");
        let ct_bits = (ciphertext.len() as u64).checked_mul(8).expect("CT bit length fits u64");
        let mut len_block = [0u8; 16];
        len_block[..8].copy_from_slice(&aad_bits.to_be_bytes());
        len_block[8..].copy_from_slice(&ct_bits.to_be_bytes());
        y = self.ghash_mul(y ^ u128::from_be_bytes(len_block));
        y.to_be_bytes()
    }

    /// Applies AES-256-CTR starting from `counter = 2` (NIST SP 800-38D `GCTR`).
    fn gctr(&self, nonce: &[u8; 12], in_out: &mut [u8]) {
        let mut counter_block = [0u8; 16];
        counter_block[..12].copy_from_slice(nonce);
        let mut counter: u32 = 2;
        let mut keystream = [0u8; 16];
        for chunk in in_out.chunks_mut(16) {
            counter_block[12..].copy_from_slice(&counter.to_be_bytes());
            counter = counter.wrapping_add(1);
            keystream = counter_block;
            self.cipher.encrypt_block((&mut keystream).into());
            for (b, &k) in chunk.iter_mut().zip(keystream.iter()) {
                *b ^= k;
            }
        }
        keystream.zeroize();
    }

    fn tag_mask(&self, nonce: &[u8; 12]) -> [u8; TAG_LEN] {
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[15] = 1;
        self.cipher.encrypt_block((&mut j0).into());
        j0
    }

    pub(crate) fn seal(&self, nonce: &[u8; 12], aad: &[u8], in_out: &mut [u8]) -> [u8; TAG_LEN] {
        self.gctr(nonce, in_out);
        let mut tag = self.ghash(&[aad], in_out);
        let mask = self.tag_mask(nonce);
        for (t, m) in tag.iter_mut().zip(mask.iter()) {
            *t ^= *m;
        }
        tag
    }

    pub(crate) fn open(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), Unauthentic> {
        let mut expected = self.ghash(&[aad], in_out);
        let mask = self.tag_mask(nonce);
        for (t, m) in expected.iter_mut().zip(mask.iter()) {
            *t ^= *m;
        }
        if !ct_eq(&expected, tag) {
            return Err(Unauthentic("sealed bytes, by their tag"));
        }
        self.gctr(nonce, in_out);
        Ok(())
    }

    pub(crate) fn tag(&self, nonce: &[u8; 12], pieces: &[&[u8]]) -> [u8; TAG_LEN] {
        let mut tag = self.ghash(pieces, &[]);
        let mask = self.tag_mask(nonce);
        for (t, m) in tag.iter_mut().zip(mask.iter()) {
            *t ^= *m;
        }
        tag
    }

    pub(crate) fn verify_tag(
        &self,
        nonce: &[u8; 12],
        pieces: &[&[u8]],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), Unauthentic> {
        if !ct_eq(&self.tag(nonce, pieces), tag) {
            return Err(Unauthentic("sealed bytes, by their tag"));
        }
        Ok(())
    }
}

impl Drop for PureAead {
    fn drop(&mut self) {
        self.h_table.zeroize();
    }
}
