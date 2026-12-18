// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs's own: the bucket KMS's keys and formats (TASK-411.27, doc-16, The bucket KMS). Each
//! tenant's KEK is a random key ([`TenantKek`]) kept in the bucket itself, in an object of its own
//! ([`KekObject`]), wrapped by a master key ([`super::master`]); it wraps the keys asked of it
//! ([`wrap`]) as [`super::LocalKms`] does. Where the objects are kept, and how hosts racing to make
//! one agree, is `bucket_cell::bucket_kms`'s; what they hold, and the keys, are here, with every
//! other secret.
//!
//! **A KEK object** (`tenants/<tenant>/kek`): [`OBJECT_MAGIC`], [`FORMAT`], its kind, the tenant
//! (big-endian), then, of a KEK, the KEK's ID (random, [`KEK_ID_LEN`] bytes), the master key's ID,
//! and the KEK wrapped with AES-KW under a key HKDF-SHA256 derives from the master key with all of
//! that as info: so bound to the tenant and the master key's ID, a KEK object copied to another
//! tenant, or relabelled another master key, fails AES-KW's check. A tombstone, a shredded tenant's,
//! is the header alone, kind [`TOMBSTONE`]: the tenant had a KEK, now destroyed, never made again.
//!
//! **A key it wraps:** [`WRAPPED_MAGIC`], [`WRAPPED_FORMAT`], the tenant, the identity of the bucket
//! its KEK is kept in (TASK-633.6: `bucket_cell::identity`'s ID, 0 for a bucket of none), the KEK's
//! ID, then the key wrapped with AES-KW under a key HKDF derives from the KEK with that header as
//! info ([`WRAPPED_LEN`] bytes in all): the header names whose KEK, where, and which, and is bound
//! to the key; so a key of another bucket's is told from one whose KEK is gone.

use super::Error;
use super::master::{MASTER_ID_LEN, MasterKey, MasterKeyId, MasterKeys};
use crate::{SALT_LEN, Salt, Secret, Unauthentic, Wrapped};

/// The start of a KEK object.
pub const OBJECT_MAGIC: &[u8; 4] = b"fxkt";

/// The start of a key the bucket KMS wrapped. [`super::LocalKms`]'s begin `fxkw`, the real
/// backends' `fxkr`.
pub const WRAPPED_MAGIC: &[u8; 4] = b"fxkb";

/// The format of a KEK object, frozen at 1 (doc-28, board 10042).
pub const FORMAT: formats::Format = formats::Format::new("kms bucket object", 1, 1);

/// The format of a wrapped key, frozen at 2: 2 names its bucket (TASK-633.6, doc-28, board 10042).
pub const WRAPPED_FORMAT: formats::Format = formats::Format::new("kms bucket wrapped", 2, 2);

/// A KEK object's kind: a KEK.
const KEK: u8 = 1;

/// A KEK object's kind: a tombstone.
const TOMBSTONE: u8 = 2;

/// The bytes of a KEK's ID.
pub const KEK_ID_LEN: usize = 8;

/// The bytes of a KEK object's header, the whole of a tombstone: magic, format, kind, tenant.
const OBJECT_HEADER_LEN: usize = OBJECT_MAGIC.len() + 1 + 1 + 8;

/// The bytes of a KEK object's KEK header: its header, the KEK's ID, the master key's ID.
const KEK_HEADER_LEN: usize = OBJECT_HEADER_LEN + KEK_ID_LEN + MASTER_ID_LEN;

/// The bytes of a KEK object of a KEK.
pub const KEK_OBJECT_LEN: usize = KEK_HEADER_LEN + crate::WRAPPED_LEN;

/// The bytes of a wrapped key's header: magic, format, tenant, bucket, KEK ID.
const WRAPPED_HEADER_LEN: usize = WRAPPED_MAGIC.len() + 1 + 8 + 8 + KEK_ID_LEN;

/// The bytes of a key the bucket KMS wrapped.
pub const WRAPPED_LEN: usize = WRAPPED_HEADER_LEN + crate::WRAPPED_LEN;

/// What HKDF derives the key a KEK object's KEK is wrapped under with, before its header.
const OBJECT_INFO: &[u8] = b"cladefs bucket kms kek";

/// What HKDF derives the key a wrapped key is wrapped under with, before its header.
const WRAP_INFO: &[u8] = b"cladefs bucket kms wrap";

/// Which of a tenant's KEKs: random, drawn with it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct KekId(pub [u8; KEK_ID_LEN]);

impl std::fmt::Display for KekId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl std::fmt::Debug for KekId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KekId({self})")
    }
}

/// A tenant's KEK, unwrapped: zeroed when dropped, never printed.
pub struct TenantKek {
    pub id: KekId,
    key: Secret,
}

impl TenantKek {
    /// A new KEK, and its ID, from the system's random generator.
    pub fn random() -> Self {
        let mut id = [0; KEK_ID_LEN];
        crate::random::fill(&mut id);
        Self { id: KekId(id), key: Secret::random() }
    }

    /// The KEK `key`, of ID `id`: tests' ([`crate::testing::KnownKms`]).
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn of(id: KekId, key: Secret) -> Self {
        Self { id, key }
    }
}

impl std::fmt::Debug for TenantKek {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TenantKek({})", self.id)
    }
}

/// What a tenant's KEK object holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KekObject {
    /// Its KEK, wrapped by the master key `master`.
    Kek { tenant: u64, id: KekId, master: MasterKeyId, wrapped: Wrapped },
    /// Nothing: the tenant is shredded, its KEK destroyed.
    Tombstone { tenant: u64 },
}

impl KekObject {
    /// The object of `kek`, `tenant`'s, wrapped by `master`: its bytes.
    pub fn seal(master: &MasterKey, tenant: u64, kek: &TenantKek) -> Vec<u8> {
        let mut header = object_header(KEK, tenant);
        header.extend_from_slice(&kek.id.0);
        header.extend_from_slice(&master.id().0);
        let wrapped = object_key(master, &header).wrap(&kek.key);
        [header, wrapped.0].concat()
    }

    /// A tombstone of `tenant`'s: its bytes.
    pub fn tombstone(tenant: u64) -> Vec<u8> {
        object_header(TOMBSTONE, tenant)
    }

    /// What `bytes`, the object of `tenant`'s KEK, hold: refused, naming the tenant, if they are
    /// no KEK object of its.
    pub fn decode(tenant: u64, bytes: &[u8]) -> Result<Self, Error> {
        let unauthentic = |why| Error::Unauthentic { tenant, source: Unauthentic(why) };
        let header = || unauthentic("its KEK object, by its header");
        let rest = bytes.strip_prefix(OBJECT_MAGIC).ok_or_else(header)?;
        let (&format, rest) = rest.split_first().ok_or_else(header)?;
        FORMAT
            .check(u32::from(format))
            .map_err(|_| unauthentic("its KEK object, of another format"))?;
        let (&kind, rest) = rest.split_first().ok_or_else(header)?;
        let (of, rest) = rest.split_first_chunk::<8>().ok_or_else(header)?;
        if u64::from_be_bytes(*of) != tenant {
            return Err(unauthentic("its KEK object, another tenant's"));
        }
        match kind {
            TOMBSTONE if rest.is_empty() => Ok(Self::Tombstone { tenant }),
            KEK => {
                let (id, rest) = rest.split_first_chunk::<KEK_ID_LEN>().ok_or_else(header)?;
                let (master, wrapped) =
                    rest.split_first_chunk::<MASTER_ID_LEN>().ok_or_else(header)?;
                if wrapped.len() != crate::WRAPPED_LEN {
                    return Err(header());
                }
                let (id, master) = (KekId(*id), MasterKeyId(*master));
                Ok(Self::Kek { tenant, id, master, wrapped: Wrapped(wrapped.to_vec()) })
            }
            _ => Err(header()),
        }
    }

    /// Its KEK, unwrapped by whichever of `keys` wrapped it: refused, naming the master key's ID
    /// and those of `keys`, if none of them did; and as [`Error::Destroyed`] if it is a tombstone.
    pub fn open(&self, keys: &MasterKeys) -> Result<TenantKek, Error> {
        let (tenant, id, master, wrapped) = match self {
            Self::Tombstone { tenant } => return Err(Error::Destroyed { tenant: *tenant }),
            Self::Kek { tenant, id, master, wrapped } => (*tenant, *id, *master, wrapped),
        };
        let Some(key) = keys.get(master) else {
            return Err(Error::UnknownMasterKey {
                tenant,
                id: master.to_string(),
                held: keys.named_ids(),
            });
        };
        let mut header = object_header(KEK, tenant);
        header.extend_from_slice(&id.0);
        header.extend_from_slice(&master.0);
        let kek = object_key(key, &header).unwrap(wrapped);
        let kek = kek.map_err(|source| Error::Unauthentic { tenant, source })?;
        Ok(TenantKek { id, key: kek })
    }

    /// Its bytes wrapped by the newest of `keys`, if another wrapped it: what a rotation writes.
    /// None if the newest wrapped it, or it is a tombstone.
    pub fn resealed(&self, keys: &MasterKeys) -> Result<Option<Vec<u8>>, Error> {
        match self {
            Self::Kek { master, .. } if *master != keys.newest().id() => {
                let kek = self.open(keys)?;
                Ok(Some(Self::seal(keys.newest(), self.tenant(), &kek)))
            }
            _ => Ok(None),
        }
    }

    pub fn tenant(&self) -> u64 {
        match self {
            Self::Kek { tenant, .. } | Self::Tombstone { tenant } => *tenant,
        }
    }
}

/// `key`, wrapped by `kek`, `tenant`'s KEK, kept in the bucket of identity `bucket`.
pub fn wrap(tenant: u64, bucket: u64, kek: &TenantKek, key: &Secret) -> Wrapped {
    let header = wrapped_header(tenant, bucket, kek.id);
    let wrapped = wrapping_key(&kek.key, &header).wrap(key);
    Wrapped([&header[..], &wrapped.0].concat())
}

/// Whose KEK wrapped `wrapped`, the identity of the bucket it is kept in, and which KEK, as its
/// header says: the header alone is read.
pub fn kek_of(wrapped: &Wrapped) -> Result<(u64, u64, KekId), Unauthentic> {
    let bytes = &wrapped.0;
    let Some(after_magic) = bytes.strip_prefix(WRAPPED_MAGIC) else {
        return Err(Unauthentic("a wrapped key, by its header"));
    };
    let Some(&format) = after_magic.first() else {
        return Err(Unauthentic("a wrapped key, by its header"));
    };
    WRAPPED_FORMAT
        .check(u32::from(format))
        .map_err(|_| Unauthentic("a wrapped key, of another format"))?;
    if bytes.len() != WRAPPED_LEN {
        return Err(Unauthentic("a wrapped key, by its header"));
    }
    let at = WRAPPED_MAGIC.len() + 1;
    let tenant = u64::from_be_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
    let bucket = u64::from_be_bytes(bytes[at + 8..at + 16].try_into().expect("8 bytes"));
    let id = KekId(bytes[at + 16..WRAPPED_HEADER_LEN].try_into().expect("an ID's bytes"));
    Ok((tenant, bucket, id))
}

/// The key `wrapped` holds, if `kek`, `tenant`'s, kept in the bucket of identity `bucket`, wrapped
/// it: refused if its header names another tenant, bucket or KEK, or it fails AES-KW's check.
pub fn unwrap(
    tenant: u64,
    bucket: u64,
    kek: &TenantKek,
    wrapped: &Wrapped,
) -> Result<Secret, Unauthentic> {
    let (of, kept_in, id) = kek_of(wrapped)?;
    if of != tenant {
        return Err(Unauthentic("a wrapped key, wrapped for another tenant"));
    }
    if kept_in != bucket {
        return Err(Unauthentic("a wrapped key, wrapped in another bucket"));
    }
    if id != kek.id {
        return Err(Unauthentic("a wrapped key, wrapped by another KEK of the tenant's"));
    }
    let (header, key) = wrapped.0.split_at(WRAPPED_HEADER_LEN);
    wrapping_key(&kek.key, header).unwrap(&Wrapped(key.to_vec()))
}

fn object_header(kind: u8, tenant: u64) -> Vec<u8> {
    let mut header = Vec::with_capacity(KEK_OBJECT_LEN);
    header.extend_from_slice(OBJECT_MAGIC);
    header.push(FORMAT.current as u8);
    header.push(kind);
    header.extend_from_slice(&tenant.to_be_bytes());
    header
}

fn wrapped_header(tenant: u64, bucket: u64, id: KekId) -> [u8; WRAPPED_HEADER_LEN] {
    let mut header = [0; WRAPPED_HEADER_LEN];
    header[..WRAPPED_MAGIC.len()].copy_from_slice(WRAPPED_MAGIC);
    header[WRAPPED_MAGIC.len()] = WRAPPED_FORMAT.current as u8;
    let at = WRAPPED_MAGIC.len() + 1;
    header[at..at + 8].copy_from_slice(&tenant.to_be_bytes());
    header[at + 8..at + 16].copy_from_slice(&bucket.to_be_bytes());
    header[at + 16..].copy_from_slice(&id.0);
    header
}

/// The key a KEK object's KEK is wrapped under, from `master` and the object's header. Both keys
/// are random, so HKDF's salt adds nothing: zeros, as RFC 5869 has for none.
fn object_key(master: &MasterKey, header: &[u8]) -> Secret {
    master.key().derive(&Salt([0; SALT_LEN]), &[OBJECT_INFO, header])
}

/// The key a key is wrapped under, from the tenant's KEK and the wrapped key's header.
fn wrapping_key(kek: &Secret, header: &[u8]) -> Secret {
    kek.derive(&Salt([0; SALT_LEN]), &[WRAP_INFO, header])
}

#[cfg(test)]
mod tests {
    use super::*;
    use assert_matches::assert_matches;

    fn keys(count: usize) -> MasterKeys {
        MasterKeys::new((0..count).map(|_| Secret::random()).collect()).unwrap()
    }

    fn refusal<T: std::fmt::Debug>(result: Result<T, Error>) -> String {
        result.unwrap_err().to_string()
    }

    #[test]
    fn kek_objects_open_under_the_master_key_that_sealed_them() {
        let keys = keys(1);
        let kek = TenantKek::random();
        let bytes = KekObject::seal(keys.newest(), 7, &kek);
        assert_eq!(bytes.len(), KEK_OBJECT_LEN);
        assert_eq!(&bytes[..14], b"fxkt\x01\x01\0\0\0\0\0\0\0\x07");
        assert_eq!(&bytes[14..22], &kek.id.0);
        assert_eq!(&bytes[22..30], &keys.newest().id().0);
        let object = KekObject::decode(7, &bytes).unwrap();
        assert_matches!(&object, KekObject::Kek { tenant: 7, id, master, .. }
            if *id == kek.id && *master == keys.newest().id());
        let opened = object.open(&keys).unwrap();
        assert_eq!((opened.id, opened.key.expose()), (kek.id, kek.key.expose()));
        assert!(!bytes.windows(32).any(|window| window == kek.key.expose()));
        assert!(!bytes.windows(32).any(|window| window == keys.newest().key().expose()));
    }

    /// AC #4: a KEK object wrapped by a master key the host has not is refused naming its ID and
    /// the host's, not taken for a tenant with no KEK.
    #[test]
    fn kek_objects_of_other_master_keys_are_refused_naming_them() {
        let (theirs, ours) = (keys(1), keys(2));
        let object =
            KekObject::decode(7, &KekObject::seal(theirs.newest(), 7, &TenantKek::random()));
        let refused = object.unwrap().open(&ours);
        let expected = format!(
            "tenant 7: its KEK is wrapped by master key {}, which this host has not (it has {}): \
             CLADEFS_MASTER_KEY",
            theirs.newest().id(),
            ours.named_ids()
        );
        assert_eq!(refusal(refused), expected);
    }

    #[test]
    fn kek_objects_tampered_or_moved_are_refused() {
        let keys = keys(1);
        let bytes = KekObject::seal(keys.newest(), 7, &TenantKek::random());
        let opened = |bytes: &[u8], tenant| KekObject::decode(tenant, bytes)?.open(&keys);
        assert_eq!(
            refusal(opened(&bytes, 8)),
            "tenant 8: not authentic: its KEK object, another tenant's"
        );
        // Relabelled as tenant 8's, it fails AES-KW's check: the tenant is bound, not only read.
        let mut moved = bytes.clone();
        moved[6..14].copy_from_slice(&8_u64.to_be_bytes());
        assert_eq!(
            refusal(opened(&moved, 8)),
            "tenant 8: not authentic: a wrapped key, by its integrity check"
        );
        let mut relabelled = bytes.clone();
        relabelled[14] ^= 1;
        assert_eq!(
            refusal(opened(&relabelled, 7)),
            "tenant 7: not authentic: a wrapped key, by its integrity check"
        );
        let mut format = bytes.clone();
        format[4] = 2;
        assert_eq!(
            refusal(opened(&format, 7)),
            "tenant 7: not authentic: its KEK object, of another format"
        );
        for len in 0..bytes.len() {
            assert_eq!(
                refusal(opened(&bytes[..len], 7)),
                "tenant 7: not authentic: its KEK object, by its header",
                "{len} bytes"
            );
        }
    }

    #[test]
    fn tombstones_are_destroyed_kek_objects() {
        let bytes = KekObject::tombstone(7);
        assert_eq!(bytes, b"fxkt\x01\x02\0\0\0\0\0\0\0\x07");
        let object = KekObject::decode(7, &bytes).unwrap();
        assert_eq!(object, KekObject::Tombstone { tenant: 7 });
        assert_eq!(refusal(object.open(&keys(1))), "tenant 7: its KEK is destroyed");
        assert_eq!(object.resealed(&keys(1)).unwrap(), None);
        let longer = [&bytes[..], b"x"].concat();
        assert_eq!(
            refusal(KekObject::decode(7, &longer)),
            "tenant 7: not authentic: its KEK object, by its header"
        );
    }

    /// AC #2: an object of an older master key is resealed under the newest, the KEK the same;
    /// one of the newest is left as it is.
    #[test]
    fn rotations_reseal_under_the_newest_master_key() {
        let old = MasterKeys::new(vec![Secret::random()]).unwrap();
        let old_key = Secret::from_bytes(old.newest().key().expose());
        let keys = MasterKeys::new(vec![Secret::random(), old_key]).unwrap();
        let kek = TenantKek::random();
        let object = KekObject::decode(7, &KekObject::seal(old.newest(), 7, &kek)).unwrap();
        let resealed = object.resealed(&keys).unwrap().unwrap();
        let resealed = KekObject::decode(7, &resealed).unwrap();
        assert_matches!(&resealed, KekObject::Kek { master, .. } if *master == keys.newest().id());
        let newest = MasterKeys::new(vec![Secret::from_bytes(keys.newest().key().expose())]);
        let opened = resealed.open(&newest.unwrap()).unwrap();
        assert_eq!((opened.id, opened.key.expose()), (kek.id, kek.key.expose()));
        assert_eq!(resealed.resealed(&keys).unwrap(), None);
    }

    #[test]
    fn wrapped_keys_unwrap_under_their_tenants_kek() {
        let (kek, key) = (TenantKek::random(), Secret::random());
        let wrapped = wrap(7, 0xb0, &kek, &key);
        assert_eq!(wrapped.0.len(), WRAPPED_LEN);
        assert_eq!(&wrapped.0[..21], b"fxkb\x02\0\0\0\0\0\0\0\x07\0\0\0\0\0\0\0\xb0");
        assert_eq!(kek_of(&wrapped), Ok((7, 0xb0, kek.id)));
        assert_eq!(unwrap(7, 0xb0, &kek, &wrapped).unwrap().expose(), key.expose());
        let refused = |tenant, kek: &TenantKek, wrapped: &Wrapped| {
            unwrap(tenant, 0xb0, kek, wrapped).map(|_| ()).unwrap_err().0
        };
        assert_eq!(refused(8, &kek, &wrapped), "a wrapped key, wrapped for another tenant");
        let elsewhere = unwrap(7, 0xb1, &kek, &wrapped).map(|_| ()).unwrap_err().0;
        assert_eq!(elsewhere, "a wrapped key, wrapped in another bucket");
        let mut moved = wrapped.clone();
        moved.0[13..21].copy_from_slice(&0xb1_u64.to_be_bytes());
        let moved = unwrap(7, 0xb1, &kek, &moved).map(|_| ()).unwrap_err().0;
        assert_eq!(moved, "a wrapped key, by its integrity check");
        let other = TenantKek::random();
        assert_eq!(
            refused(7, &other, &wrapped),
            "a wrapped key, wrapped by another KEK of the tenant's"
        );
        let mut relabelled = wrapped.clone();
        relabelled.0[5..13].copy_from_slice(&8_u64.to_be_bytes());
        assert_eq!(refused(8, &kek, &relabelled), "a wrapped key, by its integrity check");
        let mut tampered = wrapped.clone();
        tampered.0[WRAPPED_HEADER_LEN + 3] ^= 1;
        assert_eq!(refused(7, &kek, &tampered), "a wrapped key, by its integrity check");
        let local = Wrapped([&b"fxkw\x01"[..], &[0; 60]].concat());
        assert_eq!(refused(7, &kek, &local), "a wrapped key, by its header");
        let mut format = wrapped.clone();
        format.0[4] = 1;
        assert_eq!(refused(7, &kek, &format), "a wrapped key, of another format");
        // Another format version with a different length (such as a v1 key lacking the 8-byte
        // bucket ID, or a future v3 key) is still refused as another format, not a bad header.
        let v1_short = Wrapped([&b"fxkb\x01"[..], &[0; WRAPPED_LEN - 8 - 5]].concat());
        assert_eq!(refused(7, &kek, &v1_short), "a wrapped key, of another format");
        let v3_long = Wrapped([&b"fxkb\x03"[..], &[0; WRAPPED_LEN]].concat());
        assert_eq!(refused(7, &kek, &v3_long), "a wrapped key, of another format");
    }

    #[test]
    fn every_frozen_version_is_read() {
        formats::golden::check::<BucketObject>(env!("CARGO_MANIFEST_DIR"));
        formats::golden::check::<BucketWrapped>(env!("CARGO_MANIFEST_DIR"));
    }

    const GOLDEN_TENANT: u64 = 7;
    const GOLDEN_BUCKET: u64 = 0xb0;
    const GOLDEN_MASTER: [u8; crate::KEY_LEN] = [0x11; crate::KEY_LEN];
    const GOLDEN_KEK_ID: KekId = KekId([0x22; KEK_ID_LEN]);
    const GOLDEN_KEK: [u8; crate::KEY_LEN] = [0x33; crate::KEY_LEN];
    const GOLDEN_DEK: [u8; crate::KEY_LEN] = [0x44; crate::KEY_LEN];

    /// KEK objects and tombstones, sealed and opened under [`GOLDEN_MASTER`] (doc-28, board 10042):
    /// pins the master key ID label, HKDF info label (`OBJECT_INFO`), and AES-KW wrapping.
    struct BucketObject;

    impl formats::golden::Family for BucketObject {
        const FORMAT: formats::Format = FORMAT;

        fn write() -> Vec<(&'static str, Vec<u8>)> {
            let master = MasterKey::new(Secret::from_bytes(&GOLDEN_MASTER));
            let kek = TenantKek::of(GOLDEN_KEK_ID, Secret::from_bytes(&GOLDEN_KEK));
            vec![
                ("kek", KekObject::seal(&master, GOLDEN_TENANT, &kek)),
                ("tombstone", KekObject::tombstone(GOLDEN_TENANT)),
            ]
        }

        fn written(version: u32, case: &str, bytes: &[u8]) -> Result<String, String> {
            if version != 1 {
                return Err(format!("no decoder of version {version}"));
            }
            Self::decode(case, bytes)
        }

        fn read(case: &str, bytes: &[u8]) -> Result<(), String> {
            Self::decode(case, bytes).map(drop)
        }
    }

    impl BucketObject {
        fn decode(case: &str, bytes: &[u8]) -> Result<String, String> {
            let object = KekObject::decode(GOLDEN_TENANT, bytes).map_err(|e| e.to_string())?;
            let keys = MasterKeys::new(vec![Secret::from_bytes(&GOLDEN_MASTER)])?;
            match (case, &object) {
                ("kek", KekObject::Kek { tenant, id, master, .. }) => {
                    let opened = object.open(&keys).map_err(|e| e.to_string())?;
                    if opened.id != GOLDEN_KEK_ID || opened.key.expose() != &GOLDEN_KEK {
                        return Err("unwrapped KEK differs from fixed test key".to_owned());
                    }
                    Ok(format!(
                        "KekObject::Kek {{\n    tenant: {tenant},\n    id: {id:?},\n    master: {master:?},\n    opened: true,\n}}"
                    ))
                }
                ("tombstone", KekObject::Tombstone { tenant }) => {
                    match object.open(&keys) {
                        Err(Error::Destroyed { tenant: t }) if t == GOLDEN_TENANT => {}
                        other => return Err(format!("expected Destroyed, got {other:?}")),
                    }
                    Ok(format!("KekObject::Tombstone {{\n    tenant: {tenant},\n}}"))
                }
                _ => Err(format!("unexpected case {case:?} decoded as {object:?}")),
            }
        }
    }

    /// Bucket-KMS wrapped keys, wrapped and unwrapped under [`GOLDEN_KEK`] (doc-28, board 10042):
    /// pins the HKDF info label (`WRAP_INFO`), header layout, and AES-KW wrapping.
    struct BucketWrapped;

    impl formats::golden::Family for BucketWrapped {
        const FORMAT: formats::Format = WRAPPED_FORMAT;

        fn write() -> Vec<(&'static str, Vec<u8>)> {
            let kek = TenantKek::of(GOLDEN_KEK_ID, Secret::from_bytes(&GOLDEN_KEK));
            let dek = Secret::from_bytes(&GOLDEN_DEK);
            vec![("wrapped", wrap(GOLDEN_TENANT, GOLDEN_BUCKET, &kek, &dek).0)]
        }

        fn written(version: u32, case: &str, bytes: &[u8]) -> Result<String, String> {
            if version != 2 {
                return Err(format!("no decoder of version {version}"));
            }
            Self::decode(case, bytes)
        }

        fn read(case: &str, bytes: &[u8]) -> Result<(), String> {
            Self::decode(case, bytes).map(drop)
        }
    }

    impl BucketWrapped {
        fn decode(case: &str, bytes: &[u8]) -> Result<String, String> {
            if case != "wrapped" {
                return Err(format!("no case {case}"));
            }
            let wrapped = Wrapped(bytes.to_vec());
            let (tenant, bucket, id) = kek_of(&wrapped).map_err(|e| e.to_string())?;
            let kek = TenantKek::of(GOLDEN_KEK_ID, Secret::from_bytes(&GOLDEN_KEK));
            let opened =
                unwrap(GOLDEN_TENANT, GOLDEN_BUCKET, &kek, &wrapped).map_err(|e| e.to_string())?;
            if opened.expose() != &GOLDEN_DEK {
                return Err("unwrapped key differs from fixed test key".to_owned());
            }
            Ok(format!(
                "BucketWrapped {{\n    tenant: {tenant},\n    bucket: {bucket},\n    kek: {id:?},\n    unwrapped: true,\n}}"
            ))
        }
    }

    mod proptests {
        use super::*;
        use crate::KEY_LEN;
        use proptest::prelude::*;

        fn edge_u64() -> impl Strategy<Value = u64> {
            prop_oneof![
                1 => Just(0u64),
                1 => Just(1u64),
                1 => Just(u64::MAX - 1),
                1 => Just(u64::MAX),
                4 => any::<u64>(),
            ]
        }

        proptest! {
            /// Bucket-KMS `KekObject` sealing/resealing and DEK wrapping roundtrip across
            /// edge-weighted tenant/bucket IDs and reject wrong tenant, wrong bucket, wrong KEK,
            /// missing master key, and any single-bit tamper in header or ciphertext.
            #[test]
            fn bucket_kms_envelope_roundtrip_and_tamper_rejection(
                tenant in edge_u64(),
                raw_other_tenant in edge_u64(),
                bucket in edge_u64(),
                raw_other_bucket in edge_u64(),
                master1 in any::<[u8; KEY_LEN]>(),
                mut master2 in any::<[u8; KEY_LEN]>(),
                kek_id in any::<[u8; KEK_ID_LEN]>(),
                kek_bytes in any::<[u8; KEY_LEN]>(),
                dek_bytes in any::<[u8; KEY_LEN]>(),
                obj_flip in 0usize..KEK_OBJECT_LEN,
                wrap_flip in 0usize..WRAPPED_LEN,
                flip_bit in 0u8..8,
            ) {
                let other_tenant =
                    if raw_other_tenant == tenant { tenant ^ 1 } else { raw_other_tenant };
                let other_bucket =
                    if raw_other_bucket == bucket { bucket ^ 1 } else { raw_other_bucket };
                if master1 == master2 {
                    master2[0] ^= 1;
                }

                let mk1 = MasterKey::new(Secret::from_bytes(&master1));
                let keys_old = MasterKeys::new(vec![Secret::from_bytes(&master1)]).unwrap();
                let keys_rotated = MasterKeys::new(vec![
                    Secret::from_bytes(&master2),
                    Secret::from_bytes(&master1),
                ])
                .unwrap();
                let keys_new_only = MasterKeys::new(vec![Secret::from_bytes(&master2)]).unwrap();

                let kek = TenantKek::of(KekId(kek_id), Secret::from_bytes(&kek_bytes));
                let sealed = KekObject::seal(&mk1, tenant, &kek);
                prop_assert_eq!(sealed.len(), KEK_OBJECT_LEN);

                let decoded = KekObject::decode(tenant, &sealed).unwrap();
                let opened = decoded.open(&keys_old).unwrap();
                prop_assert_eq!(opened.id, kek.id);
                prop_assert_eq!(opened.key.expose(), &kek_bytes);

                // Wrong tenant rejected on decode; missing master key rejected on open.
                let wrong_tenant_res = KekObject::decode(other_tenant, &sealed);
                prop_assert!(
                    matches!(wrong_tenant_res, Err(Error::Unauthentic { tenant: t, .. }) if t == other_tenant),
                    "expected Unauthentic for other_tenant, got {:?}",
                    wrong_tenant_res
                );
                let missing_mk_res = decoded.open(&keys_new_only);
                prop_assert!(
                    matches!(missing_mk_res, Err(Error::UnknownMasterKey { tenant: t, .. }) if t == tenant),
                    "expected UnknownMasterKey, got {:?}",
                    missing_mk_res
                );

                // Resealing under rotated master keys yields a KEK object readable by new key alone.
                let resealed = decoded.resealed(&keys_rotated).unwrap().unwrap();
                let opened_new = KekObject::decode(tenant, &resealed)
                    .unwrap()
                    .open(&keys_new_only)
                    .unwrap();
                prop_assert_eq!(opened_new.id, kek.id);
                prop_assert_eq!(opened_new.key.expose(), &kek_bytes);

                // Flipping any single bit anywhere in a KEK object causes decode or open to fail.
                let mut tampered_obj = sealed;
                tampered_obj[obj_flip] ^= 1u8 << flip_bit;
                let tampered_res = KekObject::decode(tenant, &tampered_obj)
                    .and_then(|obj| obj.open(&keys_old));
                prop_assert!(tampered_res.is_err());

                // DEK wrapping under the tenant KEK.
                let dek = Secret::from_bytes(&dek_bytes);
                let wrapped = wrap(tenant, bucket, &kek, &dek);
                prop_assert_eq!(wrapped.0.len(), WRAPPED_LEN);
                prop_assert_eq!(kek_of(&wrapped), Ok((tenant, bucket, kek.id)));
                let unwrapped = unwrap(tenant, bucket, &kek, &wrapped).unwrap();
                prop_assert_eq!(unwrapped.expose(), &dek_bytes);

                // Wrong tenant, wrong bucket, wrong KEK key, or wrong KEK ID all fail.
                prop_assert!(unwrap(other_tenant, bucket, &kek, &wrapped).is_err());
                prop_assert!(unwrap(tenant, other_bucket, &kek, &wrapped).is_err());
                let mut wrong_kek_bytes = kek_bytes;
                wrong_kek_bytes[0] ^= 1;
                let wrong_key = TenantKek::of(kek.id, Secret::from_bytes(&wrong_kek_bytes));
                prop_assert!(unwrap(tenant, bucket, &wrong_key, &wrapped).is_err());
                let mut wrong_id_bytes = kek_id;
                wrong_id_bytes[0] ^= 1;
                let wrong_id = TenantKek::of(KekId(wrong_id_bytes), Secret::from_bytes(&kek_bytes));
                prop_assert!(unwrap(tenant, bucket, &wrong_id, &wrapped).is_err());

                // Flipping any single bit in the wrapped DEK fails.
                let mut tampered_wrap = wrapped;
                tampered_wrap.0[wrap_flip] ^= 1u8 << flip_bit;
                prop_assert!(unwrap(tenant, bucket, &kek, &tampered_wrap).is_err());
            }
        }
    }
}
