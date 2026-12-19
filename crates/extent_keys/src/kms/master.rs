// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs's own: the master keys the bucket KMS wraps tenants' KEKs under (TASK-411.27, doc-16, The
//! bucket KMS), given a host in its environment: [`MASTER_KEY_VAR`], or the file
//! [`MASTER_KEY_FILE_VAR`] names. Several keys rotate them: the first wraps, any unwraps. Each is
//! known by its ID ([`MasterKeyId`]), a short hash of it, which is all that is ever written or
//! said of it.

#[cfg(feature = "crypto")]
use super::Vars;
use crate::{KEY_LEN, Secret};
#[cfg(feature = "crypto")]
use aws_lc_rs::digest;
use zeroize::Zeroize as _;

/// The variable holding the master keys: each 64 hexadecimal digits, separated by commas or white
/// space (newlines among it), the newest first.
pub const MASTER_KEY_VAR: &str = "CLADEFS_MASTER_KEY";

/// The variable naming a file of the master keys instead: exactly [`KEY_LEN`] raw bytes, one key;
/// or text, as [`MASTER_KEY_VAR`] holds it.
pub const MASTER_KEY_FILE_VAR: &str = "CLADEFS_MASTER_KEY_FILE";

/// The bytes of a [`MasterKeyId`].
pub const MASTER_ID_LEN: usize = 8;

/// What a master key's ID hashes before it: so that the hash is of no other use.
const ID_LABEL: &[u8] = b"cladefs master key id\0";

/// A master key's ID: the first [`MASTER_ID_LEN`] bytes of SHA-256 over [`ID_LABEL`] and the key.
/// Said in hexadecimal. It tells which key wrapped a tenant's KEK, and nothing of the key: a key of
/// 256 random bits is not found from its hash.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MasterKeyId(pub [u8; MASTER_ID_LEN]);

impl MasterKeyId {
    /// The ID of `key`.
    fn of(key: &Secret) -> Self {
        // The label and the key hashed one after the other, never copied together (board 8589).
        #[cfg(feature = "crypto")]
        let hash: [u8; 32] = {
            let mut context = digest::Context::new(&digest::SHA256);
            context.update(ID_LABEL);
            context.update(key.expose());
            context.finish().as_ref().try_into().expect("SHA-256 is 32 bytes")
        };
        #[cfg(all(feature = "pure-crypto", not(feature = "crypto")))]
        let hash = crate::pure_crypto::sha256_of(&[ID_LABEL, key.expose()]);
        Self(hash[..MASTER_ID_LEN].try_into().expect("SHA-256 is 32 bytes"))
    }

    /// Whether `id` is a canonical 16-character lowercase hexadecimal master key ID (the exact
    /// format produced by `Display`, never a 64-hex raw master key; review 430 #2684).
    pub fn is_valid(id: &str) -> bool {
        id.len() == MASTER_ID_LEN * 2 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }
}

impl std::fmt::Display for MasterKeyId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl std::fmt::Debug for MasterKeyId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MasterKeyId({self})")
    }
}

/// A master key, and its ID.
pub struct MasterKey {
    id: MasterKeyId,
    key: Secret,
}

impl MasterKey {
    /// `key`, as a master key.
    pub fn new(key: Secret) -> Self {
        Self { id: MasterKeyId::of(&key), key }
    }

    pub fn id(&self) -> MasterKeyId {
        self.id
    }

    /// The key itself: for the bucket KMS's wrapping alone.
    pub(crate) fn key(&self) -> &Secret {
        &self.key
    }
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MasterKey({})", self.id)
    }
}

/// A host's master keys, the newest first: it wraps tenants' KEKs; any unwraps those it wrapped.
/// Never empty, no key twice. Printed by their IDs alone.
pub struct MasterKeys(Vec<MasterKey>);

impl MasterKeys {
    /// `keys`, the newest first: refused if none, or one is there twice.
    pub fn new(keys: Vec<Secret>) -> Result<Self, String> {
        Self::named(keys, "master keys")
    }

    /// `keys`, from `source`, which refusals name.
    fn named(keys: Vec<Secret>, source: &str) -> Result<Self, String> {
        if keys.is_empty() {
            return Err(format!("{source}: no key"));
        }
        let keys: Vec<MasterKey> = keys.into_iter().map(MasterKey::new).collect();
        for (at, key) in keys.iter().enumerate() {
            if let Some(first) = keys[..at].iter().position(|other| other.id == key.id) {
                return Err(format!(
                    "{source}: key {} is key {} again ({})",
                    at + 1,
                    first + 1,
                    key.id
                ));
            }
        }
        Ok(Self(keys))
    }

    /// The keys `text` holds, from `source`, which refusals name: each [`KEY_LEN`] bytes in 64
    /// hexadecimal digits, separated by commas or white space, the newest first. A refusal says
    /// which key is not one, never what it holds.
    pub fn parse(text: &str, source: &str) -> Result<Self, String> {
        let words: Vec<&str> =
            text.split(|c: char| c == ',' || c.is_whitespace()).filter(|w| !w.is_empty()).collect();
        let mut keys = Vec::with_capacity(words.len());
        for (at, word) in words.iter().enumerate() {
            let key = hex_key(word).ok_or_else(|| {
                format!(
                    "{source}: key {} of {}: not {} hexadecimal digits",
                    at + 1,
                    words.len(),
                    2 * KEY_LEN
                )
            })?;
            keys.push(key);
        }
        Self::named(keys, source)
    }

    /// The keys a file of `bytes` holds, from `source`: exactly [`KEY_LEN`] bytes, one key, raw;
    /// otherwise text, as [`MasterKeys::parse`] reads it.
    pub fn of_file(bytes: &[u8], source: &str) -> Result<Self, String> {
        if let Ok(raw) = <&[u8; KEY_LEN]>::try_from(bytes) {
            return Self::named(vec![Secret::from_bytes(raw)], source);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| {
            format!(
                "{source}: neither {KEY_LEN} bytes, one key, nor text of keys in hexadecimal \
                 ({} bytes)",
                bytes.len()
            )
        })?;
        Self::parse(text, source)
    }

    /// The master keys the environment gives: [`MASTER_KEY_VAR`]'s, or those of the file
    /// [`MASTER_KEY_FILE_VAR`] names; none if neither is set (or both are empty). Both set is
    /// refused. What was read of them is zeroed once parsed (the environment's own copy stays).
    #[cfg(feature = "crypto")]
    pub fn from_env() -> Result<Option<Self>, String> {
        Self::from_vars(&Vars::from_env()?)
    }

    /// cladefs: the same, of `vars` (TASK-633.6): a bucket's own over the host's
    /// ([`Vars::numbered`]).
    #[cfg(feature = "crypto")]
    pub fn from_vars(vars: &Vars) -> Result<Option<Self>, String> {
        match (vars.get(MASTER_KEY_VAR), vars.get(MASTER_KEY_FILE_VAR)) {
            (None, None) => Ok(None),
            (Some(_), Some(_)) => Err(format!(
                "both {MASTER_KEY_VAR} and {MASTER_KEY_FILE_VAR} are set: give the master keys \
                 one way"
            )),
            (Some(text), None) => Self::parse(text, MASTER_KEY_VAR).map(Some),
            (None, Some(path)) => Self::from_file(std::path::Path::new(path)).map(Some),
        }
    }

    /// cladefs: the master keys in the file at `path`, zeroizing what was read once parsed.
    #[cfg(feature = "crypto")]
    pub fn from_file(path: &std::path::Path) -> Result<Self, String> {
        let source = format!("{MASTER_KEY_FILE_VAR} {}", path.display());
        // The operator master key lives outside the simulation.
        let mut bytes = std::fs::read(path).map_err(|err| format!("{source}: {err}"))?;
        let keys = Self::of_file(&bytes, &source);
        bytes.zeroize();
        keys
    }

    /// The newest: what wraps.
    pub fn newest(&self) -> &MasterKey {
        &self.0[0]
    }

    /// The key of ID `id`, if it is one of these.
    pub fn get(&self, id: MasterKeyId) -> Option<&MasterKey> {
        self.0.iter().find(|key| key.id == id)
    }

    /// Their IDs, the newest first.
    pub fn ids(&self) -> Vec<MasterKeyId> {
        self.0.iter().map(|key| key.id).collect()
    }

    /// Their IDs, as refusals say them: comma-separated, the newest first.
    pub fn named_ids(&self) -> String {
        self.ids().iter().map(MasterKeyId::to_string).collect::<Vec<_>>().join(", ")
    }
}

impl std::fmt::Debug for MasterKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("MasterKeys").field(&self.ids()).finish()
    }
}

/// The key `word` holds in 64 hexadecimal digits, if it does; what was decoded zeroed.
fn hex_key(word: &str) -> Option<Secret> {
    let digits = word.as_bytes();
    if digits.len() != 2 * KEY_LEN {
        return None;
    }
    let mut key = [0; KEY_LEN];
    for (at, pair) in digits.as_chunks::<2>().0.iter().enumerate() {
        let nibble = |digit: u8| (digit as char).to_digit(16);
        match (nibble(pair[0]), nibble(pair[1])) {
            (Some(high), Some(low)) => key[at] = (high << 4 | low) as u8,
            _ => {
                key.zeroize();
                return None;
            }
        }
    }
    let secret = Secret::from_bytes(&key);
    key.zeroize();
    Some(secret)
}

#[cfg(all(test, feature = "crypto"))]
mod tests {
    use super::*;

    const ONE: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const TWO: &str = "ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1eFF";

    fn ids(keys: &MasterKeys) -> Vec<String> {
        keys.ids().iter().map(MasterKeyId::to_string).collect()
    }

    /// An ID is a hash of the key, under its label: the value pinned was checked with Python's
    /// hashlib on 2026-11-15 (`sha256(b"cladefs master key id\0" + bytes(range(32)))[:8]`).
    #[test]
    fn ids_are_short_hashes_of_their_keys() {
        let keys = MasterKeys::parse(ONE, "test").unwrap();
        assert_eq!(ids(&keys), ["8b1917a7f2bf1306"]);
        assert_eq!(keys.newest().id().to_string(), "8b1917a7f2bf1306");
        assert_eq!(format!("{keys:?}"), "MasterKeys([MasterKeyId(8b1917a7f2bf1306)])");
        assert_eq!(format!("{:?}", keys.newest()), "MasterKey(8b1917a7f2bf1306)");
        assert_eq!(keys.newest().key().expose(), &std::array::from_fn(|at| at as u8));
    }

    #[test]
    fn several_keys_are_the_newest_first_separated_by_commas_or_lines() {
        for text in
            [format!("{TWO},{ONE}"), format!("{TWO}\n{ONE}\n"), format!(" {TWO} ,\n\t{ONE}")]
        {
            let keys = MasterKeys::parse(&text, "test").unwrap();
            let [two, one] = &ids(&keys)[..] else { panic!("{keys:?}") };
            assert_eq!(one, "8b1917a7f2bf1306");
            assert_eq!(keys.newest().id().to_string(), *two);
            assert_eq!(keys.get(keys.ids()[1]).unwrap().id().to_string(), *one);
        }
        let other = MasterKey::new(Secret::random()).id();
        assert!(MasterKeys::parse(ONE, "test").unwrap().get(other).is_none());
    }

    /// Refusals say which key, never what it holds.
    #[test]
    fn keys_not_of_64_hex_digits_are_refused_by_place() {
        let refused = |text: &str| MasterKeys::parse(text, "CLADEFS_MASTER_KEY").unwrap_err();
        assert_eq!(refused(""), "CLADEFS_MASTER_KEY: no key");
        assert_eq!(refused(" ,\n"), "CLADEFS_MASTER_KEY: no key");
        let short = &ONE[..63];
        assert_eq!(refused(short), "CLADEFS_MASTER_KEY: key 1 of 1: not 64 hexadecimal digits");
        let bad = format!("{}g", &ONE[..63]);
        assert_eq!(
            refused(&format!("{TWO},{bad}")),
            "CLADEFS_MASTER_KEY: key 2 of 2: not 64 hexadecimal digits"
        );
        assert_eq!(
            refused(&format!("{ONE},{TWO},{ONE}")),
            "CLADEFS_MASTER_KEY: key 3 is key 1 again (8b1917a7f2bf1306)"
        );
        for refusal in [refused(short), refused(&bad)] {
            assert!(!refusal.contains(&ONE[..16]), "{refusal}");
        }
    }

    #[test]
    fn files_hold_one_raw_key_or_keys_in_hex() {
        let raw: [u8; KEY_LEN] = std::array::from_fn(|at| at as u8);
        assert_eq!(ids(&MasterKeys::of_file(&raw, "file").unwrap()), ["8b1917a7f2bf1306"]);
        let text = format!("{TWO}\n{ONE}\n");
        assert_eq!(MasterKeys::of_file(text.as_bytes(), "file").unwrap().ids().len(), 2);
        assert_eq!(
            MasterKeys::of_file(&[0xff; 33], "file").unwrap_err(),
            "file: neither 32 bytes, one key, nor text of keys in hexadecimal (33 bytes)"
        );
        assert_eq!(
            MasterKeys::of_file(&[b'a'; 31], "file").unwrap_err(),
            "file: key 1 of 1: not 64 hexadecimal digits"
        );
    }

    /// The environment gives them, one way: an empty variable is none, and both set is refused.
    /// cladefs: read from `Vars`, as a bucket's own are over the host's (TASK-633.6).
    #[test]
    fn the_environment_gives_them_one_way() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("master");
        std::fs::write(&file, std::array::from_fn::<u8, KEY_LEN, _>(|at| at as u8)).unwrap();
        let file = file.display().to_string();
        let of = |vars: &[(&str, &str)]| {
            let vars = vars.iter().map(|(name, value)| (name.to_string(), value.to_string()));
            MasterKeys::from_vars(&Vars::new(vars))
        };
        assert!(of(&[]).unwrap().is_none());
        assert!(of(&[(MASTER_KEY_VAR, "")]).unwrap().is_none());
        let both = format!("{TWO},{ONE}");
        assert_eq!(of(&[(MASTER_KEY_VAR, &both)]).unwrap().unwrap().ids().len(), 2);
        assert_eq!(
            of(&[(MASTER_KEY_VAR, &both), (MASTER_KEY_FILE_VAR, &file)]).unwrap_err(),
            "both CLADEFS_MASTER_KEY and CLADEFS_MASTER_KEY_FILE are set: give the master keys one way"
        );
        let keys = of(&[(MASTER_KEY_VAR, ""), (MASTER_KEY_FILE_VAR, &file)]).unwrap().unwrap();
        assert_eq!(ids(&keys), ["8b1917a7f2bf1306"]);
        let missing = dir.path().join("missing").display().to_string();
        let refused = of(&[(MASTER_KEY_FILE_VAR, &missing)]).unwrap_err();
        let expected = format!("CLADEFS_MASTER_KEY_FILE {missing}: ");
        assert!(refused.starts_with(&expected), "{refused}");
    }

    mod proptests {
        use super::*;
        use proptest::prelude::*;

        fn hex_of(bytes: &[u8; KEY_LEN], upper: bool) -> String {
            bytes
                .iter()
                .map(|b| if upper { format!("{b:02X}") } else { format!("{b:02x}") })
                .collect()
        }

        proptest! {
            /// `MasterKeys::parse` and `of_file` roundtrip arbitrary distinct keys across case
            /// and separator variations, produce canonical `MasterKeyId`s, and reject duplicates.
            #[test]
            fn master_keys_parse_and_file_roundtrip(
                raw_keys in proptest::collection::vec(any::<[u8; KEY_LEN]>(), 1..=4),
                upper_flags in proptest::collection::vec(any::<bool>(), 4),
                seps in proptest::collection::vec(prop_oneof![
                    Just(","),
                    Just(" "),
                    Just("\n"),
                    Just(",\n\t "),
                ], 4),
            ) {
                // Deduplicate while preserving order so we have 1..=4 distinct keys.
                let mut unique = Vec::new();
                for k in raw_keys {
                    if !unique.contains(&k) {
                        unique.push(k);
                    }
                }
                let mut text = String::new();
                for (i, k) in unique.iter().enumerate() {
                    if i > 0 {
                        text.push_str(seps[i % seps.len()]);
                    }
                    text.push_str(&hex_of(k, upper_flags[i % upper_flags.len()]));
                }

                let parsed = MasterKeys::parse(&text, "prop").unwrap();
                let from_text_file = MasterKeys::of_file(text.as_bytes(), "prop").unwrap();
                prop_assert_eq!(parsed.ids(), from_text_file.ids());
                prop_assert_eq!(parsed.ids().len(), unique.len());
                prop_assert_eq!(parsed.newest().key().expose(), &unique[0]);

                for (k, id) in unique.iter().zip(parsed.ids()) {
                    prop_assert!(MasterKeyId::is_valid(&id.to_string()));
                    let found = parsed.get(id).unwrap();
                    prop_assert_eq!(found.key().expose(), k);
                }

                // Raw 32-byte file roundtrips cleanly for any single key.
                let from_raw = MasterKeys::of_file(&unique[0], "raw").unwrap();
                prop_assert_eq!(from_raw.newest().key().expose(), &unique[0]);
                prop_assert_eq!(from_raw.newest().id(), parsed.newest().id());

                // Appending a duplicate key is always rejected.
                let dup_text = format!("{text},{}", hex_of(&unique[0], false));
                prop_assert!(MasterKeys::parse(&dup_text, "dup").is_err());
            }
        }
    }
}
