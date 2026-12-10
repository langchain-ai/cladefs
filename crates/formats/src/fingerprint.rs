// Copyright 2023 The Fuchsia Authors. All rights reserved.
// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Structural type fingerprints for frozen Serde formats (`formats::golden`).
//!
//! The output strings are frozen across the golden corpus under `formats/`: changing how a type
//! formats its fingerprint will fail corpus tests, so every primitive, container, tuple, struct,
//! and enum representation stays stable.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::num::NonZeroU64;
use std::ops::Range;

/// Returns a stable string describing a type's Serde-relevant layout.
pub trait TypeFingerprint {
    fn fingerprint() -> String;
}

macro_rules! impl_primitive {
    ($($ty:ty),* $(,)?) => {
        $(
            impl TypeFingerprint for $ty {
                fn fingerprint() -> String {
                    stringify!($ty).to_owned()
                }
            }
        )*
    };
}

impl_primitive!(
    bool, i8, i16, i32, i64, i128, isize, u8, u16, u32, u64, u128, usize, f32, f64, str, String,
    NonZeroU64,
);

impl<T: TypeFingerprint, const N: usize> TypeFingerprint for [T; N] {
    fn fingerprint() -> String {
        format!("[{};{N}]", T::fingerprint())
    }
}

macro_rules! impl_unary {
    ($($name:ident),* $(,)?) => {
        $(
            impl<T: TypeFingerprint> TypeFingerprint for $name<T> {
                fn fingerprint() -> String {
                    format!("{}<{}>", stringify!($name), T::fingerprint())
                }
            }
        )*
    };
}

impl_unary!(BTreeSet, HashSet, Range, Option, Vec);

impl<K: TypeFingerprint, V: TypeFingerprint> TypeFingerprint for BTreeMap<K, V> {
    fn fingerprint() -> String {
        format!("BTreeMap<{},{}>", K::fingerprint(), V::fingerprint())
    }
}

impl<K: TypeFingerprint, V: TypeFingerprint, S> TypeFingerprint for HashMap<K, V, S> {
    fn fingerprint() -> String {
        // Serde does not encode the hasher type; entries are re-hashed on decode.
        format!("HashMap<{},{}>", K::fingerprint(), V::fingerprint())
    }
}

macro_rules! impl_tuple {
    ($($ty:ident),*) => {
        impl<$($ty: TypeFingerprint),*> TypeFingerprint for ($($ty,)*) {
            fn fingerprint() -> String {
                "(".to_owned() $(+ &$ty::fingerprint() + ",")* + ")"
            }
        }
    };
}

impl_tuple!();
impl_tuple!(A);
impl_tuple!(A, B);
impl_tuple!(A, B, C);
impl_tuple!(A, B, C, D);
impl_tuple!(A, B, C, D, E);
impl_tuple!(A, B, C, D, E, F);
impl_tuple!(A, B, C, D, E, F, G);
impl_tuple!(A, B, C, D, E, F, G, H);
impl_tuple!(A, B, C, D, E, F, G, H, I);

impl<T: TypeFingerprint + ?Sized> TypeFingerprint for &T {
    fn fingerprint() -> String {
        format!("&{}", T::fingerprint())
    }
}

impl<T: TypeFingerprint + ?Sized> TypeFingerprint for &mut T {
    fn fingerprint() -> String {
        format!("&mut{}", T::fingerprint())
    }
}

impl<T: TypeFingerprint> TypeFingerprint for [T] {
    fn fingerprint() -> String {
        format!("[{}]", T::fingerprint())
    }
}

impl<T: TypeFingerprint + ?Sized> TypeFingerprint for Box<T> {
    fn fingerprint() -> String {
        format!("Box<{}>", T::fingerprint())
    }
}

#[cfg(test)]
mod tests {
    use crate::TypeFingerprint;
    use std::collections::HashMap;

    struct Custom;
    impl TypeFingerprint for Custom {
        fn fingerprint() -> String {
            "Custom".to_owned()
        }
    }

    mod custom_serde {
        pub fn fingerprint<T>() -> String {
            "custom_serde".to_owned()
        }
    }

    #[allow(dead_code)]
    #[derive(TypeFingerprint)]
    struct Wrapped(Custom);

    #[allow(dead_code)]
    #[derive(TypeFingerprint)]
    struct Record {
        a: Custom,
        b: Wrapped,
        #[serde(default, rename(serialize = "x", deserialize = "y"), with = "custom_serde")]
        c: u64,
    }

    #[allow(dead_code)]
    #[derive(TypeFingerprint)]
    enum Kind {
        Empty,
        Tuple(Custom, [u8; 40]),
        Struct { flag: bool },
    }

    #[test]
    fn fingerprints_match_frozen_golden_syntax() {
        assert_eq!(u32::fingerprint(), "u32");
        assert_eq!(<[u32; 3]>::fingerprint(), "[u32;3]");
        assert_eq!(<[u8; 40]>::fingerprint(), "[u8;40]");
        assert_eq!(Vec::<[u32; 3]>::fingerprint(), "Vec<[u32;3]>");
        assert_eq!(
            HashMap::<[u32; 3], (bool, [u64; 8])>::fingerprint(),
            "HashMap<[u32;3],(bool,[u64;8],)>"
        );
        assert_eq!(Wrapped::fingerprint(), "struct {Custom}");
        assert_eq!(Record::fingerprint(), "struct {a:Custom,b:struct {Custom},c:custom_serde}");
        assert_eq!(Kind::fingerprint(), "enum {Empty,Tuple(Custom,[u8;40]),Struct(flag:bool)}");
    }
}
