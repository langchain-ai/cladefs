// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs's own: how an ID is written as text (TASK-504). Every `u64` that names something (a
//! tenant, a cell, a cell, an extent's sequence number, a segment's number, an epoch, a
//! version) is written in base 32, in Crockford's digits, lower case: `0`–`9`, then the letters
//! but `i`, `l`, `o` and `u`, which read as other digits or spell words. The digits are in ASCII
//! order, so text of one width sorts as the numbers it holds do.
//!
//! Two forms: [`Padded`], [`WIDTH`] digits, leading zeros kept, as bucket keys and file names hold
//! IDs, so that listings come in the IDs' order and a name's parts are told apart by width; and
//! [`Short`], no leading zeros, as operators read and type IDs (`TENANT/CELL`). [`parse`] reads
//! either; [`parse_padded`] only the first, for names whose width is part of what they are.

// Every unsafe block says why it is sound, other threads included (TASK-444.4).
#![deny(clippy::undocumented_unsafe_blocks)]

use std::fmt;

/// The digits, by value.
const DIGITS: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// The digits of a padded ID: enough for 64 bits, at 5 a digit. The first holds 4 bits alone, so
/// `fzzzzzzzzzzzz` is [`u64::MAX`].
pub const WIDTH: usize = 13;

/// An ID as keys and file names hold it: [`WIDTH`] digits, leading zeros kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Padded(pub u64);

/// An ID as operators read and type it: its digits, with no leading zeros; `0` for 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Short(pub u64);

/// The [`WIDTH`] digits of `id`, the most significant first.
fn digits(mut id: u64) -> [u8; WIDTH] {
    let mut digits = [DIGITS[0]; WIDTH];
    for digit in digits.iter_mut().rev() {
        *digit = DIGITS[(id % 32) as usize];
        id /= 32;
    }
    digits
}

fn text(digits: &[u8]) -> &str {
    std::str::from_utf8(digits).expect("the digits are ASCII")
}

impl fmt::Display for Padded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(text(&digits(self.0)))
    }
}

impl fmt::Display for Short {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let digits = digits(self.0);
        let first = digits.iter().position(|&digit| digit != DIGITS[0]).unwrap_or(WIDTH - 1);
        f.write_str(text(&digits[first..]))
    }
}

/// The value of `digit`, if it is one: lower case alone, as IDs are written.
fn value(digit: u8) -> Option<u64> {
    DIGITS.iter().position(|&each| each == digit).map(|value| value as u64)
}

/// The ID `text` writes, padded or short: 1 to [`WIDTH`] digits, a value of 64 bits. Anything
/// else, an empty text, a digit not of [`DIGITS`] (upper case among them), or a value past
/// [`u64::MAX`], is none.
pub fn parse(text: &str) -> Option<u64> {
    if text.is_empty() || text.len() > WIDTH {
        return None;
    }
    text.bytes().try_fold(0u64, |id, digit| id.checked_mul(32)?.checked_add(value(digit)?))
}

/// The ID `text` writes padded, [`WIDTH`] digits exactly; anything else is none.
pub fn parse_padded(text: &str) -> Option<u64> {
    (text.len() == WIDTH).then(|| parse(text)).flatten()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// Edge-weighted `u64` strategy hitting `0`, `1`, powers of 32 ± 1, and `u64::MAX`.
    fn edge_u64() -> BoxedStrategy<u64> {
        let mut edges = vec![0u64, 1, 2, u64::MAX - 1, u64::MAX];
        for shift in (5..=60).step_by(5) {
            let pow = 1u64 << shift;
            edges.push(pow - 1);
            edges.push(pow);
            edges.push(pow + 1);
        }
        prop_oneof![proptest::sample::select(edges), any::<u64>()].boxed()
    }

    fn reference_parse(text: &str) -> Option<u64> {
        if text.is_empty() || text.len() > WIDTH {
            return None;
        }
        let mut acc: u128 = 0;
        for byte in text.bytes() {
            let digit = DIGITS.iter().position(|&d| d == byte)? as u128;
            acc = acc * 32 + digit;
        }
        u64::try_from(acc).ok()
    }

    proptest! {
        #[test]
        fn bijection_width_and_short_form(id in edge_u64()) {
            let padded = Padded(id).to_string();
            prop_assert_eq!(padded.len(), WIDTH);
            prop_assert!(padded.bytes().all(|b| DIGITS.contains(&b)));
            prop_assert_eq!(parse(&padded), Some(id));
            prop_assert_eq!(parse_padded(&padded), Some(id));

            let short = Short(id).to_string();
            prop_assert!((1..=WIDTH).contains(&short.len()));
            prop_assert!(short.bytes().all(|b| DIGITS.contains(&b)));
            prop_assert_eq!(short.starts_with('0'), id == 0);
            prop_assert_eq!(parse(&short), Some(id));

            let stripped = padded.trim_start_matches('0');
            prop_assert_eq!(short.as_str(), if stripped.is_empty() { "0" } else { stripped });

            if short.len() < WIDTH {
                prop_assert_eq!(parse_padded(&short), None);
            } else {
                prop_assert_eq!(parse_padded(&short), Some(id));
            }
        }

        #[test]
        fn padded_preserves_order(a in edge_u64(), b in edge_u64()) {
            prop_assert_eq!(a.cmp(&b), Padded(a).to_string().cmp(&Padded(b).to_string()));
        }

        #[test]
        fn refuses_uppercase_excluded_overlong_and_13_digit_overflow(
            id in edge_u64(),
            pos in 0usize..WIDTH,
            bad_char in proptest::sample::select(vec!['i', 'l', 'o', 'u', 'I', 'L', 'O', 'U']),
            over_head in proptest::sample::select(b"ghjkmnpqrstvwxyz".to_vec()),
            tail in proptest::collection::vec(proptest::sample::select(DIGITS.to_vec()), WIDTH - 1),
            extra_len in 1usize..=16,
            extra_digits in proptest::collection::vec(proptest::sample::select(DIGITS.to_vec()), 1..=16),
        ) {
            // Empty string is always refused.
            prop_assert_eq!(parse(""), None);
            prop_assert_eq!(parse_padded(""), None);

            // Uppercasing any ASCII letter in Padded or Short is refused.
            let padded = Padded(id).to_string();
            let upper_padded = padded.to_ascii_uppercase();
            if upper_padded != padded {
                prop_assert_eq!(parse(&upper_padded), None);
                prop_assert_eq!(parse_padded(&upper_padded), None);
            }
            let short = Short(id).to_string();
            let upper_short = short.to_ascii_uppercase();
            if upper_short != short {
                prop_assert_eq!(parse(&upper_short), None);
                prop_assert_eq!(parse_padded(&upper_short), None);
            }

            // Replacing any byte with an excluded Crockford character is refused.
            let mut with_bad = padded.into_bytes();
            with_bad[pos] = bad_char as u8;
            let with_bad = String::from_utf8(with_bad).unwrap();
            prop_assert_eq!(parse(&with_bad), None);
            prop_assert_eq!(parse_padded(&with_bad), None);

            // Any 13-digit value strictly above "fzzzzzzzzzzzz" (u64::MAX) overflows and is refused.
            let mut overflow = Vec::with_capacity(WIDTH);
            overflow.push(over_head);
            overflow.extend_from_slice(&tail);
            let overflow = String::from_utf8(overflow).unwrap();
            prop_assert!(overflow.as_str() > "fzzzzzzzzzzzz");
            prop_assert_eq!(parse(&overflow), None);
            prop_assert_eq!(parse_padded(&overflow), None);

            // Any valid-alphabet string longer than WIDTH is refused.
            let mut overlong = Padded(id).to_string().into_bytes();
            let take = extra_len.min(extra_digits.len());
            overlong.extend_from_slice(&extra_digits[..take]);
            let overlong = String::from_utf8(overlong).unwrap();
            prop_assert!(overlong.len() > WIDTH);
            prop_assert_eq!(parse(&overlong), None);
            prop_assert_eq!(parse_padded(&overlong), None);
        }

        #[test]
        fn arbitrary_strings_match_u128_oracle(
            text in prop_oneof![
                "[0-9a-zA-Z]{0,16}",
                any::<String>(),
            ]
        ) {
            let expected = reference_parse(&text);
            prop_assert_eq!(parse(&text), expected);
            let expected_padded = (text.len() == WIDTH).then_some(expected).flatten();
            prop_assert_eq!(parse_padded(&text), expected_padded);
        }
    }
}
