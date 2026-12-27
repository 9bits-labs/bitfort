//! Human-comparable rendering of the trust anchor: its 16 bytes re-encoded as 12 BIP-39
//! English words, or the 8 bytes of a short one as 6 (docs/SPEC.md §5.1). The hex fingerprint
//! stays the source of truth; the words are a written side-by-side comparison layer
//! (README/Slack vs terminal) that carries the *same* entropy in a form developers recognize
//! and mistype less often.
//!
//! This is NOT a BIP-39 mnemonic: there is no checksum or seed derivation, just a base-2048
//! encoding of the raw bytes. The mapping is injective, so two anchors share a word phrase only
//! if their hex already collides - comparing words is exactly as strong as comparing hex.

use crate::identity::anchor_bytes;

/// The canonical BIP-39 English wordlist (2048 words), vendored so the CLI needs no
/// wordlist dependency (invariant 5). Pinned by content:
/// SHA-256 `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`.
const WORDLIST: &str = include_str!("wordlist_en.txt");

/// Render an anchor as its phrase of BIP-39 words, 12 for `bf2:<32 hex>` and 6 for the short
/// `bf1:<16 hex>`, or `None` if it is not a well-formed anchor - callers then show the hex alone.
pub fn anchor_words(anchor: &str) -> Option<String> {
    let bytes = anchor_bytes(anchor)?;
    let words: Vec<&str> = WORDLIST.lines().collect();
    // Each word is an 11-bit group taken MSB-first. The last one is padded with zeros at the low
    // end: 2 bits after 64, 4 after 128.
    let bits: Vec<usize> = bytes
        .iter()
        .flat_map(|byte| (0..8).rev().map(move |at| usize::from(byte >> at & 1)))
        .collect();
    let phrase = bits
        .chunks(11)
        .map(|group| {
            let index = group.iter().fold(0, |index, bit| index << 1 | bit);
            words[index << (11 - group.len())]
        })
        .collect::<Vec<_>>()
        .join(" ");
    Some(phrase)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendored_wordlist_matches_the_pinned_checksum() {
        // Vendoring (rather than a BIP-39 crate) rests on this file being the canonical,
        // unmodified English list. Pin it by content so any edit, truncation, or line-ending
        // reflow fails the build instead of silently shifting every phrase.
        use sha2::{Digest, Sha256};
        let digest = hex::encode(Sha256::digest(WORDLIST.as_bytes()));
        assert_eq!(
            digest,
            "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
        );
    }

    #[test]
    fn wordlist_is_the_full_2048() {
        // A truncated or reflowed vendored file would silently corrupt every phrase.
        assert_eq!(WORDLIST.lines().count(), 2048);
        let words: Vec<&str> = WORDLIST.lines().collect();
        assert_eq!(words[0], "abandon");
        assert_eq!(words[2047], "zoo");
    }

    #[test]
    fn encodes_a_known_anchor_to_a_stable_phrase() {
        // Known vector: all-zero bytes -> the first word six times (index 0 each group).
        assert_eq!(
            anchor_words("bf1:0000000000000000").unwrap(),
            "abandon abandon abandon abandon abandon abandon"
        );
        // All-ones (0xFF..FF) -> top five groups are index 2047 ("zoo"); the last group is
        // the low 9 bits (0x1FF) shifted up by the 2-bit pad -> 0x7FC = 2044 ("zebra").
        assert_eq!(
            anchor_words("bf1:ffffffffffffffff").unwrap(),
            "zoo zoo zoo zoo zoo zebra"
        );
    }

    #[test]
    fn a_full_anchor_is_twelve_words_that_start_as_the_short_ones() {
        let short = anchor_words("bf1:59ecb202647caeff").unwrap();
        let full = anchor_words("bf2:59ecb202647caeffffffffffffffffff").unwrap();
        let (short, full): (Vec<_>, Vec<_>) =
            (short.split(' ').collect(), full.split(' ').collect());
        assert_eq!((short.len(), full.len()), (6, 12));
        assert_eq!(short[..5], full[..5]);
        assert_ne!(short[5], full[5]);
        // The last group is the low 7 bits (0x7F) and 4 zeros: 0x7F0 = 2032.
        assert_eq!(full[6..11], ["zoo"; 5]);
        assert_eq!(full[11], WORDLIST.lines().nth(2032).unwrap());
    }

    #[test]
    fn distinct_anchors_give_distinct_phrases() {
        // The encoding is injective, so different hex -> different words (words compare as
        // strongly as hex).
        let a = anchor_words("bf1:59ecb202647caeff").unwrap();
        let b = anchor_words("bf1:59ecb202647caefe").unwrap(); // one bit different
        assert_ne!(a, b);
    }

    #[test]
    fn malformed_anchors_return_none() {
        assert!(anchor_words("no-prefix").is_none());
        assert!(anchor_words("bf1:xyz").is_none()); // not hex
        assert!(anchor_words("bf1:00").is_none()); // too short (1 byte, not 8)
        assert!(anchor_words("bf1:000000000000000000").is_none()); // too long (9 bytes)
        assert!(anchor_words("bf2:0000000000000000").is_none()); // the short length
        assert!(anchor_words("bf1:00000000000000000000000000000000").is_none());
        // Uppercase: not as bitfort writes it.
        assert!(anchor_words("bf2:ABCDEF00000000000000000000000000").is_none());
    }
}
