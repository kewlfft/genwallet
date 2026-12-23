//! Address pattern: a hex prefix and suffix, matched as one masked comparison, and the
//! EIP-55 letter case.

use keccak_asm::Keccak256;

/// Address bytes 0..4 and 4..20 as native-endian integers.
type Words = (u32, u128);

pub struct Pattern {
    want: Words,
    mask: Words,
    /// Bit i: digit i is a letter whose case must match, and is upper case.
    case_mask: u64,
    case_up: u64,
}

pub fn hex(b: impl AsRef<[u8]>) -> String {
    b.as_ref().iter().map(|x| format!("{x:02x}")).collect()
}

/// Bit i: EIP-55 writes digit i, if it is a letter, in upper case.
fn eip55_upper(addr: &[u8; 20]) -> u64 {
    let hash = Keccak256::digest(hex(addr));
    (0..40).map(|i| ((hash[i / 2] >> (7 - i % 2 * 4) & 1) as u64) << i).sum()
}

/// `0x` and the address in EIP-55 mixed case.
pub fn checksummed(addr: &[u8; 20]) -> String {
    let upper = eip55_upper(addr);
    let hex = hex(addr);
    let cased = hex.char_indices().map(|(i, c)| if upper >> i & 1 == 1 { c.to_ascii_uppercase() } else { c });
    "0x".chars().chain(cased).collect()
}

fn words(addr: &[u8; 20]) -> Words {
    (u32::from_ne_bytes(addr[..4].try_into().unwrap()), u128::from_ne_bytes(addr[4..].try_into().unwrap()))
}

impl Pattern {
    pub fn new(start: &str, end: &str, case_sensitive: bool) -> Result<Self, String> {
        if start.len() + end.len() > 40 {
            return Err("Start and end patterns together cannot exceed 40 characters".into());
        }
        let (mut want, mut mask, mut case_mask, mut case_up) = ([0u8; 20], [0u8; 20], 0, 0);
        for (text, first) in [(start, 0), (end, 40 - end.len())] {
            for (i, c) in (first..).zip(text.chars()) {
                let digit = c.to_digit(16).ok_or_else(|| format!("Pattern '{text}' must be hex digits only (no 0x)"))?;
                let shift = if i % 2 == 0 { 4 } else { 0 };
                want[i / 2] |= (digit as u8) << shift;
                mask[i / 2] |= 0xf << shift;
                case_mask |= ((case_sensitive && c.is_alphabetic()) as u64) << i;
                case_up |= ((case_sensitive && c.is_uppercase()) as u64) << i;
            }
        }
        Ok(Self { want: words(&want), mask: words(&mask), case_mask, case_up })
    }

    /// Addresses hashed per match, on average.
    pub fn difficulty(&self) -> f64 {
        2f64.powi((self.mask.0.count_ones() + self.mask.1.count_ones() + self.case_mask.count_ones()) as i32)
    }

    /// The pattern without its letter case, as digest words 1..4: address byte 0 is byte 12
    /// of the digest.
    pub fn filter(&self) -> [[u64; 3]; 2] {
        [self.want, self.mask].map(|(head, tail)| [(head as u64) << 32, tail as u64, (tail >> 64) as u64])
    }

    /// `Pattern` in vanity.cl.
    #[cfg(feature = "gpu")]
    pub fn gpu_words(&self) -> [u64; 8] {
        let [want, mask] = [self.want, self.mask].map(|(head, tail)| [head as u64, tail as u64, (tail >> 64) as u64]);
        [want[0], want[1], want[2], mask[0], mask[1], mask[2], self.case_mask, self.case_up]
    }

    #[inline(always)]
    pub fn matches(&self, addr: &[u8; 20]) -> bool {
        let (head, tail) = words(addr);
        // The head rejects nearly every address for a prefix search.
        head & self.mask.0 == self.want.0
            && tail & self.mask.1 == self.want.1
            && (self.case_mask == 0 || (eip55_upper(addr) ^ self.case_up) & self.case_mask == 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_patterns() {
        assert!(Pattern::new("aB09", "", false).is_ok());
        for bad in ["0xabc", "dead beef", "g", "o0", "é"] {
            assert!(Pattern::new(bad, "", false).is_err() && Pattern::new("", bad, false).is_err(), "{bad}");
        }
        assert!(Pattern::new(&"a".repeat(30), &"b".repeat(10), false).is_ok());
        assert!(Pattern::new(&"a".repeat(30), &"b".repeat(11), false).is_err());
    }

    /// Every prefix/suffix split of an address matches it, and no longer does once any
    /// covered digit changes; digits outside the pattern are free.
    #[test]
    fn matches_exactly_the_given_digits() {
        let addr: [u8; 20] = core::array::from_fn(|i| (i as u8).wrapping_mul(0x3b) ^ 0xa5);
        let text: String = addr.iter().map(|b| format!("{b:02X}")).collect();
        for s in 0..=40 {
            for e in 0..=40 - s {
                let p = Pattern::new(&text[..s], &text[40 - e..], false).unwrap();
                assert!(p.matches(&addr), "{s} {e}");
                for d in 0..40 {
                    let mut other = addr;
                    other[d / 2] ^= if d % 2 == 0 { 0x10 } else { 0x01 };
                    assert_eq!(p.matches(&other), d >= s && d < 40 - e, "{s} {e} digit {d}");
                }
            }
        }
    }

    /// Addresses from the EIP-55 text.
    #[test]
    fn case_follows_eip55() {
        for text in ["5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "fB6916095ca1df60bB79Ce92cE3Ea74c37c5d359"] {
            let addr: [u8; 20] = core::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap());
            assert_eq!(checksummed(&addr), format!("0x{text}"));
            for (i, c) in text.char_indices() {
                let mut other = text.to_string();
                let flipped = if c.is_uppercase() { c.to_ascii_lowercase() } else { c.to_ascii_uppercase() };
                other.replace_range(i..i + 1, &flipped.to_string());
                let matches = |s: &str, case| Pattern::new(&s[..20], &s[20..], case).unwrap().matches(&addr);
                assert!(matches(text, true) && matches(&other, false));
                assert_eq!(matches(&other, true), c.is_ascii_digit(), "digit {i}");
            }
        }
        assert_eq!(Pattern::new("aB1", "", true).unwrap().difficulty(), 4096.0 * 4.0);
    }
}
