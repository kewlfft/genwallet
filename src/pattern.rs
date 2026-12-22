//! Address pattern: a hex prefix and suffix, matched as one masked comparison.

/// Address bytes 0..4 and 4..20 as native-endian integers.
type Words = (u32, u128);

pub struct Pattern {
    want: Words,
    mask: Words,
    /// Hex digits given.
    pub len: usize,
}

fn words(addr: &[u8; 20]) -> Words {
    (u32::from_ne_bytes(addr[..4].try_into().unwrap()), u128::from_ne_bytes(addr[4..].try_into().unwrap()))
}

impl Pattern {
    pub fn new(start: &str, end: &str) -> Result<Self, String> {
        let len = start.len() + end.len();
        if len > 40 {
            return Err("Start and end patterns together cannot exceed 40 characters".into());
        }
        let (mut want, mut mask) = ([0u8; 20], [0u8; 20]);
        for (text, first) in [(start, 0), (end, 40 - end.len())] {
            for (i, c) in (first..).zip(text.chars()) {
                let digit = c.to_digit(16).ok_or_else(|| format!("Pattern '{text}' must be hex digits only (no 0x)"))?;
                let shift = if i % 2 == 0 { 4 } else { 0 };
                want[i / 2] |= (digit as u8) << shift;
                mask[i / 2] |= 0xf << shift;
            }
        }
        Ok(Self { want: words(&want), mask: words(&mask), len })
    }

    #[inline(always)]
    pub fn matches(&self, addr: &[u8; 20]) -> bool {
        let (head, tail) = words(addr);
        // The head rejects nearly every address for a prefix search.
        head & self.mask.0 == self.want.0 && tail & self.mask.1 == self.want.1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_patterns() {
        assert!(Pattern::new("aB09", "").is_ok());
        for bad in ["0xabc", "dead beef", "g", "o0", "é"] {
            assert!(Pattern::new(bad, "").is_err() && Pattern::new("", bad).is_err(), "{bad}");
        }
        assert!(Pattern::new(&"a".repeat(30), &"b".repeat(10)).is_ok());
        assert!(Pattern::new(&"a".repeat(30), &"b".repeat(11)).is_err());
    }

    /// Every prefix/suffix split of an address matches it, and no longer does once any
    /// covered digit changes; digits outside the pattern are free.
    #[test]
    fn matches_exactly_the_given_digits() {
        let addr: [u8; 20] = core::array::from_fn(|i| (i as u8).wrapping_mul(0x3b) ^ 0xa5);
        let text: String = addr.iter().map(|b| format!("{b:02X}")).collect();
        for s in 0..=40 {
            for e in 0..=40 - s {
                let p = Pattern::new(&text[..s], &text[40 - e..]).unwrap();
                assert!(p.matches(&addr), "{s} {e}");
                for d in 0..40 {
                    let mut other = addr;
                    other[d / 2] ^= if d % 2 == 0 { 0x10 } else { 0x01 };
                    assert_eq!(p.matches(&other), d >= s && d < 40 - e, "{s} {e} digit {d}");
                }
            }
        }
    }
}
