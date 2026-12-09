//! Nix's base-32 encoding (alphabet without `e`, `o`, `u`, `t`; reversed bit order).

const ALPHABET: &[u8; 32] = b"0123456789abcdfghijklmnpqrsvwxyz";

/// Length of the nix32 encoding of `nbytes` bytes.
#[must_use]
pub const fn encoded_len(nbytes: usize) -> usize {
    if nbytes == 0 {
        0
    } else {
        (nbytes * 8 - 1) / 5 + 1
    }
}

/// Encode bytes as nix32.
#[must_use]
pub fn encode(bytes: &[u8]) -> String {
    let len = encoded_len(bytes.len());
    let mut out = String::with_capacity(len);
    for n in (0..len).rev() {
        let b = n * 5;
        let (i, j) = (b / 8, b % 8);
        let lo = u16::from(bytes[i]) >> j;
        let hi = bytes.get(i + 1).map_or(0, |&x| u16::from(x) << (8 - j));
        out.push(ALPHABET[usize::from((lo | hi) & 0x1f)] as char);
    }
    out
}

/// Decode nix32 into exactly `N` bytes. Returns `None` on bad length,
/// bad characters, or non-zero padding bits.
#[must_use]
pub fn decode<const N: usize>(s: &str) -> Option<[u8; N]> {
    let s = s.as_bytes();
    if s.len() != encoded_len(N) {
        return None;
    }
    let mut out = [0u8; N];
    for n in 0..s.len() {
        let c = s[s.len() - 1 - n];
        let digit = u16::try_from(ALPHABET.iter().position(|&a| a == c)?).ok()?;
        let b = n * 5;
        let (i, j) = (b / 8, b % 8);
        out[i] |= (digit << j) as u8;
        let carry = (digit >> (8 - j)) as u8;
        if i + 1 < N {
            out[i + 1] |= carry;
        } else if carry != 0 {
            return None;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        for len in [20usize, 32] {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let enc = encode(&bytes);
            assert_eq!(enc.len(), encoded_len(len));
            if len == 20 {
                assert_eq!(decode::<20>(&enc).unwrap().as_slice(), bytes);
            } else {
                assert_eq!(decode::<32>(&enc).unwrap().as_slice(), bytes);
            }
        }
    }

    #[test]
    fn known_vector() {
        // sha256("") in nix32, as printed by `nix hash convert --to nix32`.
        let hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let bytes: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
            .collect();
        assert_eq!(
            encode(&bytes),
            "0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73"
        );
    }

    #[test]
    fn rejects_garbage() {
        assert!(decode::<20>("short").is_none());
        assert!(decode::<20>("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee").is_none());
        // top character may only carry the remaining bits
        assert!(decode::<20>("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz").is_some());
        assert!(decode::<32>(&"z".repeat(52)).is_none());
    }
}
