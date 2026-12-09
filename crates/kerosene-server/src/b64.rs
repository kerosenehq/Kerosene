//! Standard base64 (RFC 4648, with padding) for binary fields in JSON:
//! sealed records, wrapped keys, the header, keys in transit. The decoder
//! parses untrusted input from the network, so it is the `base64` crate
//! (fuzzed upstream, already in the tree through `rcgen`), not our own.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

/// Encodes with padding.
pub fn encode(data: &[u8]) -> String {
    STANDARD.encode(data)
}

/// Decodes padded base64; `None` on anything else.
pub fn decode(text: &str) -> Option<Vec<u8>> {
    STANDARD.decode(text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4648_vectors_and_round_trips() {
        for (plain, enc) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encode(plain.as_bytes()), enc);
            assert_eq!(decode(enc).unwrap(), plain.as_bytes());
        }
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(decode(&encode(&all)).unwrap(), all);
        for bad in ["Zg=", "Z===", "Zg==Zg==", "Zm9v!", "Zm=v"] {
            assert!(decode(bad).is_none(), "{bad}");
        }
    }
}
