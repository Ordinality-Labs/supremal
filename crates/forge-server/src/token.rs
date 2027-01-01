//! Shared cryptographically random session token generation and constant-time checks.

use std::fmt::Write as _;
use std::io;

use ctutils::CtEq;

const TOKEN_BYTES: usize = 32;

/// Generate a 32-byte random token encoded as 64 lowercase hexadecimal characters.
pub(crate) fn generate() -> io::Result<String> {
    let mut entropy = [0_u8; TOKEN_BYTES];
    getrandom::fill(&mut entropy).map_err(|err| io::Error::other(err.to_string()))?;
    let mut token = String::with_capacity(TOKEN_BYTES * 2);
    for byte in entropy {
        write!(token, "{byte:02x}").expect("writing hex to String cannot fail");
    }
    Ok(token)
}

/// Compare two tokens in constant time.
pub(crate) fn eq(provided: &str, expected: &str) -> bool {
    bool::from(provided.as_bytes().ct_eq(expected.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_produces_unique_64_char_lowercase_hex_tokens() {
        let first = generate().unwrap();
        let second = generate().unwrap();
        assert_eq!(first.len(), 64);
        assert_eq!(second.len(), 64);
        assert!(
            first
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        );
        assert!(
            second
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        );
        assert_ne!(first, second);
    }

    #[test]
    fn eq_compares_tokens_accurately_including_length_and_single_char_diffs() {
        let token = generate().unwrap();
        assert!(eq(&token, &token));
        assert!(!eq("", &token));
        assert!(!eq(&token, ""));
        assert!(eq("", ""));
        assert!(!eq(&token[..63], &token));
        assert!(!eq(&format!("{token}0"), &token));

        let mut flipped = token.clone().into_bytes();
        flipped[63] = if flipped[63] == b'0' { b'1' } else { b'0' };
        let flipped = String::from_utf8(flipped).unwrap();
        assert!(!eq(&flipped, &token));
    }
}
