//! The Solidity ABI encoding the contracts use, decoded as go-ethereum's
//! `accounts/abi` decodes it.

use crate::goprint::is_print;
use alloy_primitives::{keccak256, U256};

/// The 4-byte selector of `signature`.
pub fn selector(signature: &str) -> [u8; 4] {
    keccak256(signature.as_bytes())[..4]
        .try_into()
        .expect("4 bytes")
}

/// The bytes of the `index`th argument of `args`, read as a `string`.
pub fn string(args: &[u8], index: usize) -> Result<Vec<u8>, String> {
    if args.is_empty() {
        return Err(
            "abi: attempting to unmarshall an empty string while arguments are expected".into(),
        );
    }
    let offset = word_usize(args, index * 32)?;
    let length = word_usize(args, offset)?;
    let start = offset + 32;
    let end = start
        .checked_add(length)
        .filter(|end| *end <= args.len())
        .ok_or_else(|| {
            format!(
                "abi: cannot marshal into go type: length insufficient {} require {}",
                args.len(),
                start.saturating_add(length)
            )
        })?;
    Ok(args[start..end].to_vec())
}

fn word_usize(args: &[u8], at: usize) -> Result<usize, String> {
    let word = at
        .checked_add(32)
        .and_then(|end| args.get(at..end))
        .ok_or_else(|| {
            format!(
                "abi: cannot marshal in to go type: length insufficient {} require {}",
                args.len(),
                at.saturating_add(32)
            )
        })?;
    let value = U256::from_be_slice(word);
    usize::try_from(value)
        .ok()
        .filter(|v| *v <= i64::MAX as usize)
        .ok_or_else(|| "abi: offset larger than int64".into())
}

/// An ABI value to encode.
pub enum Token<'a> {
    Uint(U256),
    String(&'a str),
    Bytes(&'a [u8]),
    Tuple(Vec<Token<'a>>),
    /// A dynamic-length array.
    Array(Vec<Token<'a>>),
}

impl Token<'_> {
    fn dynamic(&self) -> bool {
        match self {
            Token::Uint(_) => false,
            Token::String(_) | Token::Bytes(_) | Token::Array(_) => true,
            Token::Tuple(items) => items.iter().any(Token::dynamic),
        }
    }

    /// The bytes the token takes in its list's head.
    fn head_len(&self) -> usize {
        match self {
            Token::Tuple(items) if !self.dynamic() => items.iter().map(Token::head_len).sum(),
            _ => 32,
        }
    }
}

/// `tokens` encoded as a function's return values.
pub fn encode(tokens: &[Token<'_>]) -> Vec<u8> {
    let head_len: usize = tokens.iter().map(Token::head_len).sum();
    let mut head = Vec::with_capacity(head_len);
    let mut tail = Vec::new();
    for token in tokens {
        if token.dynamic() {
            head.extend_from_slice(&U256::from(head_len + tail.len()).to_be_bytes::<32>());
            encode_value(token, &mut tail);
        } else {
            encode_value(token, &mut head);
        }
    }
    head.extend_from_slice(&tail);
    head
}

fn encode_value(token: &Token<'_>, out: &mut Vec<u8>) {
    match token {
        Token::Uint(value) => out.extend_from_slice(&value.to_be_bytes::<32>()),
        Token::String(value) => encode_bytes(value.as_bytes(), out),
        Token::Bytes(value) => encode_bytes(value, out),
        Token::Tuple(items) => out.extend_from_slice(&encode(items)),
        Token::Array(items) => {
            out.extend_from_slice(&U256::from(items.len()).to_be_bytes::<32>());
            out.extend_from_slice(&encode(items));
        }
    }
}

fn encode_bytes(value: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&U256::from(value.len()).to_be_bytes::<32>());
    out.extend_from_slice(value);
    out.resize(out.len() + (32 - value.len() % 32) % 32, 0);
}

/// `value` cut to `runes` runes and quoted as Go's `%.<runes>q` quotes it.
pub fn go_quote(value: &[u8], runes: usize) -> String {
    let mut out = String::from("\"");
    let mut left = runes;
    for chunk in value.utf8_chunks() {
        for c in chunk.valid().chars() {
            if left == 0 {
                break;
            }
            left -= 1;
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\u{7}' => out.push_str("\\a"),
                '\u{8}' => out.push_str("\\b"),
                '\u{c}' => out.push_str("\\f"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\u{b}' => out.push_str("\\v"),
                c if (c as u32) < 0x20 || c == '\u{7f}' => {
                    out.push_str(&format!("\\x{:02x}", c as u32))
                }
                c if !is_print(c) && (c as u32) < 0x10000 => {
                    out.push_str(&format!("\\u{:04x}", c as u32))
                }
                c if !is_print(c) => out.push_str(&format!("\\U{:08x}", c as u32)),
                c => out.push(c),
            }
        }
        for byte in chunk.invalid() {
            if left == 0 {
                break;
            }
            left -= 1;
            out.push_str(&format!("\\x{byte:02x}"));
        }
    }
    out.push('"');
    out
}

/// The revert data of Solidity's `Error(string)`.
pub fn revert(reason: &str) -> Vec<u8> {
    let mut out = selector("Error(string)").to_vec();
    out.extend_from_slice(&encode(&[Token::String(reason)]));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dynamic_offsets_count_static_tuple_words() {
        let word = |n: usize| U256::from(n).to_be_bytes::<32>();
        let pair = Token::Tuple(vec![Token::Uint(U256::from(1)), Token::Uint(U256::from(2))]);
        let encoded = encode(&[pair, Token::String("a")]);
        let mut a = [0u8; 32];
        a[0] = b'a';
        let expected = [word(1), word(2), word(96), word(1), a].concat();
        assert_eq!(encoded, expected);
    }

    #[test]
    fn quotes_like_go() {
        let value = "a\u{a0}b\u{200b}\u{e0001}\u{378}é😀 x".as_bytes();
        let quoted = go_quote(&[value, b"\xff"].concat(), 64);
        assert_eq!(quoted, r#""a\u00a0b\u200b\U000e0001\u0378é😀 x\xff""#);
    }
}
