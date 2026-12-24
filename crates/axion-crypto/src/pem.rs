//! PKCS#8 PEM encoding and decoding for Ed25519, ML-DSA, and SLH-DSA keys.
//!
//! Uses standard `-----BEGIN PRIVATE KEY-----` (RFC 5958 `OneAsymmetricKey`):
//! - Ed25519: RFC 8410 OID `1.3.101.112`, 32-byte seed wrapped in an inner OCTET STRING.
//! - ML-DSA-44/65/87: NIST CSOR OIDs `2.16.840.1.101.3.4.3.{17,18,19}`, 32-byte seed
//!   tagged `[0] IMPLICIT OCTET STRING` (`0x80 0x20 <seed>`) per RFC 9881.
//!   Axion accepts the seed-only form.
//! - SLH-DSA-SHAKE-192f: NIST CSOR OID `2.16.840.1.101.3.4.3.29`, 96-byte secret key
//!   stored directly in `privateKey` OCTET STRING per draft-ietf-lamps-cms-sphincs-plus.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::SigningKey;

const BEGIN_PRIVATE_KEY: &str = "-----BEGIN PRIVATE KEY-----";
const END_PRIVATE_KEY: &str = "-----END PRIVATE KEY-----";

/// DER-encoded OIDs (tag 0x06, length, value).
const OID_ED25519: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
const OID_ML_DSA_44: &[u8] = &[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11,
];
const OID_ML_DSA_65: &[u8] = &[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
];
const OID_ML_DSA_87: &[u8] = &[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
];
const OID_SLH_DSA_SHAKE_192F: &[u8] = &[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1d,
];

/// Supported PKCS#8 private key algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    Ed25519,
    MlDsa44,
    MlDsa65,
    MlDsa87,
    SlhDsaShake192f,
}

impl KeyKind {
    fn oid(self) -> &'static [u8] {
        match self {
            Self::Ed25519 => OID_ED25519,
            Self::MlDsa44 => OID_ML_DSA_44,
            Self::MlDsa65 => OID_ML_DSA_65,
            Self::MlDsa87 => OID_ML_DSA_87,
            Self::SlhDsaShake192f => OID_SLH_DSA_SHAKE_192F,
        }
    }

    fn from_oid(oid: &[u8]) -> Result<Self, String> {
        match oid {
            OID_ED25519 => Ok(Self::Ed25519),
            OID_ML_DSA_44 => Ok(Self::MlDsa44),
            OID_ML_DSA_65 => Ok(Self::MlDsa65),
            OID_ML_DSA_87 => Ok(Self::MlDsa87),
            OID_SLH_DSA_SHAKE_192F => Ok(Self::SlhDsaShake192f),
            _ => Err("unsupported PKCS#8 algorithm OID".into()),
        }
    }
}

/// Encodes an Ed25519 32-byte seed as PKCS#8 PEM (RFC 8410).
pub fn encode_ed25519(seed: &[u8; 32]) -> String {
    encode(KeyKind::Ed25519, seed).expect("fixed-size Ed25519 seed")
}

/// Decodes an Ed25519 32-byte seed from PKCS#8 PEM (RFC 8410).
pub fn decode_ed25519(pem: &str) -> Result<[u8; 32], String> {
    let (kind, secret) = decode(pem)?;
    if kind != KeyKind::Ed25519 {
        return Err(format!("expected Ed25519 PKCS#8 key, got {kind:?}"));
    }
    secret
        .try_into()
        .map_err(|_| "Ed25519 PKCS#8 seed must be 32 bytes".into())
}

/// Encodes an ML-DSA 32-byte seed as PKCS#8 PEM.
pub fn encode_mldsa(kind: KeyKind, seed: &[u8; 32]) -> Result<String, String> {
    match kind {
        KeyKind::MlDsa44 | KeyKind::MlDsa65 | KeyKind::MlDsa87 => encode(kind, seed),
        _ => Err(format!("not an ML-DSA key kind: {kind:?}")),
    }
}

/// Decodes an ML-DSA 32-byte seed and variant from PKCS#8 PEM.
pub fn decode_mldsa(pem: &str) -> Result<(KeyKind, [u8; 32]), String> {
    let (kind, secret) = decode(pem)?;
    match kind {
        KeyKind::MlDsa44 | KeyKind::MlDsa65 | KeyKind::MlDsa87 => {
            let seed = secret
                .try_into()
                .map_err(|_| "ML-DSA PKCS#8 seed must be 32 bytes".to_string())?;
            Ok((kind, seed))
        }
        _ => Err(format!("expected ML-DSA PKCS#8 key, got {kind:?}")),
    }
}

/// Encodes an SLH-DSA-SHAKE-192f 96-byte secret key as PKCS#8 PEM.
pub fn encode_slh_dsa_shake_192f(secret: &[u8; 96]) -> String {
    encode(KeyKind::SlhDsaShake192f, secret).expect("fixed-size SLH-DSA-SHAKE-192f secret")
}

/// Decodes an SLH-DSA-SHAKE-192f 96-byte secret key from PKCS#8 PEM.
pub fn decode_slh_dsa_shake_192f(pem: &str) -> Result<[u8; 96], String> {
    let (kind, secret) = decode(pem)?;
    if kind != KeyKind::SlhDsaShake192f {
        return Err(format!(
            "expected SLH-DSA-SHAKE-192f PKCS#8 key, got {kind:?}"
        ));
    }
    secret
        .try_into()
        .map_err(|_| "SLH-DSA-SHAKE-192f PKCS#8 secret must be 96 bytes".into())
}

/// Encodes a supported private key as PKCS#8 PEM.
pub fn encode(kind: KeyKind, secret: &[u8]) -> Result<String, String> {
    let inner = match kind {
        KeyKind::Ed25519 => {
            if secret.len() != 32 {
                return Err("Ed25519 seed must be 32 bytes".into());
            }
            der_tlv(0x04, secret)
        }
        KeyKind::MlDsa44 | KeyKind::MlDsa65 | KeyKind::MlDsa87 => {
            if secret.len() != 32 {
                return Err("ML-DSA seed must be 32 bytes".into());
            }
            der_tlv(0x80, secret)
        }
        KeyKind::SlhDsaShake192f => {
            if secret.len() != 96 {
                return Err("SLH-DSA-SHAKE-192f secret must be 96 bytes".into());
            }
            secret.to_vec()
        }
    };
    let mut body = Vec::with_capacity(inner.len() + 32);
    // version INTEGER 0
    body.extend_from_slice(&[0x02, 0x01, 0x00]);
    // privateKeyAlgorithm SEQUENCE { algorithm OID }
    body.extend_from_slice(&der_tlv(0x30, kind.oid()));
    // privateKey OCTET STRING
    body.extend_from_slice(&der_tlv(0x04, &inner));
    let der = der_tlv(0x30, &body);
    Ok(wrap_pem(&der))
}

/// Decodes a PKCS#8 PEM private key into its algorithm kind and raw secret bytes.
pub fn decode(pem: &str) -> Result<(KeyKind, Vec<u8>), String> {
    let der = unwrap_pem(pem)?;
    let (seq, rest) = read_tlv(&der, 0x30)?;
    if !rest.is_empty() {
        return Err("trailing bytes after PKCS#8 SEQUENCE".into());
    }
    let (version, rest) = read_tlv(seq, 0x02)?;
    let version = match version {
        [0x00] => 0u8,
        [0x01] => 1u8,
        _ => return Err("unsupported PKCS#8 version".into()),
    };
    let (alg_seq, rest) = read_tlv(rest, 0x30)?;
    let (oid_val, alg_rest) = read_tlv(alg_seq, 0x06)?;
    if !alg_rest.is_empty() {
        return Err("unexpected AlgorithmIdentifier parameters".into());
    }
    if oid_val.len() > 127 {
        return Err("unsupported PKCS#8 algorithm OID".into());
    }
    let mut full_oid = Vec::with_capacity(oid_val.len() + 2);
    full_oid.push(0x06);
    full_oid.push(oid_val.len() as u8);
    full_oid.extend_from_slice(oid_val);
    let kind = KeyKind::from_oid(&full_oid)?;

    let (priv_octets, mut rest) = read_tlv(rest, 0x04)?;
    // Optional attributes [0] IMPLICIT Attributes
    if rest.first() == Some(&0xa0) {
        let (_, after) = read_tlv(rest, 0xa0)?;
        rest = after;
    }
    // Optional publicKey [1] IMPLICIT BIT STRING (v2 / RFC 5958)
    let mut pub_key_bytes: Option<&[u8]> = None;
    if rest.first() == Some(&0x81) {
        if version != 1 {
            return Err("PKCS#8 publicKey field requires version 1".into());
        }
        let (bits, after) = read_tlv(rest, 0x81)?;
        if bits.first() != Some(&0x00) {
            return Err("PKCS#8 publicKey BIT STRING must have 0 unused bits".into());
        }
        pub_key_bytes = Some(&bits[1..]);
        rest = after;
    }
    if !rest.is_empty() {
        return Err("trailing fields in PKCS#8 OneAsymmetricKey".into());
    }

    let secret = match kind {
        KeyKind::Ed25519 => {
            let (seed, inner_rest) = read_tlv(priv_octets, 0x04)?;
            if !inner_rest.is_empty() || seed.len() != 32 {
                return Err("Ed25519 PKCS#8 privateKey must wrap a 32-byte OCTET STRING".into());
            }
            if let Some(pk) = pub_key_bytes {
                let seed_arr: [u8; 32] = seed.try_into().expect("checked 32 bytes");
                let derived = SigningKey::from_bytes(&seed_arr).verifying_key().to_bytes();
                if pk != derived {
                    return Err("PKCS#8 publicKey does not match Ed25519 private key".into());
                }
            }
            seed.to_vec()
        }
        KeyKind::MlDsa44 | KeyKind::MlDsa65 | KeyKind::MlDsa87 => {
            if pub_key_bytes.is_some() {
                return Err("ML-DSA PKCS#8 embedded publicKey is not supported".into());
            }
            // RFC 9881 also allows an expanded key alone or alongside the seed.
            if matches!(priv_octets.first(), Some(0x04 | 0x30)) {
                return Err(
                    "ML-DSA expanded keys are unsupported. Use a seed-only PKCS#8 file (32-byte seed)"
                        .into(),
                );
            }
            let (seed, inner_rest) = read_tlv(priv_octets, 0x80)?;
            if !inner_rest.is_empty() || seed.len() != 32 {
                return Err("ML-DSA PKCS#8 privateKey must wrap a 32-byte [0] seed".into());
            }
            seed.to_vec()
        }
        KeyKind::SlhDsaShake192f => {
            if priv_octets.len() != 96 {
                return Err("SLH-DSA-SHAKE-192f PKCS#8 privateKey must be 96 bytes".into());
            }
            if let Some(pk) = pub_key_bytes {
                // SLH-DSA-SHAKE-192f secret key layout is SK.seed(24) || SK.prf(24) || PK.seed(24) || PK.root(24).
                if pk != &priv_octets[48..96] {
                    return Err(
                        "PKCS#8 publicKey does not match SLH-DSA-SHAKE-192f private key".into(),
                    );
                }
            }
            priv_octets.to_vec()
        }
    };
    Ok((kind, secret))
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 5);
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(value);
    out
}

fn read_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), String> {
    let (&tag, rest) = input
        .split_first()
        .ok_or_else(|| "unexpected end of DER input".to_string())?;
    if tag != expected_tag {
        return Err(format!(
            "unexpected DER tag 0x{tag:02x}, expected 0x{expected_tag:02x}"
        ));
    }
    let (&first_len, rest) = rest
        .split_first()
        .ok_or_else(|| "truncated DER length".to_string())?;
    let (len, rest) = if first_len < 0x80 {
        (first_len as usize, rest)
    } else {
        let count = (first_len & 0x7f) as usize;
        if count == 0 || count > 2 || rest.len() < count {
            return Err("invalid DER length encoding".into());
        }
        let mut len = 0usize;
        for &b in &rest[..count] {
            len = (len << 8) | (b as usize);
        }
        // Reject non-canonical DER lengths.
        if len < 0x80 || (count == 2 && len <= 0xff) {
            return Err("non-canonical DER length".into());
        }
        (len, &rest[count..])
    };
    if rest.len() < len {
        return Err("truncated DER value".into());
    }
    Ok((&rest[..len], &rest[len..]))
}

fn wrap_pem(der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = String::with_capacity(b64.len() + 64);
    out.push_str(BEGIN_PRIVATE_KEY);
    out.push('\n');
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(END_PRIVATE_KEY);
    out.push('\n');
    out
}

fn unwrap_pem(pem: &str) -> Result<Vec<u8>, String> {
    let mut lines = pem.lines().map(str::trim).filter(|line| !line.is_empty());
    let first = lines.next().ok_or_else(|| "empty PEM input".to_string())?;
    if first != BEGIN_PRIVATE_KEY {
        return Err(format!("expected {BEGIN_PRIVATE_KEY}"));
    }
    let mut b64 = String::new();
    let mut ended = false;
    for line in &mut lines {
        if line == END_PRIVATE_KEY {
            ended = true;
            break;
        }
        b64.push_str(line);
    }
    if !ended {
        return Err(format!("missing {END_PRIVATE_KEY}"));
    }
    if lines.next().is_some() {
        return Err(format!("trailing data after {END_PRIVATE_KEY}"));
    }
    STANDARD
        .decode(b64)
        .map_err(|e| format!("invalid PEM base64: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_rfc8410_vector() {
        // RFC 8410 Section 10.3 Ed25519 private key example.
        let pem = "\
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEINTuctv5EsenhAenePCznrmsPUetPgtuQ3GNwkPyQrAA
-----END PRIVATE KEY-----
";
        let seed = decode_ed25519(pem).unwrap();
        let expected: [u8; 32] = [
            0xd4, 0xee, 0x72, 0xdb, 0xf9, 0x12, 0xc7, 0xa7, 0x84, 0x07, 0xa7, 0x78, 0xf0, 0xb3,
            0x9e, 0xb9, 0xac, 0x3d, 0x47, 0xad, 0x3e, 0x0b, 0x6e, 0x43, 0x71, 0x8d, 0xc2, 0x43,
            0xf2, 0x42, 0xb0, 0x00,
        ];
        assert_eq!(seed, expected);
        let reencoded = encode_ed25519(&seed);
        assert_eq!(reencoded, pem);
    }

    #[test]
    fn mldsa_and_slh_dsa_round_trip() {
        let seed = [0x42u8; 32];
        for kind in [KeyKind::MlDsa44, KeyKind::MlDsa65, KeyKind::MlDsa87] {
            let pem = encode_mldsa(kind, &seed).unwrap();
            assert_eq!(decode_mldsa(&pem).unwrap(), (kind, seed));
            assert!(decode_ed25519(&pem).is_err());
        }
        let slh_secret = [0x7bu8; 96];
        let pem = encode_slh_dsa_shake_192f(&slh_secret);
        assert_eq!(decode_slh_dsa_shake_192f(&pem).unwrap(), slh_secret);
        assert!(decode_ed25519(&pem).is_err());
    }

    #[test]
    fn mldsa_explains_the_seed_only_requirement() {
        for (kind, len) in [
            (KeyKind::MlDsa44, 2560),
            (KeyKind::MlDsa65, 4032),
            (KeyKind::MlDsa87, 4896),
        ] {
            // RFC 9881 expandedKey and both (the OpenSSL 3.5 default).
            let expanded = der_tlv(0x04, &vec![0; len]);
            let mut both = der_tlv(0x04, &[0x42; 32]);
            both.extend_from_slice(&expanded);
            for private in [expanded, der_tlv(0x30, &both)] {
                let mut body = vec![0x02, 0x01, 0x00];
                body.extend(der_tlv(0x30, kind.oid()));
                body.extend(der_tlv(0x04, &private));
                let pem = wrap_pem(&der_tlv(0x30, &body));
                let err = decode_mldsa(&pem).unwrap_err();
                assert!(err.contains("seed-only"), "{err}");
            }
        }
    }

    #[test]
    fn rejects_malformed_pem() {
        assert!(decode_ed25519("").is_err());
        assert!(
            decode_ed25519("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n").is_err()
        );
        assert!(decode_ed25519("-----BEGIN PRIVATE KEY-----\nAAAA\n").is_err());
        assert!(decode_ed25519(
            "-----BEGIN PRIVATE KEY-----\nnot-base64!\n-----END PRIVATE KEY-----\n"
        )
        .is_err());
    }
}
