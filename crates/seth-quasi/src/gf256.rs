//! Arithmetic in GF(2^8) under the AES polynomial x^8 + x^4 + x^3 + x + 1.
//! Addition is XOR; multiplication goes through log and exp tables of the
//! generator x + 1.

const POLY: u16 = 0x11b;

struct Tables {
    /// `exp[i] = g^i`, twice over so a sum of two logs needs no reduction.
    exp: [u8; 510],
    log: [u8; 256],
}

const TABLES: Tables = tables();

const fn tables() -> Tables {
    let mut exp = [0; 510];
    let mut log = [0; 256];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x ^= x << 1;
        if x & 0x100 != 0 {
            x ^= POLY;
        }
        i += 1;
    }
    Tables { exp, log }
}

pub fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    TABLES.exp[usize::from(TABLES.log[usize::from(a)]) + usize::from(TABLES.log[usize::from(b)])]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slow_mul(mut a: u8, mut b: u8) -> u8 {
        let mut p = 0;
        while b != 0 {
            if b & 1 != 0 {
                p ^= a;
            }
            let carry = a & 0x80 != 0;
            a <<= 1;
            if carry {
                a ^= (POLY & 0xff) as u8;
            }
            b >>= 1;
        }
        p
    }

    #[test]
    fn tables_multiply_as_the_polynomial_does() {
        for a in 0..=255 {
            for b in 0..=255 {
                assert_eq!(mul(a, b), slow_mul(a, b), "{a} * {b}");
            }
        }
    }
}
