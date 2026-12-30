//! GF(256) arithmetic with AES reduction polynomial `x^8 + x^4 + x^3 + x + 1`
//! (`0x11b`) and primitive generator `0x03`, plus Gaussian elimination.

use std::sync::OnceLock;

use crate::codec::CodecError;

struct Tables {
    exp: [u8; 510],
    log: [u8; 256],
}

fn tables() -> &'static Tables {
    static TABLES: OnceLock<Tables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut exp = [0u8; 510];
        let mut log = [0u8; 256];
        let mut x: u8 = 1;
        for i in 0..255usize {
            exp[i] = x;
            exp[i + 255] = x;
            log[usize::from(x)] = i as u8;
            // Multiply by primitive element 0x03 = (x + 1) mod 0x11b.
            let x2 = (x << 1) ^ if x & 0x80 != 0 { 0x1b } else { 0 };
            x ^= x2;
        }
        Tables { exp, log }
    })
}

#[inline]
pub fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let t = tables();
    t.exp[usize::from(t.log[usize::from(a)]) + usize::from(t.log[usize::from(b)])]
}

#[inline]
pub fn inv(a: u8) -> u8 {
    debug_assert_ne!(a, 0);
    let t = tables();
    t.exp[255 - usize::from(t.log[usize::from(a)])]
}

// A row uses the same factor for every byte. Build just its 256 products
// on first use so the inner loop needs one lookup, including for zero.
fn multiples(factor: u8) -> &'static [u8; 256] {
    static ROWS: [OnceLock<[u8; 256]>; 256] = [const { OnceLock::new() }; 256];
    ROWS[usize::from(factor)].get_or_init(|| std::array::from_fn(|i| mul(factor, i as u8)))
}

/// `dst[i] ^= mul(factor, src[i])`.
pub fn add_scaled_row(dst: &mut [u8], src: &[u8], factor: u8) {
    debug_assert_eq!(dst.len(), src.len());
    if factor == 0 {
        return;
    }
    if factor == 1 {
        for (d, &s) in dst.iter_mut().zip(src) {
            *d ^= s;
        }
        return;
    }
    let products = multiples(factor);
    for (d, &s) in dst.iter_mut().zip(src) {
        *d ^= products[usize::from(s)];
    }
}

/// `dst[i] = mul(factor, dst[i])`.
pub fn scale_row(dst: &mut [u8], factor: u8) {
    if factor == 1 {
        return;
    }
    if factor == 0 {
        dst.fill(0);
        return;
    }
    let products = multiples(factor);
    for d in dst.iter_mut() {
        *d = products[usize::from(*d)];
    }
}

/// Interpolate the monomial coefficients of a polynomial from distinct
/// GF(256) evaluation points. Each byte column is a separate polynomial.
/// The caller checks all indices and lengths before selecting these rows.
pub(crate) fn interpolate(points: &[(u32, &[u8])], width: usize) -> Vec<u8> {
    let k = points.len();
    debug_assert!((1..=255).contains(&k));
    let mut rows = Vec::with_capacity(k * width);
    for &(_, row) in points {
        rows.extend_from_slice(row);
    }

    // Newton divided differences. Descending row order keeps the previous
    // difference available until its final use. Subtraction is XOR here.
    for order in 1..k {
        for i in (order..k).rev() {
            let divisor = (points[i].0 ^ points[i - order].0) as u8;
            let products = multiples(inv(divisor));
            let (left, right) = rows.split_at_mut(i * width);
            let previous = &left[left.len() - width..];
            for (d, &s) in right[..width].iter_mut().zip(previous) {
                *d = products[usize::from(*d ^ s)];
            }
        }
    }

    // Expand the Newton form in place, from the highest degree down.
    // At step i the suffix becomes a_i + (x + x_i) times the old suffix.
    for i in (0..k - 1).rev() {
        let x = points[i].0 as u8;
        for j in i..k - 1 {
            let (left, right) = rows.split_at_mut((j + 1) * width);
            add_scaled_row(&mut left[j * width..], &right[..width], x);
        }
    }
    rows
}

/// Solves `A * X = B` over GF(256) where `A` has `m >= k` rows and `k` columns,
/// and `B` has `m` rows of width `symbol_len`. Returns the `k` solution rows or
/// `CodecError::Underdetermined` when `rank(A) < k`.
pub fn solve(
    mut a: Vec<Vec<u8>>,
    mut b: Vec<Vec<u8>>,
    k: usize,
) -> Result<Vec<Vec<u8>>, CodecError> {
    let m = a.len();
    if m < k {
        return Err(CodecError::Underdetermined);
    }
    // Start with a square system. Reduce surplus rows in their original order
    // only if a pivot is missing. This keeps the same first-pivot tie breaking
    // as eager elimination, even for inconsistent symbol values.
    let mut active = k;
    for (pivot_row, col) in (0..k).enumerate() {
        let mut found = (pivot_row..active).find(|&r| a[r][col] != 0);
        while found.is_none() && active < m {
            let (prev_a, extra_a) = a.split_at_mut(active);
            let (prev_b, extra_b) = b.split_at_mut(active);
            // The pivot columns of the reduced prefix form an identity matrix.
            for i in 0..col {
                let factor = extra_a[0][i];
                if factor != 0 {
                    add_scaled_row(&mut extra_a[0][i..k], &prev_a[i][i..k], factor);
                    add_scaled_row(&mut extra_b[0], &prev_b[i], factor);
                }
            }
            found = (extra_a[0][col] != 0).then_some(active);
            active += 1;
        }
        let Some(found) = found else {
            return Err(CodecError::Underdetermined);
        };
        a.swap(pivot_row, found);
        b.swap(pivot_row, found);

        let inv_pivot = inv(a[pivot_row][col]);
        if inv_pivot != 1 {
            scale_row(&mut a[pivot_row][col..k], inv_pivot);
            scale_row(&mut b[pivot_row], inv_pivot);
        }

        let (head_a, tail_a) = a[..active].split_at_mut(pivot_row + 1);
        let (head_b, tail_b) = b[..active].split_at_mut(pivot_row + 1);
        let (piv_a_full, above_a) = head_a.split_last_mut().unwrap();
        let (piv_b, above_b) = head_b.split_last_mut().unwrap();
        let piv_a = &piv_a_full[col..k];

        for (row_a, row_b) in above_a.iter_mut().zip(above_b.iter_mut()) {
            let f = row_a[col];
            if f != 0 {
                add_scaled_row(&mut row_a[col..k], piv_a, f);
                add_scaled_row(row_b, piv_b, f);
            }
        }
        if col + 1 < k {
            for (row_a, row_b) in tail_a.iter_mut().zip(tail_b.iter_mut()) {
                let f = row_a[col];
                if f != 0 {
                    add_scaled_row(&mut row_a[col..k], piv_a, f);
                    add_scaled_row(row_b, piv_b, f);
                }
            }
        }
    }

    b.truncate(k);
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scaled_rows_match_field_products_for_all_bytes() {
        let src: [u8; 256] = std::array::from_fn(|i| i as u8);
        for factor in 0..=u8::MAX {
            let mut scaled = src;
            scale_row(&mut scaled, factor);
            assert_eq!(scaled, src.map(|x| mul(factor, x)));
            let mut sum = [0x5a; 256];
            add_scaled_row(&mut sum, &src, factor);
            assert_eq!(sum, scaled.map(|x| 0x5a ^ x));
        }
    }

    #[test]
    fn field_inverses_cover_all_nonzero_elements() {
        let mut seen = [false; 256];
        for a in 1u8..=255 {
            let ia = inv(a);
            assert_eq!(mul(a, ia), 1, "inverse failed for {a}");
            seen[usize::from(ia)] = true;
        }
        assert!(seen[1..].iter().all(|&s| s));
    }

    #[test]
    fn dependent_rows_are_skipped_in_order_until_a_pivot_is_found() {
        let rows = vec![
            vec![1, 1, 0],
            vec![0, 1, 0],
            vec![1, 0, 0],
            vec![1, 1, 0],
            vec![1, 1, 1],
            vec![0, 0, 1], // Inconsistent surplus row must not change the result.
        ];
        let values = vec![vec![3], vec![2], vec![1], vec![3], vec![7], vec![99]];
        assert_eq!(
            solve(rows[..4].to_vec(), values[..4].to_vec(), 3),
            Err(CodecError::Underdetermined)
        );
        assert_eq!(
            solve(rows, values, 3).unwrap(),
            vec![vec![1], vec![2], vec![4]]
        );
    }
}
