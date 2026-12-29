#![no_main]

use risc0_zkvm::{
    guest::env,
    sha::{Impl, Sha256},
};
use std::io::Read as _;

risc0_zkvm::guest::entry!(main);

const MAX_INPUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_N: usize = 64;
const MAX_R: usize = 1024;

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, i: 0 }
    }

    #[inline(always)]
    fn skip_ws(&mut self) {
        let b = self.b;
        let mut i = self.i;
        while i < b.len() {
            match b[i] {
                b' ' | b'\n' | b'\r' | b'\t' => i += 1,
                _ => break,
            }
        }
        self.i = i;
    }

    #[inline(always)]
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    #[inline(always)]
    fn expect_byte(&mut self, want: u8) {
        self.skip_ws();
        assert!(self.peek() == Some(want), "unexpected JSON byte");
        self.i += 1;
    }

    fn parse_string_slice(&mut self) -> &'a [u8] {
        self.skip_ws();
        assert!(self.peek() == Some(b'"'), "expected JSON string");
        self.i += 1;
        let start = self.i;
        while self.i < self.b.len() {
            let c = self.b[self.i];
            if c == b'"' {
                let end = self.i;
                self.i += 1;
                return &self.b[start..end];
            } else if c == b'\\' {
                self.i += 1;
                assert!(self.i < self.b.len(), "truncated escape");
                let esc = self.b[self.i];
                match esc {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => self.i += 1,
                    b'u' => {
                        self.i += 1;
                        assert!(self.i + 4 <= self.b.len(), "truncated unicode escape");
                        for _ in 0..4 {
                            let h = self.b[self.i];
                            assert!(h.is_ascii_hexdigit(), "invalid unicode escape hex");
                            self.i += 1;
                        }
                    }
                    _ => panic!("invalid JSON escape"),
                }
            } else {
                assert!(c >= 0x20, "unescaped control byte in JSON string");
                self.i += 1;
            }
        }
        panic!("unterminated JSON string");
    }

    fn parse_bool(&mut self) -> bool {
        self.skip_ws();
        if self.b[self.i..].starts_with(b"true") {
            self.i += 4;
            true
        } else if self.b[self.i..].starts_with(b"false") {
            self.i += 5;
            false
        } else {
            panic!("expected JSON boolean");
        }
    }

    /// Strict JSON subset integer parser into exact overflow-checked i128.
    /// Rejects leading zeros, decimal points, and scientific notation.
    #[inline(always)]
    fn parse_i128(&mut self) -> i128 {
        self.skip_ws();
        let b = self.b;
        let mut i = self.i;
        assert!(i < b.len(), "unexpected EOF in integer");
        let neg = if b[i] == b'-' {
            i += 1;
            true
        } else {
            false
        };
        assert!(i < b.len(), "missing integer digits");
        let first = b[i];
        assert!(first.is_ascii_digit(), "expected ASCII digit");
        if first == b'0' {
            i += 1;
            if i < b.len() {
                let next = b[i];
                assert!(!next.is_ascii_digit(), "leading zero not allowed");
                assert!(next != b'.' && next != b'e' && next != b'E', "float token rejected");
            }
            self.i = i;
            return 0;
        }
        // Exact u32 fast path for up to 9 digits (<= 999,999,999 < 2^30)
        let mut u32_val: u32 = (first - b'0') as u32;
        i += 1;
        let mut digits: u32 = 1;
        while i < b.len() && digits < 9 {
            let c = b[i];
            if !c.is_ascii_digit() {
                assert!(c != b'.' && c != b'e' && c != b'E', "float token rejected");
                self.i = i;
                return if neg { -(u32_val as i128) } else { u32_val as i128 };
            }
            u32_val = u32_val * 10 + (c - b'0') as u32;
            i += 1;
            digits += 1;
        }
        // Exact u64 fast path for digits 10..=18 (<= 10^18 - 1 < 2^60)
        let mut u64_val: u64 = u32_val as u64;
        while i < b.len() && digits < 18 {
            let c = b[i];
            if !c.is_ascii_digit() {
                assert!(c != b'.' && c != b'e' && c != b'E', "float token rejected");
                self.i = i;
                return if neg { -(u64_val as i128) } else { u64_val as i128 };
            }
            u64_val = u64_val * 10 + (c - b'0') as u64;
            i += 1;
            digits += 1;
        }
        // Exact checked i128 continuation for >= 19 digits
        let mut val: i128 = if neg { -(u64_val as i128) } else { u64_val as i128 };
        while i < b.len() {
            let c = b[i];
            if !c.is_ascii_digit() {
                assert!(c != b'.' && c != b'e' && c != b'E', "float token rejected");
                break;
            }
            let d = (c - b'0') as i128;
            val = val.checked_mul(10).expect("i128 parse mul overflow");
            val = if neg {
                val.checked_sub(d).expect("i128 parse sub overflow")
            } else {
                val.checked_add(d).expect("i128 parse add overflow")
            };
            i += 1;
        }
        self.i = i;
        val
    }

    fn parse_sparse_row(&mut self, out: &mut Vec<(u8, i128)>) -> (usize, u128) {
        self.expect_byte(b'[');
        self.skip_ws();
        let mut len: usize = 0;
        let mut max_abs: u128 = 0;
        if self.peek() == Some(b']') {
            self.i += 1;
            return (0, 0);
        }
        loop {
            let v = self.parse_i128();
            assert!(len < MAX_N, "vector length exceeds MAX_N");
            if v != 0 {
                let av = v.unsigned_abs();
                if av > max_abs {
                    max_abs = av;
                }
                out.push((len as u8, v));
            }
            len += 1;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    break;
                }
                _ => panic!("expected ',' or ']' in integer vector"),
            }
        }
        (len, max_abs)
    }

    /// Parses terms and explicitly verifies U_s == V_s for every row s.
    fn parse_symmetric_terms(&mut self) -> SymmetricTerms {
        self.expect_byte(b'[');
        self.skip_ws();
        let mut u_data = Vec::with_capacity(1024);
        let mut w_data = Vec::with_capacity(1024);
        let mut u_off = Vec::with_capacity(128);
        let mut w_off = Vec::with_capacity(128);
        let mut v_scratch = Vec::with_capacity(MAX_N);
        u_off.push(0usize);
        w_off.push(0usize);
        let mut row_dim: Option<usize> = None;
        let mut global_max_coord: u128 = 0;
        let mut bound_sum: Option<u128> = Some(0u128);

        if self.peek() == Some(b']') {
            self.i += 1;
            return SymmetricTerms {
                u_data,
                w_data,
                u_off,
                w_off,
                row_dim,
                global_max_coord,
                bound_sum,
            };
        }
        loop {
            self.expect_byte(b'[');
            let u0 = u_data.len();
            let (lu, mu) = self.parse_sparse_row(&mut u_data);
            self.expect_byte(b',');
            v_scratch.clear();
            let (lv, mv) = self.parse_sparse_row(&mut v_scratch);
            self.expect_byte(b',');
            let (lw, mw) = self.parse_sparse_row(&mut w_data);
            self.expect_byte(b']');

            assert!(lu == lv && lu == lw, "term vector lengths differ");
            // Explicit symmetry enforcement: U[s] == V[s] for every row s.
            assert!(u_data[u0..] == v_scratch[..], "asymmetric term: U != V");

            match row_dim {
                None => row_dim = Some(lu),
                Some(d) => assert!(d == lu, "inconsistent vector length across terms"),
            }
            let m = mu.max(mv).max(mw);
            if m > global_max_coord {
                global_max_coord = m;
            }
            if let Some(bs) = bound_sum {
                bound_sum = mu
                    .checked_mul(mv)
                    .and_then(|uv| uv.checked_mul(mw))
                    .and_then(|uvw| bs.checked_add(uvw));
            }
            u_off.push(u_data.len());
            w_off.push(w_data.len());

            self.skip_ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    break;
                }
                _ => panic!("expected ',' or ']' in terms array"),
            }
        }
        SymmetricTerms {
            u_data,
            w_data,
            u_off,
            w_off,
            row_dim,
            global_max_coord,
            bound_sum,
        }
    }
}

struct SymmetricTerms {
    u_data: Vec<(u8, i128)>,
    w_data: Vec<(u8, i128)>,
    u_off: Vec<usize>,
    w_off: Vec<usize>,
    row_dim: Option<usize>,
    global_max_coord: u128,
    bound_sum: Option<u128>,
}

/// Pair index for upper-triangular (i, j) with 0 <= i <= j < n.
#[inline(always)]
fn tri_row_offset(i: usize, n: usize) -> usize {
    // sum_{t=0}^{i-1} (n - t) = i * n - i * (i - 1) / 2
    i * n - (i * i.wrapping_sub(1)) / 2
}

/// Fast path 1: Triangle-inequality certified i32 exact lane.
/// Precondition: global_max_coord < 46340 (M^2 < 2^31) and bound_sum < 2^31.
/// Every intermediate product and partial sum strictly lies in (-2^31, 2^31).
fn verify_i32_certified(st: &SymmetricTerms, n: usize, r: usize) {
    let pairs = n * (n + 1) / 2;
    let mut acc = vec![0i32; pairs * n];
    let mut u_c: Vec<(u8, i32)> = Vec::with_capacity(st.u_data.len());
    for &(idx, val) in &st.u_data {
        u_c.push((idx, val as i32));
    }
    let mut w_c: Vec<(u8, i32)> = Vec::with_capacity(st.w_data.len());
    for &(idx, val) in &st.w_data {
        w_c.push((idx, val as i32));
    }
    let mut row_base = [0usize; MAX_N];
    for i in 0..n {
        row_base[i] = tri_row_offset(i, n);
    }

    for s in 0..r {
        let un = &u_c[st.u_off[s]..st.u_off[s + 1]];
        let wn = &w_c[st.w_off[s]..st.w_off[s + 1]];
        if un.is_empty() || wn.is_empty() {
            continue;
        }
        for (ai, &(i_u8, ui)) in un.iter().enumerate() {
            let i = i_u8 as usize;
            let rb = row_base[i];
            for &(j_u8, vj) in &un[ai..] {
                let j = j_u8 as usize;
                let uv = ui.wrapping_mul(vj);
                let base = (rb + (j - i)) * n;
                let acc_row = &mut acc[base..base + n];
                for &(k_u8, wk) in wn {
                    let k = k_u8 as usize;
                    acc_row[k] = acc_row[k].wrapping_add(uv.wrapping_mul(wk));
                }
            }
        }
    }

    let mut p = 0usize;
    for i in 0..n {
        for j in i..n {
            let target = i + j;
            let acc_row = &acc[p * n..(p + 1) * n];
            for k in 0..n {
                let expected: i32 = if k == target { 1 } else { 0 };
                assert!(acc_row[k] == expected, "bilinear identity mismatch");
            }
            p += 1;
        }
    }
}

/// Fast path 2: Triangle-inequality certified i64 exact lane.
/// Precondition: global_max_coord < 3037000499 (M^2 < 2^63) and bound_sum < 2^63.
/// Every intermediate product and partial sum strictly lies in (-2^63, 2^63).
fn verify_i64_certified(st: &SymmetricTerms, n: usize, r: usize) {
    let pairs = n * (n + 1) / 2;
    let mut acc = vec![0i64; pairs * n];
    let mut u_c: Vec<(u8, i64)> = Vec::with_capacity(st.u_data.len());
    for &(idx, val) in &st.u_data {
        u_c.push((idx, val as i64));
    }
    let mut w_c: Vec<(u8, i64)> = Vec::with_capacity(st.w_data.len());
    for &(idx, val) in &st.w_data {
        w_c.push((idx, val as i64));
    }
    let mut row_base = [0usize; MAX_N];
    for i in 0..n {
        row_base[i] = tri_row_offset(i, n);
    }

    for s in 0..r {
        let un = &u_c[st.u_off[s]..st.u_off[s + 1]];
        let wn = &w_c[st.w_off[s]..st.w_off[s + 1]];
        if un.is_empty() || wn.is_empty() {
            continue;
        }
        for (ai, &(i_u8, ui)) in un.iter().enumerate() {
            let i = i_u8 as usize;
            let rb = row_base[i];
            for &(j_u8, vj) in &un[ai..] {
                let j = j_u8 as usize;
                let uv = ui.wrapping_mul(vj);
                let base = (rb + (j - i)) * n;
                let acc_row = &mut acc[base..base + n];
                for &(k_u8, wk) in wn {
                    let k = k_u8 as usize;
                    acc_row[k] = acc_row[k].wrapping_add(uv.wrapping_mul(wk));
                }
            }
        }
    }

    let mut p = 0usize;
    for i in 0..n {
        for j in i..n {
            let target = i + j;
            let acc_row = &acc[p * n..(p + 1) * n];
            for k in 0..n {
                let expected: i64 = if k == target { 1 } else { 0 };
                assert!(acc_row[k] == expected, "bilinear identity mismatch");
            }
            p += 1;
        }
    }
}

/// Signed 256-bit two's-complement integer stored as 4 little-endian u64 limbs.
#[derive(Copy, Clone, Eq, PartialEq)]
struct I256([u64; 4]);

impl I256 {
    const ZERO: Self = Self([0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0]);

    #[inline(always)]
    fn add_u192(&mut self, p0: u64, p1: u64, p2: u64) {
        let (s0, c0) = self.0[0].overflowing_add(p0);
        let (s1a, c1a) = self.0[1].overflowing_add(p1);
        let (s1, c1b) = s1a.overflowing_add(c0 as u64);
        let c1 = (c1a as u64) + (c1b as u64);
        let (s2a, c2a) = self.0[2].overflowing_add(p2);
        let (s2, c2b) = s2a.overflowing_add(c1);
        let c2 = (c2a as u64) + (c2b as u64);
        self.0[0] = s0;
        self.0[1] = s1;
        self.0[2] = s2;
        self.0[3] = self.0[3].wrapping_add(c2);
    }

    #[inline(always)]
    fn sub_u192(&mut self, p0: u64, p1: u64, p2: u64) {
        let (d0, b0) = self.0[0].overflowing_sub(p0);
        let (d1a, b1a) = self.0[1].overflowing_sub(p1);
        let (d1, b1b) = d1a.overflowing_sub(b0 as u64);
        let b1 = (b1a as u64) + (b1b as u64);
        let (d2a, b2a) = self.0[2].overflowing_sub(p2);
        let (d2, b2b) = d2a.overflowing_sub(b1);
        let b2 = (b2a as u64) + (b2b as u64);
        self.0[0] = d0;
        self.0[1] = d1;
        self.0[2] = d2;
        self.0[3] = self.0[3].wrapping_sub(b2);
    }

    fn neg_u256(a: [u64; 4]) -> [u64; 4] {
        let mut out = [0u64; 4];
        let mut carry: u64 = 1;
        for idx in 0..4 {
            let (v, c) = (!a[idx]).overflowing_add(carry);
            out[idx] = v;
            carry = c as u64;
        }
        out
    }

    fn from_u256_signed(mag: [u64; 4], neg: bool) -> Option<Self> {
        if !neg {
            if (mag[3] >> 63) != 0 {
                return None;
            }
            Some(Self(mag))
        } else {
            let max_neg = [0u64, 0, 0, 1u64 << 63];
            if (mag[3] >> 63) != 0 && mag != max_neg {
                return None;
            }
            Some(Self(Self::neg_u256(mag)))
        }
    }

    fn from_i128_mul(a: i128, b: i128) -> Self {
        let neg = (a < 0) ^ (b < 0);
        let ax = a.unsigned_abs();
        let bx = b.unsigned_abs();
        let a0 = ax as u64;
        let a1 = (ax >> 64) as u64;
        let b0 = bx as u64;
        let b1 = (bx >> 64) as u64;
        let p00 = (a0 as u128) * (b0 as u128);
        let p01 = (a0 as u128) * (b1 as u128);
        let p10 = (a1 as u128) * (b0 as u128);
        let p11 = (a1 as u128) * (b1 as u128);

        let w0 = p00 as u64;
        let mid = (p00 >> 64) + (p01 as u64 as u128) + (p10 as u64 as u128);
        let w1 = mid as u64;
        let hi = (mid >> 64) + (p01 >> 64) + (p10 >> 64) + (p11 as u64 as u128);
        let w2 = hi as u64;
        let w3 = ((hi >> 64) + (p11 >> 64)) as u64;
        // Max magnitude is 2^127 * 2^127 = 2^254 < 2^255: always fits in I256.
        Self::from_u256_signed([w0, w1, w2, w3], neg).expect("i256 i128x128 invariant")
    }

    fn checked_mul_i128(self, rhs: i128) -> Option<Self> {
        let a_neg = (self.0[3] >> 63) != 0;
        let a_mag = if a_neg { Self::neg_u256(self.0) } else { self.0 };
        let b_neg = rhs < 0;
        let b_abs = rhs.unsigned_abs();
        let b = [b_abs as u64, (b_abs >> 64) as u64];

        let mut out = [0u64; 6];
        for i in 0..4 {
            let mut carry: u128 = 0;
            for j in 0..2 {
                let prod = (a_mag[i] as u128) * (b[j] as u128) + (out[i + j] as u128) + carry;
                out[i + j] = prod as u64;
                carry = prod >> 64;
            }
            out[i + 2] = (out[i + 2] as u128 + carry) as u64;
        }
        if out[4] != 0 || out[5] != 0 {
            return None;
        }
        Self::from_u256_signed([out[0], out[1], out[2], out[3]], a_neg ^ b_neg)
    }

    fn checked_add(self, rhs: Self) -> Option<Self> {
        let mut s = [0u64; 4];
        let mut carry: u64 = 0;
        for idx in 0..4 {
            let (a1, c1) = self.0[idx].overflowing_add(rhs.0[idx]);
            let (a2, c2) = a1.overflowing_add(carry);
            s[idx] = a2;
            carry = (c1 as u64) + (c2 as u64);
        }
        let sa = self.0[3] >> 63;
        let sb = rhs.0[3] >> 63;
        let ss = s[3] >> 63;
        if sa == sb && ss != sa {
            return None;
        }
        Some(Self(s))
    }
}

/// Exact 64x64->128 unsigned multiplication using four 32x32->64 products.
#[inline(always)]
fn mul_u64_u64(x: u64, y: u64) -> u128 {
    let x0 = x as u32 as u64;
    let x1 = x >> 32;
    let y0 = y as u32 as u64;
    let y1 = y >> 32;
    let p00 = x0.wrapping_mul(y0);
    let p01 = x0.wrapping_mul(y1);
    let p10 = x1.wrapping_mul(y0);
    let p11 = x1.wrapping_mul(y1);
    let mid = (p01 as u128) + (p10 as u128);
    (p00 as u128) + (mid << 32) + ((p11 as u128) << 64)
}

/// Exact 32x64->96 (in u128) unsigned multiplication using two 32x32->64 products.
#[inline(always)]
fn mul_u32_u64(x: u32, y: u64) -> u128 {
    let x0 = x as u64;
    let p0 = x0.wrapping_mul(y as u32 as u64);
    let p1 = x0.wrapping_mul(y >> 32);
    (p0 as u128) + ((p1 as u128) << 32)
}

/// Fast path 3a: Exact I256 lane for i64-bounded coordinates (|coord| < 2^63, r <= 1024).
/// Exact for any |coord| < 2^63 and r <= 1024 without overflow:
/// |u*v| < 2^126, |u*v*w| < 2^189 < 2^192, |partial_sum| <= 1024 * 2^189 = 2^199 < 2^255.
fn verify_i256_i64coords(st: &SymmetricTerms, n: usize, r: usize) {
    let pairs = n * (n + 1) / 2;
    let mut acc = vec![I256::ZERO; pairs * n];
    let mut u_c: Vec<(u8, u64, bool)> = Vec::with_capacity(st.u_data.len());
    for &(idx, val) in &st.u_data {
        let v64 = val as i64;
        u_c.push((idx, v64.unsigned_abs(), v64 < 0));
    }
    let mut w_c: Vec<(u8, u64, bool)> = Vec::with_capacity(st.w_data.len());
    for &(idx, val) in &st.w_data {
        let v64 = val as i64;
        w_c.push((idx, v64.unsigned_abs(), v64 < 0));
    }
    let mut row_base = [0usize; MAX_N];
    for i in 0..n {
        row_base[i] = tri_row_offset(i, n);
    }

    for s in 0..r {
        let un = &u_c[st.u_off[s]..st.u_off[s + 1]];
        let wn = &w_c[st.w_off[s]..st.w_off[s + 1]];
        if un.is_empty() || wn.is_empty() {
            continue;
        }
        for (ai, &(i_u8, ui_abs, ui_neg)) in un.iter().enumerate() {
            let i = i_u8 as usize;
            let rb = row_base[i];
            for &(j_u8, vj_abs, vj_neg) in &un[ai..] {
                let j = j_u8 as usize;
                let uv_abs: u128 = mul_u64_u64(ui_abs, vj_abs);
                let uv_neg = ui_neg ^ vj_neg;
                let a0 = uv_abs as u64;
                let a1 = (uv_abs >> 64) as u64;
                let base = (rb + (j - i)) * n;
                let acc_row = &mut acc[base..base + n];
                if a1 == 0 {
                    for &(k_u8, w_abs, w_neg) in wn {
                        let lo = mul_u64_u64(a0, w_abs);
                        let p0 = lo as u64;
                        let p1 = (lo >> 64) as u64;
                        if uv_neg ^ w_neg {
                            acc_row[k_u8 as usize].sub_u192(p0, p1, 0);
                        } else {
                            acc_row[k_u8 as usize].add_u192(p0, p1, 0);
                        }
                    }
                } else if a1 <= u32::MAX as u64 {
                    let a1_32 = a1 as u32;
                    for &(k_u8, w_abs, w_neg) in wn {
                        let lo = mul_u64_u64(a0, w_abs);
                        let hi = mul_u32_u64(a1_32, w_abs);
                        let p0 = lo as u64;
                        let (p1, c) = ((lo >> 64) as u64).overflowing_add(hi as u64);
                        let p2 = ((hi >> 64) as u64).wrapping_add(c as u64);
                        if uv_neg ^ w_neg {
                            acc_row[k_u8 as usize].sub_u192(p0, p1, p2);
                        } else {
                            acc_row[k_u8 as usize].add_u192(p0, p1, p2);
                        }
                    }
                } else {
                    for &(k_u8, w_abs, w_neg) in wn {
                        let lo = mul_u64_u64(a0, w_abs);
                        let hi = mul_u64_u64(a1, w_abs);
                        let p0 = lo as u64;
                        let (p1, c) = ((lo >> 64) as u64).overflowing_add(hi as u64);
                        let p2 = ((hi >> 64) as u64).wrapping_add(c as u64);
                        if uv_neg ^ w_neg {
                            acc_row[k_u8 as usize].sub_u192(p0, p1, p2);
                        } else {
                            acc_row[k_u8 as usize].add_u192(p0, p1, p2);
                        }
                    }
                }
            }
        }
    }

    let mut p = 0usize;
    for i in 0..n {
        for j in i..n {
            let target = i + j;
            let acc_row = &acc[p * n..(p + 1) * n];
            for k in 0..n {
                let expected = if k == target { I256::ONE } else { I256::ZERO };
                assert!(acc_row[k] == expected, "bilinear identity mismatch");
            }
            p += 1;
        }
    }
}

/// Fallback path 3b: General overflow-checked I256 lane for arbitrary i128 coordinates.
fn verify_i256_checked(st: &SymmetricTerms, n: usize, r: usize) {
    let pairs = n * (n + 1) / 2;
    let mut acc = vec![I256::ZERO; pairs * n];
    let mut row_base = [0usize; MAX_N];
    for i in 0..n {
        row_base[i] = tri_row_offset(i, n);
    }

    for s in 0..r {
        let un = &st.u_data[st.u_off[s]..st.u_off[s + 1]];
        let wn = &st.w_data[st.w_off[s]..st.w_off[s + 1]];
        if un.is_empty() || wn.is_empty() {
            continue;
        }
        for (ai, &(i_u8, ui)) in un.iter().enumerate() {
            let i = i_u8 as usize;
            let rb = row_base[i];
            for &(j_u8, vj) in &un[ai..] {
                let j = j_u8 as usize;
                let uv = I256::from_i128_mul(ui, vj);
                let base = (rb + (j - i)) * n;
                let acc_row = &mut acc[base..base + n];
                for &(k_u8, wk) in wn {
                    let prod = uv.checked_mul_i128(wk).expect("i256 mul overflow");
                    let k = k_u8 as usize;
                    acc_row[k] = acc_row[k].checked_add(prod).expect("i256 add overflow");
                }
            }
        }
    }

    let mut p = 0usize;
    for i in 0..n {
        for j in i..n {
            let target = i + j;
            let acc_row = &acc[p * n..(p + 1) * n];
            for k in 0..n {
                let expected = if k == target { I256::ONE } else { I256::ZERO };
                assert!(acc_row[k] == expected, "bilinear identity mismatch");
            }
            p += 1;
        }
    }
}

fn main() {
    let mut raw = Vec::with_capacity(4096);
    env::stdin()
        .read_to_end(&mut raw)
        .expect("stdin read failed");
    assert!(
        !raw.is_empty() && raw.len() <= MAX_INPUT_BYTES,
        "invalid input size"
    );

    // 1. Compute SHA-256 of the exact raw JSON input bytes inside the zkVM.
    let digest = Impl::hash_bytes(&raw);
    let h_bytes: &[u8] = digest.as_bytes();
    assert!(h_bytes.len() == 32, "digest length mismatch");

    // 2. Strictly parse the JSON witness and verify symmetry U == V for every row.
    let mut p = Parser::new(&raw);
    p.expect_byte(b'{');
    p.skip_ws();

    let mut seen: u8 = 0;
    let mut dim_val: Option<i128> = None;
    let mut rank_val: Option<i128> = None;
    let mut sym_val: Option<bool> = None;
    let mut terms_val: Option<SymmetricTerms> = None;

    if p.peek() != Some(b'}') {
        loop {
            let key = p.parse_string_slice();
            p.expect_byte(b':');
            match key {
                b"dimension" => {
                    assert!(seen & 1 == 0, "duplicate key: dimension");
                    seen |= 1;
                    dim_val = Some(p.parse_i128());
                }
                b"rank" => {
                    assert!(seen & 2 == 0, "duplicate key: rank");
                    seen |= 2;
                    rank_val = Some(p.parse_i128());
                }
                b"symmetric" => {
                    assert!(seen & 4 == 0, "duplicate key: symmetric");
                    seen |= 4;
                    sym_val = Some(p.parse_bool());
                }
                b"salt" => {
                    assert!(seen & 8 == 0, "duplicate key: salt");
                    seen |= 8;
                    let _ = p.parse_string_slice();
                }
                b"terms" => {
                    assert!(seen & 16 == 0, "duplicate key: terms");
                    seen |= 16;
                    terms_val = Some(p.parse_symmetric_terms());
                }
                _ => panic!("unknown JSON key"),
            }
            p.skip_ws();
            match p.peek() {
                Some(b',') => p.i += 1,
                Some(b'}') => {
                    p.i += 1;
                    break;
                }
                _ => panic!("expected ',' or '}}' in JSON object"),
            }
        }
    } else {
        panic!("empty JSON object");
    }
    p.skip_ws();
    assert!(p.i == raw.len(), "trailing bytes after JSON object");

    if let Some(flag) = sym_val {
        assert!(flag, "symmetric flag must be true");
    }
    let n_i128 = dim_val.expect("missing dimension");
    let r_i128 = rank_val.expect("missing rank");
    let st = terms_val.expect("missing terms");

    assert!(n_i128 >= 1 && n_i128 <= MAX_N as i128, "dimension out of range");
    assert!(r_i128 >= 1 && r_i128 <= MAX_R as i128, "rank out of range");
    let n = n_i128 as usize;
    let r = r_i128 as usize;
    assert!(st.u_off.len() - 1 == r, "terms count != rank");
    assert!(st.row_dim == Some(n), "row vector length != dimension");

    // 3. Exact overflow-free integer bilinear tensor verification over Z.
    match st.bound_sum {
        Some(b) if b < (1u128 << 31) && st.global_max_coord < 46340 => {
            verify_i32_certified(&st, n, r);
        }
        Some(b) if b < (1u128 << 63) && st.global_max_coord < 3037000499 => {
            verify_i64_certified(&st, n, r);
        }
        _ if st.global_max_coord < (1u128 << 63) => {
            verify_i256_i64coords(&st, n, r);
        }
        _ => {
            verify_i256_checked(&st, n, r);
        }
    }

    // 4. Commit strictly (n: u32 LE, r: u32 LE, h: [u8; 32]) = 40 bytes to journal.
    let mut journal = [0u8; 40];
    journal[0..4].copy_from_slice(&(n as u32).to_le_bytes());
    journal[4..8].copy_from_slice(&(r as u32).to_le_bytes());
    journal[8..40].copy_from_slice(h_bytes);
    env::commit_slice(&journal);
}
