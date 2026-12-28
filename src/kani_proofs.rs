//! Formal verification harnesses (Kani / CBMC) for the integer algorithms in
//! `std/math.s` and `std/sysvar.s`.
//!
//! Run all proofs with:
//!
//! ```sh
//! cargo kani
//! ```
//!
//! **Scope note:** These harnesses verify hand-transcribed Rust models of the
//! assembly algorithms over the full 64-bit / 128-bit state space (no bounded
//! input ranges). Representative paths of the actual expanded `.s`
//! instructions — including `STD_CHECKED_MUL`, `STD_CHECKED_DIV`,
//! `STD_CHECKED_REM`, and the rent base/threshold overflow guards — are
//! executed and cross-checked against Rust references under real sBPF VMs in
//! `tests/litesvm.rs` (`cargo test --workspace`).
//!
//! Harnesses:
//! 1. `proof_checked_add_sub_min_max_64bit` — `STD_CHECKED_ADD`, `STD_CHECKED_SUB`,
//!    `STD_MIN`, `STD_MAX`.
//! 2. `proof_ceil_div_64bit` — overflow-safe `STD_CEIL_DIV` (`((a - 1) / b) + 1`).
//! 3. `proof_widening_mul_carry_fold_64bit` — 21-instruction `STD_WIDENING_MUL_R1R2`
//!    carry folding for arbitrary 32x32-bounded partial products (zero intermediate
//!    wraparound, exact upper 64 bits).
//! 4. `proof_rent_widening_mul_and_shifts_64bit` — `STD_RENT_MIN_BALANCE`
//!    19-instruction carry folding, IEEE-754 threshold/zero-base dispatch ordering,
//!    and 128-bit shift/overflow decoding.
//! 5. `proof_clz64_and_normalize_64bit` — `STD_DIV128_64_WIDE_R0R1` fast path,
//!    5-step `lddw + jge` binary-search `clz64`, and lossless 128-bit normalization.
//! 6. `proof_knuth_q0_precondition_64bit` — exact boundary and monotonicity
//!    characterization of `u < v` vs `q0 <= 2^32 + 1` for normalized divisors.
//! 7. `proof_knuth_digit_step_64bit` — `STD_DIV128_64_WIDE_R0R1` Digit 1 & Digit 2
//!    correction loop without `q >= 2^32` guards: no `mul64` wrap, `<= 2`
//!    decrements (Knuth Theorem B), linear `q * vn1 + rhat` conservation, exact
//!    Euclidean remainder equation, and `rem >= 2^33 - 1 > 0` on `rhat >= 2^32`.
//! 8. `proof_digit_packing_and_ceil_round_64bit` — `r2` packing, `mov32 + xor64 + or64`
//!    unpacking, `hi >= denom <=> floor(N / denom) >= 2^64`, `r_norm == 0 <=> r == 0`,
//!    and `STD_MUL_DIV_CEIL` rounding overflow guard.
//! 9. `proof_radix32_fast_path_64bit` — `STD_MUL_DIV` / `STD_MUL_DIV_CEIL` Path 3
//!    (`hi < denom < 2^32`): digit bounds `q_hi, q_lo < 2^32`, lossless bit-packing,
//!    and exact 128-bit Euclidean recomposition.

/// 1. Full 64-bit equivalence of `STD_CHECKED_ADD`, `STD_CHECKED_SUB`,
///    `STD_MIN`, and `STD_MAX`.
#[kani::proof]
fn proof_checked_add_sub_min_max_64bit() {
    let a: u64 = kani::any();
    let b: u64 = kani::any();

    // STD_CHECKED_ADD: dst += rhs; ok iff dst >= rhs
    let sum = a.wrapping_add(b);
    assert_eq!(if sum >= b { Some(sum) } else { None }, a.checked_add(b));

    // STD_CHECKED_SUB: ok iff dst >= rhs; dst -= rhs
    assert_eq!(
        if a >= b {
            Some(a.wrapping_sub(b))
        } else {
            None
        },
        a.checked_sub(b)
    );

    // STD_MIN / STD_MAX
    assert_eq!(if a <= b { a } else { b }, a.min(b));
    assert_eq!(if a >= b { a } else { b }, a.max(b));
}

/// 2. Full 64-bit proof of overflow-safe `STD_CEIL_DIV`:
///    for `a > 0, b > 0`, if `a - 1 = q * b + r` with `r < b`, then `q + 1`
///    never overflows `u64` and satisfies `(ceil - 1) * b < a <= ceil * b`.
#[kani::proof]
fn proof_ceil_div_64bit() {
    let a: u64 = kani::any();
    let b: u64 = kani::any();
    let q: u64 = kani::any();
    let r: u64 = kani::any();

    kani::assume(a > 0 && b > 0 && r < b);
    // Since q * b + r = a - 1 <= u64::MAX - 1, q * b fits in u64.
    let qb = q.checked_mul(b);
    kani::assume(qb.is_some());
    let qb = qb.unwrap();
    kani::assume(qb.checked_add(r) == Some(a - 1));

    // STD_CEIL_DIV returns q + 1 (never overflows u64 since q <= a - 1 <= u64::MAX - 1).
    let ceil = q.checked_add(1).expect("STD_CEIL_DIV never overflows u64");
    assert!(ceil >= 1);
    assert_eq!(ceil - 1, q);
    // Uniqueness of ceil(a / b): (ceil - 1) * b < a <= ceil * b (with qb == (ceil - 1) * b).
    assert!((qb as u128) < (a as u128));
    assert!((a as u128) <= (qb as u128) + (b as u128));
}

/// 3. Full 64-bit proof of the 21-instruction carry-folded `STD_WIDENING_MUL_R1R2`.
///    Quantifies over arbitrary 64-bit partial products `p00, p01, p10, p11 <= (2^32 - 1)^2`
///    (a strict superset of actual 32x32 products), proving zero intermediate overflow
///    and exact carry recombination into the upper 64 bits.
#[kani::proof]
fn proof_widening_mul_carry_fold_64bit() {
    const MAX_P32: u64 = 0xffff_fffe_0000_0001; // (2^32 - 1)^2
    let p00: u64 = kani::any();
    let p01: u64 = kani::any();
    let p10: u64 = kani::any();
    let p11: u64 = kani::any();
    kani::assume(p00 <= MAX_P32);
    kani::assume(p01 <= MAX_P32);
    kani::assume(p10 <= MAX_P32);
    kani::assume(p11 <= MAX_P32);

    // Exact carry-folding sequence in STD_WIDENING_MUL_R1R2:
    let r2 = p00 >> 32;
    let r5 = p10.checked_add(r2).expect("p10 + (p00 >> 32) never wraps");
    let r0 = (r5 as u32) as u64;
    let r4 = p01.checked_add(r0).expect("p01 + (r5 as u32) never wraps");
    let r1 = p11
        .checked_add(r5 >> 32)
        .expect("p11 + (r5 >> 32) never wraps")
        .checked_add(r4 >> 32)
        .expect("+ (r4 >> 32) never wraps");

    let exact: u128 =
        (p00 as u128) + (((p01 as u128) + (p10 as u128)) << 32) + ((p11 as u128) << 64);
    assert_eq!(r1, (exact >> 64) as u64);
}

/// 4. Full 64-bit proof of `STD_RENT_MIN_BALANCE`:
///    - 19-instruction carry-folded high-half multiply accumulating into `r4`,
///    - IEEE-754 threshold / zero-base dispatch ordering (invalid thresholds
///      rejected even when `base == 0`, finite thresholds with `base == 0`
///      short-circuiting to `0`), and
///    - 128-bit shift/overflow decoder for all nonzero normal products (`prod >= 2^52`).
#[kani::proof]
fn proof_rent_widening_mul_and_shifts_64bit() {
    const MAX_P32: u64 = 0xffff_fffe_0000_0001;
    let p00: u64 = kani::any();
    let p01: u64 = kani::any();
    let p10: u64 = kani::any();
    let p11: u64 = kani::any();
    kani::assume(p00 <= MAX_P32);
    kani::assume(p01 <= MAX_P32);
    kani::assume(p10 <= MAX_P32);
    kani::assume(p11 <= MAX_P32);

    // Exact carry-folding sequence in STD_RENT_MIN_BALANCE (std/sysvar.s):
    let r5 = p00 >> 32;
    let r1 = p10.checked_add(r5).expect("p10 + (p00 >> 32) never wraps");
    let r3 = (r1 as u32) as u64;
    let r0 = p01.checked_add(r3).expect("p01 + (r1 as u32) never wraps");
    let r4 = p11
        .checked_add(r1 >> 32)
        .expect("p11 + (r1 >> 32) never wraps")
        .checked_add(r0 >> 32)
        .expect("+ (r0 >> 32) never wraps");

    let exact: u128 =
        (p00 as u128) + (((p01 as u128) + (p10 as u128)) << 32) + ((p11 as u128) << 64);
    assert_eq!(r4, (exact >> 64) as u64);

    // Dispatch ordering in STD_RENT_MIN_BALANCE (std/sysvar.s:142-176):
    // Verify invalid encodings (sign bit set, NaN, +Inf => bits >> 52 >= 2047)
    // fail even when base == 0, while valid finite non-negative thresholds with
    // base == 0 or subnormal exponent return 0 without entering shifts.
    let base: u64 = kani::any();
    let thresh_bits: u64 = kani::any();
    #[derive(Debug, PartialEq, Eq)]
    enum RentDispatch {
        Done(u64),
        Fail,
        ShiftPath { exp: u64, mant: u64 },
    }
    let dispatch = if thresh_bits == 0x3ff0_0000_0000_0000 {
        RentDispatch::Done(base)
    } else if thresh_bits == 0x4000_0000_0000_0000 {
        if (base as i64) < 0 {
            RentDispatch::Fail
        } else {
            RentDispatch::Done(base << 1)
        }
    } else if thresh_bits == 0 {
        RentDispatch::Done(0)
    } else {
        let exp = thresh_bits >> 52;
        if exp >= 2047 {
            RentDispatch::Fail
        } else if base == 0 || exp == 0 {
            RentDispatch::Done(0)
        } else {
            let mant = (thresh_bits & 0x000f_ffff_ffff_ffff) | 0x0010_0000_0000_0000;
            RentDispatch::ShiftPath { exp, mant }
        }
    };
    // Independent specification of the expected RentDispatch variant and payload:
    let exp_bits = thresh_bits >> 52;
    let expected = if exp_bits >= 2047 {
        RentDispatch::Fail
    } else if thresh_bits == 0x3ff0_0000_0000_0000 {
        RentDispatch::Done(base)
    } else if thresh_bits == 0x4000_0000_0000_0000 {
        match base.checked_mul(2) {
            Some(v) => RentDispatch::Done(v),
            None => RentDispatch::Fail,
        }
    } else if base == 0 || exp_bits == 0 {
        RentDispatch::Done(0)
    } else {
        RentDispatch::ShiftPath {
            exp: exp_bits,
            mant: (thresh_bits & 0x000f_ffff_ffff_ffff) | (1u64 << 52),
        }
    };
    assert_eq!(dispatch, expected);
    if let RentDispatch::ShiftPath { exp, mant } = dispatch {
        // Guarantees base >= 1 and mant >= 2^52 => prod = base * mant >= 2^52 > 0!
        assert!(base >= 1);
        assert!(exp >= 1 && exp < 2047);
        assert!(mant >= (1u64 << 52) && mant < (1u64 << 53));
    }

    // Prove the 128-bit shift decoder for all reachable ShiftPath states (prod >= 2^52):
    let prod: u128 = kani::any();
    let exp: u64 = kani::any();
    kani::assume(prod >= (1u128 << 52));
    kani::assume(exp >= 1 && exp < 2047);
    let hi = (prod >> 64) as u64;
    let lo = prod as u64;

    if exp < 1075 {
        let rsh = (1075 - exp) as u32;
        assert!(rsh >= 1);
        let got: Option<u64> = if rsh >= 128 {
            Some(0)
        } else if rsh >= 64 {
            Some(hi >> (rsh - 64))
        } else if (hi >> rsh) != 0 {
            None
        } else {
            assert!(64 - rsh <= 63);
            Some((lo >> rsh) | (hi << (64 - rsh)))
        };
        let want = if rsh >= 128 {
            Some(0)
        } else {
            u64::try_from(prod >> rsh).ok()
        };
        assert_eq!(got, want);
    } else {
        let lsh = (exp - 1075) as u32;
        let got: Option<u64> = if hi != 0 || lsh >= 64 {
            None
        } else {
            let shifted = lo << lsh;
            if (shifted >> lsh) == lo {
                Some(shifted)
            } else {
                None
            }
        };
        let want = if lsh >= 64 || hi != 0 {
            None
        } else {
            u64::try_from(prod << lsh).ok()
        };
        assert_eq!(got, want);
    }
}

/// 5. Full 64-bit proof of `STD_DIV128_64_WIDE_R0R1`'s `clz64` + lossless 128-bit
///    left-normalization (exact `lddw + jge` thresholds, `jslt` fast path, and
///    no high bits shifted out of `(hi:lo)`).
#[kani::proof]
fn proof_clz64_and_normalize_64bit() {
    let hi: u64 = kani::any();
    let lo: u64 = kani::any();
    let d: u64 = kani::any();
    kani::assume(d >= (1u64 << 32));
    kani::assume(hi < d);

    let s = d.leading_zeros();
    let mut r1 = hi;
    let mut r2 = lo;
    let mut r3 = d;
    if (r3 as i64) >= 0 {
        let mut r4 = 0u64;
        if r3 < 0x0001_0000_0000_0000 {
            r4 += 16;
            r3 <<= 16;
        }
        if r3 < 0x0100_0000_0000_0000 {
            r4 += 8;
            r3 <<= 8;
        }
        if r3 < 0x1000_0000_0000_0000 {
            r4 += 4;
            r3 <<= 4;
        }
        if r3 < 0x4000_0000_0000_0000 {
            r4 += 2;
            r3 <<= 2;
        }
        if (r3 as i64) >= 0 {
            r4 += 1;
            r3 <<= 1;
        }
        // Guarantees 1 <= r4 == s <= 31 so 64 - s in 33..=63 (never shifts by 64).
        assert!(r4 >= 1 && r4 <= 31);
        assert_eq!(r4, s as u64);
        let r0 = 64 - r4;
        r1 = (r1 << r4) | (r2 >> r0);
        r2 <<= r4;
    } else {
        assert_eq!(s, 0);
    }

    assert!(s <= 31);
    assert!(r3 >= (1u64 << 63));
    assert_eq!(r3, d << s);
    assert!(r1 < r3);
    let n = ((hi as u128) << 64) | (lo as u128);
    let shifted = ((r1 as u128) << 64) | (r2 as u128);
    assert_eq!(shifted, n << s);
    // Proves normalization discarded zero high bits of n:
    assert_eq!(shifted >> s, n);
}

/// 6. Full 64-bit proof of the exact boundary and monotonicity characterization
///    of `u < v` vs `q0 = u / vn1` for normalized divisors `v = (vn1 << 32) | vn0`
///    (`vn1 >= 2^31`, `rhat0 = u % vn1 < vn1`):
///    - `q0 <= 2^32 - 1` always satisfies `u < v`,
///    - `q0 == 2^32` satisfies `u < v <=> rhat0 < vn0`,
///    - `q0 == 2^32 + 1` satisfies `u < v <=> vn1 + rhat0 < vn0`,
///    - `q0 >= 2^32 + 2` never satisfies `u < v` (forcing `q0 <= 2^32 + 1`).
#[kani::proof]
fn proof_knuth_q0_precondition_64bit() {
    let vn1: u32 = kani::any();
    let vn0: u32 = kani::any();
    let rhat0: u32 = kani::any();
    kani::assume(vn1 >= (1u32 << 31));
    kani::assume(rhat0 < vn1);

    let vn1_128 = vn1 as u128;
    let vn0_128 = vn0 as u128;
    let rhat0_128 = rhat0 as u128;
    let v: u128 = (vn1_128 << 32) | vn0_128;

    // 1. q0 <= 2^32 - 1: u = q0 * vn1 + rhat0 is strictly increasing in q0,
    //    so max u over q0 < 2^32 is at q0 = 2^32 - 1 and still < v.
    let u_max_lt_b: u128 = (vn1_128 << 32) - vn1_128 + rhat0_128;
    assert!(u_max_lt_b < v);

    // 2. q0 = 2^32 + k: exact linear equivalence for k = 0, 1 and impossibility
    //    for k >= 2 (minimum for k >= 2 is at k = 2 since vn1 > 0).
    let k: u8 = kani::any();
    kani::assume(k <= 2);
    let k_vn1: u128 = match k {
        0 => 0,
        1 => vn1_128,
        _ => vn1_128 << 1,
    };
    let u: u128 = (vn1_128 << 32) + k_vn1 + rhat0_128;

    let expected_lt = match k {
        0 => rhat0 < vn0,
        1 => (vn1 as u64) + (rhat0 as u64) < (vn0 as u64),
        _ => false,
    };
    assert_eq!(u < v, expected_lt);
    if u < v {
        assert!(k <= 1); // forces q0 <= 2^32 + 1
    }

    kani::cover!(rhat0 == vn1 - 1 && vn0 == 0 && u_max_lt_b < v);
    kani::cover!(k == 0 && u < v);
    kani::cover!(k == 0 && u >= v);
    kani::cover!(k == 1 && u < v);
    kani::cover!(k == 1 && u >= v);
    kani::cover!(k == 2 && u >= v);
}

/// 7. Full 64-bit proof of `STD_DIV128_64_WIDE_R0R1`'s Digit 1 & Digit 2 loop
///    (without `q >= 2^32` guards):
///    - `rhat < 2^32` at every `chk` (no `lsh64` wrap)
///    - `q * vn0 <= u64::MAX` at every `chk` (no `mul64` wrap, even for `q = 2^32 + 1`)
///    - terminates in `<= 2` decrements (Knuth Theorem B)
///    - preserves `q * vn1 + rhat == q0_init * vn1 + rhat0` linearly (`q + decs == q0_init`
///      and `rhat == rhat0 + decs * vn1`)
///    - outputs `q < 2^32` and `rem < v` satisfying `q * vn0 + rem == (rhat << 32) | un_lo`
///    - `rem >= 2^33 - 1 > 0` whenever the `rhat >= 2^32` early exit is taken (proving
///      the Digit 2 `mov64 r1, 1` shortcut for `STD_MUL_DIV_CEIL`).
#[kani::proof]
#[kani::unwind(4)]
fn proof_knuth_digit_step_64bit() {
    let vn1: u32 = kani::any();
    let vn0: u32 = kani::any();
    let un_lo: u32 = kani::any();
    let rhat0: u32 = kani::any();
    let q0_lo: u32 = kani::any();
    let q0_kind: u8 = kani::any(); // 0: q0 = q0_lo < 2^32, 1: q0 = 2^32, 2: q0 = 2^32 + 1

    kani::assume(vn1 >= (1u32 << 31));
    kani::assume(rhat0 < vn1);
    kani::assume(q0_kind <= 2);

    let vn1_64 = vn1 as u64;
    let vn0_64 = vn0 as u64;
    let v: u64 = (vn1_64 << 32) | vn0_64;

    let (q0_init, mut p): (u64, u64) = match q0_kind {
        0 => (q0_lo as u64, (q0_lo as u64) * vn0_64),
        1 => {
            kani::assume(rhat0 < vn0);
            (1u64 << 32, vn0_64 << 32)
        }
        _ => {
            kani::assume(vn1_64 + (rhat0 as u64) < vn0_64);
            // (2^32 + 1) * vn0 <= (2^32 + 1)(2^32 - 1) = 2^64 - 1 (exact in u64!)
            let prod = (vn0_64 << 32)
                .checked_add(vn0_64)
                .expect("(2^32 + 1) * vn0 never overflows u64");
            ((1u64 << 32) + 1, prod)
        }
    };
    let mut q = q0_init;
    let mut rhat = rhat0 as u64;
    let mut decs = 0u32;
    let mut decs_vn1 = 0u64;
    let mut rhat_overflow = false;
    let mut r1: u64;

    // Exact assembly loop (tracking p == q * vn0 without redundant u64*u64 bit-blasting):
    loop {
        assert!(rhat < (1u64 << 32));
        r1 = (rhat << 32) | (un_lo as u64);
        if p <= r1 {
            break;
        }
        q -= 1;
        p -= vn0_64; // invariant: p == q * vn0
        rhat += vn1_64;
        decs += 1;
        decs_vn1 += vn1_64;
        assert!(decs <= 2); // Knuth Theorem B
        if rhat >= 0x1_0000_0000 {
            rhat_overflow = true;
            r1 = (rhat << 32) | (un_lo as u64);
            break;
        }
    }
    let rem = r1.wrapping_sub(p);

    // Linear conservation of q * vn1 + rhat == q0_init * vn1 + rhat0:
    assert_eq!(q + (decs as u64), q0_init);
    assert_eq!(rhat, (rhat0 as u64) + decs_vn1);

    assert!(q < (1u64 << 32));
    assert!(rem < v);
    if rhat_overflow {
        // Proves Digit 2 mov64 r1, 1 shortcut for STD_MUL_DIV_CEIL:
        assert!(rem >= (1u64 << 33) - 1);
        assert_eq!(
            ((rhat as u128) << 32) + (un_lo as u128),
            (p as u128) + (rem as u128)
        );
    } else {
        assert_eq!(r1, p + rem);
    }
}

/// 8. Full 64-bit proof of digit packing (`r2`), `mov32 + xor64 + or64` unpacking,
///    the `hi >= denom` overflow threshold, normalized remainder zero-equivalence,
///    and `STD_MUL_DIV_CEIL` rounding/overflow.
#[kani::proof]
fn proof_digit_packing_and_ceil_round_64bit() {
    let q1: u32 = kani::any();
    let q0: u32 = kani::any();
    let un10: u64 = kani::any();

    // Pack (q1 << 32) | un0 into r2:
    let mut r2 = (un10 as u32) as u64;
    r2 |= (q1 as u64) << 32;
    assert_eq!((r2 as u32) as u64, (un10 as u32) as u64);

    // Final unpacking: mov32 r0, r2; xor64 r0, r2; or64 r0, r4
    let mut r0 = (r2 as u32) as u64;
    r0 ^= r2;
    r0 |= q0 as u64;
    assert_eq!(r0, ((q1 as u64) << 32) | (q0 as u64));

    // Overflow criterion for STD_MUL_DIV / STD_MUL_DIV_CEIL (denom > 0):
    // floor((hi:lo) / denom) >= 2^64  <=>  (hi:lo) >= denom * 2^64  <=>  hi >= denom.
    let hi: u64 = kani::any();
    let lo: u64 = kani::any();
    let denom: u64 = kani::any();
    kani::assume(denom > 0);
    let n = ((hi as u128) << 64) | (lo as u128);
    assert_eq!(hi >= denom, n >= ((denom as u128) << 64));

    // Normalized remainder zero-equivalence: for 0 <= s <= 31 and r < d < 2^(64-s),
    // (r << s) == 0 iff r == 0.
    let d: u64 = kani::any();
    let r: u64 = kani::any();
    kani::assume(d >= (1u64 << 32) && r < d);
    let s = d.leading_zeros();
    assert_eq!((r << s) == 0, r == 0);

    // STD_MUL_DIV_CEIL rounding & overflow:
    let q: u64 = kani::any();
    let rem_nz: bool = kani::any();
    let ceil_asm = if !rem_nz {
        Some(q)
    } else {
        let next = q.wrapping_add(1);
        if next != 0 { Some(next) } else { None }
    };
    let ceil_ref = if rem_nz { q.checked_add(1) } else { Some(q) };
    assert_eq!(ceil_asm, ceil_ref);
}

/// 9. Full 64-bit proof of `STD_MUL_DIV` / `STD_MUL_DIV_CEIL` Path 3
///    (`hi < denom < 2^32`): proves no intermediate overflow, both 32-bit quotient
///    digits satisfy `q_hi, q_lo < 2^32`, `(q_hi << 32) | q_lo` packs losslessly,
///    and exact 128-bit Euclidean division holds.
#[kani::proof]
fn proof_radix32_fast_path_64bit() {
    let hi: u64 = kani::any();
    let lo: u64 = kani::any();
    let d: u64 = kani::any();
    kani::assume(d >= 1 && d < (1u64 << 32));
    kani::assume(hi < d);

    // Step 1: cur1 fits in u64 without shifting out hi, and cur1 < d << 32 forces q_hi < 2^32.
    assert_eq!(((hi as u128) << 32) >> 64, 0);
    let cur1 = (hi << 32) | (lo >> 32);
    assert!(cur1 < (d << 32));

    let q_hi: u32 = kani::any();
    let r1: u32 = kani::any();
    let r1_64 = r1 as u64;
    kani::assume(r1_64 < d);
    let q1_d = (q_hi as u64) * d;
    kani::assume(q1_d.checked_add(r1_64) == Some(cur1));

    // Step 2: cur2 fits in u64 without shifting out r1, and cur2 < d << 32 forces q_lo < 2^32.
    assert_eq!(((r1_64 as u128) << 32) >> 64, 0);
    let cur2 = (r1_64 << 32) | ((lo as u32) as u64);
    assert!(cur2 < (d << 32));

    let q_lo: u32 = kani::any();
    let r2: u32 = kani::any();
    let r2_64 = r2 as u64;
    kani::assume(r2_64 < d);
    let q0_d = (q_lo as u64) * d;
    kani::assume(q0_d.checked_add(r2_64) == Some(cur2));

    // Bit-packing (q_hi << 32) | q_lo preserves both 32-bit digits cleanly:
    let q = ((q_hi as u64) << 32) | (q_lo as u64);
    assert_eq!(q >> 32, q_hi as u64);
    assert_eq!(q as u32, q_lo);

    // Exact 128-bit Euclidean division:
    //   ((q_hi * 2^32 + q_lo) * d) + r2 == ((q_hi * d) << 32) + (q_lo * d) + r2 == (hi << 64) | lo.
    let lhs = ((q1_d as u128) << 32) + (q0_d as u128) + (r2_64 as u128);
    let rhs = ((hi as u128) << 64) | (lo as u128);
    assert_eq!(lhs, rhs);
    assert!(r2_64 < d);

    kani::cover!(q_hi > 0 && q_lo > 0 && r1 > 0 && r2 > 0);
}
