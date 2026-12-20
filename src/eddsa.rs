//! EdDSA signatures (Ed25519 over curve25519 with BLAKE2b).
//!
//! Direct port of `src/monocypher.c` ("Ed25519" section) plus the
//! Arithmetic-modulo-L helpers from x25519.rs.
//!
//! Constant-time properties (porting note, see [PORTING.md]):
//!   * Signature *verification* (`crypto_eddsa_check` / `check_equation`) uses
//!     the Montgomery ladder with constant-time conditional swaps and
//!     constant-time comb lookups — no secret-dependent branches on the secret
//!     scalar. It runs in time independent of the secret scalar.
//!   * Signature *signing* (`crypto_eddsa_sign`) derives its nonce
//!     deterministically from a BLAKE2b hash of the secret prefix and message,
//!     so no RNG and no secret-dependent branches are involved.
//!   * `ge_frombytes_neg_vartime` is variable time: its inputs must not be
//!     secret (used only for verification). All intermediate field elements
//!     that hold secrets are wiped after use (see [PORTING.md] "Wipes").

use crate::blake2b::{
    Blake2bCtx, crypto_blake2b, crypto_blake2b_final, crypto_blake2b_init, crypto_blake2b_update,
};
use crate::fe::{
    D, D2, fe_0, fe_1, fe_add, fe_ccopy, fe_cswap, fe_frombytes, fe_invert, fe_isodd, fe_mul,
    fe_mul_small, fe_neg, fe_sq, fe_sub, fe_tobytes, invsqrt,
};
use crate::int::load32_le_buf;
use crate::verify::crypto_verify32;
use crate::x25519::{
    crypto_eddsa_mul_add, crypto_eddsa_reduce, crypto_eddsa_trim_scalar, is_above_l, scalar_bit,
};
use zeroize::Zeroize;

/// `ge`: extended projective coordinates, `x = X/Z, y = Y/Z, T = XY/Z`.
pub(crate) type Ge = [crate::fe::Fe; 4]; // [X, Y, Z, T]
/// `ge_cached` (Niels coordinates): `Yp = Y+X, Ym = Y-X, Z, T2 = T*D2`.
pub(crate) type GeCached = [crate::fe::Fe; 4]; // [Yp, Ym, Z, T2]
/// `ge_precomp`: `Yp, Ym, T2` (Z implicitly 1).
pub(crate) type GePrecomp = [crate::fe::Fe; 3]; // [Yp, Ym, T2]

// ---------------------------------------------------------------------------
// Precomputed base-point tables, ported verbatim from the C source.
// Each entry is [Yp, Ym, T2], each a field element of 10 i64 limbs.
// ---------------------------------------------------------------------------

pub(crate) const B_WINDOW: &[GePrecomp; 8] = &[
    [
        [
            25967493, -14356035, 29566456, 3660896, -12694345, 4014787, 27544626, -11754271,
            -6079156, 2047605,
        ],
        [
            -12545711, 934262, -2722910, 3049990, -727428, 9406986, 12720692, 5043384, 19500929,
            -15469378,
        ],
        [
            -8738181, 4489570, 9688441, -14785194, 10184609, -12363380, 29287919, 11864899,
            -24514362, -4438546,
        ],
    ],
    [
        [
            15636291, -9688557, 24204773, -7912398, 616977, -16685262, 27787600, -14772189,
            28944400, -1550024,
        ],
        [
            16568933, 4717097, -11556148, -1102322, 15682896, -11807043, 16354577, -11775962,
            7689662, 11199574,
        ],
        [
            30464156, -5976125, -11779434, -15670865, 23220365, 15915852, 7512774, 10017326,
            -17749093, -9920357,
        ],
    ],
    [
        [
            10861363, 11473154, 27284546, 1981175, -30064349, 12577861, 32867885, 14515107,
            -15438304, 10819380,
        ],
        [
            4708026, 6336745, 20377586, 9066809, -11272109, 6594696, -25653668, 12483688,
            -12668491, 5581306,
        ],
        [
            19563160, 16186464, -29386857, 4097519, 10237984, -4348115, 28542350, 13850243,
            -23678021, -15815942,
        ],
    ],
    [
        [
            5153746, 9909285, 1723747, -2777874, 30523605, 5516873, 19480852, 5230134, -23952439,
            -15175766,
        ],
        [
            -30269007, -3463509, 7665486, 10083793, 28475525, 1649722, 20654025, 16520125,
            30598449, 7715701,
        ],
        [
            28881845, 14381568, 9657904, 3680757, -20181635, 7843316, -31400660, 1370708, 29794553,
            -1409300,
        ],
    ],
    [
        [
            -22518993, -6692182, 14201702, -8745502, -23510406, 8844726, 18474211, -1361450,
            -13062696, 13821877,
        ],
        [
            -6455177, -7839871, 3374702, -4740862, -27098617, -10571707, 31655028, -7212327,
            18853322, -14220951,
        ],
        [
            4566830, -12963868, -28974889, -12240689, -7602672, -2830569, -8514358, -10431137,
            2207753, -3209784,
        ],
    ],
    [
        [
            -25154831, -4185821, 29681144, 7868801, -6854661, -9423865, -12437364, -663000,
            -31111463, -16132436,
        ],
        [
            25576264, -2703214, 7349804, -11814844, 16472782, 9300885, 3844789, 15725684, 171356,
            6466918,
        ],
        [
            23103977, 13316479, 9739013, -16149481, 817875, -15038942, 8965339, -14088058,
            -30714912, 16193877,
        ],
    ],
    [
        [
            -33521811, 3180713, -2394130, 14003687, -16903474, -16270840, 17238398, 4729455,
            -18074513, 9256800,
        ],
        [
            -25182317, -4174131, 32336398, 5036987, -21236817, 11360617, 22616405, 9761698,
            -19827198, 630305,
        ],
        [
            -13720693, 2639453, -24237460, -7406481, 9494427, -5774029, -6554551, -15960994,
            -2449256, -14291300,
        ],
    ],
    [
        [
            -3151181, -5046075, 9282714, 6866145, -31907062, -863023, -18940575, 15033784,
            25105118, -7894876,
        ],
        [
            -24326370, 15950226, -31801215, -14592823, -11662737, -5090925, 1573892, -2625887,
            2198790, -15804619,
        ],
        [
            -3099351, 10324967, -2241613, 7453183, -5446979, -2735503, -13812022, -16236442,
            -32461234, -12290683,
        ],
    ],
];

pub(crate) const B_COMB_LOW: &[GePrecomp; 8] = &[
    [
        [
            -6816601, -2324159, -22559413, 124364, 18015490, 8373481, 19993724, 1979872, -18549925,
            9085059,
        ],
        [
            10306321, 403248, 14839893, 9633706, 8463310, -8354981, -14305673, 14668847, 26301366,
            2818560,
        ],
        [
            -22701500, -3210264, -13831292, -2927732, -16326337, -14016360, 12940910, 177905,
            12165515, -2397893,
        ],
    ],
    [
        [
            -12282262, -7022066, 9920413, -3064358, -32147467, 2927790, 22392436, -14852487,
            2719975, 16402117,
        ],
        [
            -7236961, -4729776, 2685954, -6525055, -24242706, -15940211, -6238521, 14082855,
            10047669, 12228189,
        ],
        [
            -30495588, -12893761, -11161261, 3539405, -11502464, 16491580, -27286798, -15030530,
            -7272871, -15934455,
        ],
    ],
    [
        [
            17650926, 582297, -860412, -187745, -12072900, -10683391, -20352381, 15557840,
            -31072141, -5019061,
        ],
        [
            -6283632, -2259834, -4674247, -4598977, -4089240, 12435688, -31278303, 1060251,
            6256175, 10480726,
        ],
        [
            -13871026, 2026300, -21928428, -2741605, -2406664, -8034988, 7355518, 15733500,
            -23379862, 7489131,
        ],
    ],
    [
        [
            6883359, 695140, 23196907, 9644202, -33430614, 11354760, -20134606, 6388313, -8263585,
            -8491918,
        ],
        [
            -7716174, -13605463, -13646110, 14757414, -19430591, -14967316, 10359532, -11059670,
            -21935259, 12082603,
        ],
        [
            -11253345, -15943946, 10046784, 5414629, 24840771, 8086951, -6694742, 9868723,
            15842692, -16224787,
        ],
    ],
    [
        [
            9639399, 11810955, -24007778, -9320054, 3912937, -9856959, 996125, -8727907, -8919186,
            -14097242,
        ],
        [
            7248867, 14468564, 25228636, -8795035, 14346339, 8224790, 6388427, -7181107, 6468218,
            -8720783,
        ],
        [
            15513115, 15439095, 7342322, -10157390, 18005294, -7265713, 2186239, 4884640, 10826567,
            7135781,
        ],
    ],
    [
        [
            -14204238, 5297536, -5862318, -6004934, 28095835, 4236101, -14203318, 1958636,
            -16816875, 3837147,
        ],
        [
            -5511166, -13176782, -29588215, 12339465, 15325758, -15945770, -8813185, 11075932,
            -19608050, -3776283,
        ],
        [
            11728032, 9603156, -4637821, -5304487, -7827751, 2724948, 31236191, -16760175,
            -7268616, 14799772,
        ],
    ],
    [
        [
            -28842672, 4840636, -12047946, -9101456, -1445464, 381905, -30977094, -16523389,
            1290540, 12798615,
        ],
        [
            27246947, -10320914, 14792098, -14518944, 5302070, -8746152, -3403974, -4149637,
            -27061213, 10749585,
        ],
        [
            25572375, -6270368, -15353037, 16037944, 1146292, 32198, 23487090, 9585613, 24714571,
            -1418265,
        ],
    ],
    [
        [
            19844825, 282124, -17583147, 11004019, -32004269, -2716035, 6105106, -1711007,
            -21010044, 14338445,
        ],
        [
            8027505, 8191102, -18504907, -12335737, 25173494, -5923905, 15446145, 7483684,
            -30440441, 10009108,
        ],
        [
            -14134701, -4174411, 10246585, -14677495, 33553567, -14012935, 23366126, 15080531,
            -7969992, 7663473,
        ],
    ],
];

pub(crate) const B_COMB_HIGH: &[GePrecomp; 8] = &[
    [
        [
            33055887, -4431773, -521787, 6654165, 951411, -6266464, -5158124, 6995613, -5397442,
            -6985227,
        ],
        [
            4014062, 6967095, -11977872, 3960002, 8001989, 5130302, -2154812, -1899602, -31954493,
            -16173976,
        ],
        [
            16271757, -9212948, 23792794, 731486, -25808309, -3546396, 6964344, -4767590, 10976593,
            10050757,
        ],
    ],
    [
        [
            2533007, -4288439, -24467768, -12387405, -13450051, 14542280, 12876301, 13893535,
            15067764, 8594792,
        ],
        [
            20073501, -11623621, 3165391, -13119866, 13188608, -11540496, -10751437, -13482671,
            29588810, 2197295,
        ],
        [
            -1084082, 11831693, 6031797, 14062724, 14748428, -8159962, -20721760, 11742548,
            31368706, 13161200,
        ],
    ],
    [
        [
            2050412, -6457589, 15321215, 5273360, 25484180, 124590, -18187548, -7097255, -6691621,
            -14604792,
        ],
        [
            9938196, 2162889, -6158074, -1711248, 4278932, -2598531, -22865792, -7168500,
            -24323168, 11746309,
        ],
        [
            -22691768, -14268164, 5965485, 9383325, 20443693, 5854192, 28250679, -1381811,
            -10837134, 13717818,
        ],
    ],
    [
        [
            -8495530, 16382250, 9548884, -4971523, -4491811, -3902147, 6182256, -12832479,
            26628081, 10395408,
        ],
        [
            27329048, -15853735, 7715764, 8717446, -9215518, -14633480, 28982250, -5668414,
            4227628, 242148,
        ],
        [
            -13279943, -7986904, -7100016, 8764468, -27276630, 3096719, 29678419, -9141299,
            3906709, 11265498,
        ],
    ],
    [
        [
            11918285, 15686328, -17757323, -11217300, -27548967, 4853165, -27168827, 6807359,
            6871949, -1075745,
        ],
        [
            -29002610, 13984323, -27111812, -2713442, 28107359, -13266203, 6155126, 15104658,
            3538727, -7513788,
        ],
        [
            14103158, 11233913, -33165269, 9279850, 31014152, 4335090, -1827936, 4590951, 13960841,
            12787712,
        ],
    ],
    [
        [
            1469134, -16738009, 33411928, 13942824, 8092558, -8778224, -11165065, 1437842,
            22521552, -2792954,
        ],
        [
            31352705, -4807352, -25327300, 3962447, 12541566, -9399651, -27425693, 7964818,
            -23829869, 5541287,
        ],
        [
            -25732021, -6864887, 23848984, 3039395, -9147354, 6022816, -27421653, 10590137,
            25309915, -1584678,
        ],
    ],
    [
        [
            -22951376, 5048948, 31139401, -190316, -19542447, -626310, -17486305, -16511925,
            -18851313, -12985140,
        ],
        [
            -9684890, 14681754, 30487568, 7717771, -10829709, 9630497, 30290549, -10531496,
            -27798994, -13812825,
        ],
        [
            5827835, 16097107, -24501327, 12094619, 7413972, 11447087, 28057551, -1793987,
            -14056981, 4359312,
        ],
    ],
    [
        [
            26323183, 2342588, -21887793, -1623758, -6062284, 2107090, -28724907, 9036464,
            -19618351, -13055189,
        ],
        [
            -29697200, 14829398, -4596333, 14220089, -30022969, 2955645, 12094100, -13693652,
            -5941445, 7047569,
        ],
        [
            -3201977, 14413268, -12058324, -16417589, -9035655, -7224648, 9258160, 1399236,
            30397584, -5684634,
        ],
    ],
];

// ---------------------------------------------------------------------------
// Point operations (return owned values to avoid aliasing borrow conflicts)
// ---------------------------------------------------------------------------

pub(crate) fn ge_zero() -> Ge {
    [fe_0(), fe_1(), fe_1(), fe_0()]
}

pub(crate) fn ge_tobytes(h: &Ge) -> [u8; 32] {
    let recip = fe_invert(&h[2]);
    let x = fe_mul(h[0], recip);
    let y = fe_mul(h[1], recip);
    let mut s = fe_tobytes(&y);
    s[31] ^= (fe_isodd(&x) << 7) as u8;
    s
}

/// Variable time: inputs must NOT be secret. Used only for verification.
pub(crate) fn ge_frombytes_neg_vartime(h: &mut Ge, s: &[u8]) -> i32 {
    let s: &[u8; 32] = s.try_into().unwrap();
    let y = fe_frombytes(s);
    let z = fe_1();
    let mut t = fe_sq(y); // t = y^2
    let mut x = fe_mul(t, D); // x = d*y^2
    t = fe_sub(t, z); // t = y^2 - 1
    x = fe_add(x, z); // x = d*y^2 + 1
    x = fe_mul(x, t); // x = (y^2 - 1) * (d*y^2 + 1)
    let (isr, is_square) = invsqrt(&x);
    if is_square == 0 {
        return -1; // not on the curve
    }
    x = fe_mul(t, isr); // x = sqrt((y^2 - 1) / (d*y^2 + 1))
    if fe_isodd(&x) == (s[31] >> 7) {
        x = fe_neg(x);
    }
    let t = fe_mul(x, y); // t = x*y
    h[0] = x;
    h[1] = y;
    h[2] = z;
    h[3] = t;
    0
}

pub(crate) fn ge_cache(p: &Ge) -> GeCached {
    [
        fe_add(p[1], p[0]), // Yp = Y + X
        fe_sub(p[1], p[0]), // Ym = Y - X
        p[2],               // Z
        fe_mul(p[3], D2),
    ] // T2 = T * D2
}

/// `p + q` (q in cached/Niels coordinates).
pub(crate) fn ge_add(p: Ge, q: &GeCached) -> Ge {
    let q = *q;
    let mut a = fe_add(p[1], p[0]);
    let mut b = fe_sub(p[1], p[0]);
    a = fe_mul(a, q[0]);
    b = fe_mul(b, q[1]);
    let y = fe_add(a, b);
    let x = fe_sub(a, b);
    let mut z = fe_add(p[2], p[2]);
    z = fe_mul(z, q[2]);
    let t = fe_mul(p[3], q[3]);
    a = fe_add(z, t);
    b = fe_sub(z, t);
    let t = fe_mul(x, y);
    let x = fe_mul(x, b);
    let y = fe_mul(y, a);
    let z = fe_mul(a, b);
    [x, y, z, t]
}

/// `p - q` (q in cached/Niels coordinates).
pub(crate) fn ge_sub(p: Ge, q: &GeCached) -> Ge {
    let q = *q;
    // neg = (Ym, Yp, Z, -T2) i.e. -q in cached form
    let neg = [q[1], q[0], q[2], fe_neg(q[3])];
    ge_add(p, &neg)
}

/// `p + q` (q in precomp/Niels coordinates, Z=1).
pub(crate) fn ge_madd(p: Ge, q: &GePrecomp) -> Ge {
    let q = *q;
    let mut a = fe_add(p[1], p[0]);
    let mut b = fe_sub(p[1], p[0]);
    a = fe_mul(a, q[0]);
    b = fe_mul(b, q[1]);
    let y = fe_add(a, b);
    let x = fe_sub(a, b);
    let z = fe_add(p[2], p[2]);
    let t = fe_mul(p[3], q[2]); // q->T2 is index 2 for precomp
    a = fe_add(z, t);
    b = fe_sub(z, t);
    let t = fe_mul(x, y);
    let x = fe_mul(x, b);
    let y = fe_mul(y, a);
    let z = fe_mul(a, b);
    [x, y, z, t]
}

/// `p - q` (q in precomp coordinates).
pub(crate) fn ge_msub(p: Ge, q: &GePrecomp) -> Ge {
    let q = *q;
    let neg = [q[1], q[0], fe_neg(q[2])]; // neg.T2 = -q.T2 (precomp: [Yp, Ym, T2])
    ge_madd(p, &neg)
}

/// `s = 2*p`.
pub(crate) fn ge_double(p: Ge) -> Ge {
    let qx = fe_sq(p[0]); // q->X = p->X^2
    let qy = fe_sq(p[1]); // q->Y = p->Y^2
    let mut qz = fe_sq(p[2]); // q->Z = p->Z^2
    qz = fe_mul_small(qz, 2); // q->Z *= 2
    let mut qt = fe_add(p[0], p[1]); // q->T = p->X + p->Y
    let st = fe_sq(qt); // s->T = q->T^2
    qt = fe_add(qy, qx); // q->T = q->Y + q->X
    let qy = fe_sub(qy, qx); // q->Y = q->Y - q->X
    let qx = fe_sub(st, qt); // q->X = s->T - q->T
    qz = fe_sub(qz, qy); // q->Z = q->Z - q->Y
    let sx = fe_mul(qx, qz); // s->X = q->X * q->Z
    let sy = fe_mul(qt, qy); // s->Y = q->T * q->Y
    let sz = fe_mul(qy, qz); // s->Z = q->Y * q->Z
    let st = fe_mul(qx, qt); // s->T = q->X * q->T
    [sx, sy, sz, st]
}

// ---------------------------------------------------------------------------
// Sliding window
// ---------------------------------------------------------------------------

pub(crate) const P_W_WIDTH: i32 = 3;
pub(crate) const B_W_WIDTH: i32 = 5;
pub(crate) const P_W_SIZE: usize = 1 << (P_W_WIDTH - 2); // 2

#[derive(Clone, Copy, Default)]
pub(crate) struct SlideCtx {
    pub next_index: i16,
    pub next_digit: i8,
    pub next_check: u8,
}

pub(crate) fn slide_init(ctx: &mut SlideCtx, scalar: &[u8]) {
    // scalar is guaranteed < L, so bits 253..255 are zero. Start at bit 252.
    let mut i: i32 = 252;
    while i > 0 && scalar_bit(scalar, i) == 0 {
        i -= 1;
    }
    ctx.next_check = (i + 1) as u8;
    ctx.next_index = -1;
    ctx.next_digit = -1;
}

pub(crate) fn slide_step(ctx: &mut SlideCtx, width: i32, i: i32, scalar: &[u8]) -> i32 {
    if i == ctx.next_check as i32 {
        if scalar_bit(scalar, i) == scalar_bit(scalar, i - 1) {
            // `next_check` is a u8 in the C too; its decrement wraps there.
            ctx.next_check = ctx.next_check.wrapping_sub(1);
        } else {
            let w = width.min(i + 1);
            let mut v = -(scalar_bit(scalar, i) << (w - 1));
            for j in 0..(w - 1) {
                v += scalar_bit(scalar, i - (w - 1) + j) << j;
            }
            v += scalar_bit(scalar, i - w);
            let lsb = v & (!v + 1); // smallest bit of v
            let s = (((lsb & 0xAA) != 0) as i32)
                | (((lsb & 0xCC) != 0) as i32) << 1
                | (((lsb & 0xF0) != 0) as i32) << 2;
            ctx.next_index = (i - (w - 1) + s) as i16;
            ctx.next_digit = (v >> s) as i8;
            // u8 underflow wraps in the C; use explicit wrapping subtraction.
            ctx.next_check = ctx.next_check.wrapping_sub(w as u8);
        }
    }
    if i == ctx.next_index as i32 {
        ctx.next_digit as i32
    } else {
        0
    }
}

// ---------------------------------------------------------------------------
// Signature verification equation: [s]B - [h]A == R
// ---------------------------------------------------------------------------

fn lookup_add(p: Ge, comb: &[GePrecomp; 8], scalar: &[u8], i: i32) -> Ge {
    let teeth = scalar_bit(scalar, i)
        + (scalar_bit(scalar, i + 32) << 1)
        + (scalar_bit(scalar, i + 64) << 2)
        + (scalar_bit(scalar, i + 96) << 3);
    let high = teeth >> 3;
    let index = (teeth ^ (high - 1)) & 7;
    let mut tmp_c = comb[0]; // owned: disjoint field borrows are fine
    for (j, comb_j) in comb.iter().enumerate() {
        let select = 1 & (((j as i32 ^ index) - 1) >> 8);
        for (tmp_ck, &comb_ck) in tmp_c.iter_mut().zip(comb_j.iter()) {
            fe_ccopy(tmp_ck, comb_ck, select);
        }
    }
    // Conditional negation of the selected precomputed point: swap T2 with
    // -T2 and Yp with Ym (a full swap, not a one-way copy).
    let [mut yp, mut ym, mut t2] = tmp_c;
    let mut ta = fe_neg(t2);
    fe_cswap(&mut t2, &mut ta, high ^ 1);
    fe_cswap(&mut yp, &mut ym, high ^ 1);
    ge_madd(p, &[yp, ym, t2])
}

/// Returns 0 on success, -1 on failure (matching `crypto_verify32`).
pub fn crypto_eddsa_check_equation(
    signature: &[u8; 64],
    public_key: &[u8; 32],
    h: &[u8; 32],
) -> i32 {
    let mut minus_a = ge_zero();
    let mut minus_r = ge_zero();
    let s = &signature[32..64];
    {
        let mut s32 = [0u32; 8];
        load32_le_buf(&mut s32, s, 8);
        if ge_frombytes_neg_vartime(&mut minus_a, public_key) != 0
            || ge_frombytes_neg_vartime(&mut minus_r, &signature[..32]) != 0
            || is_above_l(&s32) != 0
        {
            return -1;
        }
    }

    // look-up table for minus_A (P_W_SIZE = 2)
    let mut lut_a = [ge_cache(&minus_a); P_W_SIZE];
    {
        let minus_a2 = ge_double(minus_a);
        let mut tmp = minus_a2;
        for i in 1..P_W_SIZE {
            tmp = ge_add(tmp, &lut_a[i - 1]);
            lut_a[i] = ge_cache(&tmp);
        }
    }

    // sum = [s]B - [h]A ; merged double-and-add ladder fused with sliding windows
    let mut h_slide = SlideCtx::default();
    let mut s_slide = SlideCtx::default();
    slide_init(&mut h_slide, h);
    slide_init(&mut s_slide, s);
    let mut i = h_slide.next_check as i32;
    if s_slide.next_check as i32 > i {
        i = s_slide.next_check as i32;
    }
    let mut sum = ge_zero();
    while i >= 0 {
        sum = ge_double(sum);
        let h_digit = slide_step(&mut h_slide, P_W_WIDTH, i, h);
        let s_digit = slide_step(&mut s_slide, B_W_WIDTH, i, s);
        if h_digit > 0 {
            sum = ge_add(sum, &lut_a[(h_digit / 2) as usize]);
        }
        if h_digit < 0 {
            sum = ge_sub(sum, &lut_a[((-h_digit) / 2) as usize]);
        }
        if s_digit > 0 {
            sum = ge_madd(sum, &B_WINDOW[(s_digit / 2) as usize]);
        }
        if s_digit < 0 {
            sum = ge_msub(sum, &B_WINDOW[((-s_digit) / 2) as usize]);
        }
        i -= 1;
    }

    // compare [8](sum - R) with the zero point
    sum = ge_add(sum, &ge_cache(&minus_r));
    sum = ge_double(sum);
    sum = ge_double(sum);
    sum = ge_double(sum);
    let check = ge_tobytes(&sum);
    let mut zero_point = [0u8; 32];
    zero_point[0] = 1;
    crypto_verify32(&check, &zero_point)
}

// ---------------------------------------------------------------------------
// hash_reduce: h = HASH(a || b || c) mod L
// ---------------------------------------------------------------------------

pub(crate) fn hash_reduce(h: &mut [u8; 32], a: &[u8], b: &[u8], c: &[u8]) {
    let mut hash = [0u8; 64];
    let mut ctx = Blake2bCtx {
        hash: [0; 8],
        input_offset: [0; 2],
        input: [0; 16],
        input_idx: 0,
        hash_size: 64,
    };
    crypto_blake2b_init(&mut ctx, 64);
    crypto_blake2b_update(&mut ctx, a);
    crypto_blake2b_update(&mut ctx, b);
    crypto_blake2b_update(&mut ctx, c);
    crypto_blake2b_final(&mut ctx, &mut hash);
    crypto_eddsa_reduce(h, &hash);
    hash.zeroize();
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// `crypto_eddsa_key_pair(secret_key[64], public_key[32], seed[32])`.
pub fn crypto_eddsa_key_pair(
    secret_key: &mut [u8; 64],
    public_key: &mut [u8; 32],
    seed: &mut [u8; 32],
) {
    let mut a = [0u8; 64];
    a[..32].copy_from_slice(seed);
    seed.zeroize();
    secret_key[..32].copy_from_slice(&a[..32]);
    let input = a[..32].to_owned();
    crypto_blake2b(&mut a, 64, &input);
    let mut trim_in = [0u8; 32];
    trim_in.copy_from_slice(&a[..32]);
    crypto_eddsa_trim_scalar(&mut a[..32], &trim_in);
    crypto_eddsa_scalarbase(&mut secret_key[32..64], &a[..32]);
    public_key.copy_from_slice(&secret_key[32..64]);
    a.zeroize();
}

/// `crypto_eddsa_sign(signature[64], secret_key[64], message)`.
pub fn crypto_eddsa_sign(signature: &mut [u8; 64], secret_key: &[u8; 64], message: &[u8]) {
    let mut a = [0u8; 64];
    crypto_blake2b(&mut a, 64, &secret_key[..32]);
    let mut trim_in = [0u8; 32];
    trim_in.copy_from_slice(&a[..32]);
    crypto_eddsa_trim_scalar(&mut a[..32], &trim_in);
    let mut r = [0u8; 32];
    hash_reduce(&mut r, &a[32..64], message, &[]);
    let mut r_enc = [0u8; 32];
    crypto_eddsa_scalarbase(&mut r_enc, &r);
    let mut h = [0u8; 32];
    hash_reduce(&mut h, &r_enc, &secret_key[32..64], message);
    signature[..32].copy_from_slice(&r_enc);
    let mut s_out = [0u8; 32];
    crypto_eddsa_mul_add(&mut s_out, &h, &a[..32], &r);
    signature[32..64].copy_from_slice(&s_out);
    a.zeroize();
    r.zeroize();
}

/// `crypto_eddsa_check(signature[64], public_key[32], message) -> i32`
/// (0 if valid, -1 otherwise).
pub fn crypto_eddsa_check(signature: &[u8; 64], public_key: &[u8; 32], message: &[u8]) -> i32 {
    let mut h = [0u8; 32];
    // Hash only R (the first 32 bytes of the signature), matching the C:
    // hash_reduce(h, signature, 32, public_key, 32, message, message_size).
    hash_reduce(&mut h, &signature[..32], public_key, message);
    crypto_eddsa_check_equation(signature, public_key, &h)
}

/// `[scalar]B` as an extended point (internal helper).
pub(crate) fn ge_scalarmult_base_point(scalar: &[u8; 32]) -> Ge {
    let mut s_scalar = [0u8; 32];
    crypto_eddsa_mul_add(&mut s_scalar, scalar, &HALF_MOD_L, &HALF_ONES);
    let mut p = ge_zero();
    p = lookup_add(p, B_COMB_LOW, &s_scalar, 31);
    p = lookup_add(p, B_COMB_HIGH, &s_scalar, 31 + 128);
    let mut i = 30i32;
    while i >= 0 {
        p = ge_double(p);
        p = lookup_add(p, B_COMB_LOW, &s_scalar, i);
        p = lookup_add(p, B_COMB_HIGH, &s_scalar, i + 128);
        i -= 1;
    }
    s_scalar.zeroize();
    p
}

/// `crypto_eddsa_scalarbase(point[32], scalar[32])`.
pub fn crypto_eddsa_scalarbase(point: &mut [u8], scalar: &[u8]) {
    let point: &mut [u8; 32] = point.try_into().unwrap();
    let scalar: &[u8; 32] = scalar.try_into().unwrap();
    let p = ge_scalarmult_base_point(scalar);
    point.copy_from_slice(&ge_tobytes(&p));
}

/// 1/2 modulo L.
const HALF_MOD_L: [u8; 32] = [
    247, 233, 122, 46, 141, 49, 9, 44, 107, 206, 123, 81, 239, 124, 111, 10, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 8,
];
// (2^256 - 1) / 2 modulo L.
const HALF_ONES: [u8; 32] = [
    142, 74, 204, 70, 186, 24, 118, 107, 184, 231, 190, 57, 250, 173, 119, 99, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 7,
];
