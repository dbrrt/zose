const std = @import("std");
const ed448 = @import("ed448.zig");

/// X448 Diffie-Hellman (RFC 7748), the Montgomery-curve counterpart to Ed448, over the
/// same prime p = 2^448 - 2^224 - 1 - reuses ed448.zig's field arithmetic directly.
const FieldModulus = ed448.FieldModulus;
const Fe = ed448.Fe;
const fieldModulus = ed448.fieldModulus;
const inverseModP = ed448.inverseModP;

pub const field_len = 56;

pub const Error = error{
    /// The peer's u-coordinate was not a canonical field element (u >= p).
    NonCanonicalInput,
    /// The computed shared secret was all-zero, i.e. the peer supplied a low-order
    /// point. RFC 7748 §6.1 requires aborting rather than using a predictable secret.
    IdentityElement,
};

/// a24 = (A-2)/4 where A=156326 is the Montgomery curve coefficient (RFC 7748 SS5).
const a24: u32 = 39081;

fn clampScalar(k_in: [field_len]u8) [field_len]u8 {
    var k = k_in;
    k[0] &= 0xFC;
    k[field_len - 1] |= 0x80;
    return k;
}

/// Constant-time conditional swap of two field elements (RFC 7748's `cswap`). Selects
/// with field arithmetic rather than a branch on the secret `swap` bit: with
/// `t = swap·(a − b)`, `a − t` and `b + t` exchange a and b iff swap == 1. All three
/// operations (`fromPrimitive`, `sub`, `mul`, `add`) are constant-time in std.crypto.ff,
/// so the scalar bit never influences control flow or memory-access patterns.
fn cswap(m: FieldModulus, swap: u1, a: *Fe, b: *Fe) void {
    const s = Fe.fromPrimitive(u1, m, swap) catch unreachable; // 0 or 1 as a field element
    const t = m.mul(s, m.sub(a.*, b.*));
    a.* = m.sub(a.*, t);
    b.* = m.add(b.*, t);
}

/// RFC 7748 §5 Montgomery ladder. `u_bytes`/`k_bytes` and the result are little-endian,
/// matching RFC 7748's encoding. The ladder is constant-time with respect to the scalar:
/// the only scalar-dependent step is the conditional swap, which uses `cswap` above, and
/// every field operation in std.crypto.ff is itself constant-time.
pub fn scalarmult(k_bytes: [field_len]u8, u_bytes: [field_len]u8) Error![field_len]u8 {
    const m = fieldModulus();
    const k = clampScalar(k_bytes);

    var u_be: [field_len]u8 = undefined;
    for (0..field_len) |i| u_be[i] = u_bytes[field_len - 1 - i];
    // A non-canonical u (>= p) is rejected rather than silently coerced to zero, which
    // would otherwise produce a degenerate all-zero shared secret (RFC 7748 §5).
    const x1 = Fe.fromBytes(m, &u_be, .big) catch return Error.NonCanonicalInput;

    var x2 = m.one();
    var z2 = m.zero;
    var x3 = x1;
    var z3 = m.one();
    var swap: u1 = 0;

    var t: usize = 448;
    while (t > 0) {
        t -= 1;
        const byte = k[t / 8]; // k is little-endian: k[0] holds the least-significant byte
        const kt: u1 = @intCast((byte >> @intCast(t % 8)) & 1);
        swap ^= kt;
        cswap(m, swap, &x2, &x3);
        cswap(m, swap, &z2, &z3);
        swap = kt;

        const a = m.add(x2, z2);
        const aa = m.sq(a);
        const b = m.sub(x2, z2);
        const bb = m.sq(b);
        const e = m.sub(aa, bb);
        const c = m.add(x3, z3);
        const d = m.sub(x3, z3);
        const da = m.mul(d, a);
        const cb = m.mul(c, b);
        x3 = m.sq(m.add(da, cb));
        z3 = m.mul(x1, m.sq(m.sub(da, cb)));
        x2 = m.mul(aa, bb);
        const a24_fe = Fe.fromPrimitive(u32, m, a24) catch unreachable;
        z2 = m.mul(e, m.add(aa, m.mul(a24_fe, e)));
    }
    cswap(m, swap, &x2, &x3);
    cswap(m, swap, &z2, &z3);

    const result = m.mul(x2, inverseModP(m, z2));
    var result_be: [field_len]u8 = undefined;
    result.toBytes(&result_be, .big) catch unreachable;
    var out: [field_len]u8 = undefined;
    for (0..field_len) |i| out[i] = result_be[field_len - 1 - i];

    // RFC 7748 §6.1: abort if the shared secret is all-zero (peer sent a low-order
    // point). Fold all bytes together so the check itself is value-independent.
    var acc: u8 = 0;
    for (out) |b| acc |= b;
    if (acc == 0) return Error.IdentityElement;

    return out;
}

/// Base point u=5, per RFC 7748.
pub fn basePointBytes() [field_len]u8 {
    var out = [_]u8{0} ** field_len;
    out[0] = 5;
    return out;
}

pub fn publicKeyFromScalar(k_bytes: [field_len]u8) [field_len]u8 {
    // The base point (u=5) is canonical and full-order, so neither error is reachable
    // for a fixed valid generator regardless of the scalar.
    return scalarmult(k_bytes, basePointBytes()) catch unreachable;
}

test "different scalars produce different public keys" {
    // Differ in byte 1 (not byte 0), since clamping clears the low 2 bits of byte 0.
    var k1 = [_]u8{0} ** field_len;
    k1[1] = 0x10;
    var k2 = [_]u8{0} ** field_len;
    k2[1] = 0x20;
    const p1 = publicKeyFromScalar(k1);
    const p2 = publicKeyFromScalar(k2);
    try std.testing.expect(!std.mem.eql(u8, &p1, &p2));
}

test "DH agreement: both sides compute the same shared secret" {
    const alice_priv = [_]u8{0x11} ** field_len;
    const bob_priv = [_]u8{0x22} ** field_len;

    const alice_pub = publicKeyFromScalar(alice_priv);
    const bob_pub = publicKeyFromScalar(bob_priv);

    const shared_a = try scalarmult(alice_priv, bob_pub);
    const shared_b = try scalarmult(bob_priv, alice_pub);
    try std.testing.expectEqualSlices(u8, &shared_a, &shared_b);
}

test "low-order u=0 is rejected as identity element" {
    // u = 0 is a low-order point; the ladder yields an all-zero secret, which RFC 7748
    // requires us to reject rather than return.
    const priv = [_]u8{0x33} ** field_len;
    const zero_u = [_]u8{0} ** field_len;
    try std.testing.expectError(Error.IdentityElement, scalarmult(priv, zero_u));
}

test "cross-validate against a real X448 key pair from node:crypto" {
    const real_pub = [_]u8{ 0x65, 0x8f, 0x6e, 0xe3, 0xb0, 0xd0, 0x48, 0x49, 0x66, 0xcd, 0xc7, 0x1e, 0x80, 0x2e, 0x46, 0x2d, 0x72, 0x9b, 0xb2, 0x45, 0x19, 0xdc, 0xf2, 0xe3, 0x88, 0x5f, 0x1c, 0x3f, 0x71, 0xbe, 0xb8, 0x2f, 0x6d, 0xd4, 0x78, 0x83, 0x13, 0x4a, 0xb8, 0x73, 0x4c, 0xc3, 0x48, 0xef, 0xe5, 0xea, 0x61, 0xf4, 0xd4, 0xe6, 0xf4, 0xe9, 0x9d, 0x77, 0x31, 0xa9 };
    const real_priv = [_]u8{ 0xc4, 0xca, 0x4a, 0x8a, 0xb6, 0xd8, 0x6e, 0x8e, 0xc4, 0xd3, 0x43, 0x26, 0xd2, 0x97, 0xd2, 0xff, 0xb9, 0xbd, 0xe4, 0x28, 0xa8, 0xb7, 0x04, 0x46, 0xfe, 0xab, 0xa9, 0xf2, 0x38, 0xae, 0xe9, 0x1b, 0x9b, 0x4b, 0x47, 0x93, 0x54, 0x3c, 0x76, 0xe0, 0x69, 0xa7, 0x9c, 0x4f, 0xe4, 0x56, 0xb2, 0x8a, 0x92, 0x93, 0x5e, 0xca, 0x2c, 0xf3, 0x81, 0xc0 };

    const derived_pub = publicKeyFromScalar(real_priv);
    try std.testing.expectEqualSlices(u8, &real_pub, &derived_pub);
}
