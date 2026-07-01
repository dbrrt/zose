const std = @import("std");
const Shake256 = std.crypto.hash.sha3.Shake256;

/// Ed448 (RFC 8032), built on `std.crypto.ff`'s generic constant-time bignum field
/// arithmetic - Zig's 25519 module is hardcoded to Curve25519's field width/shape and
/// isn't reusable here (different prime, different curve equation, different cofactor).
///
/// Curve constants below were independently verified to satisfy the curve equation
/// programmatically (p, d, base point) before being copied in here.
///
/// IMPORTANT LIMITATION: same as this project's P-521 implementation - point
/// arithmetic here is a plain, non-constant-time affine implementation (branches on
/// scalar bits), unlike std.crypto's audited constant-time Ed25519/X25519. A known
/// side-channel gap for the secret-scalar point multiplication in signing.
const field_bits = 448; // exactly byte-aligned: 56 bytes
pub const FieldModulus = std.crypto.ff.Modulus(field_bits);
pub const Fe = FieldModulus.Fe;

pub const ScalarModulus = std.crypto.ff.Modulus(field_bits);
pub const Scalar = ScalarModulus.Fe;

pub const field_len = 56; // bytes for a bare field element (y, or x)
pub const encoded_len = 57; // bytes for an encoded point/scalar (extra byte carries the x sign bit)
pub const seed_len = 57;
pub const sig_len = 114; // encoded_len(R) + encoded_len(S)

const p_bytes = [56]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
const d_bytes = [56]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x67, 0x56 };
const bx_bytes = [56]u8{ 0x4f, 0x19, 0x70, 0xc6, 0x6b, 0xed, 0x0d, 0xed, 0x22, 0x1d, 0x15, 0xa6, 0x22, 0xbf, 0x36, 0xda, 0x9e, 0x14, 0x65, 0x70, 0x47, 0x0f, 0x17, 0x67, 0xea, 0x6d, 0xe3, 0x24, 0xa3, 0xd3, 0xa4, 0x64, 0x12, 0xae, 0x1a, 0xf7, 0x2a, 0xb6, 0x65, 0x11, 0x43, 0x3b, 0x80, 0xe1, 0x8b, 0x00, 0x93, 0x8e, 0x26, 0x26, 0xa8, 0x2b, 0xc7, 0x0c, 0xc0, 0x5e };
const by_bytes = [56]u8{ 0x69, 0x3f, 0x46, 0x71, 0x6e, 0xb6, 0xbc, 0x24, 0x88, 0x76, 0x20, 0x37, 0x56, 0xc9, 0xc7, 0x62, 0x4b, 0xea, 0x73, 0x73, 0x6c, 0xa3, 0x98, 0x40, 0x87, 0x78, 0x9c, 0x1e, 0x05, 0xa0, 0xc2, 0xd7, 0x3a, 0xd3, 0xff, 0x1c, 0xe6, 0x7c, 0x39, 0xc4, 0xfd, 0xbd, 0x13, 0x2c, 0x4e, 0xd7, 0xc8, 0xad, 0x98, 0x08, 0x79, 0x5b, 0xf2, 0x30, 0xfa, 0x14 };
const l_bytes = [56]u8{ 0x3f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7c, 0xca, 0x23, 0xe9, 0xc4, 0x4e, 0xdb, 0x49, 0xae, 0xd6, 0x36, 0x90, 0x21, 0x6c, 0xc2, 0x72, 0x8d, 0xc5, 0x8f, 0x55, 0x23, 0x78, 0xc2, 0x92, 0xab, 0x58, 0x44, 0xf3 };
const sqrt_exp_bytes = [56]u8{ 0x3f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

pub fn fieldModulus() FieldModulus {
    return FieldModulus.fromBytes(&p_bytes, .big) catch unreachable;
}

pub fn scalarModulus() ScalarModulus {
    return ScalarModulus.fromBytes(&l_bytes, .big) catch unreachable;
}

fn curveD(m: FieldModulus) Fe {
    return Fe.fromBytes(m, &d_bytes, .big) catch unreachable;
}

fn subConst(bytes_in: [56]u8, amount: u16) [56]u8 {
    var out = bytes_in;
    var borrow: u16 = amount;
    var i: usize = out.len;
    while (borrow > 0) {
        i -= 1;
        const cur: u16 = out[i];
        if (cur >= borrow) {
            out[i] = @intCast(cur - borrow);
            borrow = 0;
        } else {
            out[i] = @intCast(cur + 256 - borrow);
            borrow = 1;
        }
    }
    return out;
}

pub fn inverseModP(m: FieldModulus, a: Fe) Fe {
    const exp_bytes = subConst(p_bytes, 2);
    const exp = Fe.fromBytes(m, &exp_bytes, .big) catch unreachable;
    return m.pow(a, exp) catch unreachable;
}

fn inverseModL(m: ScalarModulus, a: Scalar) Scalar {
    const exp_bytes = subConst(l_bytes, 2);
    const exp = Scalar.fromBytes(m, &exp_bytes, .big) catch unreachable;
    return m.pow(a, exp) catch unreachable;
}

/// Little-endian byte-array reversal helper: std.crypto.ff is big-endian internally,
/// but Ed448 (like Ed25519/X25519) encodes points and scalars little-endian.
fn reversed(comptime len: usize, bytes: [len]u8) [len]u8 {
    var out: [len]u8 = undefined;
    for (0..len) |i| out[i] = bytes[len - 1 - i];
    return out;
}

pub const Point = struct {
    x: Fe,
    y: Fe,

    pub fn identity() Point {
        const m = fieldModulus();
        return .{ .x = m.zero, .y = m.one() };
    }

    fn isOnCurve(self: Point) bool {
        const m = fieldModulus();
        const x2 = m.sq(self.x);
        const y2 = m.sq(self.y);
        const lhs = m.add(x2, y2);
        const rhs = m.add(m.one(), m.mul(curveD(m), m.mul(x2, y2)));
        return lhs.eql(rhs);
    }

    /// Unified Edwards addition (a=1) - also correct for doubling (P == Q).
    pub fn add(self: Point, other: Point) Point {
        const m = fieldModulus();
        const d = curveD(m);
        const x1y2 = m.mul(self.x, other.y);
        const y1x2 = m.mul(self.y, other.x);
        const y1y2 = m.mul(self.y, other.y);
        const x1x2 = m.mul(self.x, other.x);
        const dxy = m.mul(d, m.mul(x1x2, y1y2));

        const x3 = m.mul(m.add(x1y2, y1x2), inverseModP(m, m.add(m.one(), dxy)));
        const y3 = m.mul(m.sub(y1y2, x1x2), inverseModP(m, m.sub(m.one(), dxy)));
        return .{ .x = x3, .y = y3 };
    }

    /// Scalar multiplication via plain double-and-add. NOT constant-time (see module doc).
    pub fn mulScalar(self: Point, scalar_bytes_le: [field_len]u8) Point {
        var result = Point.identity();
        var addend = self;
        for (0..scalar_bytes_le.len) |i| {
            const byte = scalar_bytes_le[i];
            var bit: u3 = 0;
            while (true) : (bit += 1) {
                if ((byte >> bit) & 1 == 1) result = result.add(addend);
                addend = addend.add(addend);
                if (bit == 7) break;
            }
        }
        return result;
    }

    pub fn encode(self: Point) [encoded_len]u8 {
        var y_be: [field_len]u8 = undefined;
        self.y.toBytes(&y_be, .big) catch unreachable;
        var out: [encoded_len]u8 = undefined;
        @memcpy(out[0..field_len], &reversed(field_len, y_be));
        var x_be: [field_len]u8 = undefined;
        self.x.toBytes(&x_be, .big) catch unreachable;
        out[field_len] = (x_be[field_len - 1] & 1) << 7;
        return out;
    }

    pub fn decode(bytes: [encoded_len]u8) !Point {
        const m = fieldModulus();
        if (bytes[field_len] & 0x7F != 0) return error.InvalidEncoding; // only bit 7 may be set
        const sign_bit: u1 = @intCast((bytes[field_len] >> 7) & 1);

        const y_be = reversed(field_len, bytes[0..field_len].*);
        const y = Fe.fromBytes(m, &y_be, .big) catch return error.InvalidEncoding;

        const y2 = m.sq(y);
        const u = m.sub(m.one(), y2); // 1 - y^2
        const v = m.sub(m.one(), m.mul(curveD(m), y2)); // 1 - d*y^2
        const v_inv = inverseModP(m, v);
        const x2 = m.mul(u, v_inv);

        const sqrt_exp = Fe.fromBytes(m, &sqrt_exp_bytes, .big) catch unreachable;
        var x = m.pow(x2, sqrt_exp) catch unreachable;
        if (!m.mul(x, x).eql(x2)) return error.InvalidEncoding; // x2 was not a quadratic residue

        var x_be: [field_len]u8 = undefined;
        x.toBytes(&x_be, .big) catch unreachable;
        const x_is_odd: u1 = @intCast(x_be[field_len - 1] & 1);
        if (x.isZero() and sign_bit == 1) return error.InvalidEncoding;
        if (x_is_odd != sign_bit) {
            x = m.sub(m.zero, x);
        }

        const point: Point = .{ .x = x, .y = y };
        if (!point.isOnCurve()) return error.InvalidEncoding;
        return point;
    }
};

pub fn basePoint() Point {
    const m = fieldModulus();
    return .{
        .x = Fe.fromBytes(m, &bx_bytes, .big) catch unreachable,
        .y = Fe.fromBytes(m, &by_bytes, .big) catch unreachable,
    };
}

/// RFC 8032 SS5.2.5 key expansion: SHAKE256(seed, 114), pruned into a clamped scalar
/// (used directly as the private multiplier, not further reduced mod L) and a prefix
/// used as the deterministic-nonce derivation key.
fn expandSeed(seed: [seed_len]u8) struct { scalar_le: [field_len]u8, prefix: [57]u8 } {
    var h: [114]u8 = undefined;
    var shake = Shake256.init(.{});
    shake.update(&seed);
    shake.squeeze(&h);

    var s = h[0..57].*;
    s[0] &= 0xFC;
    s[55] |= 0x80;
    s[56] = 0x00;

    return .{ .scalar_le = s[0..field_len].*, .prefix = h[57..114].* };
}

/// RFC 8032 dom4(F, C) prefix for Ed448, with an empty context (JOSE's "EdDSA" alg
/// doesn't carry a context string) and F=0 (pure EdDSA, not "Ed448ph").
const dom4_prefix = "SigEd448" ++ [_]u8{ 0x00, 0x00 };

fn hashToScalar(m: ScalarModulus, parts: []const []const u8) Scalar {
    var h: [114]u8 = undefined;
    var shake = Shake256.init(.{});
    for (parts) |part| shake.update(part);
    shake.squeeze(&h);

    // h is a 114-byte little-endian integer; reduce mod L via std.crypto.ff's Uint,
    // which is happy to parse an over-wide byte string directly with fromBytes if it
    // fits max_bits, then modulus.reduce() brings it into range.
    const FullUint = std.crypto.ff.Uint(912); // 114 bytes = 912 bits, comfortably >= field_bits
    var h_be: [114]u8 = undefined;
    for (0..114) |i| h_be[i] = h[113 - i];
    const wide = FullUint.fromBytes(&h_be, .big) catch unreachable;
    return m.reduce(wide);
}

pub fn publicKeyFromSeed(seed: [seed_len]u8) [encoded_len]u8 {
    const expanded = expandSeed(seed);
    const a_point = basePoint().mulScalar(expanded.scalar_le);
    return a_point.encode();
}

/// Pure EdDSA (Ed448, not Ed448ph) signing per RFC 8032 SS5.2.6, empty context.
pub fn sign(seed: [seed_len]u8, message: []const u8) [sig_len]u8 {
    const expanded = expandSeed(seed);
    const a_point = basePoint().mulScalar(expanded.scalar_le);
    const a_encoded = a_point.encode();

    const sm = scalarModulus();
    const r = hashToScalar(sm, &.{ dom4_prefix, &expanded.prefix, message });

    var r_bytes_be: [field_len]u8 = undefined;
    r.toBytes(&r_bytes_be, .big) catch unreachable;
    const r_bytes_le = reversed(field_len, r_bytes_be);
    const r_point = basePoint().mulScalar(r_bytes_le);
    const r_encoded = r_point.encode();

    const k = hashToScalar(sm, &.{ dom4_prefix, &r_encoded, &a_encoded, message });
    // The clamped scalar's high bit is forced to 1 (RFC 8032 SS5.2.5 pruning), so its
    // value can exceed L - reduce via the raw Uint rather than Scalar.fromBytes, which
    // would reject it as non-canonical.
    const a_scalar = sm.reduce((std.crypto.ff.Uint(field_bits).fromBytes(&reversed(field_len, expanded.scalar_le), .big) catch unreachable));
    const s = sm.add(r, sm.mul(k, a_scalar));

    var s_bytes_be: [field_len]u8 = undefined;
    s.toBytes(&s_bytes_be, .big) catch unreachable;
    const s_bytes_le = reversed(field_len, s_bytes_be);

    var sig: [sig_len]u8 = undefined;
    @memcpy(sig[0..encoded_len], &r_encoded);
    @memcpy(sig[encoded_len..][0..field_len], &s_bytes_le);
    sig[sig_len - 1] = 0;
    return sig;
}

pub fn verify(sig: [sig_len]u8, public_key: [encoded_len]u8, message: []const u8) !void {
    const r_encoded = sig[0..encoded_len].*;
    const r_point = try Point.decode(r_encoded);

    if (sig[sig_len - 1] != 0) return error.InvalidSignature;
    const s_bytes_le = sig[encoded_len..][0..field_len].*;
    const sm = scalarModulus();
    const s = Scalar.fromBytes(sm, &reversed(field_len, s_bytes_le), .big) catch return error.InvalidSignature;

    const a_point = try Point.decode(public_key);
    const k = hashToScalar(sm, &.{ dom4_prefix, &r_encoded, &public_key, message });

    var s_bytes_be: [field_len]u8 = undefined;
    s.toBytes(&s_bytes_be, .big) catch unreachable;
    const lhs = basePoint().mulScalar(reversed(field_len, s_bytes_be));

    var k_bytes_be: [field_len]u8 = undefined;
    k.toBytes(&k_bytes_be, .big) catch unreachable;
    const rhs = r_point.add(a_point.mulScalar(reversed(field_len, k_bytes_be)));

    if (!lhs.x.eql(rhs.x) or !lhs.y.eql(rhs.y)) return error.InvalidSignature;
}

test "base point satisfies the curve equation" {
    try std.testing.expect(basePoint().isOnCurve());
}

test "point encode/decode round trip for the base point" {
    const g = basePoint();
    const encoded = g.encode();
    const decoded = try Point.decode(encoded);
    try std.testing.expect(decoded.x.eql(g.x));
    try std.testing.expect(decoded.y.eql(g.y));
}

test "double-and-add scalar mult by 1 returns the same point" {
    const g = basePoint();
    var one_le = [_]u8{0} ** field_len;
    one_le[0] = 1;
    const p1 = g.mulScalar(one_le);
    try std.testing.expect(p1.x.eql(g.x));
    try std.testing.expect(p1.y.eql(g.y));
}

test "sign/verify self round trip" {
    const seed = [_]u8{0x42} ** seed_len;
    const pubkey = publicKeyFromSeed(seed);
    const message = "hello ed448";

    const sig = sign(seed, message);
    try verify(sig, pubkey, message);

    // Flip a bit in S (not R, which is point-encoded and could instead trigger
    // InvalidEncoding rather than a signature mismatch - both are rejections, but this
    // specifically exercises the "valid encoding, wrong value" path).
    var tampered = sig;
    tampered[encoded_len] ^= 1;
    try std.testing.expectError(error.InvalidSignature, verify(tampered, pubkey, message));
}

test "cross-validate against a real Ed448 key/signature from node:crypto" {
    const real_pub = [_]u8{ 0x93, 0x04, 0xf7, 0xa3, 0xb2, 0xca, 0x36, 0x0e, 0x34, 0x61, 0xe3, 0x90, 0x09, 0x32, 0x48, 0x48, 0x3d, 0x26, 0xf3, 0xc4, 0xe3, 0x78, 0xff, 0x46, 0x94, 0xc5, 0xe8, 0x85, 0x29, 0x7e, 0x1a, 0xb9, 0xae, 0x6a, 0x22, 0xf9, 0xe6, 0x6e, 0xe9, 0x25, 0xa9, 0x1b, 0xb4, 0x8a, 0x5f, 0xc2, 0x37, 0x54, 0x14, 0x4e, 0x7b, 0xc8, 0x91, 0x3f, 0x06, 0xa4, 0x00 };
    const real_seed = [_]u8{ 0x7c, 0x23, 0x0b, 0xa4, 0xfe, 0x8c, 0x2a, 0x13, 0x33, 0xf4, 0x27, 0xb8, 0x82, 0x1b, 0x4b, 0x2b, 0xc4, 0x28, 0x1a, 0xa8, 0xa7, 0x91, 0x2b, 0x95, 0x67, 0x8b, 0x62, 0x43, 0xa3, 0xbc, 0xad, 0xe2, 0xd3, 0x52, 0x62, 0x99, 0x3b, 0x6e, 0x92, 0x10, 0x6f, 0x55, 0x48, 0x97, 0x15, 0x1c, 0xdb, 0xe2, 0xf4, 0xc0, 0x00, 0x04, 0x0b, 0x59, 0xc9, 0x2c, 0x5d };
    const real_sig = [_]u8{ 0x76, 0xd6, 0xb1, 0xda, 0xf6, 0xc3, 0xf0, 0x21, 0xbc, 0xdf, 0xc8, 0x98, 0x76, 0x66, 0x67, 0xda, 0x86, 0x77, 0x51, 0xcb, 0x56, 0xf7, 0x9e, 0xbc, 0xf1, 0xf2, 0x61, 0x63, 0xca, 0xdd, 0x1c, 0x87, 0xa5, 0xf7, 0x70, 0xfe, 0x8f, 0x06, 0x5d, 0x87, 0x45, 0x54, 0xc1, 0x52, 0x2b, 0xb4, 0xe8, 0x44, 0x5b, 0x27, 0x37, 0xd8, 0x28, 0xc8, 0xc4, 0xa6, 0x80, 0x24, 0x16, 0xef, 0xaf, 0x80, 0xd3, 0xec, 0xce, 0x64, 0xc9, 0xe3, 0xc4, 0x9d, 0x65, 0x0b, 0x81, 0xcd, 0x53, 0x6e, 0x46, 0xf1, 0x0e, 0x26, 0xc5, 0x93, 0x62, 0xa9, 0x97, 0xb7, 0x8b, 0x9b, 0x67, 0xe6, 0x2e, 0x13, 0xf0, 0x29, 0xfa, 0x13, 0x97, 0xe2, 0xc6, 0x0c, 0x80, 0x31, 0x85, 0x78, 0xae, 0x23, 0xf8, 0x53, 0xa2, 0xcc, 0x31, 0x9b, 0x10, 0x00 };
    const message = "hello ed448 cross validation";

    // 1. our key derivation matches the real public key.
    const derived_pub = publicKeyFromSeed(real_seed);
    try std.testing.expectEqualSlices(u8, &real_pub, &derived_pub);

    // 2. we can verify node's real signature.
    try verify(real_sig, real_pub, message);

    // 3. our own signing with the same seed produces the exact same signature (Ed448 is deterministic).
    const our_sig = sign(real_seed, message);
    try std.testing.expectEqualSlices(u8, &real_sig, &our_sig);
}
