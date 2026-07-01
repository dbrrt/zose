const std = @import("std");

/// NIST P-521 (secp521r1), built on `std.crypto.ff`'s generic constant-time bignum
/// field arithmetic (the same primitive our RSA implementation uses) rather than a
/// dedicated Fiat-crypto-generated field like std.crypto's own P-256/P-384. Curve
/// constants below were independently verified against `openssl ecparam -name
/// secp521r1 -param_enc explicit -text` (not transcribed from memory). The base
/// point was checked to satisfy the curve equation programmatically before being
/// copied in here.
///
/// IMPORTANT LIMITATION: unlike this project's other curves (which reuse std.crypto's
/// audited, constant-time pcurves/25519 code), the point arithmetic here (add/double/
/// scalar multiplication) is a plain, non-constant-time implementation: it branches on
/// scalar bits and on point-at-infinity/doubling-vs-addition cases. That is a known
/// side-channel gap for ECDSA's secret-nonce scalar multiplication - tracked, not
/// resolved. Field arithmetic itself (`std.crypto.ff`) is constant-time.
///
/// `field_modulus()`/`curveB()` are plain functions rather than comptime constants:
/// constructing a `std.crypto.ff.Modulus` involves a Montgomery-form setup loop whose
/// iteration count depends on the field width, which blows the default comptime
/// branch quota if forced to evaluate at comptime. Computing them at runtime (each
/// call - a few hundred cheap word ops) sidesteps that entirely.
const field_bits = 528; // 66 bytes; smallest byte-aligned bound >= 521
pub const FieldModulus = std.crypto.ff.Modulus(field_bits);
pub const Fe = FieldModulus.Fe;

pub const ScalarModulus = std.crypto.ff.Modulus(field_bits);
pub const Scalar = ScalarModulus.Fe;

pub const coord_len = 66;
pub const scalar_len = 66;

const p_bytes = [66]u8{ 0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
const b_bytes = [66]u8{ 0x00, 0x51, 0x95, 0x3e, 0xb9, 0x61, 0x8e, 0x1c, 0x9a, 0x1f, 0x92, 0x9a, 0x21, 0xa0, 0xb6, 0x85, 0x40, 0xee, 0xa2, 0xda, 0x72, 0x5b, 0x99, 0xb3, 0x15, 0xf3, 0xb8, 0xb4, 0x89, 0x91, 0x8e, 0xf1, 0x09, 0xe1, 0x56, 0x19, 0x39, 0x51, 0xec, 0x7e, 0x93, 0x7b, 0x16, 0x52, 0xc0, 0xbd, 0x3b, 0xb1, 0xbf, 0x07, 0x35, 0x73, 0xdf, 0x88, 0x3d, 0x2c, 0x34, 0xf1, 0xef, 0x45, 0x1f, 0xd4, 0x6b, 0x50, 0x3f, 0x00 };
const n_bytes = [66]u8{ 0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfa, 0x51, 0x86, 0x87, 0x83, 0xbf, 0x2f, 0x96, 0x6b, 0x7f, 0xcc, 0x01, 0x48, 0xf7, 0x09, 0xa5, 0xd0, 0x3b, 0xb5, 0xc9, 0xb8, 0x89, 0x9c, 0x47, 0xae, 0xbb, 0x6f, 0xb7, 0x1e, 0x91, 0x38, 0x64, 0x09 };
const gx_bytes = [66]u8{ 0x00, 0xc6, 0x85, 0x8e, 0x06, 0xb7, 0x04, 0x04, 0xe9, 0xcd, 0x9e, 0x3e, 0xcb, 0x66, 0x23, 0x95, 0xb4, 0x42, 0x9c, 0x64, 0x81, 0x39, 0x05, 0x3f, 0xb5, 0x21, 0xf8, 0x28, 0xaf, 0x60, 0x6b, 0x4d, 0x3d, 0xba, 0xa1, 0x4b, 0x5e, 0x77, 0xef, 0xe7, 0x59, 0x28, 0xfe, 0x1d, 0xc1, 0x27, 0xa2, 0xff, 0xa8, 0xde, 0x33, 0x48, 0xb3, 0xc1, 0x85, 0x6a, 0x42, 0x9b, 0xf9, 0x7e, 0x7e, 0x31, 0xc2, 0xe5, 0xbd, 0x66 };
const gy_bytes = [66]u8{ 0x01, 0x18, 0x39, 0x29, 0x6a, 0x78, 0x9a, 0x3b, 0xc0, 0x04, 0x5c, 0x8a, 0x5f, 0xb4, 0x2c, 0x7d, 0x1b, 0xd9, 0x98, 0xf5, 0x44, 0x49, 0x57, 0x9b, 0x44, 0x68, 0x17, 0xaf, 0xbd, 0x17, 0x27, 0x3e, 0x66, 0x2c, 0x97, 0xee, 0x72, 0x99, 0x5e, 0xf4, 0x26, 0x40, 0xc5, 0x50, 0xb9, 0x01, 0x3f, 0xad, 0x07, 0x61, 0x35, 0x3c, 0x70, 0x86, 0xa2, 0x72, 0xc2, 0x40, 0x88, 0xbe, 0x94, 0x76, 0x9f, 0xd1, 0x66, 0x50 };

pub fn fieldModulus() FieldModulus {
    return FieldModulus.fromBytes(&p_bytes, .big) catch unreachable;
}

pub fn scalarModulus() ScalarModulus {
    return ScalarModulus.fromBytes(&n_bytes, .big) catch unreachable;
}

fn curveB(m: FieldModulus) Fe {
    return Fe.fromBytes(m, &b_bytes, .big) catch unreachable;
}

pub const Point = struct {
    x: Fe,
    y: Fe,
    is_infinity: bool,

    pub fn infinity() Point {
        const m = fieldModulus();
        return .{ .x = m.zero, .y = m.zero, .is_infinity = true };
    }

    pub fn fromAffineBytes(x_bytes: [coord_len]u8, y_bytes: [coord_len]u8) !Point {
        const m = fieldModulus();
        const x = try Fe.fromBytes(m, &x_bytes, .big);
        const y = try Fe.fromBytes(m, &y_bytes, .big);
        const p: Point = .{ .x = x, .y = y, .is_infinity = false };
        if (!p.isOnCurve()) return error.NotOnCurve;
        return p;
    }

    pub fn toAffineBytes(self: Point) !struct { x: [coord_len]u8, y: [coord_len]u8 } {
        if (self.is_infinity) return error.IdentityElement;
        var out: struct { x: [coord_len]u8, y: [coord_len]u8 } = undefined;
        try self.x.toBytes(&out.x, .big);
        try self.y.toBytes(&out.y, .big);
        return out;
    }

    fn isOnCurve(self: Point) bool {
        if (self.is_infinity) return true;
        const m = fieldModulus();
        const lhs = m.sq(self.y);
        // x^3 - 3x + b
        var rhs = m.mul(m.sq(self.x), self.x);
        const three_x = m.add(m.add(self.x, self.x), self.x);
        rhs = m.sub(rhs, three_x);
        rhs = m.add(rhs, curveB(m));
        return lhs.eql(rhs);
    }

    fn inverseModP(m: FieldModulus, a: Fe) Fe {
        // Fermat's little theorem: a^(p-2) mod p. Exponent is public (fixed, not secret).
        var p_minus_2_bytes = p_bytes;
        var borrow: u16 = 2;
        var i: usize = p_minus_2_bytes.len;
        while (borrow > 0) {
            i -= 1;
            const cur: u16 = p_minus_2_bytes[i];
            if (cur >= borrow) {
                p_minus_2_bytes[i] = @intCast(cur - borrow);
                borrow = 0;
            } else {
                p_minus_2_bytes[i] = @intCast(cur + 256 - borrow);
                borrow = 1;
            }
        }
        const exp = Fe.fromBytes(m, &p_minus_2_bytes, .big) catch unreachable;
        return m.pow(a, exp) catch unreachable;
    }

    pub fn double(self: Point) Point {
        if (self.is_infinity) return self;
        const m = fieldModulus();
        if (self.y.isZero()) return Point.infinity();

        // lambda = (3x^2 - 3) / (2y)   [a = -3]
        const three_x2 = m.add(m.add(m.sq(self.x), m.sq(self.x)), m.sq(self.x));
        const num = m.sub(three_x2, m.add(m.add(m.one(), m.one()), m.one()));
        const two_y = m.add(self.y, self.y);
        const lambda = m.mul(num, inverseModP(m, two_y));

        const x3 = m.sub(m.sub(m.sq(lambda), self.x), self.x);
        const y3 = m.sub(m.mul(lambda, m.sub(self.x, x3)), self.y);
        return .{ .x = x3, .y = y3, .is_infinity = false };
    }

    pub fn add(self: Point, other: Point) Point {
        if (self.is_infinity) return other;
        if (other.is_infinity) return self;
        const m = fieldModulus();
        if (self.x.eql(other.x)) {
            if (self.y.eql(other.y)) return self.double();
            return Point.infinity(); // P + (-P)
        }

        const num = m.sub(other.y, self.y);
        const den = m.sub(other.x, self.x);
        const lambda = m.mul(num, inverseModP(m, den));

        const x3 = m.sub(m.sub(m.sq(lambda), self.x), other.x);
        const y3 = m.sub(m.mul(lambda, m.sub(self.x, x3)), self.y);
        return .{ .x = x3, .y = y3, .is_infinity = false };
    }

    /// Scalar multiplication via plain double-and-add. NOT constant-time (see module doc).
    pub fn mulScalar(self: Point, scalar_bytes: [scalar_len]u8) Point {
        var result = Point.infinity();
        var addend = self;
        for (0..scalar_bytes.len) |byte_idx_from_end| {
            const byte = scalar_bytes[scalar_bytes.len - 1 - byte_idx_from_end];
            var bit: u3 = 0;
            while (true) : (bit += 1) {
                if ((byte >> bit) & 1 == 1) result = result.add(addend);
                addend = addend.double();
                if (bit == 7) break;
            }
        }
        return result;
    }
};

pub fn basePoint() Point {
    const m = fieldModulus();
    return .{
        .x = Fe.fromBytes(m, &gx_bytes, .big) catch unreachable,
        .y = Fe.fromBytes(m, &gy_bytes, .big) catch unreachable,
        .is_infinity = false,
    };
}

fn subConst(bytes_in: [66]u8, amount: u16) [66]u8 {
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

fn inverseModN(m: ScalarModulus, a: Scalar) Scalar {
    // Fermat's little theorem: a^(n-2) mod n. Exponent is public.
    const exp_bytes = subConst(n_bytes, 2);
    const exp = Scalar.fromBytes(m, &exp_bytes, .big) catch unreachable;
    return m.pow(a, exp) catch unreachable;
}

/// Digest (64 bytes, e.g. SHA-512) zero-padded to a scalar-sized, always-canonical
/// value: 512 bits fits comfortably under n's 521 bits, so no further reduction needed.
fn digestToScalar(m: ScalarModulus, digest: [64]u8) Scalar {
    var z_bytes: [scalar_len]u8 = [_]u8{0} ** scalar_len;
    @memcpy(z_bytes[scalar_len - 64 ..], &digest);
    return Scalar.fromBytes(m, &z_bytes, .big) catch unreachable;
}

/// ECDSA signature over P-521, raw R||S encoding (RFC 7518 SS3.4), each 66 bytes.
pub const Signature = struct {
    r: [scalar_len]u8,
    s: [scalar_len]u8,
};

/// Signs a pre-computed digest (SHA-512 for ES512) with a P-521 private scalar.
/// `io` supplies the per-signature random nonce k.
pub fn sign(io: std.Io, d_bytes: [scalar_len]u8, digest: [64]u8) !Signature {
    const sm = scalarModulus();
    const d = try Scalar.fromBytes(sm, &d_bytes, .big);
    const z = digestToScalar(sm, digest);

    while (true) {
        var k_bytes: [scalar_len]u8 = undefined;
        std.Io.random(io, &k_bytes);
        k_bytes[0] &= 0x01; // keep well within the field's byte capacity; canonical check below still applies
        const k = Scalar.fromBytes(sm, &k_bytes, .big) catch continue;
        if (k.isZero()) continue;

        const g = basePoint();
        const r_point = g.mulScalar(k_bytes);
        if (r_point.is_infinity) continue;

        const r = sm.reduce(r_point.x.v);
        if (r.isZero()) continue;

        const k_inv = inverseModN(sm, k);
        const rd = sm.mul(r, d);
        const s = sm.mul(k_inv, sm.add(z, rd));
        if (s.isZero()) continue;

        var sig: Signature = undefined;
        try r.toBytes(&sig.r, .big);
        try s.toBytes(&sig.s, .big);
        return sig;
    }
}

/// Verifies a P-521 ECDSA signature over a pre-computed digest (SHA-512 for ES512).
pub fn verify(sig: Signature, x_bytes: [coord_len]u8, y_bytes: [coord_len]u8, digest: [64]u8) !void {
    const sm = scalarModulus();
    const r = Scalar.fromBytes(sm, &sig.r, .big) catch return error.InvalidSignature;
    const s = Scalar.fromBytes(sm, &sig.s, .big) catch return error.InvalidSignature;
    if (r.isZero() or s.isZero()) return error.InvalidSignature;

    const q = try Point.fromAffineBytes(x_bytes, y_bytes);
    const z = digestToScalar(sm, digest);

    const s_inv = inverseModN(sm, s);
    const uu1 = sm.mul(z, s_inv);
    const uu2 = sm.mul(r, s_inv);

    var u1_bytes: [scalar_len]u8 = undefined;
    try uu1.toBytes(&u1_bytes, .big);
    var u2_bytes: [scalar_len]u8 = undefined;
    try uu2.toBytes(&u2_bytes, .big);

    const g = basePoint();
    const point = g.mulScalar(u1_bytes).add(q.mulScalar(u2_bytes));
    if (point.is_infinity) return error.InvalidSignature;

    const v = sm.reduce(point.x.v);
    if (!v.eql(r)) return error.InvalidSignature;
}

test "base point satisfies the curve equation" {
    try std.testing.expect(basePoint().isOnCurve());
}

test "point doubling and addition agree (2G via double == G+G via add)" {
    const g = basePoint();
    const doubled = g.double();
    const added = g.add(g);
    try std.testing.expect(doubled.x.eql(added.x));
    try std.testing.expect(doubled.y.eql(added.y));
    try std.testing.expect(doubled.isOnCurve());
}

test "scalar mult by 1 returns the same point, by 2 matches double" {
    const g = basePoint();
    var one_bytes = [_]u8{0} ** scalar_len;
    one_bytes[scalar_len - 1] = 1;
    const p1 = g.mulScalar(one_bytes);
    try std.testing.expect(p1.x.eql(g.x));

    var two_bytes = [_]u8{0} ** scalar_len;
    two_bytes[scalar_len - 1] = 2;
    const p2 = g.mulScalar(two_bytes);
    const doubled = g.double();
    try std.testing.expect(p2.x.eql(doubled.x));
    try std.testing.expect(p2.y.eql(doubled.y));
}

test "scalar mult result is always on the curve" {
    const g = basePoint();
    var scalar_bytes = [_]u8{0} ** scalar_len;
    scalar_bytes[scalar_len - 5 ..].* = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05 };
    const p = g.mulScalar(scalar_bytes);
    try std.testing.expect(p.isOnCurve());
}

test "scalar mult matches a real P-521 key pair from node:crypto" {
    const test_x = [_]u8{ 0x01, 0x87, 0x12, 0x23, 0x93, 0x23, 0xbb, 0x1f, 0xc9, 0x30, 0xeb, 0x8f, 0xe6, 0xb7, 0xc9, 0xb3, 0x5d, 0xf7, 0xe7, 0x1a, 0xf4, 0x00, 0xd2, 0x1a, 0x14, 0xe2, 0x3b, 0x41, 0x68, 0x6e, 0x72, 0x96, 0xaa, 0x97, 0xbb, 0xed, 0x8c, 0xb0, 0x7f, 0x4d, 0x67, 0x67, 0x80, 0x17, 0xbe, 0x8a, 0x27, 0xf9, 0x90, 0xf4, 0xd0, 0x10, 0xb0, 0x77, 0xf5, 0x3b, 0xaa, 0x07, 0xbb, 0xa5, 0xd5, 0xc5, 0xfe, 0xc1, 0xb5, 0x2f };
    const test_y = [_]u8{ 0x00, 0xf6, 0xad, 0x91, 0xfc, 0x11, 0x62, 0x66, 0x25, 0x15, 0xe3, 0x07, 0xf1, 0x1d, 0x0f, 0xd7, 0xc4, 0x15, 0x51, 0xca, 0x2f, 0x5e, 0xdc, 0x45, 0xb1, 0xaa, 0x22, 0x05, 0x87, 0x4b, 0x43, 0xa8, 0x95, 0x45, 0xa8, 0x18, 0xdc, 0xab, 0xb1, 0xad, 0x9c, 0xa0, 0x85, 0x34, 0x75, 0xf8, 0x69, 0x27, 0xc9, 0x77, 0x83, 0x77, 0x86, 0x93, 0x4e, 0x3a, 0x5d, 0x58, 0xf5, 0x40, 0xa0, 0x08, 0xcb, 0xde, 0xa7, 0x10 };
    const test_d = [_]u8{ 0x00, 0x5b, 0xd2, 0xcb, 0xc0, 0xaa, 0x85, 0x43, 0x3e, 0xe3, 0x55, 0x6f, 0x39, 0x79, 0x56, 0xf0, 0x22, 0x11, 0x59, 0xb6, 0xcd, 0xb3, 0x4a, 0xcb, 0x78, 0x08, 0x0f, 0xe9, 0x7d, 0x1f, 0x73, 0xe3, 0x92, 0x46, 0x4c, 0xba, 0x8b, 0xdf, 0x93, 0xa0, 0xd6, 0x80, 0x9c, 0xfd, 0xbe, 0x7b, 0x5e, 0xc4, 0xf8, 0x40, 0x01, 0xf3, 0xe5, 0x69, 0x26, 0x84, 0x41, 0xe0, 0x06, 0x5b, 0x7b, 0xc9, 0xdb, 0x13, 0xa3, 0x91 };

    const expected_pub = try Point.fromAffineBytes(test_x, test_y);
    const g = basePoint();
    const computed_pub = g.mulScalar(test_d);

    try std.testing.expect(computed_pub.x.eql(expected_pub.x));
    try std.testing.expect(computed_pub.y.eql(expected_pub.y));
}

test "ECDSA sign/verify self round trip" {
    const test_d = [_]u8{ 0x00, 0x5b, 0xd2, 0xcb, 0xc0, 0xaa, 0x85, 0x43, 0x3e, 0xe3, 0x55, 0x6f, 0x39, 0x79, 0x56, 0xf0, 0x22, 0x11, 0x59, 0xb6, 0xcd, 0xb3, 0x4a, 0xcb, 0x78, 0x08, 0x0f, 0xe9, 0x7d, 0x1f, 0x73, 0xe3, 0x92, 0x46, 0x4c, 0xba, 0x8b, 0xdf, 0x93, 0xa0, 0xd6, 0x80, 0x9c, 0xfd, 0xbe, 0x7b, 0x5e, 0xc4, 0xf8, 0x40, 0x01, 0xf3, 0xe5, 0x69, 0x26, 0x84, 0x41, 0xe0, 0x06, 0x5b, 0x7b, 0xc9, 0xdb, 0x13, 0xa3, 0x91 };
    const test_x = [_]u8{ 0x01, 0x87, 0x12, 0x23, 0x93, 0x23, 0xbb, 0x1f, 0xc9, 0x30, 0xeb, 0x8f, 0xe6, 0xb7, 0xc9, 0xb3, 0x5d, 0xf7, 0xe7, 0x1a, 0xf4, 0x00, 0xd2, 0x1a, 0x14, 0xe2, 0x3b, 0x41, 0x68, 0x6e, 0x72, 0x96, 0xaa, 0x97, 0xbb, 0xed, 0x8c, 0xb0, 0x7f, 0x4d, 0x67, 0x67, 0x80, 0x17, 0xbe, 0x8a, 0x27, 0xf9, 0x90, 0xf4, 0xd0, 0x10, 0xb0, 0x77, 0xf5, 0x3b, 0xaa, 0x07, 0xbb, 0xa5, 0xd5, 0xc5, 0xfe, 0xc1, 0xb5, 0x2f };
    const test_y = [_]u8{ 0x00, 0xf6, 0xad, 0x91, 0xfc, 0x11, 0x62, 0x66, 0x25, 0x15, 0xe3, 0x07, 0xf1, 0x1d, 0x0f, 0xd7, 0xc4, 0x15, 0x51, 0xca, 0x2f, 0x5e, 0xdc, 0x45, 0xb1, 0xaa, 0x22, 0x05, 0x87, 0x4b, 0x43, 0xa8, 0x95, 0x45, 0xa8, 0x18, 0xdc, 0xab, 0xb1, 0xad, 0x9c, 0xa0, 0x85, 0x34, 0x75, 0xf8, 0x69, 0x27, 0xc9, 0x77, 0x83, 0x77, 0x86, 0x93, 0x4e, 0x3a, 0x5d, 0x58, 0xf5, 0x40, 0xa0, 0x08, 0xcb, 0xde, 0xa7, 0x10 };

    var digest: [64]u8 = undefined;
    std.crypto.hash.sha2.Sha512.hash("hello p-521 ecdsa", &digest, .{});

    const sig = try sign(std.testing.io, test_d, digest);
    try verify(sig, test_x, test_y, digest);

    var tampered_digest = digest;
    tampered_digest[0] ^= 1;
    try std.testing.expectError(error.InvalidSignature, verify(sig, test_x, test_y, tampered_digest));
}
