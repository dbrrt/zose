const std = @import("std");

/// ECDH over a NIST prime curve (P-256/P-384), generic over std.crypto.ecc curve types.
/// Returns the raw shared secret Z = affine X coordinate of d*PeerQ (RFC 7518 SS4.6).
pub fn EcdhNist(comptime Curve: type) type {
    return struct {
        pub const coord_len = Curve.Fe.encoded_length;
        pub const scalar_len = Curve.scalar.encoded_length;

        pub fn sharedSecret(d_bytes: [scalar_len]u8, peer_sec1: []const u8) ![coord_len]u8 {
            const peer_point = try Curve.fromSec1(peer_sec1);
            const shared_point = try peer_point.mul(d_bytes, .big);
            return shared_point.affineCoordinates().x.toBytes(.big);
        }
    };
}

pub const EcdhP256 = EcdhNist(std.crypto.ecc.P256);
pub const EcdhP384 = EcdhNist(std.crypto.ecc.P384);

/// X25519 Diffie-Hellman (RFC 7748), used for ECDH-ES over OKP X25519 keys.
pub fn x25519SharedSecret(d: [32]u8, peer_x: [32]u8) ![32]u8 {
    return std.crypto.dh.X25519.scalarmult(d, peer_x);
}

fn testEcdhBothDirections(comptime Curve: type) !void {
    const Ecdh = EcdhNist(Curve);
    // Two arbitrary, fixed private scalars (valid: nonzero, < curve order).
    var d_a = [_]u8{0} ** Ecdh.scalar_len;
    d_a[Ecdh.scalar_len - 1] = 0x07;
    var d_b = [_]u8{0} ** Ecdh.scalar_len;
    d_b[Ecdh.scalar_len - 1] = 0x09;

    const pub_a = try Curve.basePoint.mul(d_a, .big);
    const pub_b = try Curve.basePoint.mul(d_b, .big);
    const sec1_a = pub_a.toUncompressedSec1();
    const sec1_b = pub_b.toUncompressedSec1();

    const z_a = try Ecdh.sharedSecret(d_a, &sec1_b);
    const z_b = try Ecdh.sharedSecret(d_b, &sec1_a);
    try std.testing.expectEqualSlices(u8, &z_a, &z_b);
}

test "EcdhP256 shared secret matches from both sides" {
    try testEcdhBothDirections(std.crypto.ecc.P256);
}

test "EcdhP384 shared secret matches from both sides" {
    try testEcdhBothDirections(std.crypto.ecc.P384);
}

test "x25519SharedSecret matches from both sides" {
    const seed_a = [_]u8{0x11} ** 32;
    const seed_b = [_]u8{0x22} ** 32;
    const kp_a = try std.crypto.dh.X25519.KeyPair.generateDeterministic(seed_a);
    const kp_b = try std.crypto.dh.X25519.KeyPair.generateDeterministic(seed_b);

    const z_a = try x25519SharedSecret(kp_a.secret_key, kp_b.public_key);
    const z_b = try x25519SharedSecret(kp_b.secret_key, kp_a.public_key);
    try std.testing.expectEqualSlices(u8, &z_a, &z_b);
}
