const std = @import("std");

/// JWS "alg" values (RFC 7518 §3.1) plus the unsecured "none" (RFC 7515 §6).
/// All members below are implemented.
pub const SigAlg = enum {
    HS256,
    HS384,
    HS512,
    RS256,
    RS384,
    RS512,
    PS256,
    PS384,
    PS512,
    ES256,
    ES384,
    ES512, // P-521, hand-rolled on std.crypto.ff (not constant-time - see crypto/p521.zig)
    @"ES256K",
    EdDSA, // Ed25519 (std.crypto) or Ed448 (hand-rolled on std.crypto.ff), by JWK "crv"
    none, // explicit opt-in only

    pub fn fromString(s: []const u8) ?SigAlg {
        return std.meta.stringToEnum(SigAlg, s);
    }

    pub fn toString(self: SigAlg) []const u8 {
        return @tagName(self);
    }
};

/// JWE "alg" (key management) values (RFC 7518 §4). All members below are implemented.
pub const KeyManagementAlg = enum {
    dir,
    @"A128KW",
    @"A192KW",
    @"A256KW",
    @"ECDH-ES", // P-256/P-384 (std.crypto), X25519 (std.crypto), or X448 (hand-rolled)
    @"ECDH-ES+A128KW",
    @"ECDH-ES+A192KW",
    @"ECDH-ES+A256KW",
    @"RSA1_5", // not yet implemented - deprecated/discouraged algorithm, low priority
    @"RSA-OAEP",
    @"RSA-OAEP-256",
    @"RSA-OAEP-384",
    @"RSA-OAEP-512",
    @"A128GCMKW",
    @"A192GCMKW",
    @"A256GCMKW",
    @"PBES2-HS256+A128KW",
    @"PBES2-HS384+A192KW",
    @"PBES2-HS512+A256KW",

    pub fn fromString(s: []const u8) ?KeyManagementAlg {
        return std.meta.stringToEnum(KeyManagementAlg, s);
    }

    pub fn toString(self: KeyManagementAlg) []const u8 {
        return @tagName(self);
    }
};

/// JWE "enc" (content encryption) values (RFC 7518 §5). All members below are implemented.
pub const ContentEncryptionAlg = enum {
    @"A128CBC-HS256",
    @"A192CBC-HS384",
    @"A256CBC-HS512",
    A128GCM,
    A192GCM,
    A256GCM,

    pub fn fromString(s: []const u8) ?ContentEncryptionAlg {
        return std.meta.stringToEnum(ContentEncryptionAlg, s);
    }

    pub fn toString(self: ContentEncryptionAlg) []const u8 {
        return @tagName(self);
    }
};

test "SigAlg round trip" {
    try std.testing.expectEqual(SigAlg.HS256, SigAlg.fromString("HS256").?);
    try std.testing.expectEqualStrings("HS256", SigAlg.HS256.toString());
    try std.testing.expectEqual(SigAlg.ES256K, SigAlg.fromString("ES256K").?);
    try std.testing.expectEqual(@as(?SigAlg, null), SigAlg.fromString("bogus"));
}

test "KeyManagementAlg round trip with special characters" {
    try std.testing.expectEqual(KeyManagementAlg.@"ECDH-ES+A128KW", KeyManagementAlg.fromString("ECDH-ES+A128KW").?);
    try std.testing.expectEqualStrings("ECDH-ES+A128KW", KeyManagementAlg.@"ECDH-ES+A128KW".toString());
}

test "ContentEncryptionAlg round trip" {
    try std.testing.expectEqual(ContentEncryptionAlg.@"A128CBC-HS256", ContentEncryptionAlg.fromString("A128CBC-HS256").?);
    try std.testing.expectEqualStrings("A256GCM", ContentEncryptionAlg.A256GCM.toString());
}
