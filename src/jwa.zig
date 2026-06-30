const std = @import("std");

/// JWS "alg" values (RFC 7518 §3.1) plus the unsecured "none" (RFC 7515 §6).
/// Phase markers note when each becomes implemented; unimplemented members
/// still parse so callers get JWKUnsupportedAlgorithm instead of JWSInvalid.
pub const SigAlg = enum {
    HS256, // phase 1
    HS384, // phase 1
    HS512, // phase 1
    RS256, // phase 4
    RS384, // phase 4
    RS512, // phase 4
    PS256, // phase 4
    PS384, // phase 4
    PS512, // phase 4
    ES256, // phase 1
    ES384, // phase 1
    ES512, // phase 7 (P-521)
    @"ES256K", // phase 1
    EdDSA, // phase 1 (Ed25519); Ed448 is phase 7
    none, // explicit opt-in only

    pub fn fromString(s: []const u8) ?SigAlg {
        return std.meta.stringToEnum(SigAlg, s);
    }

    pub fn toString(self: SigAlg) []const u8 {
        return @tagName(self);
    }
};

/// JWE "alg" (key management) values (RFC 7518 §4).
pub const KeyManagementAlg = enum {
    dir, // phase 2
    @"A128KW", // phase 2
    @"A192KW", // phase 6 (needs AES-192)
    @"A256KW", // phase 2
    @"ECDH-ES", // phase 2
    @"ECDH-ES+A128KW", // phase 2
    @"ECDH-ES+A192KW", // phase 6
    @"ECDH-ES+A256KW", // phase 2
    @"RSA1_5", // phase 4
    @"RSA-OAEP", // phase 4
    @"RSA-OAEP-256", // phase 4
    @"RSA-OAEP-384", // phase 4
    @"RSA-OAEP-512", // phase 4
    @"A128GCMKW", // phase 5
    @"A192GCMKW", // phase 6
    @"A256GCMKW", // phase 5
    @"PBES2-HS256+A128KW", // phase 5
    @"PBES2-HS384+A192KW", // phase 6
    @"PBES2-HS512+A256KW", // phase 5

    pub fn fromString(s: []const u8) ?KeyManagementAlg {
        return std.meta.stringToEnum(KeyManagementAlg, s);
    }

    pub fn toString(self: KeyManagementAlg) []const u8 {
        return @tagName(self);
    }
};

/// JWE "enc" (content encryption) values (RFC 7518 §5).
pub const ContentEncryptionAlg = enum {
    @"A128CBC-HS256", // phase 3
    @"A192CBC-HS384", // phase 6 (needs AES-192)
    @"A256CBC-HS512", // phase 3
    A128GCM, // phase 2
    A192GCM, // phase 6
    A256GCM, // phase 2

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
