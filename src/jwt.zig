const std = @import("std");
const jws = @import("jws.zig");
const jwa = @import("jwa.zig");
const jwk = @import("jwk.zig");
const errors = @import("errors.zig");

/// Registered JWT claims (RFC 7519 SS4.1). `aud` is a `std.json.Value` because RFC 7519
/// §4.1.3 permits it to be either a single case-sensitive string or an array of strings;
/// use `hasAudience` to test membership without caring which form the token used.
pub const Claims = struct {
    iss: ?[]const u8 = null,
    sub: ?[]const u8 = null,
    aud: ?std.json.Value = null,
    exp: ?i64 = null,
    nbf: ?i64 = null,
    iat: ?i64 = null,
    jti: ?[]const u8 = null,

    pub fn parse(allocator: std.mem.Allocator, payload_json: []const u8) !std.json.Parsed(Claims) {
        return std.json.parseFromSlice(Claims, allocator, payload_json, .{ .ignore_unknown_fields = true });
    }

    /// True if `want` is the token's `aud`, or one of its members when `aud` is an array.
    /// Absent `aud`, or non-string values, never match.
    pub fn hasAudience(self: Claims, want: []const u8) bool {
        const aud = self.aud orelse return false;
        return switch (aud) {
            .string => |s| std.mem.eql(u8, s, want),
            .array => |arr| {
                for (arr.items) |item| {
                    if (item == .string and std.mem.eql(u8, item.string, want)) return true;
                }
                return false;
            },
            else => false,
        };
    }
};

/// Validation parameters. `now` is supplied by the caller rather than read from a
/// hidden clock, so validation stays deterministic and testable.
pub const ValidateOptions = struct {
    now: i64,
    clock_tolerance_seconds: i64 = 0,
    required_iss: ?[]const u8 = null,
    required_sub: ?[]const u8 = null,
    required_aud: ?[]const u8 = null,
    max_age_seconds: ?i64 = null,
};

pub fn validateClaims(claims: Claims, opts: ValidateOptions) errors.JWTError!void {
    if (claims.exp) |exp| {
        if (opts.now - opts.clock_tolerance_seconds >= exp) return errors.JWTError.JWTExpired;
    }
    if (claims.nbf) |nbf| {
        if (opts.now + opts.clock_tolerance_seconds < nbf) return errors.JWTError.JWTNotYetValid;
    }
    if (opts.required_iss) |iss| {
        if (claims.iss == null or !std.mem.eql(u8, claims.iss.?, iss)) return errors.JWTError.JWTClaimValidationFailed;
    }
    if (opts.required_sub) |sub| {
        if (claims.sub == null or !std.mem.eql(u8, claims.sub.?, sub)) return errors.JWTError.JWTClaimValidationFailed;
    }
    if (opts.required_aud) |aud| {
        if (!claims.hasAudience(aud)) return errors.JWTError.JWTClaimValidationFailed;
    }
    if (opts.max_age_seconds) |max_age| {
        const iat = claims.iat orelse return errors.JWTError.JWTClaimValidationFailed;
        if (opts.now - iat - opts.clock_tolerance_seconds > max_age) return errors.JWTError.JWTClaimValidationFailed;
    }
}

/// Result of a successful JWT verification: the parsed claims plus the underlying
/// allocation, since `Claims` borrows strings out of the decoded payload.
pub const VerifiedJwt = struct {
    payload_json: []u8,
    parsed: std.json.Parsed(Claims),

    pub fn claims(self: VerifiedJwt) Claims {
        return self.parsed.value;
    }

    pub fn deinit(self: *VerifiedJwt, allocator: std.mem.Allocator) void {
        self.parsed.deinit();
        allocator.free(self.payload_json);
    }
};

fn finishVerify(allocator: std.mem.Allocator, payload_json: []u8, opts: ValidateOptions) !VerifiedJwt {
    errdefer allocator.free(payload_json);
    const parsed = try Claims.parse(allocator, payload_json);
    errdefer parsed.deinit();
    try validateClaims(parsed.value, opts);
    return VerifiedJwt{ .payload_json = payload_json, .parsed = parsed };
}

/// Signs a JWT with an HMAC algorithm (HS256/384/512). `claims_json` is the exact
/// claims-set JSON to encode as the payload.
pub fn signHmac(allocator: std.mem.Allocator, alg: jwa.SigAlg, key: []const u8, claims_json: []const u8) ![]u8 {
    const header_json = switch (alg) {
        .HS256 => "{\"alg\":\"HS256\",\"typ\":\"JWT\"}",
        .HS384 => "{\"alg\":\"HS384\",\"typ\":\"JWT\"}",
        .HS512 => "{\"alg\":\"HS512\",\"typ\":\"JWT\"}",
        else => return errors.JWKError.JWKUnsupportedAlgorithm,
    };
    return jws.signCompact(allocator, alg, key, header_json, claims_json);
}

/// Verifies and validates an HMAC-signed JWT, returning the parsed claims.
pub fn verifyHmac(
    allocator: std.mem.Allocator,
    comptime alg: jwa.SigAlg,
    key: []const u8,
    token: []const u8,
    opts: ValidateOptions,
) !VerifiedJwt {
    const payload_json = try jws.verifyCompactHmac(allocator, alg, key, token);
    return finishVerify(allocator, payload_json, opts);
}

fn ecHeaderJson(comptime alg: jwa.SigAlg) []const u8 {
    return switch (alg) {
        .ES256 => "{\"alg\":\"ES256\",\"typ\":\"JWT\"}",
        .ES384 => "{\"alg\":\"ES384\",\"typ\":\"JWT\"}",
        .ES256K => "{\"alg\":\"ES256K\",\"typ\":\"JWT\"}",
        else => @compileError("ecHeaderJson only supports ES256/ES384/ES256K"),
    };
}

pub fn signEc(allocator: std.mem.Allocator, comptime alg: jwa.SigAlg, key: jwk.Jwk, claims_json: []const u8) ![]u8 {
    return jws.signCompactEc(allocator, alg, key, ecHeaderJson(alg), claims_json);
}

pub fn verifyEc(
    allocator: std.mem.Allocator,
    comptime alg: jwa.SigAlg,
    key: jwk.Jwk,
    token: []const u8,
    opts: ValidateOptions,
) !VerifiedJwt {
    const payload_json = try jws.verifyCompactEc(allocator, alg, key, token);
    return finishVerify(allocator, payload_json, opts);
}

pub fn signEdDsa(allocator: std.mem.Allocator, key: jwk.Jwk, claims_json: []const u8) ![]u8 {
    return jws.signCompactEdDsa(allocator, key, "{\"alg\":\"EdDSA\",\"typ\":\"JWT\"}", claims_json);
}

pub fn verifyEdDsa(allocator: std.mem.Allocator, key: jwk.Jwk, token: []const u8, opts: ValidateOptions) !VerifiedJwt {
    const payload_json = try jws.verifyCompactEdDsa(allocator, key, token);
    return finishVerify(allocator, payload_json, opts);
}

/// Unsecured ("none") JWT - explicit opt-in only, per RFC 7519 SS6 / jose's UnsecuredJWT.
pub fn signUnsecured(allocator: std.mem.Allocator, claims_json: []const u8) ![]u8 {
    return jws.signCompactUnsecured(allocator, "{\"alg\":\"none\",\"typ\":\"JWT\"}", claims_json);
}

pub fn decodeUnsecured(allocator: std.mem.Allocator, token: []const u8, opts: ValidateOptions) !VerifiedJwt {
    const payload_json = try jws.verifyCompactUnsecured(allocator, token);
    return finishVerify(allocator, payload_json, opts);
}

test "HMAC JWT sign, verify, and claim validation" {
    const allocator = std.testing.allocator;
    const key = "jwt-test-secret";
    const claims_json = "{\"sub\":\"alice\",\"iss\":\"zose\",\"aud\":\"tests\",\"iat\":1000,\"exp\":2000,\"nbf\":900}";

    const token = try signHmac(allocator, .HS256, key, claims_json);
    defer allocator.free(token);

    var verified = try verifyHmac(allocator, .HS256, key, token, .{
        .now = 1500,
        .required_iss = "zose",
        .required_sub = "alice",
        .required_aud = "tests",
    });
    defer verified.deinit(allocator);

    try std.testing.expectEqualStrings("alice", verified.claims().sub.?);
    try std.testing.expectEqual(@as(i64, 2000), verified.claims().exp.?);
}

test "expired token is rejected" {
    const allocator = std.testing.allocator;
    const key = "jwt-test-secret";
    const token = try signHmac(allocator, .HS256, key, "{\"exp\":1000}");
    defer allocator.free(token);

    try std.testing.expectError(errors.JWTError.JWTExpired, verifyHmac(allocator, .HS256, key, token, .{ .now = 1001 }));
    // still valid 1 second before expiry
    var ok = try verifyHmac(allocator, .HS256, key, token, .{ .now = 999 });
    ok.deinit(allocator);
}

test "not-yet-valid token is rejected" {
    const allocator = std.testing.allocator;
    const key = "jwt-test-secret";
    const token = try signHmac(allocator, .HS256, key, "{\"nbf\":1000}");
    defer allocator.free(token);

    try std.testing.expectError(errors.JWTError.JWTNotYetValid, verifyHmac(allocator, .HS256, key, token, .{ .now = 999 }));
    var ok = try verifyHmac(allocator, .HS256, key, token, .{ .now = 1000 });
    ok.deinit(allocator);
}

test "clock tolerance widens both exp and nbf checks" {
    const allocator = std.testing.allocator;
    const key = "jwt-test-secret";
    const token = try signHmac(allocator, .HS256, key, "{\"exp\":1000,\"nbf\":1000}");
    defer allocator.free(token);

    // 3 seconds past expiry, but within a 5-second tolerance.
    var ok = try verifyHmac(allocator, .HS256, key, token, .{ .now = 1003, .clock_tolerance_seconds = 5 });
    ok.deinit(allocator);
    try std.testing.expectError(
        errors.JWTError.JWTExpired,
        verifyHmac(allocator, .HS256, key, token, .{ .now = 1010, .clock_tolerance_seconds = 5 }),
    );
}

test "wrong audience/issuer/subject fails claim validation" {
    const allocator = std.testing.allocator;
    const key = "jwt-test-secret";
    const token = try signHmac(allocator, .HS256, key, "{\"iss\":\"zose\",\"sub\":\"alice\",\"aud\":\"tests\"}");
    defer allocator.free(token);

    try std.testing.expectError(
        errors.JWTError.JWTClaimValidationFailed,
        verifyHmac(allocator, .HS256, key, token, .{ .now = 0, .required_iss = "someone-else" }),
    );
}

test "aud as an array matches any member (RFC 7519 §4.1.3)" {
    const allocator = std.testing.allocator;
    const key = "jwt-test-secret";
    const token = try signHmac(allocator, .HS256, key, "{\"aud\":[\"svc-a\",\"svc-b\"]}");
    defer allocator.free(token);

    // Matches a member of the array.
    var ok = try verifyHmac(allocator, .HS256, key, token, .{ .now = 0, .required_aud = "svc-b" });
    defer ok.deinit(allocator);
    try std.testing.expect(ok.claims().hasAudience("svc-a"));
    try std.testing.expect(!ok.claims().hasAudience("svc-c"));

    // A non-member audience is rejected.
    try std.testing.expectError(
        errors.JWTError.JWTClaimValidationFailed,
        verifyHmac(allocator, .HS256, key, token, .{ .now = 0, .required_aud = "svc-c" }),
    );
}

test "malformed and non-JSON-payload JWTs are rejected, never panic" {
    const allocator = std.testing.allocator;
    const key = "jwt-test-secret";

    // Structurally malformed tokens.
    const bad = [_][]const u8{ "", "a.b", "a.b.c.d", "!!!.!!!.!!!" };
    for (bad) |t| {
        const r = verifyHmac(allocator, .HS256, key, t, .{ .now = 0 });
        if (r) |ok| {
            var v = ok;
            v.deinit(allocator);
            return error.TestExpectedError;
        } else |_| {}
    }

    // Correctly signed, but the payload is not a JSON object (can't parse as claims).
    const not_json = try signHmac(allocator, .HS256, key, "not-a-json-object");
    defer allocator.free(not_json);
    const r = verifyHmac(allocator, .HS256, key, not_json, .{ .now = 0 });
    if (r) |ok| {
        var v = ok;
        v.deinit(allocator);
        return error.TestExpectedError;
    } else |_| {}
}

test "unsecured JWT explicit opt-in round trip" {
    const allocator = std.testing.allocator;
    const token = try signUnsecured(allocator, "{\"sub\":\"bob\"}");
    defer allocator.free(token);

    var decoded = try decodeUnsecured(allocator, token, .{ .now = 0 });
    defer decoded.deinit(allocator);
    try std.testing.expectEqualStrings("bob", decoded.claims().sub.?);
}
