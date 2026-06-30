const std = @import("std");
const base64url = @import("base64url.zig");
const jwa = @import("jwa.zig");
const errors = @import("errors.zig");

/// Computes the raw (un-encoded) HMAC over `signing_input` into `out`, sized for `alg`.
fn hmacRaw(comptime alg: jwa.SigAlg, key: []const u8, signing_input: []const u8) [hmacLen(alg)]u8 {
    var mac: [hmacLen(alg)]u8 = undefined;
    switch (alg) {
        .HS256 => std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, signing_input, key),
        .HS384 => std.crypto.auth.hmac.sha2.HmacSha384.create(&mac, signing_input, key),
        .HS512 => std.crypto.auth.hmac.sha2.HmacSha512.create(&mac, signing_input, key),
        else => @compileError("hmacRaw only supports HS256/HS384/HS512"),
    }
    return mac;
}

fn hmacLen(comptime alg: jwa.SigAlg) usize {
    return switch (alg) {
        .HS256 => std.crypto.auth.hmac.sha2.HmacSha256.mac_length,
        .HS384 => std.crypto.auth.hmac.sha2.HmacSha384.mac_length,
        .HS512 => std.crypto.auth.hmac.sha2.HmacSha512.mac_length,
        else => @compileError("hmacLen only supports HS256/HS384/HS512"),
    };
}

fn isHmacAlg(alg: jwa.SigAlg) bool {
    return switch (alg) {
        .HS256, .HS384, .HS512 => true,
        else => false,
    };
}

fn hmacSignAlloc(allocator: std.mem.Allocator, alg: jwa.SigAlg, key: []const u8, signing_input: []const u8) ![]u8 {
    return switch (alg) {
        .HS256 => base64url.encodeAlloc(allocator, &hmacRaw(.HS256, key, signing_input)),
        .HS384 => base64url.encodeAlloc(allocator, &hmacRaw(.HS384, key, signing_input)),
        .HS512 => base64url.encodeAlloc(allocator, &hmacRaw(.HS512, key, signing_input)),
        else => errors.JWKError.JWKUnsupportedAlgorithm,
    };
}

/// Builds a compact JWS: base64url(header) || "." || base64url(payload) || "." || base64url(signature).
/// `header_json` and `payload_json` are the exact bytes to be encoded (caller controls serialization).
pub fn signCompact(
    allocator: std.mem.Allocator,
    alg: jwa.SigAlg,
    key: []const u8,
    header_json: []const u8,
    payload_json: []const u8,
) ![]u8 {
    const header_b64 = try base64url.encodeAlloc(allocator, header_json);
    defer allocator.free(header_b64);
    const payload_b64 = try base64url.encodeAlloc(allocator, payload_json);
    defer allocator.free(payload_b64);

    const signing_input = try std.fmt.allocPrint(allocator, "{s}.{s}", .{ header_b64, payload_b64 });
    defer allocator.free(signing_input);

    const sig_b64 = try hmacSignAlloc(allocator, alg, key, signing_input);
    defer allocator.free(sig_b64);

    return std.fmt.allocPrint(allocator, "{s}.{s}", .{ signing_input, sig_b64 });
}

/// Verifies a compact JWS produced by an HMAC algorithm, comparing the MAC in constant time.
/// Returns the decoded payload bytes on success.
pub fn verifyCompactHmac(
    allocator: std.mem.Allocator,
    comptime alg: jwa.SigAlg,
    key: []const u8,
    jws: []const u8,
) ![]u8 {
    comptime if (!isHmacAlg(alg)) @compileError("verifyCompactHmac only supports HS256/HS384/HS512");

    var parts = std.mem.splitScalar(u8, jws, '.');
    const header_b64 = parts.next() orelse return errors.JWSError.JWSInvalid;
    const payload_b64 = parts.next() orelse return errors.JWSError.JWSInvalid;
    const sig_b64 = parts.next() orelse return errors.JWSError.JWSInvalid;
    if (parts.next() != null) return errors.JWSError.JWSInvalid;

    const signing_input = try std.fmt.allocPrint(allocator, "{s}.{s}", .{ header_b64, payload_b64 });
    defer allocator.free(signing_input);

    const expected = hmacRaw(alg, key, signing_input);

    var actual: [hmacLen(alg)]u8 = undefined;
    base64url.decode(&actual, sig_b64) catch return errors.JWSError.JWSSignatureVerificationFailed;

    if (!std.crypto.timing_safe.eql([hmacLen(alg)]u8, expected, actual)) {
        return errors.JWSError.JWSSignatureVerificationFailed;
    }

    return base64url.decodeAlloc(allocator, payload_b64);
}

test "RFC 7515 Appendix A.1 - sign HS256" {
    const allocator = std.testing.allocator;
    const header_json = "{\"typ\":\"JWT\",\r\n \"alg\":\"HS256\"}";
    const payload_json = "{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}";
    const key = [_]u8{
        3,   35,  53,  75,  43,  15,  165, 188, 131, 126, 6,   101, 119, 123, 166,
        143, 90,  179, 40,  230, 240, 84,  201, 40,  169, 15,  132, 178, 210, 80,
        46,  191, 211, 251, 90,  146, 210, 6,   71,  239, 150, 138, 180, 195, 119,
        98,  61,  34,  61,  46,  33,  114, 5,   46,  79,  8,   192, 205, 154, 245,
        103, 208, 128, 163,
    };

    const jws = try signCompact(allocator, .HS256, &key, header_json, payload_json);
    defer allocator.free(jws);

    const expected =
        "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9" ++
        "." ++
        "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ" ++
        "." ++
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    try std.testing.expectEqualStrings(expected, jws);
}

test "RFC 7515 Appendix A.1 - verify HS256" {
    const allocator = std.testing.allocator;
    const key = [_]u8{
        3,   35,  53,  75,  43,  15,  165, 188, 131, 126, 6,   101, 119, 123, 166,
        143, 90,  179, 40,  230, 240, 84,  201, 40,  169, 15,  132, 178, 210, 80,
        46,  191, 211, 251, 90,  146, 210, 6,   71,  239, 150, 138, 180, 195, 119,
        98,  61,  34,  61,  46,  33,  114, 5,   46,  79,  8,   192, 205, 154, 245,
        103, 208, 128, 163,
    };
    const jws =
        "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9" ++
        "." ++
        "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ" ++
        "." ++
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    const payload = try verifyCompactHmac(allocator, .HS256, &key, jws);
    defer allocator.free(payload);
    try std.testing.expectEqualStrings(
        "{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}",
        payload,
    );
}

test "verify HS256 rejects tampered signature" {
    const allocator = std.testing.allocator;
    const key = "secret-key";
    const jws = try signCompact(allocator, .HS256, key, "{\"alg\":\"HS256\"}", "{\"a\":1}");
    defer allocator.free(jws);

    const tampered = try allocator.dupe(u8, jws);
    defer allocator.free(tampered);
    tampered[tampered.len - 1] = if (tampered[tampered.len - 1] == 'A') 'B' else 'A';

    try std.testing.expectError(errors.JWSError.JWSSignatureVerificationFailed, verifyCompactHmac(allocator, .HS256, key, tampered));
}

test "HS384 and HS512 round trip" {
    const allocator = std.testing.allocator;
    const key = "a-sufficiently-long-shared-secret-key-for-testing";

    inline for (.{ jwa.SigAlg.HS384, jwa.SigAlg.HS512 }) |alg| {
        const jws = try signCompact(allocator, alg, key, "{\"alg\":\"test\"}", "{\"hello\":\"world\"}");
        defer allocator.free(jws);
        const payload = try verifyCompactHmac(allocator, alg, key, jws);
        defer allocator.free(payload);
        try std.testing.expectEqualStrings("{\"hello\":\"world\"}", payload);
    }
}
