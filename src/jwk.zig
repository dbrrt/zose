const std = @import("std");
const base64url = @import("base64url.zig");
const errors = @import("errors.zig");

/// A JSON Web Key (RFC 7517). Fields are kept as base64url strings (not decoded)
/// until a caller asks for a specific key material via the typed helpers below -
/// this keeps the struct usable for oct/EC/OKP/RSA without a tagged union, and
/// matches how flexible/extensible real-world JWKs are.
pub const Jwk = struct {
    kty: []const u8,
    crv: ?[]const u8 = null,
    alg: ?[]const u8 = null,
    use: ?[]const u8 = null,
    kid: ?[]const u8 = null,
    x: ?[]const u8 = null,
    y: ?[]const u8 = null,
    d: ?[]const u8 = null,
    k: ?[]const u8 = null,
    n: ?[]const u8 = null,
    e: ?[]const u8 = null,

    pub fn parse(allocator: std.mem.Allocator, json_slice: []const u8) !std.json.Parsed(Jwk) {
        return std.json.parseFromSlice(Jwk, allocator, json_slice, .{ .ignore_unknown_fields = true });
    }
};

pub fn ecPublicKeyBytes(comptime coord_len: usize, jwk: Jwk) ![1 + 2 * coord_len]u8 {
    const x_b64 = jwk.x orelse return errors.JWKError.JWKInvalid;
    const y_b64 = jwk.y orelse return errors.JWKError.JWKInvalid;
    const x = base64url.decodeFixed(coord_len, x_b64) catch return errors.JWKError.JWKInvalid;
    const y = base64url.decodeFixed(coord_len, y_b64) catch return errors.JWKError.JWKInvalid;

    var sec1: [1 + 2 * coord_len]u8 = undefined;
    sec1[0] = 0x04; // uncompressed SEC1 point
    @memcpy(sec1[1 .. 1 + coord_len], &x);
    @memcpy(sec1[1 + coord_len ..], &y);
    return sec1;
}

pub fn ecPrivateScalarBytes(comptime scalar_len: usize, jwk: Jwk) ![scalar_len]u8 {
    const d_b64 = jwk.d orelse return errors.JWKError.JWKInvalid;
    return base64url.decodeFixed(scalar_len, d_b64) catch errors.JWKError.JWKInvalid;
}

pub fn okpPublicKeyBytes(comptime len: usize, jwk: Jwk) ![len]u8 {
    const x_b64 = jwk.x orelse return errors.JWKError.JWKInvalid;
    return base64url.decodeFixed(len, x_b64) catch errors.JWKError.JWKInvalid;
}

pub fn okpPrivateSeedBytes(comptime len: usize, jwk: Jwk) ![len]u8 {
    const d_b64 = jwk.d orelse return errors.JWKError.JWKInvalid;
    return base64url.decodeFixed(len, d_b64) catch errors.JWKError.JWKInvalid;
}

pub fn octKeyBytesAlloc(allocator: std.mem.Allocator, jwk: Jwk) ![]u8 {
    const k_b64 = jwk.k orelse return errors.JWKError.JWKInvalid;
    return base64url.decodeAlloc(allocator, k_b64) catch errors.JWKError.JWKInvalid;
}

/// RSA modulus (n) and public exponent (e), base64url-decoded. Variable length, unlike
/// the fixed-width EC/OKP helpers above.
pub fn rsaPublicKeyBytesAlloc(allocator: std.mem.Allocator, jwk: Jwk) !struct { n: []u8, e: []u8 } {
    const n_b64 = jwk.n orelse return errors.JWKError.JWKInvalid;
    const e_b64 = jwk.e orelse return errors.JWKError.JWKInvalid;
    const n = base64url.decodeAlloc(allocator, n_b64) catch return errors.JWKError.JWKInvalid;
    errdefer allocator.free(n);
    const e = base64url.decodeAlloc(allocator, e_b64) catch return errors.JWKError.JWKInvalid;
    return .{ .n = n, .e = e };
}

/// RSA modulus (n) and private exponent (d), base64url-decoded.
pub fn rsaPrivateKeyBytesAlloc(allocator: std.mem.Allocator, jwk: Jwk) !struct { n: []u8, d: []u8 } {
    const n_b64 = jwk.n orelse return errors.JWKError.JWKInvalid;
    const d_b64 = jwk.d orelse return errors.JWKError.JWKInvalid;
    const n = base64url.decodeAlloc(allocator, n_b64) catch return errors.JWKError.JWKInvalid;
    errdefer allocator.free(n);
    const d = base64url.decodeAlloc(allocator, d_b64) catch return errors.JWKError.JWKInvalid;
    return .{ .n = n, .d = d };
}

/// RFC 7638 JSON Web Key Thumbprint: SHA-256 over the minimal JSON object containing
/// only the required members for the key type, in lexicographic member-name order,
/// then base64url-encoded.
pub fn thumbprint(allocator: std.mem.Allocator, jwk: Jwk) ![]u8 {
    const canonical = if (std.mem.eql(u8, jwk.kty, "EC")) blk: {
        const crv = jwk.crv orelse return errors.JWKError.JWKInvalid;
        const x = jwk.x orelse return errors.JWKError.JWKInvalid;
        const y = jwk.y orelse return errors.JWKError.JWKInvalid;
        break :blk try std.fmt.allocPrint(allocator, "{{\"crv\":\"{s}\",\"kty\":\"EC\",\"x\":\"{s}\",\"y\":\"{s}\"}}", .{ crv, x, y });
    } else if (std.mem.eql(u8, jwk.kty, "OKP")) blk: {
        const crv = jwk.crv orelse return errors.JWKError.JWKInvalid;
        const x = jwk.x orelse return errors.JWKError.JWKInvalid;
        break :blk try std.fmt.allocPrint(allocator, "{{\"crv\":\"{s}\",\"kty\":\"OKP\",\"x\":\"{s}\"}}", .{ crv, x });
    } else if (std.mem.eql(u8, jwk.kty, "oct")) blk: {
        const k = jwk.k orelse return errors.JWKError.JWKInvalid;
        break :blk try std.fmt.allocPrint(allocator, "{{\"k\":\"{s}\",\"kty\":\"oct\"}}", .{k});
    } else if (std.mem.eql(u8, jwk.kty, "RSA")) blk: {
        const n = jwk.n orelse return errors.JWKError.JWKInvalid;
        const e = jwk.e orelse return errors.JWKError.JWKInvalid;
        break :blk try std.fmt.allocPrint(allocator, "{{\"e\":\"{s}\",\"kty\":\"RSA\",\"n\":\"{s}\"}}", .{ e, n });
    } else {
        return errors.JWKError.JWKUnsupportedAlgorithm;
    };
    defer allocator.free(canonical);

    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(canonical, &digest, .{});
    return base64url.encodeAlloc(allocator, &digest);
}

test "RFC 7638 thumbprint example" {
    // RFC 7638 Appendix A.1: RSA key thumbprint example.
    const allocator = std.testing.allocator;
    const json_slice =
        \\{"kty":"RSA",
        \\ "n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx
        \\4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMs
        \\tn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2
        \\QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpb
        \\ISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIq
        \\bw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
        \\ "e":"AQAB",
        \\ "alg":"RS256",
        \\ "kid":"2011-04-29"}
    ;
    // The RFC example JSON has line-wrapped n; collapse it back to one JSON string value first.
    var collapsed = std.ArrayList(u8).empty;
    defer collapsed.deinit(allocator);
    var in_string = false;
    for (json_slice) |c| {
        if (c == '"') in_string = !in_string;
        if (in_string and (c == '\n' or c == ' ')) continue;
        if (!in_string and (c == '\n')) continue;
        try collapsed.append(allocator, c);
    }

    const parsed = try Jwk.parse(allocator, collapsed.items);
    defer parsed.deinit();

    const tp = try thumbprint(allocator, parsed.value);
    defer allocator.free(tp);
    try std.testing.expectEqualStrings("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", tp);
}
