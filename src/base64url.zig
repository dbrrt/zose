const std = @import("std");

const codec = std.base64.url_safe_no_pad;

pub fn encodedLen(source_len: usize) usize {
    return codec.Encoder.calcSize(source_len);
}

pub fn encode(dest: []u8, source: []const u8) []const u8 {
    return codec.Encoder.encode(dest, source);
}

pub fn encodeAlloc(allocator: std.mem.Allocator, source: []const u8) ![]u8 {
    const dest = try allocator.alloc(u8, encodedLen(source.len));
    _ = encode(dest, source);
    return dest;
}

pub fn decodedLen(source: []const u8) !usize {
    return codec.Decoder.calcSizeForSlice(source);
}

pub fn decode(dest: []u8, source: []const u8) !void {
    return codec.Decoder.decode(dest, source);
}

pub fn decodeAlloc(allocator: std.mem.Allocator, source: []const u8) ![]u8 {
    const len = try decodedLen(source);
    const dest = try allocator.alloc(u8, len);
    errdefer allocator.free(dest); // decode fails on malformed input; don't leak `dest`
    try decode(dest, source);
    return dest;
}

/// Encodes `header_json` and `payload_json` and joins them as `b64(header).b64(payload)`
/// (the JWS/JWT signing input) in a single allocation, instead of encoding each side
/// separately and then concatenating.
pub fn encodeJoinAlloc(allocator: std.mem.Allocator, header_json: []const u8, payload_json: []const u8) ![]u8 {
    const h_len = encodedLen(header_json.len);
    const p_len = encodedLen(payload_json.len);
    const buf = try allocator.alloc(u8, h_len + 1 + p_len);
    _ = encode(buf[0..h_len], header_json);
    buf[h_len] = '.';
    _ = encode(buf[h_len + 1 ..], payload_json);
    return buf;
}

/// Appends `b64(raw)` to `prefix` as `prefix.b64(raw)` in a single allocation, instead
/// of encoding `raw` separately and then concatenating. Used to finalize a compact JWS
/// as `signing_input.b64(signature)`.
pub fn appendEncodedAlloc(allocator: std.mem.Allocator, prefix: []const u8, raw: []const u8) ![]u8 {
    const raw_len = encodedLen(raw.len);
    const buf = try allocator.alloc(u8, prefix.len + 1 + raw_len);
    @memcpy(buf[0..prefix.len], prefix);
    buf[prefix.len] = '.';
    _ = encode(buf[prefix.len + 1 ..], raw);
    return buf;
}

/// Decodes into a fixed-size array, erroring if the decoded length doesn't match exactly.
/// Used for JWK/JWS fields whose byte length is fixed by the algorithm (EC coordinates,
/// Ed25519 keys, HMAC signatures).
pub fn decodeFixed(comptime len: usize, source: []const u8) ![len]u8 {
    const actual_len = try decodedLen(source);
    if (actual_len != len) return error.InvalidLength;
    var dest: [len]u8 = undefined;
    try decode(&dest, source);
    return dest;
}

test "round trip" {
    const allocator = std.testing.allocator;
    const input = "Hello, JOSE!";
    const encoded = try encodeAlloc(allocator, input);
    defer allocator.free(encoded);
    try std.testing.expect(std.mem.indexOfScalar(u8, encoded, '=') == null);

    const decoded = try decodeAlloc(allocator, encoded);
    defer allocator.free(decoded);
    try std.testing.expectEqualStrings(input, decoded);
}

test "decodeAlloc rejects invalid input without leaking" {
    // The testing allocator fails the test if `dest` is leaked on the decode-error path.
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidCharacter, decodeAlloc(allocator, "!!!!"));
}

test "RFC 7515 appendix C example" {
    // base64url(uint64 big-endian 0) per RFC 7515 Appendix C
    const input = [_]u8{ 3, 236, 255, 224, 193 };
    var buf: [encodedLen(input.len)]u8 = undefined;
    const encoded = encode(&buf, &input);
    try std.testing.expectEqualStrings("A-z_4ME", encoded);
}
