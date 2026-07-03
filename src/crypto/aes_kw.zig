const std = @import("std");

/// AES Key Wrap (RFC 3394), generic over a std.crypto.core.aes block cipher
/// (Aes128/Aes256 - the only key sizes std.crypto's AES implements; AES-192 wrap
/// for A192KW is a tracked gap until AES-192 itself is implemented).
const default_iv: u64 = 0xA6A6A6A6A6A6A6A6;

fn EncCtx(comptime BlockCipher: type) type {
    return @typeInfo(@TypeOf(BlockCipher.initEnc)).@"fn".return_type.?;
}
fn DecCtx(comptime BlockCipher: type) type {
    return @typeInfo(@TypeOf(BlockCipher.initDec)).@"fn".return_type.?;
}

/// Max plaintext key size we ever need to wrap: A256CBC-HS512's 64-byte CEK (n=8).
/// Comfortably covers every JOSE-defined CEK size with no hidden allocation.
const max_blocks = 8;

/// Wraps `plaintext` (a multiple of 8 bytes, 16..64) using `kek`.
/// `out` must be `plaintext.len + 8` bytes.
pub fn wrap(comptime BlockCipher: type, kek: [BlockCipher.key_bits / 8]u8, plaintext: []const u8, out: []u8) !void {
    if (plaintext.len % 8 != 0 or plaintext.len < 16 or plaintext.len > max_blocks * 8) return error.InvalidKeySize;
    if (out.len != plaintext.len + 8) return error.InvalidKeySize;

    const n = plaintext.len / 8;
    const ctx: EncCtx(BlockCipher) = BlockCipher.initEnc(kek);

    var a: u64 = default_iv;
    var r: [max_blocks][8]u8 = undefined;
    for (0..n) |i| @memcpy(&r[i], plaintext[i * 8 ..][0..8]);

    var block: [16]u8 = undefined;
    var b: [16]u8 = undefined;
    for (0..6) |j| {
        for (0..n) |i| {
            std.mem.writeInt(u64, block[0..8], a, .big);
            @memcpy(block[8..16], &r[i]);
            ctx.encrypt(&b, &block);
            const t: u64 = @as(u64, @intCast(n * j + (i + 1)));
            a = std.mem.readInt(u64, b[0..8], .big) ^ t;
            @memcpy(&r[i], b[8..16]);
        }
    }

    std.mem.writeInt(u64, out[0..8], a, .big);
    for (0..n) |i| @memcpy(out[8 + i * 8 ..][0..8], &r[i]);
}

/// Unwraps `ciphertext` (`8*(n+1)` bytes, 2<=n<=8) using `kek`. `out` must be `ciphertext.len - 8` bytes.
/// Returns error.AuthenticationFailed if the integrity check (against the default IV) fails.
pub fn unwrap(comptime BlockCipher: type, kek: [BlockCipher.key_bits / 8]u8, ciphertext: []const u8, out: []u8) !void {
    if (ciphertext.len % 8 != 0 or ciphertext.len < 24 or ciphertext.len > (max_blocks + 1) * 8) return error.InvalidKeySize;
    if (out.len != ciphertext.len - 8) return error.InvalidKeySize;

    const n = out.len / 8;
    const ctx: DecCtx(BlockCipher) = BlockCipher.initDec(kek);

    var a: u64 = std.mem.readInt(u64, ciphertext[0..8], .big);
    var r: [max_blocks][8]u8 = undefined;
    for (0..n) |i| @memcpy(&r[i], ciphertext[8 + i * 8 ..][0..8]);

    var block: [16]u8 = undefined;
    var b: [16]u8 = undefined;
    var j: usize = 6;
    while (j > 0) {
        j -= 1;
        var i: usize = n;
        while (i > 0) {
            i -= 1;
            const t: u64 = @as(u64, @intCast(n * j + (i + 1)));
            std.mem.writeInt(u64, block[0..8], a ^ t, .big);
            @memcpy(block[8..16], &r[i]);
            ctx.decrypt(&b, &block);
            a = std.mem.readInt(u64, b[0..8], .big);
            @memcpy(&r[i], b[8..16]);
        }
    }

    var a_bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &a_bytes, a, .big);
    var iv_bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &iv_bytes, default_iv, .big);
    if (!std.crypto.timing_safe.eql([8]u8, a_bytes, iv_bytes)) return error.AuthenticationFailed;
    for (0..n) |i| @memcpy(out[i * 8 ..][0..8], &r[i]);
}

test "RFC 3394 4.1 - wrap 128 bits of key data with a 128-bit KEK" {
    const kek = [_]u8{ 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F };
    const plaintext = [_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
    const expected = [_]u8{ 0x1F, 0xA6, 0x8B, 0x0A, 0x81, 0x12, 0xB4, 0x47, 0xAE, 0xF3, 0x4B, 0xD8, 0xFB, 0x5A, 0x7B, 0x82, 0x9D, 0x3E, 0x86, 0x23, 0x71, 0xD2, 0xCF, 0xE5 };

    var wrapped: [24]u8 = undefined;
    try wrap(std.crypto.core.aes.Aes128, kek, &plaintext, &wrapped);
    try std.testing.expectEqualSlices(u8, &expected, &wrapped);

    var unwrapped: [16]u8 = undefined;
    try unwrap(std.crypto.core.aes.Aes128, kek, &wrapped, &unwrapped);
    try std.testing.expectEqualSlices(u8, &plaintext, &unwrapped);
}

test "RFC 3394 4.3 - wrap 128 bits of key data with a 256-bit KEK" {
    const kek = [_]u8{
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
    };
    const plaintext = [_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
    const expected = [_]u8{ 0x64, 0xE8, 0xC3, 0xF9, 0xCE, 0x0F, 0x5B, 0xA2, 0x63, 0xE9, 0x77, 0x79, 0x05, 0x81, 0x8A, 0x2A, 0x93, 0xC8, 0x19, 0x1E, 0x7D, 0x6E, 0x8A, 0xE7 };

    var wrapped: [24]u8 = undefined;
    try wrap(std.crypto.core.aes.Aes256, kek, &plaintext, &wrapped);
    try std.testing.expectEqualSlices(u8, &expected, &wrapped);

    var unwrapped: [16]u8 = undefined;
    try unwrap(std.crypto.core.aes.Aes256, kek, &wrapped, &unwrapped);
    try std.testing.expectEqualSlices(u8, &plaintext, &unwrapped);
}

test "RFC 3394 4.6 - wrap 256 bits of key data with a 256-bit KEK" {
    const kek = [_]u8{
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
    };
    const plaintext = [_]u8{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    };
    const expected = [_]u8{
        0x28, 0xC9, 0xF4, 0x04, 0xC4, 0xB8, 0x10, 0xF4, 0xCB, 0xCC, 0xB3, 0x5C, 0xFB, 0x87, 0xF8, 0x26,
        0x3F, 0x57, 0x86, 0xE2, 0xD8, 0x0E, 0xD3, 0x26, 0xCB, 0xC7, 0xF0, 0xE7, 0x1A, 0x99, 0xF4, 0x3B,
        0xFB, 0x98, 0x8B, 0x9B, 0x7A, 0x02, 0xDD, 0x21,
    };

    var wrapped: [40]u8 = undefined;
    try wrap(std.crypto.core.aes.Aes256, kek, &plaintext, &wrapped);
    try std.testing.expectEqualSlices(u8, &expected, &wrapped);

    var unwrapped: [32]u8 = undefined;
    try unwrap(std.crypto.core.aes.Aes256, kek, &wrapped, &unwrapped);
    try std.testing.expectEqualSlices(u8, &plaintext, &unwrapped);
}

test "unwrap detects tampering" {
    const kek = [_]u8{0} ** 16;
    const plaintext = [_]u8{0xAB} ** 16;
    var wrapped: [24]u8 = undefined;
    try wrap(std.crypto.core.aes.Aes128, kek, &plaintext, &wrapped);
    wrapped[0] ^= 1;

    var out: [16]u8 = undefined;
    try std.testing.expectError(error.AuthenticationFailed, unwrap(std.crypto.core.aes.Aes128, kek, &wrapped, &out));
}
