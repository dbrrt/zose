const std = @import("std");

/// AES-CBC mode with PKCS#7 padding, generic over a std.crypto.core.aes block cipher.
/// std.crypto only exposes a raw block cipher and ctr mode - no CBC - so this chains
/// single-block encrypt/decrypt calls by hand.
const block_len = 16;

fn EncCtx(comptime BlockCipher: type) type {
    return @typeInfo(@TypeOf(BlockCipher.initEnc)).@"fn".return_type.?;
}
fn DecCtx(comptime BlockCipher: type) type {
    return @typeInfo(@TypeOf(BlockCipher.initDec)).@"fn".return_type.?;
}

/// Returns the PKCS#7-padded ciphertext length for a given plaintext length.
pub fn paddedLen(plaintext_len: usize) usize {
    return plaintext_len + (block_len - plaintext_len % block_len);
}

/// Encrypts `plaintext` with PKCS#7 padding. `out` must be `paddedLen(plaintext.len)` bytes.
pub fn encrypt(comptime BlockCipher: type, key: [BlockCipher.key_bits / 8]u8, iv: [block_len]u8, plaintext: []const u8, out: []u8) void {
    std.debug.assert(out.len == paddedLen(plaintext.len));
    const ctx: EncCtx(BlockCipher) = BlockCipher.initEnc(key);

    const pad_len = out.len - plaintext.len;
    var prev: [block_len]u8 = iv;
    var block_idx: usize = 0;
    while (block_idx < out.len) : (block_idx += block_len) {
        var plain_block: [block_len]u8 = undefined;
        for (0..block_len) |i| {
            const src_idx = block_idx + i;
            plain_block[i] = if (src_idx < plaintext.len) plaintext[src_idx] else @intCast(pad_len);
        }
        for (0..block_len) |i| plain_block[i] ^= prev[i];

        var cipher_block: [block_len]u8 = undefined;
        ctx.encrypt(&cipher_block, &plain_block);
        @memcpy(out[block_idx..][0..block_len], &cipher_block);
        prev = cipher_block;
    }
}

/// Decrypts `ciphertext` (a multiple of 16 bytes) and removes PKCS#7 padding.
/// `out` must be at least `ciphertext.len` bytes; returns the unpadded plaintext length.
pub fn decrypt(comptime BlockCipher: type, key: [BlockCipher.key_bits / 8]u8, iv: [block_len]u8, ciphertext: []const u8, out: []u8) !usize {
    if (ciphertext.len == 0 or ciphertext.len % block_len != 0) return error.InvalidLength;
    std.debug.assert(out.len >= ciphertext.len);
    const ctx: DecCtx(BlockCipher) = BlockCipher.initDec(key);

    var prev: [block_len]u8 = iv;
    var block_idx: usize = 0;
    while (block_idx < ciphertext.len) : (block_idx += block_len) {
        var cipher_block: [block_len]u8 = undefined;
        @memcpy(&cipher_block, ciphertext[block_idx..][0..block_len]);

        var plain_block: [block_len]u8 = undefined;
        ctx.decrypt(&plain_block, &cipher_block);
        for (0..block_len) |i| plain_block[i] ^= prev[i];

        @memcpy(out[block_idx..][0..block_len], &plain_block);
        prev = cipher_block;
    }

    const pad_len = out[ciphertext.len - 1];
    if (pad_len == 0 or pad_len > block_len) return error.InvalidPadding;
    if (ciphertext.len < pad_len) return error.InvalidPadding;
    for (out[ciphertext.len - pad_len .. ciphertext.len]) |b| {
        if (b != pad_len) return error.InvalidPadding;
    }
    return ciphertext.len - pad_len;
}

test "AES-128-CBC encrypt/decrypt round trip with PKCS7 padding" {
    const key = [_]u8{0x01} ** 16;
    const iv = [_]u8{0x02} ** 16;
    const plaintext = "exactly16bytes!!"; // 16 bytes - full extra padding block expected

    var ciphertext: [paddedLen(plaintext.len)]u8 = undefined;
    encrypt(std.crypto.core.aes.Aes128, key, iv, plaintext, &ciphertext);
    try std.testing.expectEqual(@as(usize, 32), ciphertext.len);

    var out: [32]u8 = undefined;
    const len = try decrypt(std.crypto.core.aes.Aes128, key, iv, &ciphertext, &out);
    try std.testing.expectEqualStrings(plaintext, out[0..len]);
}

test "AES-256-CBC encrypt/decrypt round trip, non-block-aligned plaintext" {
    const key = [_]u8{0xAB} ** 32;
    const iv = [_]u8{0xCD} ** 16;
    const plaintext = "hello, this is a non-aligned message for cbc!";

    var ciphertext: [paddedLen(plaintext.len)]u8 = undefined;
    encrypt(std.crypto.core.aes.Aes256, key, iv, plaintext, &ciphertext);

    var out: [paddedLen(plaintext.len)]u8 = undefined;
    const len = try decrypt(std.crypto.core.aes.Aes256, key, iv, &ciphertext, &out);
    try std.testing.expectEqualStrings(plaintext, out[0..len]);
}

test "decrypt rejects invalid padding" {
    const key = [_]u8{0x01} ** 16;
    const iv = [_]u8{0x02} ** 16;
    const plaintext = "some message";

    var ciphertext: [paddedLen(plaintext.len)]u8 = undefined;
    encrypt(std.crypto.core.aes.Aes128, key, iv, plaintext, &ciphertext);
    ciphertext[ciphertext.len - 1] ^= 0xFF; // corrupt last block, breaks padding after decrypt

    var out: [paddedLen(plaintext.len)]u8 = undefined;
    try std.testing.expectError(error.InvalidPadding, decrypt(std.crypto.core.aes.Aes128, key, iv, &ciphertext, &out));
}
