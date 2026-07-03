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
pub fn encrypt(comptime BlockCipher: type, key: [BlockCipher.key_bits / 8]u8, iv: [block_len]u8, plaintext: []const u8, out: []u8) error{BufferTooSmall}!void {
    // Real runtime check (not `std.debug.assert`, which is compiled out in ReleaseFast):
    // `out` must be exactly the padded length.
    if (out.len != paddedLen(plaintext.len)) return error.BufferTooSmall;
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
    if (out.len < ciphertext.len) return error.BufferTooSmall;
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

    // Constant-time PKCS#7 padding validation. Even though the JWE/AEAD flow verifies the
    // HMAC tag before calling this (so an attacker never reaches here with forged data),
    // validating the padding without a data-dependent early exit keeps this function from
    // being a padding oracle if it is ever used standalone. `bad` accumulates every fault
    // and is only inspected once, at the end.
    const total = ciphertext.len; // >= block_len (checked above: nonzero multiple of 16)
    const last = out[total - 1];
    var bad: u8 = 0;
    bad |= @intFromBool(last == 0);
    bad |= @intFromBool(last > block_len);
    // Clamp to a valid index range so the scan below is in-bounds regardless of `last`.
    const pad_len: usize = @min(@max(@as(usize, last), 1), block_len);
    var i: usize = 0;
    while (i < block_len) : (i += 1) {
        const in_pad: u8 = @intFromBool(i < pad_len); // counting inward from the last byte
        const b = out[total - 1 - i];
        bad |= in_pad & @intFromBool(b != last);
    }
    if (bad != 0) return error.InvalidPadding;
    return total - pad_len;
}

test "AES-128-CBC encrypt/decrypt round trip with PKCS7 padding" {
    const key = [_]u8{0x01} ** 16;
    const iv = [_]u8{0x02} ** 16;
    const plaintext = "exactly16bytes!!"; // 16 bytes - full extra padding block expected

    var ciphertext: [paddedLen(plaintext.len)]u8 = undefined;
    try encrypt(std.crypto.core.aes.Aes128, key, iv, plaintext, &ciphertext);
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
    try encrypt(std.crypto.core.aes.Aes256, key, iv, plaintext, &ciphertext);

    var out: [paddedLen(plaintext.len)]u8 = undefined;
    const len = try decrypt(std.crypto.core.aes.Aes256, key, iv, &ciphertext, &out);
    try std.testing.expectEqualStrings(plaintext, out[0..len]);
}

test "decrypt rejects invalid padding" {
    const key = [_]u8{0x01} ** 16;
    const iv = [_]u8{0x02} ** 16;
    const plaintext = "some message";

    var ciphertext: [paddedLen(plaintext.len)]u8 = undefined;
    try encrypt(std.crypto.core.aes.Aes128, key, iv, plaintext, &ciphertext);
    ciphertext[ciphertext.len - 1] ^= 0xFF; // corrupt last block, breaks padding after decrypt

    var out: [paddedLen(plaintext.len)]u8 = undefined;
    try std.testing.expectError(error.InvalidPadding, decrypt(std.crypto.core.aes.Aes128, key, iv, &ciphertext, &out));
}
