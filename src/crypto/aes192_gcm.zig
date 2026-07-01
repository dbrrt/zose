const std = @import("std");
const Aes192 = @import("aes192.zig").Aes192;
const Ghash = std.crypto.onetimeauth.Ghash;

/// AES-192-GCM (NIST SP 800-38D), built from our from-scratch Aes192 block cipher
/// plus std.crypto's public Ghash - std.crypto's AES-GCM only ships 128/256.
/// Standard 96-bit nonce only (matches every JOSE use case).
pub const Aes192Gcm = struct {
    pub const key_length = 24;
    pub const nonce_length = 12;
    pub const tag_length = 16;
    const block_len = 16;

    fn incr32(counter: *[block_len]u8) void {
        var c = std.mem.readInt(u32, counter[12..16], .big);
        c +%= 1;
        std.mem.writeInt(u32, counter[12..16], c, .big);
    }

    fn ghashLengths(ad_len: usize, c_len: usize) [16]u8 {
        var out: [16]u8 = undefined;
        std.mem.writeInt(u64, out[0..8], @as(u64, @intCast(ad_len)) * 8, .big);
        std.mem.writeInt(u64, out[8..16], @as(u64, @intCast(c_len)) * 8, .big);
        return out;
    }

    fn computeTag(h_key: *const [16]u8, ad: []const u8, ciphertext: []const u8, j0: [block_len]u8, enc_ctx: anytype) [tag_length]u8 {
        var ghash = Ghash.init(h_key);
        ghash.update(ad);
        ghash.pad();
        ghash.update(ciphertext);
        ghash.pad();
        const lengths = ghashLengths(ad.len, ciphertext.len);
        ghash.update(&lengths);
        var s: [16]u8 = undefined;
        ghash.final(&s);

        var ekj0: [block_len]u8 = undefined;
        enc_ctx.encrypt(&ekj0, &j0);
        var tag: [tag_length]u8 = undefined;
        for (0..tag_length) |i| tag[i] = s[i] ^ ekj0[i];
        return tag;
    }

    fn ctrCrypt(enc_ctx: anytype, start_counter: [block_len]u8, dst: []u8, src: []const u8) void {
        var counter = start_counter;
        var i: usize = 0;
        while (i < src.len) {
            var keystream: [block_len]u8 = undefined;
            enc_ctx.encrypt(&keystream, &counter);
            const take = @min(block_len, src.len - i);
            for (0..take) |j| dst[i + j] = src[i + j] ^ keystream[j];
            incr32(&counter);
            i += take;
        }
    }

    pub fn encrypt(c: []u8, tag: *[tag_length]u8, m: []const u8, ad: []const u8, npub: [nonce_length]u8, key: [key_length]u8) void {
        std.debug.assert(c.len == m.len);
        const enc_ctx = Aes192.initEnc(key);

        var h_key: [16]u8 = undefined;
        enc_ctx.encrypt(&h_key, &([_]u8{0} ** 16));

        var j0: [block_len]u8 = undefined;
        @memcpy(j0[0..nonce_length], &npub);
        std.mem.writeInt(u32, j0[12..16], 1, .big);

        var start_counter = j0;
        incr32(&start_counter);
        ctrCrypt(enc_ctx, start_counter, c, m);

        tag.* = computeTag(&h_key, ad, c, j0, enc_ctx);
    }

    pub fn decrypt(m: []u8, c: []const u8, tag: [tag_length]u8, ad: []const u8, npub: [nonce_length]u8, key: [key_length]u8) error{AuthenticationFailed}!void {
        std.debug.assert(m.len == c.len);
        const enc_ctx = Aes192.initEnc(key);

        var h_key: [16]u8 = undefined;
        enc_ctx.encrypt(&h_key, &([_]u8{0} ** 16));

        var j0: [block_len]u8 = undefined;
        @memcpy(j0[0..nonce_length], &npub);
        std.mem.writeInt(u32, j0[12..16], 1, .big);

        const expected_tag = computeTag(&h_key, ad, c, j0, enc_ctx);
        if (!std.crypto.timing_safe.eql([tag_length]u8, expected_tag, tag)) return error.AuthenticationFailed;

        var start_counter = j0;
        incr32(&start_counter);
        ctrCrypt(enc_ctx, start_counter, m, c);
    }
};

test "Aes192Gcm matches an independently-computed node:crypto aes-192-gcm known answer" {
    const key = [_]u8{ 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17 };
    const nonce = [_]u8{ 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 };
    const plaintext = "hello aes-192-gcm";
    const aad = "associated data";
    const expected_ciphertext = [_]u8{ 0x8d, 0xc1, 0xd7, 0xc3, 0xe7, 0x1d, 0x0d, 0x28, 0x87, 0xbb, 0x89, 0x3e, 0x91, 0x18, 0xb6, 0xfc, 0x67 };
    const expected_tag = [_]u8{ 0x49, 0xad, 0x9c, 0x63, 0x3f, 0xf7, 0xab, 0xa9, 0xce, 0x93, 0x85, 0x11, 0x7d, 0xc8, 0x29, 0x52 };

    var ciphertext: [plaintext.len]u8 = undefined;
    var tag: [16]u8 = undefined;
    Aes192Gcm.encrypt(&ciphertext, &tag, plaintext, aad, nonce, key);
    try std.testing.expectEqualSlices(u8, &expected_ciphertext, &ciphertext);
    try std.testing.expectEqualSlices(u8, &expected_tag, &tag);

    var decrypted: [plaintext.len]u8 = undefined;
    try Aes192Gcm.decrypt(&decrypted, &ciphertext, tag, aad, nonce, key);
    try std.testing.expectEqualStrings(plaintext, &decrypted);
}

test "Aes192Gcm rejects tampered ciphertext" {
    const key = [_]u8{0x11} ** 24;
    const nonce = [_]u8{0x22} ** 12;
    const plaintext = "secret message";
    var ciphertext: [plaintext.len]u8 = undefined;
    var tag: [16]u8 = undefined;
    Aes192Gcm.encrypt(&ciphertext, &tag, plaintext, "", nonce, key);
    ciphertext[0] ^= 1;

    var decrypted: [plaintext.len]u8 = undefined;
    try std.testing.expectError(error.AuthenticationFailed, Aes192Gcm.decrypt(&decrypted, &ciphertext, tag, "", nonce, key));
}
