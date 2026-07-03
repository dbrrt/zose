const std = @import("std");

/// NIST SP 800-56A Concrete KDF ("Concat KDF"), as used by JOSE's ECDH-ES (RFC 7518 SS4.6.2).
/// JOSE always uses SHA-256 as the hash, regardless of curve or content algorithm.
fn writeLenPrefixed(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, data: []const u8) !void {
    var len_buf: [4]u8 = undefined;
    // The length prefix is a u32; guard the cast so an absurdly large field returns an
    // error rather than panicking (or silently truncating) on overflow.
    const len = std.math.cast(u32, data.len) orelse return error.InputTooLong;
    std.mem.writeInt(u32, &len_buf, len, .big);
    try buf.appendSlice(allocator, &len_buf);
    try buf.appendSlice(allocator, data);
}

pub const OtherInfo = struct {
    /// The JWE "alg" header for ECDH-ES+AxxxKW, or the "enc" header for direct ECDH-ES.
    algorithm_id: []const u8,
    /// Sender's "apu" (Agreement PartyUInfo), already base64url-decoded. Empty if absent.
    party_u_info: []const u8 = "",
    /// Recipient's "apv" (Agreement PartyVInfo), already base64url-decoded. Empty if absent.
    party_v_info: []const u8 = "",
    /// Desired output key length, in bits.
    key_data_len_bits: u32,
};

/// Derives `out.len` bytes from shared secret `z` and `info` into `out`.
pub fn deriveKey(allocator: std.mem.Allocator, z: []const u8, info: OtherInfo, out: []u8) !void {
    var other_info = std.ArrayList(u8).empty;
    defer other_info.deinit(allocator);
    try writeLenPrefixed(&other_info, allocator, info.algorithm_id);
    try writeLenPrefixed(&other_info, allocator, info.party_u_info);
    try writeLenPrefixed(&other_info, allocator, info.party_v_info);
    var supp_pub_info: [4]u8 = undefined;
    std.mem.writeInt(u32, &supp_pub_info, info.key_data_len_bits, .big);
    try other_info.appendSlice(allocator, &supp_pub_info);

    const Sha256 = std.crypto.hash.sha2.Sha256;
    const hash_len = Sha256.digest_length;

    var counter: u32 = 1;
    var written: usize = 0;
    var digest: [hash_len]u8 = undefined;
    while (written < out.len) {
        var counter_buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &counter_buf, counter, .big);

        var hasher = Sha256.init(.{});
        hasher.update(&counter_buf);
        hasher.update(z);
        hasher.update(other_info.items);
        hasher.final(&digest);

        const take = @min(hash_len, out.len - written);
        @memcpy(out[written..][0..take], digest[0..take]);
        written += take;
        counter += 1;
    }
}

test "deriveKey produces requested length and is deterministic" {
    const allocator = std.testing.allocator;
    const z = [_]u8{0x42} ** 32;
    var out1: [32]u8 = undefined;
    var out2: [32]u8 = undefined;
    const info = OtherInfo{ .algorithm_id = "A256GCM", .key_data_len_bits = 256 };
    try deriveKey(allocator, &z, info, &out1);
    try deriveKey(allocator, &z, info, &out2);
    try std.testing.expectEqualSlices(u8, &out1, &out2);
}

test "deriveKey changes output with apu/apv" {
    const allocator = std.testing.allocator;
    const z = [_]u8{0x07} ** 32;
    var out1: [16]u8 = undefined;
    var out2: [16]u8 = undefined;
    try deriveKey(allocator, &z, .{ .algorithm_id = "A128GCM", .key_data_len_bits = 128 }, &out1);
    try deriveKey(allocator, &z, .{ .algorithm_id = "A128GCM", .key_data_len_bits = 128, .party_u_info = "alice" }, &out2);
    try std.testing.expect(!std.mem.eql(u8, &out1, &out2));
}

test "deriveKey handles output longer than one hash block" {
    const allocator = std.testing.allocator;
    const z = [_]u8{0xAA} ** 32;
    var out: [64]u8 = undefined; // 2x SHA-256 block
    try deriveKey(allocator, &z, .{ .algorithm_id = "A256CBC-HS512", .key_data_len_bits = 512 }, &out);
    try std.testing.expect(!std.mem.allEqual(u8, &out, 0));
}
