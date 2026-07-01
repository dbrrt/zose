const std = @import("std");

/// RSA built from scratch on `std.crypto.ff` (Zig's std.crypto has no RSA API at all -
/// only the generic constant-time bignum/finite-field primitives that Zig's own TLS
/// stack uses internally for certificate verification).
///
/// Supports key sizes up to 4096 bits. No key generation (callers import existing
/// keys via n/e/d). No CRT optimization for the private-key operation - plain modexp
/// via `d`, which is correct but ~4x slower than CRT for signing; a documented gap,
/// not a correctness issue.
pub const max_bits = 4096;
pub const max_byte_len = max_bits / 8;

const FfModulus = std.crypto.ff.Modulus(max_bits);
pub const Fe = FfModulus.Fe;

pub const Error = error{ InvalidKey, InvalidLength, EncodingError, VerificationFailed, DecryptionFailed };

fn constTimeEqlSlice(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var diff: u8 = 0;
    for (a, b) |x, y| diff |= x ^ y;
    return diff == 0;
}

pub const PublicKey = struct {
    n: FfModulus,
    e: Fe,
    byte_len: usize,

    pub fn fromBytes(n_bytes: []const u8, e_bytes: []const u8) !PublicKey {
        const n = FfModulus.fromBytes(n_bytes, .big) catch return Error.InvalidKey;
        const e = Fe.fromBytes(n, e_bytes, .big) catch return Error.InvalidKey;
        return .{ .n = n, .e = e, .byte_len = n_bytes.len };
    }

    /// Raw RSA public-key operation: out = input^e mod n (verification/encryption primitive).
    fn rawOp(self: PublicKey, input: []const u8, out: []u8) !void {
        if (input.len != self.byte_len or out.len != self.byte_len) return Error.InvalidLength;
        const m = Fe.fromBytes(self.n, input, .big) catch return Error.InvalidLength;
        const c = self.n.powPublic(m, self.e) catch return Error.InvalidKey;
        c.toBytes(out, .big) catch return Error.InvalidKey;
    }
};

pub const PrivateKey = struct {
    n: FfModulus,
    d: Fe,
    byte_len: usize,

    pub fn fromBytes(n_bytes: []const u8, d_bytes: []const u8) !PrivateKey {
        const n = FfModulus.fromBytes(n_bytes, .big) catch return Error.InvalidKey;
        const d = Fe.fromBytes(n, d_bytes, .big) catch return Error.InvalidKey;
        return .{ .n = n, .d = d, .byte_len = n_bytes.len };
    }

    /// Raw RSA private-key operation: out = input^d mod n (signing/decryption primitive).
    /// Constant-time with respect to `d` (uses `Modulus.pow`, not `powPublic`).
    fn rawOp(self: PrivateKey, input: []const u8, out: []u8) !void {
        if (input.len != self.byte_len or out.len != self.byte_len) return Error.InvalidLength;
        const c = Fe.fromBytes(self.n, input, .big) catch return Error.InvalidLength;
        const m = self.n.pow(c, self.d) catch return Error.InvalidKey;
        m.toBytes(out, .big) catch return Error.InvalidKey;
    }
};

fn digestInfoPrefix(comptime Hash: type) []const u8 {
    return switch (Hash) {
        std.crypto.hash.sha2.Sha256 => &[_]u8{ 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20 },
        std.crypto.hash.sha2.Sha384 => &[_]u8{ 0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30 },
        std.crypto.hash.sha2.Sha512 => &[_]u8{ 0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40 },
        else => @compileError("digestInfoPrefix: unsupported hash"),
    };
}

/// EMSA-PKCS1-v1_5 signing (RFC 8017 SS9.2 + SS8.2.1), for RS256/384/512.
pub fn pkcs1v15Sign(comptime Hash: type, key: PrivateKey, message: []const u8, out: []u8) !void {
    const k = key.byte_len;
    if (out.len != k) return Error.InvalidLength;

    var digest: [Hash.digest_length]u8 = undefined;
    Hash.hash(message, &digest, .{});
    const prefix = digestInfoPrefix(Hash);
    const t_len = prefix.len + Hash.digest_length;
    if (k < t_len + 11) return Error.EncodingError;

    var em_buf: [max_byte_len]u8 = undefined;
    const em = em_buf[0..k];
    em[0] = 0x00;
    em[1] = 0x01;
    const ps_len = k - t_len - 3;
    @memset(em[2 .. 2 + ps_len], 0xFF);
    em[2 + ps_len] = 0x00;
    @memcpy(em[k - t_len .. k - Hash.digest_length], prefix);
    @memcpy(em[k - Hash.digest_length .. k], &digest);

    try key.rawOp(em, out);
}

/// EMSA-PKCS1-v1_5 verification (RFC 8017 SS9.2 + SS8.2.2), for RS256/384/512.
pub fn pkcs1v15Verify(comptime Hash: type, key: PublicKey, message: []const u8, sig: []const u8) !void {
    const k = key.byte_len;
    if (sig.len != k) return Error.VerificationFailed;

    var em_buf: [max_byte_len]u8 = undefined;
    const em = em_buf[0..k];
    key.rawOp(sig, em) catch return Error.VerificationFailed;

    var digest: [Hash.digest_length]u8 = undefined;
    Hash.hash(message, &digest, .{});
    const prefix = digestInfoPrefix(Hash);
    const t_len = prefix.len + Hash.digest_length;
    if (k < t_len + 11) return Error.VerificationFailed;

    var expected_buf: [max_byte_len]u8 = undefined;
    const expected = expected_buf[0..k];
    expected[0] = 0x00;
    expected[1] = 0x01;
    const ps_len = k - t_len - 3;
    @memset(expected[2 .. 2 + ps_len], 0xFF);
    expected[2 + ps_len] = 0x00;
    @memcpy(expected[k - t_len .. k - Hash.digest_length], prefix);
    @memcpy(expected[k - Hash.digest_length .. k], &digest);

    if (!constTimeEqlSlice(em, expected)) return Error.VerificationFailed;
}

/// MGF1 mask generation function (RFC 8017 Appendix B.2.1), used by PSS and OAEP.
fn mgf1(comptime Hash: type, seed: []const u8, out: []u8) void {
    var counter: u32 = 0;
    var written: usize = 0;
    var digest: [Hash.digest_length]u8 = undefined;
    while (written < out.len) {
        var counter_buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &counter_buf, counter, .big);
        var hasher = Hash.init(.{});
        hasher.update(seed);
        hasher.update(&counter_buf);
        hasher.final(&digest);
        const take = @min(Hash.digest_length, out.len - written);
        @memcpy(out[written..][0..take], digest[0..take]);
        written += take;
        counter += 1;
    }
}

/// EMSA-PSS signing (RFC 8017 SS9.1.1), for PS256/384/512. Salt length = hash length
/// (the conventional default also used by `jose`).
pub fn pssSign(comptime Hash: type, key: PrivateKey, io: std.Io, message: []const u8, out: []u8) !void {
    const k = key.byte_len;
    if (out.len != k) return Error.InvalidLength;
    const h_len = Hash.digest_length;
    const s_len = h_len;

    const em_bits = key.n.bits() - 1;
    const em_len = (em_bits + 7) / 8;
    if (em_len != k) return Error.EncodingError; // non-byte-aligned modulus bit length: unsupported
    if (em_len < h_len + s_len + 2) return Error.EncodingError;

    var m_hash: [Hash.digest_length]u8 = undefined;
    Hash.hash(message, &m_hash, .{});

    var salt: [Hash.digest_length]u8 = undefined;
    std.Io.random(io, &salt);

    var m_prime_buf: [8 + 2 * Hash.digest_length]u8 = undefined;
    @memset(m_prime_buf[0..8], 0);
    @memcpy(m_prime_buf[8 .. 8 + h_len], &m_hash);
    @memcpy(m_prime_buf[8 + h_len .. 8 + h_len + s_len], &salt);
    var h: [Hash.digest_length]u8 = undefined;
    Hash.hash(m_prime_buf[0 .. 8 + h_len + s_len], &h, .{});

    const db_len = em_len - h_len - 1;
    var em_buf: [max_byte_len]u8 = undefined;
    const em = em_buf[0..em_len];
    @memset(em[0 .. db_len - s_len - 1], 0);
    em[db_len - s_len - 1] = 0x01;
    @memcpy(em[db_len - s_len .. db_len], &salt);

    var db_mask: [max_byte_len]u8 = undefined;
    mgf1(Hash, &h, db_mask[0..db_len]);
    for (0..db_len) |i| em[i] ^= db_mask[i];

    const num_zero_bits = em_len * 8 - em_bits;
    if (num_zero_bits > 0) em[0] &= @as(u8, 0xFF) >> @intCast(num_zero_bits);

    @memcpy(em[db_len .. db_len + h_len], &h);
    em[em_len - 1] = 0xbc;

    try key.rawOp(em, out);
}

/// EMSA-PSS verification (RFC 8017 SS9.1.2), for PS256/384/512.
pub fn pssVerify(comptime Hash: type, key: PublicKey, message: []const u8, sig: []const u8) !void {
    const k = key.byte_len;
    if (sig.len != k) return Error.VerificationFailed;
    const h_len = Hash.digest_length;
    const s_len = h_len;

    const em_bits = key.n.bits() - 1;
    const em_len = (em_bits + 7) / 8;
    if (em_len != k) return Error.VerificationFailed;
    if (em_len < h_len + s_len + 2) return Error.VerificationFailed;

    var em_buf: [max_byte_len]u8 = undefined;
    const em = em_buf[0..em_len];
    key.rawOp(sig, em) catch return Error.VerificationFailed;

    if (em[em_len - 1] != 0xbc) return Error.VerificationFailed;

    // RFC 8017 SS9.1.2 step 6: the leading zero bits are checked on maskedDB (`em`)
    // itself, before unmasking - those bits were forced to zero during signing.
    const num_zero_bits = em_len * 8 - em_bits;
    const keep_mask: u8 = if (num_zero_bits > 0) @as(u8, 0xFF) >> @intCast(num_zero_bits) else 0xFF;
    if (num_zero_bits > 0 and em[0] & (~keep_mask) != 0) return Error.VerificationFailed;

    const db_len = em_len - h_len - 1;
    var db_mask: [max_byte_len]u8 = undefined;
    mgf1(Hash, em[db_len .. db_len + h_len], db_mask[0..db_len]);
    var db: [max_byte_len]u8 = undefined;
    for (0..db_len) |i| db[i] = em[i] ^ db_mask[i];
    // Step 9: those same leading bits in the unmasked DB are meaningless XOR garbage
    // (cleared in EM after masking during signing, not before) - clear them again here.
    db[0] &= keep_mask;

    var i: usize = 0;
    while (i < db_len - s_len - 1) {
        if (db[i] != 0) return Error.VerificationFailed;
        i += 1;
    }
    if (db[db_len - s_len - 1] != 0x01) return Error.VerificationFailed;
    const salt = db[db_len - s_len .. db_len];

    var m_hash: [Hash.digest_length]u8 = undefined;
    Hash.hash(message, &m_hash, .{});
    var m_prime_buf: [8 + 2 * Hash.digest_length]u8 = undefined;
    @memset(m_prime_buf[0..8], 0);
    @memcpy(m_prime_buf[8 .. 8 + h_len], &m_hash);
    @memcpy(m_prime_buf[8 + h_len .. 8 + h_len + s_len], salt);
    var h_computed: [Hash.digest_length]u8 = undefined;
    Hash.hash(m_prime_buf[0 .. 8 + h_len + s_len], &h_computed, .{});

    if (!constTimeEqlSlice(&h_computed, em[db_len .. db_len + h_len])) return Error.VerificationFailed;
}

/// RSAES-OAEP encryption (RFC 8017 SS7.1.1), with an empty label (matching JOSE's
/// RSA-OAEP/RSA-OAEP-256/384/512 - none of them use a non-empty label).
pub fn oaepEncrypt(comptime Hash: type, key: PublicKey, io: std.Io, message: []const u8, out: []u8) !void {
    const k = key.byte_len;
    if (out.len != k) return Error.InvalidLength;
    const h_len = Hash.digest_length;
    if (k < 2 * h_len + 2 or message.len > k - 2 * h_len - 2) return Error.EncodingError;

    var l_hash: [Hash.digest_length]u8 = undefined;
    Hash.hash("", &l_hash, .{});

    var seed: [Hash.digest_length]u8 = undefined;
    std.Io.random(io, &seed);

    const db_len = k - h_len - 1;
    var db_buf: [max_byte_len]u8 = undefined;
    const db = db_buf[0..db_len];
    @memcpy(db[0..h_len], &l_hash);
    const ps_len = db_len - message.len - h_len - 1;
    @memset(db[h_len .. h_len + ps_len], 0);
    db[h_len + ps_len] = 0x01;
    @memcpy(db[h_len + ps_len + 1 ..], message);

    var db_mask: [max_byte_len]u8 = undefined;
    mgf1(Hash, &seed, db_mask[0..db_len]);
    for (0..db_len) |i| db[i] ^= db_mask[i];

    var seed_mask: [Hash.digest_length]u8 = undefined;
    mgf1(Hash, db, &seed_mask);
    for (0..h_len) |i| seed[i] ^= seed_mask[i];

    var em_buf: [max_byte_len]u8 = undefined;
    const em = em_buf[0..k];
    em[0] = 0x00;
    @memcpy(em[1 .. 1 + h_len], &seed);
    @memcpy(em[1 + h_len ..], db);

    try key.rawOp(em, out);
}

/// RSAES-OAEP decryption (RFC 8017 SS7.1.2). Returns the plaintext slice (a prefix of `out_buf`).
///
/// Note: this implementation is correctness-focused; it has not been hardened against
/// Manger-style timing oracles on the padding check (a known gap for a from-scratch
/// OAEP implementation - tracked, not yet addressed).
pub fn oaepDecrypt(comptime Hash: type, key: PrivateKey, ciphertext: []const u8, out_buf: []u8) ![]u8 {
    const k = key.byte_len;
    const h_len = Hash.digest_length;
    if (ciphertext.len != k or k < 2 * h_len + 2) return Error.DecryptionFailed;

    var em_buf: [max_byte_len]u8 = undefined;
    const em = em_buf[0..k];
    key.rawOp(ciphertext, em) catch return Error.DecryptionFailed;

    if (em[0] != 0x00) return Error.DecryptionFailed;
    const seed_masked = em[1 .. 1 + h_len];
    const db_masked = em[1 + h_len .. k];
    const db_len = db_masked.len;

    var seed_mask: [Hash.digest_length]u8 = undefined;
    mgf1(Hash, db_masked, &seed_mask);
    var seed: [Hash.digest_length]u8 = undefined;
    for (0..h_len) |i| seed[i] = seed_masked[i] ^ seed_mask[i];

    var db_mask: [max_byte_len]u8 = undefined;
    mgf1(Hash, &seed, db_mask[0..db_len]);
    var db: [max_byte_len]u8 = undefined;
    for (0..db_len) |i| db[i] = db_masked[i] ^ db_mask[i];

    var l_hash: [Hash.digest_length]u8 = undefined;
    Hash.hash("", &l_hash, .{});
    if (!constTimeEqlSlice(db[0..h_len], &l_hash)) return Error.DecryptionFailed;

    var i: usize = h_len;
    while (i < db_len and db[i] == 0) i += 1;
    if (i == db_len or db[i] != 0x01) return Error.DecryptionFailed;
    const msg = db[i + 1 .. db_len];
    if (msg.len > out_buf.len) return Error.InvalidLength;
    @memcpy(out_buf[0..msg.len], msg);
    return out_buf[0..msg.len];
}


test "PSS self round trip (own sign + own verify)" {
    const allocator = std.testing.allocator;
    const fixtures_json = @embedFile("../testdata/vectors/rsa.json");
    const Fixture = struct { publicJwk: struct { n: []const u8, e: []const u8 }, privateJwk: struct { n: []const u8, d: []const u8 } };
    const Fixtures = struct { sig: struct { PS256: Fixture } };
    const parsed = try std.json.parseFromSlice(Fixtures, allocator, fixtures_json, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    const fx = parsed.value.sig.PS256;

    const std_b64 = std.base64.url_safe_no_pad;
    var n_buf: [1024]u8 = undefined;
    var e_buf: [16]u8 = undefined;
    var d_buf: [1024]u8 = undefined;
    const n_len = try std_b64.Decoder.calcSizeForSlice(fx.publicJwk.n);
    try std_b64.Decoder.decode(n_buf[0..n_len], fx.publicJwk.n);
    const e_len = try std_b64.Decoder.calcSizeForSlice(fx.publicJwk.e);
    try std_b64.Decoder.decode(e_buf[0..e_len], fx.publicJwk.e);
    const d_len = try std_b64.Decoder.calcSizeForSlice(fx.privateJwk.d);
    try std_b64.Decoder.decode(d_buf[0..d_len], fx.privateJwk.d);

    const pub_key = try PublicKey.fromBytes(n_buf[0..n_len], e_buf[0..e_len]);
    const priv_key = try PrivateKey.fromBytes(n_buf[0..n_len], d_buf[0..d_len]);

    const message = "hello pss self test";
    var sig: [256]u8 = undefined;
    try pssSign(std.crypto.hash.sha2.Sha256, priv_key, std.testing.io, message, &sig);
    try pssVerify(std.crypto.hash.sha2.Sha256, pub_key, message, &sig);
}
