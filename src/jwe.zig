const std = @import("std");
const base64url = @import("base64url.zig");
const jwa = @import("jwa.zig");
const jwk = @import("jwk.zig");
const errors = @import("errors.zig");
const aes_kw = @import("crypto/aes_kw.zig");
const concat_kdf = @import("crypto/concat_kdf.zig");
const ecdh = @import("crypto/ecdh.zig");
const aes_cbc = @import("crypto/aes_cbc.zig");
const rsa = @import("crypto/rsa.zig");
const pbes2 = @import("crypto/pbes2.zig");
const aes192 = @import("crypto/aes192.zig");
const aes192_gcm = @import("crypto/aes192_gcm.zig");
const x448 = @import("crypto/x448.zig");

const JweHeader = struct {
    alg: []const u8,
    enc: []const u8,
    epk: ?jwk.Jwk = null,
    apu: ?[]const u8 = null,
    apv: ?[]const u8 = null,
    kid: ?[]const u8 = null,
    p2s: ?[]const u8 = null,
    p2c: ?u32 = null,
    iv: ?[]const u8 = null,
    tag: ?[]const u8 = null,
};

const CompactParts = struct {
    header_b64: []const u8,
    // std.json may return string fields that alias `header_json` rather than
    // duplicating them, so it must outlive `header` and is freed alongside it.
    header_json: []u8,
    header: std.json.Parsed(JweHeader),
    encrypted_key: []u8,
    iv: []u8,
    ciphertext: []u8,
    tag: []u8,

    fn deinit(self: *CompactParts, allocator: std.mem.Allocator) void {
        self.header.deinit();
        allocator.free(self.header_json);
        allocator.free(self.encrypted_key);
        allocator.free(self.iv);
        allocator.free(self.ciphertext);
        allocator.free(self.tag);
    }
};

fn parseCompact(allocator: std.mem.Allocator, jwe: []const u8) !CompactParts {
    var parts = std.mem.splitScalar(u8, jwe, '.');
    const header_b64 = parts.next() orelse return errors.JWEError.JWEInvalid;
    const ek_b64 = parts.next() orelse return errors.JWEError.JWEInvalid;
    const iv_b64 = parts.next() orelse return errors.JWEError.JWEInvalid;
    const ct_b64 = parts.next() orelse return errors.JWEError.JWEInvalid;
    const tag_b64 = parts.next() orelse return errors.JWEError.JWEInvalid;
    if (parts.next() != null) return errors.JWEError.JWEInvalid;

    const header_json = base64url.decodeAlloc(allocator, header_b64) catch return errors.JWEError.JWEInvalid;
    errdefer allocator.free(header_json);
    const header = std.json.parseFromSlice(JweHeader, allocator, header_json, .{ .ignore_unknown_fields = true }) catch return errors.JWEError.JWEInvalid;
    errdefer header.deinit();

    const encrypted_key = base64url.decodeAlloc(allocator, ek_b64) catch return errors.JWEError.JWEInvalid;
    errdefer allocator.free(encrypted_key);
    const iv = base64url.decodeAlloc(allocator, iv_b64) catch return errors.JWEError.JWEInvalid;
    errdefer allocator.free(iv);
    const ciphertext = base64url.decodeAlloc(allocator, ct_b64) catch return errors.JWEError.JWEInvalid;
    errdefer allocator.free(ciphertext);
    const tag = base64url.decodeAlloc(allocator, tag_b64) catch return errors.JWEError.JWEInvalid;
    errdefer allocator.free(tag);

    return CompactParts{
        .header_b64 = header_b64,
        .header_json = header_json,
        .header = header,
        .encrypted_key = encrypted_key,
        .iv = iv,
        .ciphertext = ciphertext,
        .tag = tag,
    };
}

fn GcmScheme(comptime enc: jwa.ContentEncryptionAlg) type {
    return switch (enc) {
        .A128GCM => std.crypto.aead.aes_gcm.Aes128Gcm,
        .A192GCM => aes192_gcm.Aes192Gcm,
        .A256GCM => std.crypto.aead.aes_gcm.Aes256Gcm,
        else => @compileError("GcmScheme only supports A128GCM/A192GCM/A256GCM"),
    };
}

fn isCbcHmac(comptime enc: jwa.ContentEncryptionAlg) bool {
    return switch (enc) {
        .@"A128CBC-HS256", .@"A192CBC-HS384", .@"A256CBC-HS512" => true,
        else => false,
    };
}

fn CbcBlockCipher(comptime enc: jwa.ContentEncryptionAlg) type {
    return switch (enc) {
        .@"A128CBC-HS256" => std.crypto.core.aes.Aes128,
        .@"A192CBC-HS384" => aes192.Aes192,
        .@"A256CBC-HS512" => std.crypto.core.aes.Aes256,
        else => @compileError("CbcBlockCipher only supports A128CBC-HS256/A192CBC-HS384/A256CBC-HS512"),
    };
}

fn CbcHmac(comptime enc: jwa.ContentEncryptionAlg) type {
    return switch (enc) {
        .@"A128CBC-HS256" => std.crypto.auth.hmac.sha2.HmacSha256,
        .@"A192CBC-HS384" => std.crypto.auth.hmac.sha2.HmacSha384,
        .@"A256CBC-HS512" => std.crypto.auth.hmac.sha2.HmacSha512,
        else => @compileError("CbcHmac only supports A128CBC-HS256/A192CBC-HS384/A256CBC-HS512"),
    };
}

/// CEK length: for CBC-HMAC the CEK is the MAC key and ENC key concatenated
/// (each exactly half), per RFC 7518 SS5.2.2.1.
fn cekLen(comptime enc: jwa.ContentEncryptionAlg) usize {
    return switch (enc) {
        .A128GCM, .A192GCM, .A256GCM => GcmScheme(enc).key_length,
        .@"A128CBC-HS256", .@"A192CBC-HS384", .@"A256CBC-HS512" => 2 * (CbcBlockCipher(enc).key_bits / 8),
    };
}

fn ivLen(comptime enc: jwa.ContentEncryptionAlg) usize {
    return switch (enc) {
        .A128GCM, .A192GCM, .A256GCM => GcmScheme(enc).nonce_length,
        .@"A128CBC-HS256", .@"A192CBC-HS384", .@"A256CBC-HS512" => 16,
    };
}

fn tagLen(comptime enc: jwa.ContentEncryptionAlg) usize {
    return switch (enc) {
        .A128GCM, .A192GCM, .A256GCM => GcmScheme(enc).tag_length,
        .@"A128CBC-HS256", .@"A192CBC-HS384", .@"A256CBC-HS512" => CbcBlockCipher(enc).key_bits / 8,
    };
}

fn ciphertextLen(comptime enc: jwa.ContentEncryptionAlg, plaintext_len: usize) usize {
    return switch (enc) {
        .A128GCM, .A192GCM, .A256GCM => plaintext_len,
        .@"A128CBC-HS256", .@"A192CBC-HS384", .@"A256CBC-HS512" => aes_cbc.paddedLen(plaintext_len),
    };
}

/// Computes the Encrypt-then-MAC authentication tag (RFC 7518 SS5.2.2.1): truncated
/// HMAC over AAD || IV || Ciphertext || AL, where AL is the AAD bit length as a
/// big-endian u64.
fn cbcHmacTag(comptime enc: jwa.ContentEncryptionAlg, mac_key: []const u8, aad: []const u8, iv: [ivLen(enc)]u8, ciphertext: []const u8) [tagLen(enc)]u8 {
    const Hmac = CbcHmac(enc);
    var al: [8]u8 = undefined;
    std.mem.writeInt(u64, &al, @as(u64, @intCast(aad.len)) * 8, .big);

    var hasher = Hmac.init(mac_key);
    hasher.update(aad);
    hasher.update(&iv);
    hasher.update(ciphertext);
    hasher.update(&al);
    var full: [Hmac.mac_length]u8 = undefined;
    hasher.final(&full);

    var tag: [tagLen(enc)]u8 = undefined;
    @memcpy(&tag, full[0..tagLen(enc)]);
    return tag;
}

/// Assembles a compact JWE from an already-derived CEK and (possibly empty) encrypted key.
/// Dispatches to AES-GCM or AES-CBC-HMAC depending on `enc`.
fn assembleCompact(
    allocator: std.mem.Allocator,
    comptime enc: jwa.ContentEncryptionAlg,
    io: std.Io,
    cek: [cekLen(enc)]u8,
    header_json: []const u8,
    encrypted_key: []const u8,
    plaintext: []const u8,
) ![]u8 {
    const header_b64 = try base64url.encodeAlloc(allocator, header_json);
    defer allocator.free(header_b64);

    var iv: [ivLen(enc)]u8 = undefined;
    std.Io.random(io, &iv);

    const ciphertext = try allocator.alloc(u8, ciphertextLen(enc, plaintext.len));
    defer allocator.free(ciphertext);
    var tag: [tagLen(enc)]u8 = undefined;

    if (comptime isCbcHmac(enc)) {
        const mac_key_len = comptime cekLen(enc) / 2;
        const mac_key = cek[0..mac_key_len];
        const enc_key = cek[mac_key_len..][0..mac_key_len].*;
        try aes_cbc.encrypt(CbcBlockCipher(enc), enc_key, iv, plaintext, ciphertext);
        tag = cbcHmacTag(enc, mac_key, header_b64, iv, ciphertext);
    } else {
        const Scheme = GcmScheme(enc);
        Scheme.encrypt(ciphertext, &tag, plaintext, header_b64, iv, cek);
    }

    const ek_b64 = try base64url.encodeAlloc(allocator, encrypted_key);
    defer allocator.free(ek_b64);
    const iv_b64 = try base64url.encodeAlloc(allocator, &iv);
    defer allocator.free(iv_b64);
    const ct_b64 = try base64url.encodeAlloc(allocator, ciphertext);
    defer allocator.free(ct_b64);
    const tag_b64 = try base64url.encodeAlloc(allocator, &tag);
    defer allocator.free(tag_b64);

    return std.fmt.allocPrint(allocator, "{s}.{s}.{s}.{s}.{s}", .{ header_b64, ek_b64, iv_b64, ct_b64, tag_b64 });
}

fn decryptParts(
    allocator: std.mem.Allocator,
    comptime enc: jwa.ContentEncryptionAlg,
    cek: [cekLen(enc)]u8,
    parts: *const CompactParts,
) ![]u8 {
    if (parts.iv.len != ivLen(enc) or parts.tag.len != tagLen(enc)) return errors.JWEError.JWEInvalid;

    var iv: [ivLen(enc)]u8 = undefined;
    @memcpy(&iv, parts.iv);
    var tag: [tagLen(enc)]u8 = undefined;
    @memcpy(&tag, parts.tag);

    if (comptime isCbcHmac(enc)) {
        const mac_key_len = comptime cekLen(enc) / 2;
        const mac_key = cek[0..mac_key_len];
        const enc_key = cek[mac_key_len..][0..mac_key_len].*;

        const expected_tag = cbcHmacTag(enc, mac_key, parts.header_b64, iv, parts.ciphertext);
        if (!std.crypto.timing_safe.eql([tagLen(enc)]u8, expected_tag, tag)) return errors.JWEError.JWEDecryptionFailed;

        var plaintext = try allocator.alloc(u8, parts.ciphertext.len);
        errdefer allocator.free(plaintext);
        const len = aes_cbc.decrypt(CbcBlockCipher(enc), enc_key, iv, parts.ciphertext, plaintext) catch return errors.JWEError.JWEDecryptionFailed;
        plaintext = try allocator.realloc(plaintext, len);
        return plaintext;
    } else {
        const Scheme = GcmScheme(enc);
        const plaintext = try allocator.alloc(u8, parts.ciphertext.len);
        errdefer allocator.free(plaintext);
        Scheme.decrypt(plaintext, parts.ciphertext, tag, parts.header_b64, iv, cek) catch return errors.JWEError.JWEDecryptionFailed;
        return plaintext;
    }
}

/// JWE with alg=dir: the shared key IS the CEK, used directly.
pub fn encryptCompactDir(
    allocator: std.mem.Allocator,
    comptime enc: jwa.ContentEncryptionAlg,
    io: std.Io,
    cek: [cekLen(enc)]u8,
    header_json: []const u8,
    plaintext: []const u8,
) ![]u8 {
    return assembleCompact(allocator, enc, io, cek, header_json, "", plaintext);
}

pub fn decryptCompactDir(
    allocator: std.mem.Allocator,
    comptime enc: jwa.ContentEncryptionAlg,
    cek: [cekLen(enc)]u8,
    jwe: []const u8,
) ![]u8 {
    var parts = try parseCompact(allocator, jwe);
    defer parts.deinit(allocator);
    if (parts.encrypted_key.len != 0) return errors.JWEError.JWEInvalid;
    return decryptParts(allocator, enc, cek, &parts);
}

fn KwBlockCipher(comptime kw_alg: jwa.KeyManagementAlg) type {
    return switch (kw_alg) {
        .@"A128KW" => std.crypto.core.aes.Aes128,
        .@"A192KW" => aes192.Aes192,
        .@"A256KW" => std.crypto.core.aes.Aes256,
        else => @compileError("KwBlockCipher only supports A128KW/A192KW/A256KW"),
    };
}

/// JWE with alg=A128KW/A256KW: a random CEK is generated and wrapped with the shared KEK.
pub fn encryptCompactKw(
    allocator: std.mem.Allocator,
    comptime enc: jwa.ContentEncryptionAlg,
    comptime kw_alg: jwa.KeyManagementAlg,
    io: std.Io,
    kek: [KwBlockCipher(kw_alg).key_bits / 8]u8,
    header_json: []const u8,
    plaintext: []const u8,
) ![]u8 {
    var cek: [cekLen(enc)]u8 = undefined;
    std.Io.random(io, &cek);

    var encrypted_key: [cekLen(enc) + 8]u8 = undefined;
    try aes_kw.wrap(KwBlockCipher(kw_alg), kek, &cek, &encrypted_key);

    return assembleCompact(allocator, enc, io, cek, header_json, &encrypted_key, plaintext);
}

pub fn decryptCompactKw(
    allocator: std.mem.Allocator,
    comptime enc: jwa.ContentEncryptionAlg,
    comptime kw_alg: jwa.KeyManagementAlg,
    kek: [KwBlockCipher(kw_alg).key_bits / 8]u8,
    jwe: []const u8,
) ![]u8 {
    var parts = try parseCompact(allocator, jwe);
    defer parts.deinit(allocator);
    if (parts.encrypted_key.len != cekLen(enc) + 8) return errors.JWEError.JWEInvalid;

    var cek: [cekLen(enc)]u8 = undefined;
    aes_kw.unwrap(KwBlockCipher(kw_alg), kek, parts.encrypted_key, &cek) catch return errors.JWEError.JWEDecryptionFailed;

    return decryptParts(allocator, enc, cek, &parts);
}

fn RsaOaepHash(comptime alg: jwa.KeyManagementAlg) type {
    return switch (alg) {
        .@"RSA-OAEP" => std.crypto.hash.Sha1,
        .@"RSA-OAEP-256" => std.crypto.hash.sha2.Sha256,
        .@"RSA-OAEP-384" => std.crypto.hash.sha2.Sha384,
        .@"RSA-OAEP-512" => std.crypto.hash.sha2.Sha512,
        else => @compileError("RsaOaepHash only supports RSA-OAEP/RSA-OAEP-256/384/512"),
    };
}

/// JWE with alg=RSA-OAEP/RSA-OAEP-256/384/512: a random CEK is generated and
/// encrypted directly with the recipient's RSA public key (no separate key wrap step).
pub fn encryptCompactRsa(
    allocator: std.mem.Allocator,
    comptime enc: jwa.ContentEncryptionAlg,
    comptime alg: jwa.KeyManagementAlg,
    io: std.Io,
    recipient_public_jwk: jwk.Jwk,
    header_json: []const u8,
    plaintext: []const u8,
) ![]u8 {
    const Hash = RsaOaepHash(alg);
    const ne = try jwk.rsaPublicKeyBytesAlloc(allocator, recipient_public_jwk);
    defer allocator.free(ne.n);
    defer allocator.free(ne.e);
    const pub_key = rsa.PublicKey.fromBytes(ne.n, ne.e) catch return errors.JWKError.JWKInvalid;

    var cek: [cekLen(enc)]u8 = undefined;
    std.Io.random(io, &cek);

    const encrypted_key = try allocator.alloc(u8, pub_key.byte_len);
    defer allocator.free(encrypted_key);
    rsa.oaepEncrypt(Hash, pub_key, io, &cek, encrypted_key) catch return errors.JWEError.JWEInvalid;

    return assembleCompact(allocator, enc, io, cek, header_json, encrypted_key, plaintext);
}

/// Decrypts a JWE with alg=RSA-OAEP/RSA-OAEP-256/384/512 using the recipient's RSA private key.
pub fn decryptCompactRsa(
    allocator: std.mem.Allocator,
    comptime enc: jwa.ContentEncryptionAlg,
    comptime alg: jwa.KeyManagementAlg,
    recipient_private_jwk: jwk.Jwk,
    jwe: []const u8,
) ![]u8 {
    const Hash = RsaOaepHash(alg);
    const nd = try jwk.rsaPrivateKeyBytesAlloc(allocator, recipient_private_jwk);
    defer allocator.free(nd.n);
    defer allocator.free(nd.d);
    const priv_key = rsa.PrivateKey.fromBytes(nd.n, nd.d) catch return errors.JWKError.JWKInvalid;

    var parts = try parseCompact(allocator, jwe);
    defer parts.deinit(allocator);
    if (parts.encrypted_key.len != priv_key.byte_len) return errors.JWEError.JWEInvalid;

    var cek_out_buf: [cekLen(enc)]u8 = undefined;
    const cek_slice = rsa.oaepDecrypt(Hash, priv_key, parts.encrypted_key, &cek_out_buf) catch return errors.JWEError.JWEDecryptionFailed;
    if (cek_slice.len != cekLen(enc)) return errors.JWEError.JWEDecryptionFailed;
    var cek: [cekLen(enc)]u8 = undefined;
    @memcpy(&cek, cek_slice);

    return decryptParts(allocator, enc, cek, &parts);
}

/// ECDH curve identification shared by the ECDH-ES encrypt/decrypt paths.
fn GcmKwScheme(comptime alg: jwa.KeyManagementAlg) type {
    return switch (alg) {
        .@"A128GCMKW" => std.crypto.aead.aes_gcm.Aes128Gcm,
        .@"A192GCMKW" => aes192_gcm.Aes192Gcm,
        .@"A256GCMKW" => std.crypto.aead.aes_gcm.Aes256Gcm,
        else => @compileError("GcmKwScheme only supports A128GCMKW/A192GCMKW/A256GCMKW"),
    };
}

/// JWE with alg=A128GCMKW/A256GCMKW (RFC 7518 SS4.7): a random CEK is generated and
/// wrapped with AES-GCM (not AES-KW). The wrap's IV and tag travel as the "iv"/"tag"
/// JWE header members - distinct from the content encryption's own IV/tag segments.
pub fn encryptCompactGcmKw(
    allocator: std.mem.Allocator,
    comptime enc: jwa.ContentEncryptionAlg,
    comptime alg: jwa.KeyManagementAlg,
    io: std.Io,
    kek: [GcmKwScheme(alg).key_length]u8,
    extra_header_fields_json: []const u8,
    plaintext: []const u8,
) ![]u8 {
    const KwScheme = GcmKwScheme(alg);
    var cek: [cekLen(enc)]u8 = undefined;
    std.Io.random(io, &cek);

    var wrap_iv: [KwScheme.nonce_length]u8 = undefined;
    std.Io.random(io, &wrap_iv);
    const encrypted_key = try allocator.alloc(u8, cek.len);
    defer allocator.free(encrypted_key);
    var wrap_tag: [KwScheme.tag_length]u8 = undefined;
    KwScheme.encrypt(encrypted_key, &wrap_tag, &cek, "", wrap_iv, kek);

    const wrap_iv_b64 = try base64url.encodeAlloc(allocator, &wrap_iv);
    defer allocator.free(wrap_iv_b64);
    const wrap_tag_b64 = try base64url.encodeAlloc(allocator, &wrap_tag);
    defer allocator.free(wrap_tag_b64);
    const header_json = try std.fmt.allocPrint(
        allocator,
        "{{\"alg\":\"{s}\",\"enc\":\"{s}\",\"iv\":\"{s}\",\"tag\":\"{s}\"{s}}}",
        .{ @tagName(alg), @tagName(enc), wrap_iv_b64, wrap_tag_b64, extra_header_fields_json },
    );
    defer allocator.free(header_json);

    return assembleCompact(allocator, enc, io, cek, header_json, encrypted_key, plaintext);
}

/// Decrypts a JWE with alg=A128GCMKW/A256GCMKW.
pub fn decryptCompactGcmKw(
    allocator: std.mem.Allocator,
    comptime enc: jwa.ContentEncryptionAlg,
    comptime alg: jwa.KeyManagementAlg,
    kek: [GcmKwScheme(alg).key_length]u8,
    jwe: []const u8,
) ![]u8 {
    const KwScheme = GcmKwScheme(alg);
    var parts = try parseCompact(allocator, jwe);
    defer parts.deinit(allocator);

    const wrap_iv_b64 = parts.header.value.iv orelse return errors.JWEError.JWEInvalid;
    const wrap_tag_b64 = parts.header.value.tag orelse return errors.JWEError.JWEInvalid;
    const wrap_iv = base64url.decodeFixed(KwScheme.nonce_length, wrap_iv_b64) catch return errors.JWEError.JWEInvalid;
    const wrap_tag = base64url.decodeFixed(KwScheme.tag_length, wrap_tag_b64) catch return errors.JWEError.JWEInvalid;

    if (parts.encrypted_key.len != cekLen(enc)) return errors.JWEError.JWEInvalid;
    var cek: [cekLen(enc)]u8 = undefined;
    KwScheme.decrypt(&cek, parts.encrypted_key, wrap_tag, "", wrap_iv, kek) catch return errors.JWEError.JWEDecryptionFailed;

    return decryptParts(allocator, enc, cek, &parts);
}

fn Pbes2Hmac(comptime alg: jwa.KeyManagementAlg) type {
    return switch (alg) {
        .@"PBES2-HS256+A128KW" => std.crypto.auth.hmac.sha2.HmacSha256,
        .@"PBES2-HS384+A192KW" => std.crypto.auth.hmac.sha2.HmacSha384,
        .@"PBES2-HS512+A256KW" => std.crypto.auth.hmac.sha2.HmacSha512,
        else => @compileError("Pbes2Hmac only supports PBES2-HS256+A128KW/PBES2-HS384+A192KW/PBES2-HS512+A256KW"),
    };
}

fn Pbes2KwAlg(comptime alg: jwa.KeyManagementAlg) jwa.KeyManagementAlg {
    return switch (alg) {
        .@"PBES2-HS256+A128KW" => .@"A128KW",
        .@"PBES2-HS384+A192KW" => .@"A192KW",
        .@"PBES2-HS512+A256KW" => .@"A256KW",
        else => @compileError("Pbes2KwAlg only supports PBES2-HS256+A128KW/PBES2-HS384+A192KW/PBES2-HS512+A256KW"),
    };
}

/// JWE with alg=PBES2-HS256+A128KW/PBES2-HS512+A256KW (RFC 7518 SS4.8): a KEK is
/// derived from `password` via PBKDF2, then a random CEK is generated and wrapped
/// with it via AES-KW. `extra_header_fields_json` lets the caller add e.g. "kid".
pub fn encryptCompactPbes2(
    allocator: std.mem.Allocator,
    comptime enc: jwa.ContentEncryptionAlg,
    comptime alg: jwa.KeyManagementAlg,
    io: std.Io,
    password: []const u8,
    extra_header_fields_json: []const u8,
    plaintext: []const u8,
) ![]u8 {
    const kw_alg = comptime Pbes2KwAlg(alg);
    const kek_len = comptime KwBlockCipher(kw_alg).key_bits / 8;

    var p2s: [16]u8 = undefined;
    std.Io.random(io, &p2s);
    const p2c = pbes2.default_iterations;

    const kek = pbes2.deriveKekWithIterations(Pbes2Hmac(alg), kek_len, password, @tagName(alg), &p2s, p2c) catch return errors.JWEError.JWEInvalid;

    const p2s_b64 = try base64url.encodeAlloc(allocator, &p2s);
    defer allocator.free(p2s_b64);
    const header_json = try std.fmt.allocPrint(
        allocator,
        "{{\"alg\":\"{s}\",\"enc\":\"{s}\",\"p2s\":\"{s}\",\"p2c\":{d}{s}}}",
        .{ @tagName(alg), @tagName(enc), p2s_b64, p2c, extra_header_fields_json },
    );
    defer allocator.free(header_json);

    return encryptCompactKw(allocator, enc, kw_alg, io, kek, header_json, plaintext);
}

/// Decrypts a JWE with alg=PBES2-HS256+A128KW/PBES2-HS512+A256KW using `password`.
pub fn decryptCompactPbes2(
    allocator: std.mem.Allocator,
    comptime enc: jwa.ContentEncryptionAlg,
    comptime alg: jwa.KeyManagementAlg,
    password: []const u8,
    jwe: []const u8,
) ![]u8 {
    const kw_alg = comptime Pbes2KwAlg(alg);
    const kek_len = comptime KwBlockCipher(kw_alg).key_bits / 8;

    var parts = try parseCompact(allocator, jwe);
    defer parts.deinit(allocator);
    const p2s_b64 = parts.header.value.p2s orelse return errors.JWEError.JWEInvalid;
    const p2c = parts.header.value.p2c orelse return errors.JWEError.JWEInvalid;
    // Bound the iteration count on both ends: an absurdly large p2c is a DoS vector, and
    // a suspiciously small one is a weak-KDF downgrade. No real producer uses < 1000
    // (RFC 7518 §4.8's own example uses 4096; jose defaults far higher).
    if (p2c < 1000 or p2c > 10_000_000) return errors.JWEError.JWEInvalid;

    const p2s = base64url.decodeAlloc(allocator, p2s_b64) catch return errors.JWEError.JWEInvalid;
    defer allocator.free(p2s);

    const kek = pbes2.deriveKekWithIterations(Pbes2Hmac(alg), kek_len, password, @tagName(alg), p2s, p2c) catch return errors.JWEError.JWEDecryptionFailed;

    if (parts.encrypted_key.len != cekLen(enc) + 8) return errors.JWEError.JWEInvalid;
    var cek: [cekLen(enc)]u8 = undefined;
    aes_kw.unwrap(KwBlockCipher(kw_alg), kek, parts.encrypted_key, &cek) catch return errors.JWEError.JWEDecryptionFailed;

    return decryptParts(allocator, enc, cek, &parts);
}

/// ECDH curve identification shared by the ECDH-ES encrypt/decrypt paths.
pub const EcdhCurve = enum { P256, P384, X25519, X448 };

fn ecdhCurveJwkCrv(curve: EcdhCurve) []const u8 {
    return switch (curve) {
        .P256 => "P-256",
        .P384 => "P-384",
        .X25519 => "X25519",
        .X448 => "X448",
    };
}

fn ecdhCurveKty(curve: EcdhCurve) []const u8 {
    return switch (curve) {
        .P256, .P384 => "EC",
        .X25519, .X448 => "OKP",
    };
}

/// Computes the ECDH shared secret Z given our ephemeral/static private scalar bytes
/// and the peer's public JWK, dispatching on `curve`.
fn sharedSecretAlloc(allocator: std.mem.Allocator, curve: EcdhCurve, d_bytes: []const u8, peer_jwk: jwk.Jwk) ![]u8 {
    return switch (curve) {
        .P256 => blk: {
            const Ecdh = ecdh.EcdhP256;
            if (d_bytes.len != Ecdh.scalar_len) return errors.JWKError.JWKInvalid;
            const sec1 = try jwk.ecPublicKeyBytes(Ecdh.coord_len, peer_jwk);
            var d: [Ecdh.scalar_len]u8 = undefined;
            @memcpy(&d, d_bytes);
            const z = Ecdh.sharedSecret(d, &sec1) catch return errors.JWKError.JWKInvalid;
            break :blk allocator.dupe(u8, &z);
        },
        .P384 => blk: {
            const Ecdh = ecdh.EcdhP384;
            if (d_bytes.len != Ecdh.scalar_len) return errors.JWKError.JWKInvalid;
            const sec1 = try jwk.ecPublicKeyBytes(Ecdh.coord_len, peer_jwk);
            var d: [Ecdh.scalar_len]u8 = undefined;
            @memcpy(&d, d_bytes);
            const z = Ecdh.sharedSecret(d, &sec1) catch return errors.JWKError.JWKInvalid;
            break :blk allocator.dupe(u8, &z);
        },
        .X25519 => blk: {
            if (d_bytes.len != 32) return errors.JWKError.JWKInvalid;
            const peer_x = try jwk.okpPublicKeyBytes(32, peer_jwk);
            var d: [32]u8 = undefined;
            @memcpy(&d, d_bytes);
            const z = ecdh.x25519SharedSecret(d, peer_x) catch return errors.JWKError.JWKInvalid;
            break :blk allocator.dupe(u8, &z);
        },
        .X448 => blk: {
            if (d_bytes.len != x448.field_len) return errors.JWKError.JWKInvalid;
            const peer_x = try jwk.okpPublicKeyBytes(x448.field_len, peer_jwk);
            var d: [x448.field_len]u8 = undefined;
            @memcpy(&d, d_bytes);
            const z = x448.scalarmult(d, peer_x) catch return errors.JWEError.JWEInvalid;
            break :blk allocator.dupe(u8, &z);
        },
    };
}

const EphemeralKeyPair = struct { d: []u8, public_jwk_json: []u8 };

fn generateEphemeralNist(comptime Curve: type, comptime Ecdh: type, allocator: std.mem.Allocator, io: std.Io, crv_name: []const u8) !EphemeralKeyPair {
    var d: [Ecdh.scalar_len]u8 = undefined;
    std.Io.random(io, &d);
    // Reject the astronomically unlikely all-zero/out-of-range scalar by surfacing mul's error.
    const point = Curve.basePoint.mul(d, .big) catch return errors.JWEError.JWEInvalid;
    const sec1 = point.toUncompressedSec1();
    const coord_len = Ecdh.coord_len;
    const x_b64 = try base64url.encodeAlloc(allocator, sec1[1 .. 1 + coord_len]);
    defer allocator.free(x_b64);
    const y_b64 = try base64url.encodeAlloc(allocator, sec1[1 + coord_len ..]);
    defer allocator.free(y_b64);
    const public_jwk_json = try std.fmt.allocPrint(allocator, "{{\"kty\":\"EC\",\"crv\":\"{s}\",\"x\":\"{s}\",\"y\":\"{s}\"}}", .{ crv_name, x_b64, y_b64 });
    return .{ .d = try allocator.dupe(u8, &d), .public_jwk_json = public_jwk_json };
}

/// Generates an ephemeral key pair for `curve`, returning the private scalar bytes
/// and the public JWK (caller embeds the latter as the "epk" header member).
fn generateEphemeral(allocator: std.mem.Allocator, io: std.Io, curve: EcdhCurve) !EphemeralKeyPair {
    switch (curve) {
        .P256 => return generateEphemeralNist(std.crypto.ecc.P256, ecdh.EcdhP256, allocator, io, "P-256"),
        .P384 => return generateEphemeralNist(std.crypto.ecc.P384, ecdh.EcdhP384, allocator, io, "P-384"),
        .X25519 => {
            var seed: [32]u8 = undefined;
            std.Io.random(io, &seed);
            const kp = std.crypto.dh.X25519.KeyPair.generateDeterministic(seed) catch return errors.JWEError.JWEInvalid;
            const x_b64 = try base64url.encodeAlloc(allocator, &kp.public_key);
            defer allocator.free(x_b64);
            const public_jwk_json = try std.fmt.allocPrint(allocator, "{{\"kty\":\"OKP\",\"crv\":\"X25519\",\"x\":\"{s}\"}}", .{x_b64});
            return .{ .d = try allocator.dupe(u8, &kp.secret_key), .public_jwk_json = public_jwk_json };
        },
        .X448 => {
            var d: [x448.field_len]u8 = undefined;
            std.Io.random(io, &d);
            const pub_key = x448.publicKeyFromScalar(d);
            const x_b64 = try base64url.encodeAlloc(allocator, &pub_key);
            defer allocator.free(x_b64);
            const public_jwk_json = try std.fmt.allocPrint(allocator, "{{\"kty\":\"OKP\",\"crv\":\"X448\",\"x\":\"{s}\"}}", .{x_b64});
            return .{ .d = try allocator.dupe(u8, &d), .public_jwk_json = public_jwk_json };
        },
    }
}

fn algIdForDirectAgreement(comptime enc: jwa.ContentEncryptionAlg) []const u8 {
    return @tagName(enc);
}

/// Decodes an optional base64url JWE header field into an owned slice, returning an
/// empty (still owned, freeable) slice when the field is absent. Used for the ECDH-ES
/// "apu"/"apv" values, which are base64url-encoded in the header but must be fed to the
/// Concat KDF in their raw decoded form (RFC 7518 §4.6.2).
fn decodeOptionalHeaderB64(allocator: std.mem.Allocator, maybe_b64: ?[]const u8) ![]u8 {
    const b64 = maybe_b64 orelse return allocator.alloc(u8, 0);
    return base64url.decodeAlloc(allocator, b64) catch return errors.JWEError.JWEInvalid;
}

/// JWE with alg=ECDH-ES (direct key agreement, no key wrap): the CEK is derived
/// directly from the ECDH shared secret via Concat KDF.
pub fn encryptCompactEcdhEs(
    allocator: std.mem.Allocator,
    comptime enc: jwa.ContentEncryptionAlg,
    io: std.Io,
    curve: EcdhCurve,
    recipient_public_jwk: jwk.Jwk,
    extra_header_fields_json: []const u8, // e.g. "" or ",\"kid\":\"...\""
    plaintext: []const u8,
) ![]u8 {
    const eph = try generateEphemeral(allocator, io, curve);
    defer allocator.free(eph.d);
    defer allocator.free(eph.public_jwk_json);

    const z = try sharedSecretAlloc(allocator, curve, eph.d, recipient_public_jwk);
    defer allocator.free(z);

    var cek: [cekLen(enc)]u8 = undefined;
    try concat_kdf.deriveKey(allocator, z, .{
        .algorithm_id = algIdForDirectAgreement(enc),
        .key_data_len_bits = @intCast(cekLen(enc) * 8),
    }, &cek);

    const header_json = try std.fmt.allocPrint(
        allocator,
        "{{\"alg\":\"ECDH-ES\",\"enc\":\"{s}\",\"epk\":{s}{s}}}",
        .{ @tagName(enc), eph.public_jwk_json, extra_header_fields_json },
    );
    defer allocator.free(header_json);

    return assembleCompact(allocator, enc, io, cek, header_json, "", plaintext);
}

pub fn decryptCompactEcdhEs(
    allocator: std.mem.Allocator,
    comptime enc: jwa.ContentEncryptionAlg,
    curve: EcdhCurve,
    recipient_private_scalar: []const u8,
    jwe: []const u8,
) ![]u8 {
    var parts = try parseCompact(allocator, jwe);
    defer parts.deinit(allocator);
    if (parts.encrypted_key.len != 0) return errors.JWEError.JWEInvalid;
    const epk = parts.header.value.epk orelse return errors.JWEError.JWEInvalid;
    if (!std.mem.eql(u8, epk.kty, ecdhCurveKty(curve))) return errors.JWEError.JWEAlgorithmMismatch;

    const z = try sharedSecretAlloc(allocator, curve, recipient_private_scalar, epk);
    defer allocator.free(z);

    const apu = try decodeOptionalHeaderB64(allocator, parts.header.value.apu);
    defer allocator.free(apu);
    const apv = try decodeOptionalHeaderB64(allocator, parts.header.value.apv);
    defer allocator.free(apv);

    var cek: [cekLen(enc)]u8 = undefined;
    try concat_kdf.deriveKey(allocator, z, .{
        .algorithm_id = algIdForDirectAgreement(enc),
        .party_u_info = apu,
        .party_v_info = apv,
        .key_data_len_bits = @intCast(cekLen(enc) * 8),
    }, &cek);

    return decryptParts(allocator, enc, cek, &parts);
}

fn kwKekLenBits(comptime kw_alg: jwa.KeyManagementAlg) u32 {
    return @intCast(KwBlockCipher(kw_alg).key_bits);
}

/// The Concat KDF "algorithm_id" (RFC 7518 SS4.6.2) for ECDH-ES+AxxxKW is the
/// *combined* JWE "alg" header value (e.g. "ECDH-ES+A128KW"), not just the inner
/// key-wrap algorithm name.
fn ecdhEsKwAlgorithmId(comptime kw_alg: jwa.KeyManagementAlg) []const u8 {
    return switch (kw_alg) {
        .@"A128KW" => "ECDH-ES+A128KW",
        .@"A192KW" => "ECDH-ES+A192KW",
        .@"A256KW" => "ECDH-ES+A256KW",
        else => @compileError("ecdhEsKwAlgorithmId only supports A128KW/A192KW/A256KW"),
    };
}

/// JWE with alg=ECDH-ES+A128KW/+A256KW: a KEK is derived via Concat KDF (algorithm_id
/// is the key-management alg itself), then a random CEK is generated and wrapped.
pub fn encryptCompactEcdhEsKw(
    allocator: std.mem.Allocator,
    comptime enc: jwa.ContentEncryptionAlg,
    comptime kw_alg: jwa.KeyManagementAlg,
    io: std.Io,
    curve: EcdhCurve,
    recipient_public_jwk: jwk.Jwk,
    extra_header_fields_json: []const u8,
    plaintext: []const u8,
) ![]u8 {
    const eph = try generateEphemeral(allocator, io, curve);
    defer allocator.free(eph.d);
    defer allocator.free(eph.public_jwk_json);

    const z = try sharedSecretAlloc(allocator, curve, eph.d, recipient_public_jwk);
    defer allocator.free(z);

    var kek: [KwBlockCipher(kw_alg).key_bits / 8]u8 = undefined;
    try concat_kdf.deriveKey(allocator, z, .{
        .algorithm_id = ecdhEsKwAlgorithmId(kw_alg),
        .key_data_len_bits = kwKekLenBits(kw_alg),
    }, &kek);

    var cek: [cekLen(enc)]u8 = undefined;
    std.Io.random(io, &cek);
    var encrypted_key: [cekLen(enc) + 8]u8 = undefined;
    try aes_kw.wrap(KwBlockCipher(kw_alg), kek, &cek, &encrypted_key);

    const header_json = try std.fmt.allocPrint(
        allocator,
        "{{\"alg\":\"{s}\",\"enc\":\"{s}\",\"epk\":{s}{s}}}",
        .{ @tagName(kw_alg), @tagName(enc), eph.public_jwk_json, extra_header_fields_json },
    );
    defer allocator.free(header_json);

    return assembleCompact(allocator, enc, io, cek, header_json, &encrypted_key, plaintext);
}

pub fn decryptCompactEcdhEsKw(
    allocator: std.mem.Allocator,
    comptime enc: jwa.ContentEncryptionAlg,
    comptime kw_alg: jwa.KeyManagementAlg,
    curve: EcdhCurve,
    recipient_private_scalar: []const u8,
    jwe: []const u8,
) ![]u8 {
    var parts = try parseCompact(allocator, jwe);
    defer parts.deinit(allocator);
    if (parts.encrypted_key.len != cekLen(enc) + 8) return errors.JWEError.JWEInvalid;
    const epk = parts.header.value.epk orelse return errors.JWEError.JWEInvalid;
    if (!std.mem.eql(u8, epk.kty, ecdhCurveKty(curve))) return errors.JWEError.JWEAlgorithmMismatch;

    const z = try sharedSecretAlloc(allocator, curve, recipient_private_scalar, epk);
    defer allocator.free(z);

    const apu = try decodeOptionalHeaderB64(allocator, parts.header.value.apu);
    defer allocator.free(apu);
    const apv = try decodeOptionalHeaderB64(allocator, parts.header.value.apv);
    defer allocator.free(apv);

    var kek: [KwBlockCipher(kw_alg).key_bits / 8]u8 = undefined;
    try concat_kdf.deriveKey(allocator, z, .{
        .algorithm_id = ecdhEsKwAlgorithmId(kw_alg),
        .party_u_info = apu,
        .party_v_info = apv,
        .key_data_len_bits = kwKekLenBits(kw_alg),
    }, &kek);

    var cek: [cekLen(enc)]u8 = undefined;
    aes_kw.unwrap(KwBlockCipher(kw_alg), kek, parts.encrypted_key, &cek) catch return errors.JWEError.JWEDecryptionFailed;

    return decryptParts(allocator, enc, cek, &parts);
}

const SymmetricFixture = struct { alg: []const u8, enc: []const u8, key: []const u8, jwe: []const u8 };
const EcdhFixture = struct {
    alg: []const u8,
    enc: []const u8,
    crv: []const u8,
    publicJwk: jwk.Jwk,
    privateJwk: jwk.Jwk,
    jwe: []const u8,
};
const JweFixtures = struct {
    plaintext: []const u8,
    dir_A128GCM: SymmetricFixture,
    dir_A256GCM: SymmetricFixture,
    A128KW_A128GCM: SymmetricFixture,
    A256KW_A256GCM: SymmetricFixture,
    dir_A128CBC_HS256: SymmetricFixture,
    dir_A256CBC_HS512: SymmetricFixture,
    A128KW_A128CBC_HS256: SymmetricFixture,
    A256KW_A256CBC_HS512: SymmetricFixture,
    ECDH_ES_P256_A128GCM: EcdhFixture,
    ECDH_ES_X25519_A256GCM: EcdhFixture,
    ECDH_ES_A128KW_P384_A128GCM: EcdhFixture,
    ECDH_ES_A256KW_X25519_A256GCM: EcdhFixture,
};

const jwe_fixtures_json = @import("testdata").jwe_json;

test "interop: decrypt jose-produced dir/A*KW JWE tokens" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(JweFixtures, allocator, jwe_fixtures_json, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    const f = parsed.value;

    {
        const fx = f.dir_A128GCM;
        const key = try base64url.decodeFixed(16, fx.key);
        const pt = try decryptCompactDir(allocator, .A128GCM, key, fx.jwe);
        defer allocator.free(pt);
        try std.testing.expectEqualStrings(f.plaintext, pt);
    }
    {
        const fx = f.dir_A256GCM;
        const key = try base64url.decodeFixed(32, fx.key);
        const pt = try decryptCompactDir(allocator, .A256GCM, key, fx.jwe);
        defer allocator.free(pt);
        try std.testing.expectEqualStrings(f.plaintext, pt);
    }
    {
        const fx = f.A128KW_A128GCM;
        const key = try base64url.decodeFixed(16, fx.key);
        const pt = try decryptCompactKw(allocator, .A128GCM, .@"A128KW", key, fx.jwe);
        defer allocator.free(pt);
        try std.testing.expectEqualStrings(f.plaintext, pt);
    }
    {
        const fx = f.A256KW_A256GCM;
        const key = try base64url.decodeFixed(32, fx.key);
        const pt = try decryptCompactKw(allocator, .A256GCM, .@"A256KW", key, fx.jwe);
        defer allocator.free(pt);
        try std.testing.expectEqualStrings(f.plaintext, pt);
    }
    {
        const fx = f.dir_A128CBC_HS256;
        const key = try base64url.decodeFixed(32, fx.key);
        const pt = try decryptCompactDir(allocator, .@"A128CBC-HS256", key, fx.jwe);
        defer allocator.free(pt);
        try std.testing.expectEqualStrings(f.plaintext, pt);
    }
    {
        const fx = f.dir_A256CBC_HS512;
        const key = try base64url.decodeFixed(64, fx.key);
        const pt = try decryptCompactDir(allocator, .@"A256CBC-HS512", key, fx.jwe);
        defer allocator.free(pt);
        try std.testing.expectEqualStrings(f.plaintext, pt);
    }
    {
        const fx = f.A128KW_A128CBC_HS256;
        const key = try base64url.decodeFixed(16, fx.key);
        const pt = try decryptCompactKw(allocator, .@"A128CBC-HS256", .@"A128KW", key, fx.jwe);
        defer allocator.free(pt);
        try std.testing.expectEqualStrings(f.plaintext, pt);
    }
    {
        const fx = f.A256KW_A256CBC_HS512;
        const key = try base64url.decodeFixed(32, fx.key);
        const pt = try decryptCompactKw(allocator, .@"A256CBC-HS512", .@"A256KW", key, fx.jwe);
        defer allocator.free(pt);
        try std.testing.expectEqualStrings(f.plaintext, pt);
    }
}

test "interop: decrypt jose-produced ECDH-ES(+KW) JWE tokens" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(JweFixtures, allocator, jwe_fixtures_json, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    const f = parsed.value;

    {
        const fx = f.ECDH_ES_P256_A128GCM;
        const d = try jwk.ecPrivateScalarBytes(ecdh.EcdhP256.scalar_len, fx.privateJwk);
        const pt = try decryptCompactEcdhEs(allocator, .A128GCM, .P256, &d, fx.jwe);
        defer allocator.free(pt);
        try std.testing.expectEqualStrings(f.plaintext, pt);
    }
    {
        const fx = f.ECDH_ES_X25519_A256GCM;
        const d = try jwk.okpPrivateSeedBytes(32, fx.privateJwk);
        const pt = try decryptCompactEcdhEs(allocator, .A256GCM, .X25519, &d, fx.jwe);
        defer allocator.free(pt);
        try std.testing.expectEqualStrings(f.plaintext, pt);
    }
    {
        const fx = f.ECDH_ES_A128KW_P384_A128GCM;
        const d = try jwk.ecPrivateScalarBytes(ecdh.EcdhP384.scalar_len, fx.privateJwk);
        const pt = try decryptCompactEcdhEsKw(allocator, .A128GCM, .@"A128KW", .P384, &d, fx.jwe);
        defer allocator.free(pt);
        try std.testing.expectEqualStrings(f.plaintext, pt);
    }
    {
        const fx = f.ECDH_ES_A256KW_X25519_A256GCM;
        const d = try jwk.okpPrivateSeedBytes(32, fx.privateJwk);
        const pt = try decryptCompactEcdhEsKw(allocator, .A256GCM, .@"A256KW", .X25519, &d, fx.jwe);
        defer allocator.free(pt);
        try std.testing.expectEqualStrings(f.plaintext, pt);
    }
}

test "malformed compact JWE inputs are rejected, never panic" {
    const allocator = std.testing.allocator;
    const cek = [_]u8{0} ** 32;
    const bad = [_][]const u8{
        "", // no segments
        ".", // 2 empty segments
        "a.b.c", // too few segments
        "a.b.c.d", // still too few
        "a.b.c.d.e.f", // too many
        "!!!.!!!.!!!.!!!.!!!", // invalid base64url
        "e30.e30.e30.e30.e30", // valid b64 but header "{}" lacks alg/enc
    };
    for (bad) |t| {
        try std.testing.expectError(errors.JWEError.JWEInvalid, decryptCompactDir(allocator, .A256GCM, cek, t));
    }
}

test "PBES2 decrypt with oversized p2s fails cleanly (regression for the stack-overflow fix)" {
    const allocator = std.testing.allocator;
    // A p2s far larger than the derivation's internal salt buffer must surface as a
    // normal decryption failure, never a memory-safety fault, even in release builds.
    const big = [_]u8{0x41} ** 512;
    const p2s_b64 = try base64url.encodeAlloc(allocator, &big);
    defer allocator.free(p2s_b64);
    const header = try std.fmt.allocPrint(
        allocator,
        "{{\"alg\":\"PBES2-HS256+A128KW\",\"enc\":\"A128GCM\",\"p2s\":\"{s}\",\"p2c\":1000}}",
        .{p2s_b64},
    );
    defer allocator.free(header);
    const header_b64 = try base64url.encodeAlloc(allocator, header);
    defer allocator.free(header_b64);
    const jwe = try std.fmt.allocPrint(allocator, "{s}.ZWs.aXY.Y3Q.dGFn", .{header_b64});
    defer allocator.free(jwe);

    try std.testing.expectError(
        errors.JWEError.JWEDecryptionFailed,
        decryptCompactPbes2(allocator, .A128GCM, .@"PBES2-HS256+A128KW", "pw", jwe),
    );
}

test "PBES2 decrypt rejects out-of-range iteration counts" {
    const allocator = std.testing.allocator;
    // Build a structurally valid header with a weak (too-small) p2c.
    inline for (.{ "500", "20000000" }) |p2c| {
        const header = "{\"alg\":\"PBES2-HS256+A128KW\",\"enc\":\"A128GCM\",\"p2s\":\"c2FsdHNhbHQ\",\"p2c\":" ++ p2c ++ "}";
        const header_b64 = try base64url.encodeAlloc(allocator, header);
        defer allocator.free(header_b64);
        const jwe = try std.fmt.allocPrint(allocator, "{s}.ZWs.aXY.Y3Q.dGFn", .{header_b64});
        defer allocator.free(jwe);
        try std.testing.expectError(
            errors.JWEError.JWEInvalid,
            decryptCompactPbes2(allocator, .A128GCM, .@"PBES2-HS256+A128KW", "pw", jwe),
        );
    }
}

test "dir + A128GCM round trip" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var cek: [16]u8 = undefined;
    std.Io.random(io, &cek);

    const jwe = try encryptCompactDir(allocator, .A128GCM, io, cek, "{\"alg\":\"dir\",\"enc\":\"A128GCM\"}", "hello jwe");
    defer allocator.free(jwe);
    const plaintext = try decryptCompactDir(allocator, .A128GCM, cek, jwe);
    defer allocator.free(plaintext);
    try std.testing.expectEqualStrings("hello jwe", plaintext);
}

test "dir + A128CBC-HS256 round trip" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var cek: [32]u8 = undefined;
    std.Io.random(io, &cek);

    const jwe = try encryptCompactDir(allocator, .@"A128CBC-HS256", io, cek, "{\"alg\":\"dir\",\"enc\":\"A128CBC-HS256\"}", "hello cbc-hmac jwe");
    defer allocator.free(jwe);
    const plaintext = try decryptCompactDir(allocator, .@"A128CBC-HS256", cek, jwe);
    defer allocator.free(plaintext);
    try std.testing.expectEqualStrings("hello cbc-hmac jwe", plaintext);
}

test "dir + A256CBC-HS512 round trip, tampered ciphertext rejected" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var cek: [64]u8 = undefined;
    std.Io.random(io, &cek);

    const jwe = try encryptCompactDir(allocator, .@"A256CBC-HS512", io, cek, "{\"alg\":\"dir\",\"enc\":\"A256CBC-HS512\"}", "a longer message to exercise multiple cbc blocks of plaintext");
    defer allocator.free(jwe);
    const plaintext = try decryptCompactDir(allocator, .@"A256CBC-HS512", cek, jwe);
    defer allocator.free(plaintext);
    try std.testing.expectEqualStrings("a longer message to exercise multiple cbc blocks of plaintext", plaintext);

    var tampered = try allocator.dupe(u8, jwe);
    defer allocator.free(tampered);
    // Flip the *first* character of the tag segment rather than the last character of
    // the whole string: the last base64url character can carry unused trailing bits
    // that the decoder requires to be zero, so mutating it can yield InvalidPadding
    // (-> JWEInvalid) instead of exercising the tag-mismatch path this test wants.
    const last_dot = std.mem.lastIndexOfScalar(u8, tampered, '.').?;
    const tag_start = last_dot + 1;
    tampered[tag_start] = if (tampered[tag_start] == 'A') 'B' else 'A';
    try std.testing.expectError(errors.JWEError.JWEDecryptionFailed, decryptCompactDir(allocator, .@"A256CBC-HS512", cek, tampered));
}

test "A128KW + A128CBC-HS256 round trip" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var kek: [16]u8 = undefined;
    std.Io.random(io, &kek);

    const jwe = try encryptCompactKw(allocator, .@"A128CBC-HS256", .@"A128KW", io, kek, "{\"alg\":\"A128KW\",\"enc\":\"A128CBC-HS256\"}", "wrapped cbc payload");
    defer allocator.free(jwe);
    const plaintext = try decryptCompactKw(allocator, .@"A128CBC-HS256", .@"A128KW", kek, jwe);
    defer allocator.free(plaintext);
    try std.testing.expectEqualStrings("wrapped cbc payload", plaintext);
}

test "dir decrypt fails with wrong key" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var cek: [32]u8 = undefined;
    std.Io.random(io, &cek);
    const jwe = try encryptCompactDir(allocator, .A256GCM, io, cek, "{\"alg\":\"dir\",\"enc\":\"A256GCM\"}", "secret");
    defer allocator.free(jwe);

    var wrong: [32]u8 = undefined;
    std.Io.random(io, &wrong);
    try std.testing.expectError(errors.JWEError.JWEDecryptionFailed, decryptCompactDir(allocator, .A256GCM, wrong, jwe));
}

test "A128KW + A128GCM round trip" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var kek: [16]u8 = undefined;
    std.Io.random(io, &kek);

    const jwe = try encryptCompactKw(allocator, .A128GCM, .@"A128KW", io, kek, "{\"alg\":\"A128KW\",\"enc\":\"A128GCM\"}", "wrapped key payload");
    defer allocator.free(jwe);
    const plaintext = try decryptCompactKw(allocator, .A128GCM, .@"A128KW", kek, jwe);
    defer allocator.free(plaintext);
    try std.testing.expectEqualStrings("wrapped key payload", plaintext);
}

test "A256KW + A256GCM round trip" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var kek: [32]u8 = undefined;
    std.Io.random(io, &kek);

    const jwe = try encryptCompactKw(allocator, .A256GCM, .@"A256KW", io, kek, "{\"alg\":\"A256KW\",\"enc\":\"A256GCM\"}", "another payload");
    defer allocator.free(jwe);
    const plaintext = try decryptCompactKw(allocator, .A256GCM, .@"A256KW", kek, jwe);
    defer allocator.free(plaintext);
    try std.testing.expectEqualStrings("another payload", plaintext);
}

fn ecdhEsRoundTrip(comptime enc: jwa.ContentEncryptionAlg, curve: EcdhCurve) !void {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    const eph = try generateEphemeral(allocator, io, curve);
    const recipient_d = eph.d;
    const recipient_pub_json = eph.public_jwk_json;
    defer allocator.free(recipient_d);
    defer allocator.free(recipient_pub_json);

    const parsed = try jwk.Jwk.parse(allocator, recipient_pub_json);
    defer parsed.deinit();

    const jwe = try encryptCompactEcdhEs(allocator, enc, io, curve, parsed.value, "", "ecdh-es message");
    defer allocator.free(jwe);
    const plaintext = try decryptCompactEcdhEs(allocator, enc, curve, recipient_d, jwe);
    defer allocator.free(plaintext);
    try std.testing.expectEqualStrings("ecdh-es message", plaintext);
}

test "ECDH-ES (P-256) + A128GCM round trip" {
    try ecdhEsRoundTrip(.A128GCM, .P256);
}

test "ECDH-ES (X25519) + A256GCM round trip" {
    try ecdhEsRoundTrip(.A256GCM, .X25519);
}

test "ECDH-ES (X448) + A256GCM round trip" {
    // jose itself doesn't support X448 (only P-256/P-384/P-521/X25519 for ECDH-ES -
    // confirmed via its own error message), so there's no jose fixture to check against
    // here; X448's underlying scalarmult is cross-validated against a real node:crypto
    // X448 key pair in crypto/x448.zig. This exercises the JWE-level wiring.
    try ecdhEsRoundTrip(.A256GCM, .X448);
}

fn ecdhEsKwRoundTrip(comptime enc: jwa.ContentEncryptionAlg, comptime kw_alg: jwa.KeyManagementAlg, curve: EcdhCurve) !void {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const eph = try generateEphemeral(allocator, io, curve);
    defer allocator.free(eph.d);
    defer allocator.free(eph.public_jwk_json);

    const parsed = try jwk.Jwk.parse(allocator, eph.public_jwk_json);
    defer parsed.deinit();

    const jwe = try encryptCompactEcdhEsKw(allocator, enc, kw_alg, io, curve, parsed.value, "", "ecdh-es+kw message");
    defer allocator.free(jwe);
    const plaintext = try decryptCompactEcdhEsKw(allocator, enc, kw_alg, curve, eph.d, jwe);
    defer allocator.free(plaintext);
    try std.testing.expectEqualStrings("ecdh-es+kw message", plaintext);
}

test "ECDH-ES+A128KW (P-384) + A128GCM round trip" {
    try ecdhEsKwRoundTrip(.A128GCM, .@"A128KW", .P384);
}

test "ECDH-ES+A256KW (X25519) + A256GCM round trip" {
    try ecdhEsKwRoundTrip(.A256GCM, .@"A256KW", .X25519);
}

test "ECDH-ES folds apu/apv from the header into the KDF (RFC 7518 §4.6.2)" {
    // Simulates a sender (like jose) that sets Agreement PartyU/PartyV info: the CEK is
    // derived *with* apu/apv, so decryption succeeds only if we read them back from the
    // header and feed them to Concat KDF. Before this was wired up, such a token would
    // fail to decrypt (wrong CEK) — a real interop bug against other JOSE libraries.
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const enc = jwa.ContentEncryptionAlg.A128GCM;

    const recipient = try generateEphemeral(allocator, io, .P256);
    defer allocator.free(recipient.d);
    defer allocator.free(recipient.public_jwk_json);
    const sender = try generateEphemeral(allocator, io, .P256);
    defer allocator.free(sender.d);
    defer allocator.free(sender.public_jwk_json);

    const recipient_pub = try jwk.Jwk.parse(allocator, recipient.public_jwk_json);
    defer recipient_pub.deinit();

    const apu_raw = "Alice";
    const apv_raw = "Bob";
    const z = try sharedSecretAlloc(allocator, .P256, sender.d, recipient_pub.value);
    defer allocator.free(z);
    var cek: [cekLen(enc)]u8 = undefined;
    try concat_kdf.deriveKey(allocator, z, .{
        .algorithm_id = @tagName(enc),
        .party_u_info = apu_raw,
        .party_v_info = apv_raw,
        .key_data_len_bits = @intCast(cekLen(enc) * 8),
    }, &cek);

    const apu_b64 = try base64url.encodeAlloc(allocator, apu_raw);
    defer allocator.free(apu_b64);
    const apv_b64 = try base64url.encodeAlloc(allocator, apv_raw);
    defer allocator.free(apv_b64);
    const header_json = try std.fmt.allocPrint(
        allocator,
        "{{\"alg\":\"ECDH-ES\",\"enc\":\"{s}\",\"epk\":{s},\"apu\":\"{s}\",\"apv\":\"{s}\"}}",
        .{ @tagName(enc), sender.public_jwk_json, apu_b64, apv_b64 },
    );
    defer allocator.free(header_json);

    const jwe = try assembleCompact(allocator, enc, io, cek, header_json, "", "party-info message");
    defer allocator.free(jwe);

    const pt = try decryptCompactEcdhEs(allocator, enc, .P256, recipient.d, jwe);
    defer allocator.free(pt);
    try std.testing.expectEqualStrings("party-info message", pt);
}

const RsaEncFixture = struct {
    alg: []const u8,
    enc: []const u8,
    plaintext: []const u8,
    publicJwk: jwk.Jwk,
    privateJwk: jwk.Jwk,
    jwe: []const u8,
};
const RsaEncFixtures = struct {
    enc: struct {
        @"RSA-OAEP": RsaEncFixture,
        @"RSA-OAEP-256": RsaEncFixture,
    },
};
const rsa_enc_fixtures_json = @import("testdata").rsa_json;

test "interop: decrypt jose-produced RSA-OAEP/RSA-OAEP-256 tokens, and round-trip our own" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const parsed = try std.json.parseFromSlice(RsaEncFixtures, allocator, rsa_enc_fixtures_json, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    const e = parsed.value.enc;

    {
        const fx = e.@"RSA-OAEP";
        const pt = try decryptCompactRsa(allocator, .A256GCM, .@"RSA-OAEP", fx.privateJwk, fx.jwe);
        defer allocator.free(pt);
        try std.testing.expectEqualStrings(fx.plaintext, pt);

        const own_jwe = try encryptCompactRsa(allocator, .A256GCM, .@"RSA-OAEP", io, fx.publicJwk, "{\"alg\":\"RSA-OAEP\",\"enc\":\"A256GCM\"}", fx.plaintext);
        defer allocator.free(own_jwe);
        const own_pt = try decryptCompactRsa(allocator, .A256GCM, .@"RSA-OAEP", fx.privateJwk, own_jwe);
        defer allocator.free(own_pt);
        try std.testing.expectEqualStrings(fx.plaintext, own_pt);
    }
    {
        const fx = e.@"RSA-OAEP-256";
        const pt = try decryptCompactRsa(allocator, .A256GCM, .@"RSA-OAEP-256", fx.privateJwk, fx.jwe);
        defer allocator.free(pt);
        try std.testing.expectEqualStrings(fx.plaintext, pt);

        const own_jwe = try encryptCompactRsa(allocator, .A256GCM, .@"RSA-OAEP-256", io, fx.publicJwk, "{\"alg\":\"RSA-OAEP-256\",\"enc\":\"A256GCM\"}", fx.plaintext);
        defer allocator.free(own_jwe);
        const own_pt = try decryptCompactRsa(allocator, .A256GCM, .@"RSA-OAEP-256", fx.privateJwk, own_jwe);
        defer allocator.free(own_pt);
        try std.testing.expectEqualStrings(fx.plaintext, own_pt);
    }
}

const Pbes2Fixture = struct { alg: []const u8, enc: []const u8, password: []const u8, plaintext: []const u8, jwe: []const u8 };
const Pbes2Fixtures = struct {
    @"PBES2-HS256+A128KW": Pbes2Fixture,
    @"PBES2-HS512+A256KW": Pbes2Fixture,
};
const pbes2_fixtures_json = @import("testdata").pbes2_json;

test "interop: decrypt jose-produced PBES2 tokens, and round-trip our own" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const parsed = try std.json.parseFromSlice(Pbes2Fixtures, allocator, pbes2_fixtures_json, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();

    {
        const fx = parsed.value.@"PBES2-HS256+A128KW";
        const pt = try decryptCompactPbes2(allocator, .A128GCM, .@"PBES2-HS256+A128KW", fx.password, fx.jwe);
        defer allocator.free(pt);
        try std.testing.expectEqualStrings(fx.plaintext, pt);

        const own_jwe = try encryptCompactPbes2(allocator, .A128GCM, .@"PBES2-HS256+A128KW", io, fx.password, "", fx.plaintext);
        defer allocator.free(own_jwe);
        const own_pt = try decryptCompactPbes2(allocator, .A128GCM, .@"PBES2-HS256+A128KW", fx.password, own_jwe);
        defer allocator.free(own_pt);
        try std.testing.expectEqualStrings(fx.plaintext, own_pt);
    }
    {
        const fx = parsed.value.@"PBES2-HS512+A256KW";
        const pt = try decryptCompactPbes2(allocator, .A256GCM, .@"PBES2-HS512+A256KW", fx.password, fx.jwe);
        defer allocator.free(pt);
        try std.testing.expectEqualStrings(fx.plaintext, pt);

        const own_jwe = try encryptCompactPbes2(allocator, .A256GCM, .@"PBES2-HS512+A256KW", io, fx.password, "", fx.plaintext);
        defer allocator.free(own_jwe);
        const own_pt = try decryptCompactPbes2(allocator, .A256GCM, .@"PBES2-HS512+A256KW", fx.password, own_jwe);
        defer allocator.free(own_pt);
        try std.testing.expectEqualStrings(fx.plaintext, own_pt);
    }
}

test "PBES2 decrypt rejects wrong password" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(Pbes2Fixtures, allocator, pbes2_fixtures_json, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    const fx = parsed.value.@"PBES2-HS256+A128KW";

    try std.testing.expectError(
        errors.JWEError.JWEDecryptionFailed,
        decryptCompactPbes2(allocator, .A128GCM, .@"PBES2-HS256+A128KW", "wrong password", fx.jwe),
    );
}

const GcmKwFixture = struct { alg: []const u8, enc: []const u8, key: []const u8, plaintext: []const u8, jwe: []const u8 };
const GcmKwFixtures = struct { A128GCMKW: GcmKwFixture, A256GCMKW: GcmKwFixture };
const gcmkw_fixtures_json = @import("testdata").gcmkw_json;

test "interop: decrypt jose-produced A128GCMKW/A256GCMKW tokens, and round-trip our own" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const parsed = try std.json.parseFromSlice(GcmKwFixtures, allocator, gcmkw_fixtures_json, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();

    {
        const fx = parsed.value.A128GCMKW;
        const key = try base64url.decodeFixed(16, fx.key);
        const pt = try decryptCompactGcmKw(allocator, .A128GCM, .@"A128GCMKW", key, fx.jwe);
        defer allocator.free(pt);
        try std.testing.expectEqualStrings(fx.plaintext, pt);

        const own_jwe = try encryptCompactGcmKw(allocator, .A128GCM, .@"A128GCMKW", io, key, "", fx.plaintext);
        defer allocator.free(own_jwe);
        const own_pt = try decryptCompactGcmKw(allocator, .A128GCM, .@"A128GCMKW", key, own_jwe);
        defer allocator.free(own_pt);
        try std.testing.expectEqualStrings(fx.plaintext, own_pt);
    }
    {
        const fx = parsed.value.A256GCMKW;
        const key = try base64url.decodeFixed(32, fx.key);
        const pt = try decryptCompactGcmKw(allocator, .A256GCM, .@"A256GCMKW", key, fx.jwe);
        defer allocator.free(pt);
        try std.testing.expectEqualStrings(fx.plaintext, pt);

        const own_jwe = try encryptCompactGcmKw(allocator, .A256GCM, .@"A256GCMKW", io, key, "", fx.plaintext);
        defer allocator.free(own_jwe);
        const own_pt = try decryptCompactGcmKw(allocator, .A256GCM, .@"A256GCMKW", key, own_jwe);
        defer allocator.free(own_pt);
        try std.testing.expectEqualStrings(fx.plaintext, own_pt);
    }
}

const A192SymmetricFixture = struct { alg: []const u8, enc: []const u8, key: []const u8, plaintext: []const u8, jwe: []const u8 };
const A192Pbes2Fixture = struct { alg: []const u8, enc: []const u8, password: []const u8, plaintext: []const u8, jwe: []const u8 };
const A192Fixtures = struct {
    dir_A192GCM: A192SymmetricFixture,
    A192KW_A128GCM: A192SymmetricFixture,
    dir_A192CBC_HS384: A192SymmetricFixture,
    A192GCMKW_A128GCM: A192SymmetricFixture,
    @"PBES2-HS384+A192KW": A192Pbes2Fixture,
};
const a192_fixtures_json = @import("testdata").a192_json;

test "interop: decrypt jose-produced AES-192 tokens (dir/A192KW/A192CBC-HS384/A192GCMKW/PBES2-HS384+A192KW), and round-trip our own" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const parsed = try std.json.parseFromSlice(A192Fixtures, allocator, a192_fixtures_json, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    const f = parsed.value;

    {
        const fx = f.dir_A192GCM;
        const key = try base64url.decodeFixed(24, fx.key);
        const pt = try decryptCompactDir(allocator, .A192GCM, key, fx.jwe);
        defer allocator.free(pt);
        try std.testing.expectEqualStrings(fx.plaintext, pt);

        const own_jwe = try encryptCompactDir(allocator, .A192GCM, io, key, "{\"alg\":\"dir\",\"enc\":\"A192GCM\"}", fx.plaintext);
        defer allocator.free(own_jwe);
        const own_pt = try decryptCompactDir(allocator, .A192GCM, key, own_jwe);
        defer allocator.free(own_pt);
        try std.testing.expectEqualStrings(fx.plaintext, own_pt);
    }
    {
        const fx = f.A192KW_A128GCM;
        const key = try base64url.decodeFixed(24, fx.key);
        const pt = try decryptCompactKw(allocator, .A128GCM, .@"A192KW", key, fx.jwe);
        defer allocator.free(pt);
        try std.testing.expectEqualStrings(fx.plaintext, pt);

        const own_jwe = try encryptCompactKw(allocator, .A128GCM, .@"A192KW", io, key, "{\"alg\":\"A192KW\",\"enc\":\"A128GCM\"}", fx.plaintext);
        defer allocator.free(own_jwe);
        const own_pt = try decryptCompactKw(allocator, .A128GCM, .@"A192KW", key, own_jwe);
        defer allocator.free(own_pt);
        try std.testing.expectEqualStrings(fx.plaintext, own_pt);
    }
    {
        const fx = f.dir_A192CBC_HS384;
        const key = try base64url.decodeFixed(48, fx.key);
        const pt = try decryptCompactDir(allocator, .@"A192CBC-HS384", key, fx.jwe);
        defer allocator.free(pt);
        try std.testing.expectEqualStrings(fx.plaintext, pt);

        const own_jwe = try encryptCompactDir(allocator, .@"A192CBC-HS384", io, key, "{\"alg\":\"dir\",\"enc\":\"A192CBC-HS384\"}", fx.plaintext);
        defer allocator.free(own_jwe);
        const own_pt = try decryptCompactDir(allocator, .@"A192CBC-HS384", key, own_jwe);
        defer allocator.free(own_pt);
        try std.testing.expectEqualStrings(fx.plaintext, own_pt);
    }
    {
        const fx = f.A192GCMKW_A128GCM;
        const key = try base64url.decodeFixed(24, fx.key);
        const pt = try decryptCompactGcmKw(allocator, .A128GCM, .@"A192GCMKW", key, fx.jwe);
        defer allocator.free(pt);
        try std.testing.expectEqualStrings(fx.plaintext, pt);

        const own_jwe = try encryptCompactGcmKw(allocator, .A128GCM, .@"A192GCMKW", io, key, "", fx.plaintext);
        defer allocator.free(own_jwe);
        const own_pt = try decryptCompactGcmKw(allocator, .A128GCM, .@"A192GCMKW", key, own_jwe);
        defer allocator.free(own_pt);
        try std.testing.expectEqualStrings(fx.plaintext, own_pt);
    }
    {
        const fx = f.@"PBES2-HS384+A192KW";
        const pt = try decryptCompactPbes2(allocator, .A192GCM, .@"PBES2-HS384+A192KW", fx.password, fx.jwe);
        defer allocator.free(pt);
        try std.testing.expectEqualStrings(fx.plaintext, pt);

        const own_jwe = try encryptCompactPbes2(allocator, .A192GCM, .@"PBES2-HS384+A192KW", io, fx.password, "", fx.plaintext);
        defer allocator.free(own_jwe);
        const own_pt = try decryptCompactPbes2(allocator, .A192GCM, .@"PBES2-HS384+A192KW", fx.password, own_jwe);
        defer allocator.free(own_pt);
        try std.testing.expectEqualStrings(fx.plaintext, own_pt);
    }
}

