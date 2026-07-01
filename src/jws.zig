const std = @import("std");
const base64url = @import("base64url.zig");
const jwa = @import("jwa.zig");
const errors = @import("errors.zig");
const jwk = @import("jwk.zig");
const rsa = @import("crypto/rsa.zig");

const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const EcdsaP384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;
const EcdsaSecp256k1 = std.crypto.sign.ecdsa.EcdsaSecp256k1Sha256;
const Ed25519 = std.crypto.sign.Ed25519;
const p521 = @import("crypto/p521.zig");
const ed448 = @import("crypto/ed448.zig");

fn EcScheme(comptime alg: jwa.SigAlg) type {
    return switch (alg) {
        .ES256 => EcdsaP256,
        .ES384 => EcdsaP384,
        .ES256K => EcdsaSecp256k1,
        else => @compileError("EcScheme only supports ES256/ES384/ES256K"),
    };
}

fn ecCoordLen(comptime Scheme: type) usize {
    return (Scheme.PublicKey.uncompressed_sec1_encoded_length - 1) / 2;
}

/// Builds a compact JWS for ES256/ES384/ES256K using a JWK EC private key.
/// The signature is the raw R||S concatenation (RFC 7518 SS3.4), matching jose.
pub fn signCompactEc(
    allocator: std.mem.Allocator,
    comptime alg: jwa.SigAlg,
    key: jwk.Jwk,
    header_json: []const u8,
    payload_json: []const u8,
) ![]u8 {
    const Scheme = EcScheme(alg);
    const scalar_len = Scheme.SecretKey.encoded_length;
    const d_bytes = try jwk.ecPrivateScalarBytes(scalar_len, key);
    const secret_key = Scheme.SecretKey.fromBytes(d_bytes) catch return errors.JWKError.JWKInvalid;
    const key_pair = Scheme.KeyPair.fromSecretKey(secret_key) catch return errors.JWKError.JWKInvalid;

    const header_b64 = try base64url.encodeAlloc(allocator, header_json);
    defer allocator.free(header_b64);
    const payload_b64 = try base64url.encodeAlloc(allocator, payload_json);
    defer allocator.free(payload_b64);
    const signing_input = try std.fmt.allocPrint(allocator, "{s}.{s}", .{ header_b64, payload_b64 });
    defer allocator.free(signing_input);

    const sig = key_pair.sign(signing_input, null) catch return errors.JWSError.JWSInvalid;
    const sig_bytes = sig.toBytes();
    const sig_b64 = try base64url.encodeAlloc(allocator, &sig_bytes);
    defer allocator.free(sig_b64);

    return std.fmt.allocPrint(allocator, "{s}.{s}", .{ signing_input, sig_b64 });
}

/// Verifies a compact JWS for ES256/ES384/ES256K using a JWK EC public key.
/// Returns the decoded payload bytes on success.
pub fn verifyCompactEc(
    allocator: std.mem.Allocator,
    comptime alg: jwa.SigAlg,
    key: jwk.Jwk,
    jws: []const u8,
) ![]u8 {
    const Scheme = EcScheme(alg);
    const coord_len = comptime ecCoordLen(Scheme);
    const sec1 = try jwk.ecPublicKeyBytes(coord_len, key);
    const public_key = Scheme.PublicKey.fromSec1(&sec1) catch return errors.JWKError.JWKInvalid;

    var parts = std.mem.splitScalar(u8, jws, '.');
    const header_b64 = parts.next() orelse return errors.JWSError.JWSInvalid;
    const payload_b64 = parts.next() orelse return errors.JWSError.JWSInvalid;
    const sig_b64 = parts.next() orelse return errors.JWSError.JWSInvalid;
    if (parts.next() != null) return errors.JWSError.JWSInvalid;

    const signing_input = try std.fmt.allocPrint(allocator, "{s}.{s}", .{ header_b64, payload_b64 });
    defer allocator.free(signing_input);

    const sig_bytes = base64url.decodeFixed(Scheme.Signature.encoded_length, sig_b64) catch return errors.JWSError.JWSSignatureVerificationFailed;
    const sig = Scheme.Signature.fromBytes(sig_bytes);
    sig.verify(signing_input, public_key) catch return errors.JWSError.JWSSignatureVerificationFailed;

    return base64url.decodeAlloc(allocator, payload_b64);
}

/// Builds a compact JWS for EdDSA using a JWK OKP private key, dispatching on the
/// JWK's "crv" (Ed25519 or Ed448 - both share the single JOSE "alg" value "EdDSA").
pub fn signCompactEdDsa(
    allocator: std.mem.Allocator,
    key: jwk.Jwk,
    header_json: []const u8,
    payload_json: []const u8,
) ![]u8 {
    const crv = key.crv orelse return errors.JWKError.JWKInvalid;
    if (std.mem.eql(u8, crv, "Ed25519")) {
        return signCompactEd25519(allocator, key, header_json, payload_json);
    } else if (std.mem.eql(u8, crv, "Ed448")) {
        return signCompactEd448(allocator, key, header_json, payload_json);
    }
    return errors.JWKError.JWKUnsupportedAlgorithm;
}

/// Verifies a compact JWS for EdDSA using a JWK OKP public key, dispatching on "crv".
pub fn verifyCompactEdDsa(
    allocator: std.mem.Allocator,
    key: jwk.Jwk,
    jws: []const u8,
) ![]u8 {
    const crv = key.crv orelse return errors.JWKError.JWKInvalid;
    if (std.mem.eql(u8, crv, "Ed25519")) {
        return verifyCompactEd25519(allocator, key, jws);
    } else if (std.mem.eql(u8, crv, "Ed448")) {
        return verifyCompactEd448(allocator, key, jws);
    }
    return errors.JWKError.JWKUnsupportedAlgorithm;
}

fn signCompactEd25519(
    allocator: std.mem.Allocator,
    key: jwk.Jwk,
    header_json: []const u8,
    payload_json: []const u8,
) ![]u8 {
    const seed = try jwk.okpPrivateSeedBytes(Ed25519.KeyPair.seed_length, key);
    const key_pair = Ed25519.KeyPair.generateDeterministic(seed) catch return errors.JWKError.JWKInvalid;

    const header_b64 = try base64url.encodeAlloc(allocator, header_json);
    defer allocator.free(header_b64);
    const payload_b64 = try base64url.encodeAlloc(allocator, payload_json);
    defer allocator.free(payload_b64);
    const signing_input = try std.fmt.allocPrint(allocator, "{s}.{s}", .{ header_b64, payload_b64 });
    defer allocator.free(signing_input);

    const sig = key_pair.sign(signing_input, null) catch return errors.JWSError.JWSInvalid;
    const sig_bytes = sig.toBytes();
    const sig_b64 = try base64url.encodeAlloc(allocator, &sig_bytes);
    defer allocator.free(sig_b64);

    return std.fmt.allocPrint(allocator, "{s}.{s}", .{ signing_input, sig_b64 });
}

fn verifyCompactEd25519(
    allocator: std.mem.Allocator,
    key: jwk.Jwk,
    jws: []const u8,
) ![]u8 {
    const x_bytes = try jwk.okpPublicKeyBytes(Ed25519.PublicKey.encoded_length, key);
    const public_key = Ed25519.PublicKey.fromBytes(x_bytes) catch return errors.JWKError.JWKInvalid;

    var parts = std.mem.splitScalar(u8, jws, '.');
    const header_b64 = parts.next() orelse return errors.JWSError.JWSInvalid;
    const payload_b64 = parts.next() orelse return errors.JWSError.JWSInvalid;
    const sig_b64 = parts.next() orelse return errors.JWSError.JWSInvalid;
    if (parts.next() != null) return errors.JWSError.JWSInvalid;

    const signing_input = try std.fmt.allocPrint(allocator, "{s}.{s}", .{ header_b64, payload_b64 });
    defer allocator.free(signing_input);

    const sig_bytes = base64url.decodeFixed(Ed25519.Signature.encoded_length, sig_b64) catch return errors.JWSError.JWSSignatureVerificationFailed;
    const sig = Ed25519.Signature.fromBytes(sig_bytes);
    sig.verify(signing_input, public_key) catch return errors.JWSError.JWSSignatureVerificationFailed;

    return base64url.decodeAlloc(allocator, payload_b64);
}

fn signCompactEd448(
    allocator: std.mem.Allocator,
    key: jwk.Jwk,
    header_json: []const u8,
    payload_json: []const u8,
) ![]u8 {
    const seed = try jwk.okpPrivateSeedBytes(ed448.seed_len, key);

    const header_b64 = try base64url.encodeAlloc(allocator, header_json);
    defer allocator.free(header_b64);
    const payload_b64 = try base64url.encodeAlloc(allocator, payload_json);
    defer allocator.free(payload_b64);
    const signing_input = try std.fmt.allocPrint(allocator, "{s}.{s}", .{ header_b64, payload_b64 });
    defer allocator.free(signing_input);

    const sig_bytes = ed448.sign(seed, signing_input);
    const sig_b64 = try base64url.encodeAlloc(allocator, &sig_bytes);
    defer allocator.free(sig_b64);

    return std.fmt.allocPrint(allocator, "{s}.{s}", .{ signing_input, sig_b64 });
}

fn verifyCompactEd448(
    allocator: std.mem.Allocator,
    key: jwk.Jwk,
    jws: []const u8,
) ![]u8 {
    const public_key = try jwk.okpPublicKeyBytes(ed448.encoded_len, key);

    var parts = std.mem.splitScalar(u8, jws, '.');
    const header_b64 = parts.next() orelse return errors.JWSError.JWSInvalid;
    const payload_b64 = parts.next() orelse return errors.JWSError.JWSInvalid;
    const sig_b64 = parts.next() orelse return errors.JWSError.JWSInvalid;
    if (parts.next() != null) return errors.JWSError.JWSInvalid;

    const signing_input = try std.fmt.allocPrint(allocator, "{s}.{s}", .{ header_b64, payload_b64 });
    defer allocator.free(signing_input);

    const sig_bytes = base64url.decodeFixed(ed448.sig_len, sig_b64) catch return errors.JWSError.JWSSignatureVerificationFailed;
    ed448.verify(sig_bytes, public_key, signing_input) catch return errors.JWSError.JWSSignatureVerificationFailed;

    return base64url.decodeAlloc(allocator, payload_b64);
}

/// Builds a compact JWS for ES512 (P-521/SHA-512) using a JWK EC private key.
/// The signature is the raw R||S concatenation (RFC 7518 SS3.4), matching jose.
pub fn signCompactEs512(
    allocator: std.mem.Allocator,
    io: std.Io,
    key: jwk.Jwk,
    header_json: []const u8,
    payload_json: []const u8,
) ![]u8 {
    const d_bytes = try jwk.ecPrivateScalarBytes(p521.scalar_len, key);

    const header_b64 = try base64url.encodeAlloc(allocator, header_json);
    defer allocator.free(header_b64);
    const payload_b64 = try base64url.encodeAlloc(allocator, payload_json);
    defer allocator.free(payload_b64);
    const signing_input = try std.fmt.allocPrint(allocator, "{s}.{s}", .{ header_b64, payload_b64 });
    defer allocator.free(signing_input);

    var digest: [64]u8 = undefined;
    std.crypto.hash.sha2.Sha512.hash(signing_input, &digest, .{});
    const sig = p521.sign(io, d_bytes, digest) catch return errors.JWSError.JWSInvalid;

    var sig_bytes: [p521.scalar_len * 2]u8 = undefined;
    @memcpy(sig_bytes[0..p521.scalar_len], &sig.r);
    @memcpy(sig_bytes[p521.scalar_len..], &sig.s);
    const sig_b64 = try base64url.encodeAlloc(allocator, &sig_bytes);
    defer allocator.free(sig_b64);

    return std.fmt.allocPrint(allocator, "{s}.{s}", .{ signing_input, sig_b64 });
}

/// Verifies a compact JWS for ES512 using a JWK EC public key.
pub fn verifyCompactEs512(
    allocator: std.mem.Allocator,
    key: jwk.Jwk,
    jws: []const u8,
) ![]u8 {
    // jwk.ecPublicKeyBytes returns uncompressed SEC1 (0x04||x||y); split it back out.
    const sec1 = try jwk.ecPublicKeyBytes(p521.coord_len, key);
    const x_bytes = sec1[1..][0..p521.coord_len].*;
    const y_bytes = sec1[1 + p521.coord_len ..][0..p521.coord_len].*;

    var parts = std.mem.splitScalar(u8, jws, '.');
    const header_b64 = parts.next() orelse return errors.JWSError.JWSInvalid;
    const payload_b64 = parts.next() orelse return errors.JWSError.JWSInvalid;
    const sig_b64 = parts.next() orelse return errors.JWSError.JWSInvalid;
    if (parts.next() != null) return errors.JWSError.JWSInvalid;

    const signing_input = try std.fmt.allocPrint(allocator, "{s}.{s}", .{ header_b64, payload_b64 });
    defer allocator.free(signing_input);

    const sig_bytes = base64url.decodeFixed(p521.scalar_len * 2, sig_b64) catch return errors.JWSError.JWSSignatureVerificationFailed;
    var sig: p521.Signature = undefined;
    @memcpy(&sig.r, sig_bytes[0..p521.scalar_len]);
    @memcpy(&sig.s, sig_bytes[p521.scalar_len..]);

    var digest: [64]u8 = undefined;
    std.crypto.hash.sha2.Sha512.hash(signing_input, &digest, .{});
    p521.verify(sig, x_bytes, y_bytes, digest) catch return errors.JWSError.JWSSignatureVerificationFailed;

    return base64url.decodeAlloc(allocator, payload_b64);
}

fn RsaHash(comptime alg: jwa.SigAlg) type {
    return switch (alg) {
        .RS256, .PS256 => std.crypto.hash.sha2.Sha256,
        .RS384, .PS384 => std.crypto.hash.sha2.Sha384,
        .RS512, .PS512 => std.crypto.hash.sha2.Sha512,
        else => @compileError("RsaHash only supports RS256/384/512 and PS256/384/512"),
    };
}

fn isPssAlg(comptime alg: jwa.SigAlg) bool {
    return switch (alg) {
        .PS256, .PS384, .PS512 => true,
        else => false,
    };
}

/// Builds a compact JWS for RS256/384/512 (PKCS1v1.5) or PS256/384/512 (PSS) using a
/// JWK RSA private key. `io` supplies randomness for the PSS salt (unused for RS*).
pub fn signCompactRsa(
    allocator: std.mem.Allocator,
    comptime alg: jwa.SigAlg,
    io: std.Io,
    key: jwk.Jwk,
    header_json: []const u8,
    payload_json: []const u8,
) ![]u8 {
    const Hash = RsaHash(alg);
    const nd = try jwk.rsaPrivateKeyBytesAlloc(allocator, key);
    defer allocator.free(nd.n);
    defer allocator.free(nd.d);
    const priv = rsa.PrivateKey.fromBytes(nd.n, nd.d) catch return errors.JWKError.JWKInvalid;

    const header_b64 = try base64url.encodeAlloc(allocator, header_json);
    defer allocator.free(header_b64);
    const payload_b64 = try base64url.encodeAlloc(allocator, payload_json);
    defer allocator.free(payload_b64);
    const signing_input = try std.fmt.allocPrint(allocator, "{s}.{s}", .{ header_b64, payload_b64 });
    defer allocator.free(signing_input);

    const sig = try allocator.alloc(u8, priv.byte_len);
    defer allocator.free(sig);
    if (comptime isPssAlg(alg)) {
        rsa.pssSign(Hash, priv, io, signing_input, sig) catch return errors.JWSError.JWSInvalid;
    } else {
        rsa.pkcs1v15Sign(Hash, priv, signing_input, sig) catch return errors.JWSError.JWSInvalid;
    }

    const sig_b64 = try base64url.encodeAlloc(allocator, sig);
    defer allocator.free(sig_b64);

    return std.fmt.allocPrint(allocator, "{s}.{s}", .{ signing_input, sig_b64 });
}

/// Verifies a compact JWS for RS256/384/512 or PS256/384/512 using a JWK RSA public key.
pub fn verifyCompactRsa(
    allocator: std.mem.Allocator,
    comptime alg: jwa.SigAlg,
    key: jwk.Jwk,
    jws: []const u8,
) ![]u8 {
    const Hash = RsaHash(alg);
    const ne = try jwk.rsaPublicKeyBytesAlloc(allocator, key);
    defer allocator.free(ne.n);
    defer allocator.free(ne.e);
    const pub_key = rsa.PublicKey.fromBytes(ne.n, ne.e) catch return errors.JWKError.JWKInvalid;

    var parts = std.mem.splitScalar(u8, jws, '.');
    const header_b64 = parts.next() orelse return errors.JWSError.JWSInvalid;
    const payload_b64 = parts.next() orelse return errors.JWSError.JWSInvalid;
    const sig_b64 = parts.next() orelse return errors.JWSError.JWSInvalid;
    if (parts.next() != null) return errors.JWSError.JWSInvalid;

    const signing_input = try std.fmt.allocPrint(allocator, "{s}.{s}", .{ header_b64, payload_b64 });
    defer allocator.free(signing_input);

    const sig = base64url.decodeAlloc(allocator, sig_b64) catch return errors.JWSError.JWSSignatureVerificationFailed;
    defer allocator.free(sig);

    if (comptime isPssAlg(alg)) {
        rsa.pssVerify(Hash, pub_key, signing_input, sig) catch return errors.JWSError.JWSSignatureVerificationFailed;
    } else {
        rsa.pkcs1v15Verify(Hash, pub_key, signing_input, sig) catch return errors.JWSError.JWSSignatureVerificationFailed;
    }

    return base64url.decodeAlloc(allocator, payload_b64);
}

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

/// Builds an unsecured ("none") compact JWS per RFC 7515 SS6: header.payload. with an
/// empty signature segment. Callers must opt in explicitly - there is no implicit
/// fallback to "none" anywhere else in this library.
pub fn signCompactUnsecured(
    allocator: std.mem.Allocator,
    header_json: []const u8,
    payload_json: []const u8,
) ![]u8 {
    const header_b64 = try base64url.encodeAlloc(allocator, header_json);
    defer allocator.free(header_b64);
    const payload_b64 = try base64url.encodeAlloc(allocator, payload_json);
    defer allocator.free(payload_b64);
    return std.fmt.allocPrint(allocator, "{s}.{s}.", .{ header_b64, payload_b64 });
}

/// Decodes an unsecured ("none") compact JWS, returning the payload bytes.
/// Rejects tokens that actually carry a signature segment, to avoid accidentally
/// accepting a signed token as if it were unsecured.
pub fn verifyCompactUnsecured(allocator: std.mem.Allocator, jws: []const u8) ![]u8 {
    var parts = std.mem.splitScalar(u8, jws, '.');
    const header_b64 = parts.next() orelse return errors.JWSError.JWSInvalid;
    const payload_b64 = parts.next() orelse return errors.JWSError.JWSInvalid;
    const sig_b64 = parts.next() orelse return errors.JWSError.JWSInvalid;
    if (parts.next() != null) return errors.JWSError.JWSInvalid;
    if (sig_b64.len != 0) return errors.JWSError.JWSInvalid;
    _ = header_b64;
    return base64url.decodeAlloc(allocator, payload_b64);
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
    // Flip the *first* character of the signature segment: the last character of a
    // base64url string can carry unused trailing bits the decoder requires to be
    // zero, so mutating it can spuriously yield InvalidPadding instead of exercising
    // the signature-mismatch path this test wants.
    const last_dot = std.mem.lastIndexOfScalar(u8, tampered, '.').?;
    tampered[last_dot + 1] = if (tampered[last_dot + 1] == 'A') 'B' else 'A';

    try std.testing.expectError(errors.JWSError.JWSSignatureVerificationFailed, verifyCompactHmac(allocator, .HS256, key, tampered));
}

const AsymmetricFixture = struct {
    alg: []const u8,
    payload: []const u8,
    publicJwk: jwk.Jwk,
    privateJwk: jwk.Jwk,
    compactJws: []const u8,
};

const AsymmetricFixtures = struct {
    ES256: AsymmetricFixture,
    ES384: AsymmetricFixture,
    ES256K: AsymmetricFixture,
    EdDSA: AsymmetricFixture,
};

const asymmetric_fixtures_json = @embedFile("testdata/vectors/jws-asymmetric.json");

const RsaFixture = struct {
    alg: []const u8,
    payload: []const u8,
    publicJwk: jwk.Jwk,
    privateJwk: jwk.Jwk,
    compactJws: []const u8,
};
const RsaFixtures = struct {
    sig: struct {
        RS256: RsaFixture,
        RS384: RsaFixture,
        RS512: RsaFixture,
        PS256: RsaFixture,
        PS384: RsaFixture,
        PS512: RsaFixture,
    },
};
const rsa_fixtures_json = @embedFile("testdata/vectors/rsa.json");

test "interop: verify jose-produced RS256/384/512 and PS256/384/512 tokens, and round-trip our own" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const parsed = try std.json.parseFromSlice(RsaFixtures, allocator, rsa_fixtures_json, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    const s = parsed.value.sig;

    inline for (.{
        .{ jwa.SigAlg.RS256, s.RS256 },
        .{ jwa.SigAlg.RS384, s.RS384 },
        .{ jwa.SigAlg.RS512, s.RS512 },
        .{ jwa.SigAlg.PS256, s.PS256 },
        .{ jwa.SigAlg.PS384, s.PS384 },
        .{ jwa.SigAlg.PS512, s.PS512 },
    }) |entry| {
        const alg = entry[0];
        const fixture = entry[1];

        const verified_payload = try verifyCompactRsa(allocator, alg, fixture.publicJwk, fixture.compactJws);
        defer allocator.free(verified_payload);
        try std.testing.expectEqualStrings(fixture.payload, verified_payload);

        var header_buf: [32]u8 = undefined;
        const header_json = try std.fmt.bufPrint(&header_buf, "{{\"alg\":\"{s}\"}}", .{fixture.alg});
        const own_jws = try signCompactRsa(allocator, alg, io, fixture.privateJwk, header_json, fixture.payload);
        defer allocator.free(own_jws);
        const own_verified = try verifyCompactRsa(allocator, alg, fixture.publicJwk, own_jws);
        defer allocator.free(own_verified);
        try std.testing.expectEqualStrings(fixture.payload, own_verified);
    }
}

test "RSA verify rejects tampered RS256 signature" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(RsaFixtures, allocator, rsa_fixtures_json, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    const fixture = parsed.value.sig.RS256;

    var tampered = try allocator.dupe(u8, fixture.compactJws);
    defer allocator.free(tampered);
    const last_dot = std.mem.lastIndexOfScalar(u8, tampered, '.').?;
    tampered[last_dot + 1] = if (tampered[last_dot + 1] == 'A') 'B' else 'A';

    try std.testing.expectError(
        errors.JWSError.JWSSignatureVerificationFailed,
        verifyCompactRsa(allocator, .RS256, fixture.publicJwk, tampered),
    );
}

const Es512Fixture = struct {
    alg: []const u8,
    payload: []const u8,
    publicJwk: jwk.Jwk,
    privateJwk: jwk.Jwk,
    compactJws: []const u8,
};
const Es512Fixtures = struct { ES512: Es512Fixture };
const es512_fixtures_json = @embedFile("testdata/vectors/es512.json");

test "interop: verify jose-produced ES512 token, and round-trip our own" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const parsed = try std.json.parseFromSlice(Es512Fixtures, allocator, es512_fixtures_json, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    const fixture = parsed.value.ES512;

    const verified_payload = try verifyCompactEs512(allocator, fixture.publicJwk, fixture.compactJws);
    defer allocator.free(verified_payload);
    try std.testing.expectEqualStrings(fixture.payload, verified_payload);

    const own_jws = try signCompactEs512(allocator, io, fixture.privateJwk, "{\"alg\":\"ES512\"}", fixture.payload);
    defer allocator.free(own_jws);
    const own_verified = try verifyCompactEs512(allocator, fixture.publicJwk, own_jws);
    defer allocator.free(own_verified);
    try std.testing.expectEqualStrings(fixture.payload, own_verified);
}

const Ed448Fixture = struct {
    alg: []const u8,
    payload: []const u8,
    publicJwk: jwk.Jwk,
    privateJwk: jwk.Jwk,
    compactJws: []const u8,
};
const Ed448Fixtures = struct { Ed448: Ed448Fixture };
const ed448_fixtures_json = @embedFile("testdata/vectors/ed448.json");

test "interop: verify a real (node:crypto/OpenSSL-produced) EdDSA/Ed448 token, and round-trip our own" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(Ed448Fixtures, allocator, ed448_fixtures_json, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    const fixture = parsed.value.Ed448;

    const verified_payload = try verifyCompactEdDsa(allocator, fixture.publicJwk, fixture.compactJws);
    defer allocator.free(verified_payload);
    try std.testing.expectEqualStrings(fixture.payload, verified_payload);

    // EdDSA is fully deterministic: our signature should match OpenSSL's exactly.
    const own_jws = try signCompactEdDsa(allocator, fixture.privateJwk, "{\"alg\":\"EdDSA\"}", fixture.payload);
    defer allocator.free(own_jws);
    try std.testing.expectEqualStrings(fixture.compactJws, own_jws);
}

test "interop: verify jose-produced ES256/ES384/ES256K/EdDSA tokens, and round-trip our own" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(AsymmetricFixtures, allocator, asymmetric_fixtures_json, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    const f = parsed.value;

    inline for (.{
        .{ jwa.SigAlg.ES256, f.ES256 },
        .{ jwa.SigAlg.ES384, f.ES384 },
        .{ jwa.SigAlg.ES256K, f.ES256K },
    }) |entry| {
        const alg = entry[0];
        const fixture = entry[1];

        // zose verifies a token signed by real `jose`/node:crypto.
        const verified_payload = try verifyCompactEc(allocator, alg, fixture.publicJwk, fixture.compactJws);
        defer allocator.free(verified_payload);
        try std.testing.expectEqualStrings(fixture.payload, verified_payload);

        // zose signs the same payload with the private key, and can verify its own output.
        var header_buf: [32]u8 = undefined;
        const header_json = try std.fmt.bufPrint(&header_buf, "{{\"alg\":\"{s}\"}}", .{fixture.alg});
        const own_jws = try signCompactEc(allocator, alg, fixture.privateJwk, header_json, fixture.payload);
        defer allocator.free(own_jws);
        const own_verified = try verifyCompactEc(allocator, alg, fixture.publicJwk, own_jws);
        defer allocator.free(own_verified);
        try std.testing.expectEqualStrings(fixture.payload, own_verified);
    }

    // EdDSA
    {
        const fixture = f.EdDSA;
        const verified_payload = try verifyCompactEdDsa(allocator, fixture.publicJwk, fixture.compactJws);
        defer allocator.free(verified_payload);
        try std.testing.expectEqualStrings(fixture.payload, verified_payload);

        var header_buf: [32]u8 = undefined;
        const header_json = try std.fmt.bufPrint(&header_buf, "{{\"alg\":\"{s}\"}}", .{fixture.alg});
        const own_jws = try signCompactEdDsa(allocator, fixture.privateJwk, header_json, fixture.payload);
        defer allocator.free(own_jws);
        // EdDSA is fully deterministic (RFC 8032): our signature should match jose's exactly.
        try std.testing.expectEqualStrings(fixture.compactJws, own_jws);
    }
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

test "unsecured (none) round trip" {
    const allocator = std.testing.allocator;
    const jws = try signCompactUnsecured(allocator, "{\"alg\":\"none\"}", "{\"a\":1}");
    defer allocator.free(jws);
    try std.testing.expect(std.mem.endsWith(u8, jws, "."));

    const payload = try verifyCompactUnsecured(allocator, jws);
    defer allocator.free(payload);
    try std.testing.expectEqualStrings("{\"a\":1}", payload);
}

test "unsecured (none) rejects a token that actually has a signature" {
    const allocator = std.testing.allocator;
    const signed = try signCompact(allocator, .HS256, "key", "{\"alg\":\"HS256\"}", "{\"a\":1}");
    defer allocator.free(signed);
    try std.testing.expectError(errors.JWSError.JWSInvalid, verifyCompactUnsecured(allocator, signed));
}
