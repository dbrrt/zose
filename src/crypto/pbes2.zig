const std = @import("std");

/// PBES2 key derivation (RFC 7518 SS4.8): PBKDF2 over a salt built from the JWE
/// "alg" value, a NUL byte, and the random per-message "p2s" salt.
pub const Error = error{ WeakParameters, SaltTooLong };

pub fn deriveKek(comptime Prf: type, comptime kek_len: usize, password: []const u8, alg_id: []const u8, p2s: []const u8) Error![kek_len]u8 {
    return deriveKekWithIterations(Prf, kek_len, password, alg_id, p2s, default_iterations);
}

/// jose's current default iteration count (panva/jose uses a similarly large value;
/// exact figure is a tunable policy choice, not a spec requirement).
pub const default_iterations: u32 = 310_000;

pub fn deriveKekWithIterations(
    comptime Prf: type,
    comptime kek_len: usize,
    password: []const u8,
    alg_id: []const u8,
    p2s: []const u8,
    iterations: u32,
) Error![kek_len]u8 {
    var salt_buf: [256]u8 = undefined;
    // `p2s` is attacker-controlled (it comes straight from the JWE header), so this MUST
    // be a real runtime bound check: `std.debug.assert` is compiled out in ReleaseFast/
    // ReleaseSmall, which would turn the @memcpy below into a stack buffer overflow.
    if (alg_id.len + 1 + p2s.len > salt_buf.len) return Error.SaltTooLong;
    @memcpy(salt_buf[0..alg_id.len], alg_id);
    salt_buf[alg_id.len] = 0x00;
    @memcpy(salt_buf[alg_id.len + 1 ..][0..p2s.len], p2s);
    const salt = salt_buf[0 .. alg_id.len + 1 + p2s.len];

    var dk: [kek_len]u8 = undefined;
    std.crypto.pwhash.pbkdf2(&dk, password, salt, iterations, Prf) catch return error.WeakParameters;
    return dk;
}

test "deriveKek is deterministic for fixed inputs" {
    const Prf = std.crypto.auth.hmac.sha2.HmacSha256;
    const k1 = try deriveKekWithIterations(Prf, 16, "correct horse battery staple", "PBES2-HS256+A128KW", "abcdefgh", 1000);
    const k2 = try deriveKekWithIterations(Prf, 16, "correct horse battery staple", "PBES2-HS256+A128KW", "abcdefgh", 1000);
    try std.testing.expectEqualSlices(u8, &k1, &k2);
}

test "oversized salt is rejected instead of overflowing the stack buffer" {
    const Prf = std.crypto.auth.hmac.sha2.HmacSha256;
    // A p2s longer than the 256-byte internal salt buffer must return an error, not
    // smash the stack. This is the attacker-controlled path from the JWE "p2s" header.
    const huge_p2s = [_]u8{0x41} ** 512;
    try std.testing.expectError(
        Error.SaltTooLong,
        deriveKekWithIterations(Prf, 16, "pw", "PBES2-HS256+A128KW", &huge_p2s, 1000),
    );
}

test "deriveKek changes with salt or password" {
    const Prf = std.crypto.auth.hmac.sha2.HmacSha256;
    const k1 = try deriveKekWithIterations(Prf, 16, "password-a", "PBES2-HS256+A128KW", "saltsalt", 1000);
    const k2 = try deriveKekWithIterations(Prf, 16, "password-b", "PBES2-HS256+A128KW", "saltsalt", 1000);
    try std.testing.expect(!std.mem.eql(u8, &k1, &k2));
}
