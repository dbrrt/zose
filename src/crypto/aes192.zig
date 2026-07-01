const std = @import("std");

/// AES-192, implemented from scratch (std.crypto only ships AES-128/256).
/// A plain, non-bitsliced/non-AESNI Rijndael implementation: correct, not optimized
/// for timing. Needed for A192KW, A192GCM, A192GCMKW, A192CBC-HS384.
pub const key_bits = 192;
const Nk = 6; // key length in 32-bit words
const Nr = 12; // number of rounds
const Nb = 4; // block size in words (always 4 for AES)

fn gmul(a_: u8, b_: u8) u8 {
    var a = a_;
    var b = b_;
    var p: u8 = 0;
    for (0..8) |_| {
        if (b & 1 != 0) p ^= a;
        const hi_bit_set = a & 0x80 != 0;
        a <<= 1;
        if (hi_bit_set) a ^= 0x1B;
        b >>= 1;
    }
    return p;
}

fn gpow(base: u8, exp: u8) u8 {
    var result: u8 = 1;
    var b = base;
    var e = exp;
    while (e > 0) : (e >>= 1) {
        if (e & 1 != 0) result = gmul(result, b);
        b = gmul(b, b);
    }
    return result;
}

fn gInverse(a: u8) u8 {
    if (a == 0) return 0;
    return gpow(a, 254); // a^(255-1) = a^-1 in GF(256), since a^255=1 for a!=0
}

fn rotl8(x: u8, n: u3) u8 {
    return (x << n) | (x >> @intCast(8 - @as(u4, n)));
}

const sbox: [256]u8 = blk: {
    @setEvalBranchQuota(100_000);
    var table: [256]u8 = undefined;
    for (0..256) |i| {
        const inv = gInverse(@intCast(i));
        var s = inv;
        s ^= rotl8(inv, 1);
        s ^= rotl8(inv, 2);
        s ^= rotl8(inv, 3);
        s ^= rotl8(inv, 4);
        s ^= 0x63;
        table[i] = s;
    }
    break :blk table;
};

const inv_sbox: [256]u8 = blk: {
    var table: [256]u8 = undefined;
    for (0..256) |i| {
        table[sbox[i]] = @intCast(i);
    }
    break :blk table;
};

const rcon: [11]u8 = blk: {
    var table: [11]u8 = undefined;
    table[0] = 0x00; // unused
    var val: u8 = 1;
    for (1..11) |i| {
        table[i] = val;
        val = gmul(val, 2);
    }
    break :blk table;
};

const num_round_keys_words = Nb * (Nr + 1); // 52 words for AES-192

fn keyExpansion(key: [Nk * 4]u8) [num_round_keys_words][4]u8 {
    var w: [num_round_keys_words][4]u8 = undefined;
    for (0..Nk) |i| {
        w[i] = key[i * 4 ..][0..4].*;
    }
    for (Nk..num_round_keys_words) |i| {
        var temp = w[i - 1];
        if (i % Nk == 0) {
            // RotWord
            const t0 = temp[0];
            temp[0] = temp[1];
            temp[1] = temp[2];
            temp[2] = temp[3];
            temp[3] = t0;
            // SubWord
            for (&temp) |*b| b.* = sbox[b.*];
            temp[0] ^= rcon[i / Nk];
        } else if (Nk > 6 and i % Nk == 4) {
            for (&temp) |*b| b.* = sbox[b.*];
        }
        for (0..4) |j| w[i][j] = w[i - Nk][j] ^ temp[j];
    }
    return w;
}

fn addRoundKey(state: *[4][4]u8, round_key: *const [4][4]u8) void {
    for (0..4) |c| {
        for (0..4) |r| {
            state[c][r] ^= round_key[c][r];
        }
    }
}

fn subBytes(state: *[4][4]u8) void {
    for (state) |*col| {
        for (col) |*b| b.* = sbox[b.*];
    }
}

fn invSubBytes(state: *[4][4]u8) void {
    for (state) |*col| {
        for (col) |*b| b.* = inv_sbox[b.*];
    }
}

fn shiftRows(state: *[4][4]u8) void {
    var tmp: [4][4]u8 = undefined;
    for (0..4) |c| {
        for (0..4) |r| {
            tmp[c][r] = state[(c + r) % 4][r];
        }
    }
    state.* = tmp;
}

fn invShiftRows(state: *[4][4]u8) void {
    var tmp: [4][4]u8 = undefined;
    for (0..4) |c| {
        for (0..4) |r| {
            tmp[c][r] = state[(c + 4 - r) % 4][r];
        }
    }
    state.* = tmp;
}

fn mixColumns(state: *[4][4]u8) void {
    for (state) |*col| {
        const a = col.*;
        col[0] = gmul(a[0], 2) ^ gmul(a[1], 3) ^ a[2] ^ a[3];
        col[1] = a[0] ^ gmul(a[1], 2) ^ gmul(a[2], 3) ^ a[3];
        col[2] = a[0] ^ a[1] ^ gmul(a[2], 2) ^ gmul(a[3], 3);
        col[3] = gmul(a[0], 3) ^ a[1] ^ a[2] ^ gmul(a[3], 2);
    }
}

fn invMixColumns(state: *[4][4]u8) void {
    for (state) |*col| {
        const a = col.*;
        col[0] = gmul(a[0], 14) ^ gmul(a[1], 11) ^ gmul(a[2], 13) ^ gmul(a[3], 9);
        col[1] = gmul(a[0], 9) ^ gmul(a[1], 14) ^ gmul(a[2], 11) ^ gmul(a[3], 13);
        col[2] = gmul(a[0], 13) ^ gmul(a[1], 9) ^ gmul(a[2], 14) ^ gmul(a[3], 11);
        col[3] = gmul(a[0], 11) ^ gmul(a[1], 13) ^ gmul(a[2], 9) ^ gmul(a[3], 14);
    }
}

fn roundKeyMatrix(w: *const [num_round_keys_words][4]u8, round: usize) [4][4]u8 {
    var m: [4][4]u8 = undefined;
    for (0..4) |c| m[c] = w[round * 4 + c];
    return m;
}

fn blockToState(block: [16]u8) [4][4]u8 {
    var state: [4][4]u8 = undefined;
    for (0..4) |c| {
        for (0..4) |r| {
            state[c][r] = block[c * 4 + r];
        }
    }
    return state;
}

fn stateToBlock(state: [4][4]u8) [16]u8 {
    var block: [16]u8 = undefined;
    for (0..4) |c| {
        for (0..4) |r| {
            block[c * 4 + r] = state[c][r];
        }
    }
    return block;
}

pub const Aes192 = struct {
    pub const key_bits = 192;
    pub const block_length = 16;

    round_keys: [num_round_keys_words][4]u8,

    pub fn initEnc(key: [24]u8) EncryptCtx {
        return .{ .round_keys = keyExpansion(key) };
    }

    pub fn initDec(key: [24]u8) DecryptCtx {
        return .{ .round_keys = keyExpansion(key) };
    }
};

pub const EncryptCtx = struct {
    round_keys: [num_round_keys_words][4]u8,

    pub fn encrypt(self: EncryptCtx, dst: *[16]u8, src: *const [16]u8) void {
        var state = blockToState(src.*);
        addRoundKey(&state, &roundKeyMatrix(&self.round_keys, 0));
        for (1..Nr) |round| {
            subBytes(&state);
            shiftRows(&state);
            mixColumns(&state);
            addRoundKey(&state, &roundKeyMatrix(&self.round_keys, round));
        }
        subBytes(&state);
        shiftRows(&state);
        addRoundKey(&state, &roundKeyMatrix(&self.round_keys, Nr));
        dst.* = stateToBlock(state);
    }
};

pub const DecryptCtx = struct {
    round_keys: [num_round_keys_words][4]u8,

    pub fn decrypt(self: DecryptCtx, dst: *[16]u8, src: *const [16]u8) void {
        var state = blockToState(src.*);
        addRoundKey(&state, &roundKeyMatrix(&self.round_keys, Nr));
        var round: usize = Nr - 1;
        while (round >= 1) : (round -= 1) {
            invShiftRows(&state);
            invSubBytes(&state);
            addRoundKey(&state, &roundKeyMatrix(&self.round_keys, round));
            invMixColumns(&state);
        }
        invShiftRows(&state);
        invSubBytes(&state);
        addRoundKey(&state, &roundKeyMatrix(&self.round_keys, 0));
        dst.* = stateToBlock(state);
    }
};

test "FIPS-197-style AES-192 known answer test (verified independently via node:crypto aes-192-ecb)" {
    const key = [_]u8{ 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17 };
    const plaintext = [_]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
    const expected_ciphertext = [_]u8{ 0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0, 0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d, 0x71, 0x91 };

    const enc_ctx = Aes192.initEnc(key);
    var ciphertext: [16]u8 = undefined;
    enc_ctx.encrypt(&ciphertext, &plaintext);
    try std.testing.expectEqualSlices(u8, &expected_ciphertext, &ciphertext);

    const dec_ctx = Aes192.initDec(key);
    var decrypted: [16]u8 = undefined;
    dec_ctx.decrypt(&decrypted, &ciphertext);
    try std.testing.expectEqualSlices(u8, &plaintext, &decrypted);
}

test "AES-192 round trip with a different key/plaintext" {
    const key = [_]u8{ 0x8e, 0x73, 0xb0, 0xf7, 0xda, 0x0e, 0x64, 0x52, 0xc8, 0x10, 0xf3, 0x2b, 0x80, 0x90, 0x79, 0xe5, 0x62, 0xf8, 0xea, 0xd2, 0x52, 0x2c, 0x6b, 0x7b };
    const plaintext = [_]u8{ 0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a };

    const enc_ctx = Aes192.initEnc(key);
    var ciphertext: [16]u8 = undefined;
    enc_ctx.encrypt(&ciphertext, &plaintext);

    const dec_ctx = Aes192.initDec(key);
    var decrypted: [16]u8 = undefined;
    dec_ctx.decrypt(&decrypted, &ciphertext);
    try std.testing.expectEqualSlices(u8, &plaintext, &decrypted);
}
