<h1 align="center">zose</h1>

<p align="center">
<b>JOSE for Zig — JWT, JWS, JWE, and JWK, with the JWA algorithm set, and no dependencies beyond the standard library.</b>
</p>

<p align="center">
  <a href="https://ziglang.org/download/"><img alt="Zig 0.16.0" src="https://img.shields.io/badge/zig-0.16.0-f7a41d.svg" /></a>
</p>

<p align="center">
<a href="#install">Install</a> ·
<a href="#quick-start">Quick start</a> ·
<a href="#usage">Usage</a> ·
<a href="#build-from-source">Build from source</a> ·
<a href="#security">Security</a>
</p>

[zose](https://github.com/dbrrt/zose) signs and encrypts JSON Web Tokens. Primitives `std.crypto` does not ship — RSA, P-521, Ed448, X448, AES-192, AES key-wrap, AES-CBC, Concat-KDF, PBES2 — are implemented in-tree on top of `std.crypto`. Every algorithm is cross-validated against [panva/jose](https://github.com/panva/jose) and `node:crypto` / OpenSSL fixtures in `testdata/`.

The API is pre-release. `build.zig.zon` is version `0.0.1`. `zig fetch --save` pins the commit it resolves. Several algorithms are not constant-time. Read [Security](#security) before production use.

## Install

**Zig** 0.16.0 (`zig` on `PATH`).

```bash
zig fetch --save git+https://github.com/dbrrt/zose.git
```

```zig
const zose_dep = b.dependency("zose", .{
    .target = target,
    .optimize = optimize,
});
exe.root_module.addImport("zose", zose_dep.module("zose"));
```

A checkout can use `.zose = .{ .path = "../zose" }` instead of a fetch.

## Quick start

```zig
const std = @import("std");
const zose = @import("zose");

const token = try zose.jwt.signHmac(
    allocator,
    .HS256,
    "your-secret-key",
    "{\"sub\":\"alice\",\"iss\":\"my-issuer\",\"aud\":\"my-api\",\"exp\":2000000000}",
);
defer allocator.free(token);

var verified = try zose.jwt.verifyHmac(allocator, .HS256, "your-secret-key", token, .{
    .now = std.time.timestamp(),
    .required_iss = "my-issuer",
    .required_aud = "my-api",
    .clock_tolerance_seconds = 30,
});
defer verified.deinit(allocator);

const claims = verified.claims();
std.debug.print("sub = {s}\n", .{claims.sub.?});
```

`signHmac` returns a compact JWT. `verifyHmac` checks the signature, then the claims, against the `now` you pass. There is no hidden clock. `required_aud` matches a string `aud` or any member of an array `aud`.

## Usage

| Name | What it does |
| --- | --- |
| `jwt` | Sign and verify compact JWTs. Claims are checked against a caller-supplied clock |
| `jws` | Compact JWS sign and verify. The algorithm is an argument, not a value read from the token |
| `jwe` | Compact JWE encrypt and decrypt |
| `jwk` | Parse a JSON Web Key and reject weak RSA parameters |
| `jwa` | `SigAlg`, `KeyManagementAlg`, and `ContentEncryptionAlg` |

Every verify and decrypt entry point takes the expected algorithm as a parameter. zose does not read `alg` from the token and dispatch on it. That removes algorithm-substitution attacks, including `alg: "none"` and an `RS256` to `HS256` downgrade. `none` is reachable only through `signUnsecured` and `decodeUnsecured`.

JWKs are validated on import. RSA keys below 2048 bits, and public exponents below 3 or even, are rejected. ECDH-ES rejects a low-order or all-zero shared secret. `*CBC-HS*` verifies the HMAC tag in constant time before decryption or padding checks.

### Algorithms

**JWS — `alg`**

| Family | Algorithms | Notes |
| --- | --- | --- |
| HMAC | `HS256` `HS384` `HS512` | constant-time verify |
| RSA PKCS#1 v1.5 | `RS256` `RS384` `RS512` | keys at least 2048-bit |
| RSA-PSS | `PS256` `PS384` `PS512` | |
| ECDSA | `ES256` `ES384` `ES256K` | `std.crypto`, constant-time |
| ECDSA | `ES512` (P-521) | hand-rolled, not constant-time |
| EdDSA | `Ed25519` | `std.crypto`, constant-time |
| EdDSA | `Ed448` | hand-rolled, not constant-time |
| none | `none` | explicit opt-in only |

**JWE key management — `alg`**

| Algorithms | Notes |
| --- | --- |
| `dir` | direct CEK |
| `A128KW` `A192KW` `A256KW` | AES key-wrap (RFC 3394) |
| `A128GCMKW` `A192GCMKW` `A256GCMKW` | |
| `RSA-OAEP` `RSA-OAEP-256` `RSA-OAEP-384` `RSA-OAEP-512` | constant-time OAEP decode |
| `ECDH-ES` (+`A128KW` / `A192KW` / `A256KW`) | P-256, P-384, and X25519 via `std.crypto`. X448 is hand-rolled and constant-time |
| `PBES2-HS256+A128KW` `PBES2-HS384+A192KW` `PBES2-HS512+A256KW` | iteration count bounded |

`RSA1_5` is not implemented. It is deprecated and Bleichenbacher-prone.

**JWE content encryption — `enc`**

`A128GCM` `A192GCM` `A256GCM` · `A128CBC-HS256` `A192CBC-HS384` `A256CBC-HS512`

Every `A192*` algorithm uses the in-tree AES-192 block cipher, which is not constant-time. See [Security](#security).

### JWT

EC (`ES256`, `ES384`, `ES256K`) and EdDSA take a parsed JWK:

```zig
const jwk = try zose.jwk.Jwk.parse(allocator, private_jwk_json);
defer jwk.deinit();

const token = try zose.jwt.signEc(allocator, .ES256, jwk.value, claims_json);
var verified = try zose.jwt.verifyEc(allocator, .ES256, pub_jwk.value, token, .{ .now = now });
defer verified.deinit(allocator);
```

The other signature algorithms have matching entry points. `signRsa` / `verifyRsa` cover `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, and `PS512`, and take a `std.Io` for signing. `signEs512` / `verifyEs512` cover `ES512` (P-521) and also take a `std.Io`. `signEdDsa` / `verifyEdDsa` cover EdDSA. `signUnsecured` / `decodeUnsecured` are the explicit `none` opt-in.

`exp`, `nbf`, and a future-dated `iat` are always enforced when present. `aud` accepts a string or an array. `claims.hasAudience(x)` tests either form.

| Field | Checks |
| --- | --- |
| `required_iss` / `required_sub` / `required_aud` | `iss` / `sub` / `aud` equality |
| `required_jti` | `jti` equality |
| `required_typ` | JOSE header `typ`. Case-insensitive, and an optional `application/` prefix is ignored |
| `require_iat` | `iat` must be present |
| `max_age_seconds` | rejects a token older than this age, using `iat` |
| `clock_tolerance_seconds` | leeway on `exp`, `nbf`, and `iat` |

### JWE

```zig
var cek: [32]u8 = undefined;
std.crypto.random.bytes(&cek);

const jwe = try zose.jwe.encryptCompactDir(
    allocator, .A256GCM, io, cek,
    "{\"alg\":\"dir\",\"enc\":\"A256GCM\"}", "secret payload",
);
defer allocator.free(jwe);

const plaintext = try zose.jwe.decryptCompactDir(allocator, .A256GCM, cek, jwe);
defer allocator.free(plaintext);
```

`io` is a `std.Io` used for randomness. The other compact entry points follow the same shape: `encryptCompactKw` / `decryptCompactKw`, `encryptCompactRsa` / `decryptCompactRsa`, `encryptCompactEcdhEs` / `decryptCompactEcdhEs`, `encryptCompactEcdhEsKw` / `decryptCompactEcdhEsKw`, `encryptCompactGcmKw` / `decryptCompactGcmKw`, and `encryptCompactPbes2` / `decryptCompactPbes2`.

## Build from source

**Zig** 0.16.0, the `minimum_zig_version` in `build.zig.zon`. [just](https://github.com/casey/just) is optional.

```bash
zig build test
zig build test -Doptimize=ReleaseSafe --summary all
```

| Recipe | Description |
| --- | --- |
| `just test` | ReleaseSafe. Keeps overflow, undefined-behavior, and bounds checks. About 14× faster than Debug for this crypto |
| `just test-debug` | Debug, with full debug info for crashes |
| `zig build test` | The test step |

Fixtures under `testdata/vectors/` are regenerated by the scripts in `tools/gen-fixtures/` (Node.js and `jose`).

## Security

Several algorithms use the generic bignum and field primitives in `std.crypto.ff`, which is not a constant-time API for these cases. The following can leak secret key material through timing and cache side-channels to an attacker who can make fine-grained local measurements (a shared host, an SMT sibling, a co-located tenant):

| Algorithm | Where | Leaks |
| --- | --- | --- |
| `ES512` (P-521 ECDSA) | signing | private key via the nonce |
| `Ed448` (EdDSA) | signing | private key via the scalar and nonce |
| all `A192*` (AES-192) | encrypt and decrypt | key and plaintext via S-box and GF-multiply timing |

`X448` uses a constant-time conditional swap over the `std.crypto.ff` field operations, so it is safe here.

Where an adversary can observe timing, prefer the constant-time algorithms:

- Signing: `ES256`, `ES384`, `Ed25519`, `HS*`, `RS*`, `PS*`
- Key agreement: `ECDH-ES` over P-256, P-384, X25519, or X448
- Content and key encryption: the `A128*` and `A256*` variants

The hand-rolled curves and AES-192 are correct. They are cross-validated against OpenSSL and jose. They are here for completeness and interop, not for high-assurance use.

Also in place: constant-time HMAC, GCM, and AES-KW tag comparison; constant-time RSA-OAEP padding decode (Manger-oracle resistant); a constant-time PKCS#7 padding check; private-key RSA modexp via the constant-time `pow` rather than `powPublic`; and bounded PBES2 iteration counts, which reject both DoS-sized and downgrade-sized `p2c`.

RSA has no CRT optimization. A private-key operation is a plain modexp: correct, and about four times slower than CRT. Key generation is out of scope. Import existing keys as JWKs.

Report a security issue privately rather than opening a public issue.

## License

The repository does not include a license file.
