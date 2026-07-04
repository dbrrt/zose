# zose

A JOSE implementation in pure Zig — **J**SON **O**bject **S**igning and **E**ncryption:
JWT, JWS, JWE, JWK, and the JWA algorithm set. No dependencies beyond the Zig standard
library; the primitives std.crypto doesn't ship (RSA, P-521, Ed448, X448, AES-192, AES
key-wrap, AES-CBC, Concat-KDF, PBES2) are implemented in-tree on top of `std.crypto`.

Every algorithm is cross-validated against [panva/jose](https://github.com/panva/jose)
and `node:crypto`/OpenSSL fixtures (see `testdata/`).

> **Status: v0.0.1, pre-release.** The API is not yet stable. Read the
> [Security](#security) section before using this in production — several algorithms are
> intentionally not constant-time.

## Requirements

- Zig **0.16.0**

## Install

```sh
zig fetch --save git+https://github.com/<owner>/zose
```

Then in your `build.zig`:

```zig
const zose = b.dependency("zose", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("zose", zose.module("zose"));
```

```zig
const zose = @import("zose");
```

## Supported algorithms

**JWS (signing) — `alg`**

| Family | Algorithms | Notes |
|--------|-----------|-------|
| HMAC   | `HS256` `HS384` `HS512` | constant-time verify |
| RSA PKCS#1 v1.5 | `RS256` `RS384` `RS512` | keys ≥ 2048-bit enforced |
| RSA-PSS | `PS256` `PS384` `PS512` | |
| ECDSA  | `ES256` `ES384` `ES256K` | via std.crypto (constant-time) |
| ECDSA  | `ES512` (P-521) | ⚠️ hand-rolled, **not constant-time** |
| EdDSA  | `Ed25519` | via std.crypto (constant-time) |
| EdDSA  | `Ed448` | ⚠️ hand-rolled, **not constant-time** |
| none   | `none` | explicit opt-in only |

**JWE key management — `alg`**

| Algorithms | Notes |
|-----------|-------|
| `dir` | direct CEK |
| `A128KW` `A192KW` `A256KW` | AES key-wrap (RFC 3394) |
| `A128GCMKW` `A192GCMKW` `A256GCMKW` | |
| `RSA-OAEP` `RSA-OAEP-256` `RSA-OAEP-384` `RSA-OAEP-512` | constant-time OAEP decode |
| `ECDH-ES` (+`A128KW`/`A192KW`/`A256KW`) | P-256/P-384/X25519 (std.crypto); X448 hand-rolled but constant-time |
| `PBES2-HS256+A128KW` `PBES2-HS384+A192KW` `PBES2-HS512+A256KW` | iteration count bounded |

`RSA1_5` is intentionally **not** implemented (deprecated / Bleichenbacher-prone).

**JWE content encryption — `enc`**

`A128GCM` `A192GCM` `A256GCM` · `A128CBC-HS256` `A192CBC-HS384` `A256CBC-HS512`

> Every `A192*` algorithm uses the in-tree AES-192 block cipher, which is **not
> constant-time** (see [Security](#security)).

## Usage

### JWT — HMAC sign & verify

```zig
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
    .required_aud = "my-api",       // matches a string aud or any member of an array aud
    .clock_tolerance_seconds = 30,
});
defer verified.deinit(allocator);

const claims = verified.claims();
std.debug.print("sub = {s}\n", .{claims.sub.?});
```

All checks are validated against the caller-supplied `now` — there is no hidden clock,
which keeps verification deterministic and testable. The full set of `ValidateOptions`:

| Option | Checks |
|--------|--------|
| `required_iss` / `required_sub` / `required_aud` | `iss` / `sub` / `aud` equality |
| `required_jti` | `jti` equality |
| `required_typ` | JOSE header `typ` (media-type comparison: case-insensitive, optional `application/` prefix) |
| `require_iat` | `iat` must be present |
| `max_age_seconds` | rejects tokens older than the given age (uses `iat`) |
| `clock_tolerance_seconds` | leeway applied to `exp` / `nbf` / `iat` |

`exp`, `nbf`, and a future-dated `iat` are always enforced when present. `aud` accepts both
the string and array forms; use `claims.hasAudience(x)`.

### JWT — asymmetric

```zig
// EC (ES256/ES384/ES256K) and EdDSA take a parsed JWK:
const jwk = try zose.jwk.Jwk.parse(allocator, private_jwk_json);
defer jwk.deinit();

const token = try zose.jwt.signEc(allocator, .ES256, jwk.value, claims_json);
// verify with the public JWK:
var v = try zose.jwt.verifyEc(allocator, .ES256, pub_jwk.value, token, .{ .now = now });
defer v.deinit(allocator);
```

The remaining JOSE signature algorithms have matching JWT entry points:
`signRsa` / `verifyRsa` for `RS256/384/512` and `PS256/384/512` (both take a `std.Io` for
signing), `signEs512` / `verifyEs512` for `ES512` (P-521, also takes a `std.Io`),
`signEdDsa` / `verifyEdDsa`, and `signUnsecured` / `decodeUnsecured` for the explicit
`none` opt-in.

### JWE — direct encryption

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

Other JWE entry points mirror this shape: `encryptCompactKw` / `decryptCompactKw`,
`encryptCompactRsa` / `decryptCompactRsa`, `encryptCompactEcdhEs(+Kw)`,
`encryptCompactGcmKw`, `encryptCompactPbes2`. `io` is a `std.Io` used for randomness.

## Design notes

- **Algorithms are caller-pinned.** Every verify/decrypt entry point takes the expected
  algorithm as a parameter; zose never reads `alg` from the token and dispatches on it.
  This structurally eliminates the classic JWT `alg`-confusion / algorithm-substitution
  attack (including the `alg:"none"` and `RS256`→`HS256` downgrades). The `none`
  algorithm is reachable only through the separate, explicitly-named
  `signUnsecured`/`decodeUnsecured` functions.
- **JWKs are validated on import.** RSA keys below 2048 bits and invalid public
  exponents (`e < 3` or even) are rejected. ECDH-ES rejects low-order/all-zero shared
  secrets.
- **Authenticated decryption is Encrypt-then-MAC.** For `*CBC-HS*` the HMAC tag is
  verified (in constant time) before any decryption or padding processing.

## Security

zose implements several algorithms that Zig's `std.crypto` does not provide, using the
generic constant-time bignum/field primitives in `std.crypto.ff`. **`std.crypto.ff` is
not itself a constant-time API for these use-cases**, so the following are **not
constant-time and can leak secret key material through timing / cache side-channels** to
an attacker able to make fine-grained local measurements (shared host, SMT sibling,
co-located tenant):

| Algorithm | Where | Leaks |
|-----------|-------|-------|
| `ES512` (P-521 ECDSA) | signing | private key via nonce |
| `Ed448` (EdDSA) | signing | private key via scalar/nonce |
| all `A192*` (AES-192) | encrypt/decrypt | key/plaintext via S-box & GF-mul timing |

`X448` was previously in this list but its Montgomery ladder now uses a constant-time
conditional swap over the (constant-time) `std.crypto.ff` field ops, so it is safe here.

**Recommendation:** in environments where an adversary can observe your timing, prefer
the constant-time algorithms instead:

- Signing: `ES256` / `ES384` / `EdDSA (Ed25519)` / `HS*` / `RS*` / `PS*`
- Key agreement: `ECDH-ES` over `P-256` / `P-384` / `X25519` / `X448`
- Content/key encryption: the `A128*` and `A256*` variants (avoid `A192*`)

The hand-rolled curves and AES-192 are correct (cross-validated against OpenSSL/jose) and
fine for non-adversarial-timing contexts, but they are provided for completeness and
interop, not for high-assurance use.

Other hardening already in place: constant-time HMAC/GCM/AES-KW tag comparison,
constant-time RSA-OAEP padding decode (Manger-oracle resistant), constant-time PKCS#7
padding check, private-key RSA modexp via the constant-time `pow` (not `powPublic`), and
bounded PBES2 iteration counts (rejects both DoS-sized and downgrade-sized `p2c`).

RSA has no CRT optimization (private-key ops are a plain modexp — correct, ~4× slower
than CRT). Key generation is out of scope; import existing keys as JWKs.

If you find a security issue, please report it privately rather than opening a public
issue.

## Development

```sh
just test          # ReleaseSafe — keeps overflow/UB/bounds checks, ~14× faster for crypto
just test-debug    # Debug — full debug info for crashes
```

or directly:

```sh
zig build test -Doptimize=ReleaseSafe --summary all
```

Test fixtures under `testdata/vectors/` are regenerated by the scripts in
`tools/gen-fixtures/` (Node.js + `jose`).

## License

See repository.
