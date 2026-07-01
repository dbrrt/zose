const { CompactEncrypt, compactDecrypt, generateKeyPair, exportJWK, importJWK, base64url } = require("jose");
const nodeCrypto = require("node:crypto");
const fs = require("fs");
const path = require("path");

const PLAINTEXT = "The quick brown fox jumps over the lazy dog - zose JWE interop";

async function symmetric(alg, enc, keyBytes) {
  const key = new Uint8Array(keyBytes);
  const jwe = await new CompactEncrypt(new TextEncoder().encode(PLAINTEXT))
    .setProtectedHeader({ alg, enc })
    .encrypt(key);
  // sanity: jose decrypts what it just produced
  const { plaintext } = await compactDecrypt(jwe, key);
  if (new TextDecoder().decode(plaintext) !== PLAINTEXT) throw new Error(`${alg}/${enc} self round trip failed`);
  return { alg, enc, key: Buffer.from(key).toString("base64url"), jwe };
}

async function ecdhEs(alg, enc, crv) {
  const { publicKey, privateKey } = await generateKeyPair("ECDH-ES", { crv, extractable: true });
  const jwe = await new CompactEncrypt(new TextEncoder().encode(PLAINTEXT))
    .setProtectedHeader({ alg, enc })
    .encrypt(publicKey);
  const { plaintext } = await compactDecrypt(jwe, privateKey);
  if (new TextDecoder().decode(plaintext) !== PLAINTEXT) throw new Error(`${alg}/${enc}/${crv} self round trip failed`);

  const publicJwk = await exportJWK(publicKey);
  const privateJwk = await exportJWK(privateKey);
  return { alg, enc, crv, publicJwk, privateJwk, jwe };
}

async function main() {
  const out = {};

  out.dir_A128GCM = await symmetric("dir", "A128GCM", nodeCrypto.randomBytes(16));
  out.dir_A256GCM = await symmetric("dir", "A256GCM", nodeCrypto.randomBytes(32));
  out.A128KW_A128GCM = await symmetric("A128KW", "A128GCM", nodeCrypto.randomBytes(16));
  out.A256KW_A256GCM = await symmetric("A256KW", "A256GCM", nodeCrypto.randomBytes(32));
  out.dir_A128CBC_HS256 = await symmetric("dir", "A128CBC-HS256", nodeCrypto.randomBytes(32));
  out.dir_A256CBC_HS512 = await symmetric("dir", "A256CBC-HS512", nodeCrypto.randomBytes(64));
  out.A128KW_A128CBC_HS256 = await symmetric("A128KW", "A128CBC-HS256", nodeCrypto.randomBytes(16));
  out.A256KW_A256CBC_HS512 = await symmetric("A256KW", "A256CBC-HS512", nodeCrypto.randomBytes(32));

  out.ECDH_ES_P256_A128GCM = await ecdhEs("ECDH-ES", "A128GCM", "P-256");
  out.ECDH_ES_X25519_A256GCM = await ecdhEs("ECDH-ES", "A256GCM", "X25519");
  out.ECDH_ES_A128KW_P384_A128GCM = await ecdhEs("ECDH-ES+A128KW", "A128GCM", "P-384");
  out.ECDH_ES_A256KW_X25519_A256GCM = await ecdhEs("ECDH-ES+A256KW", "A256GCM", "X25519");

  console.log("generated:", Object.keys(out));
  const outPath = path.join(__dirname, "..", "..", "src", "testdata", "vectors", "jwe.json");
  fs.writeFileSync(outPath, JSON.stringify({ plaintext: PLAINTEXT, ...out }, null, 2));
  console.log("wrote", outPath);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
