// Generates RFC-shaped JWS fixtures using the real `jose` npm package as a
// cross-implementation oracle. Output is embedded into zig tests so `zig build test`
// has no runtime node dependency, but the fixtures themselves are produced by jose.
const { generateKeyPair, exportJWK, CompactSign, importJWK, compactVerify, base64url } = require("jose");
const nodeCrypto = require("node:crypto");
const fs = require("fs");
const path = require("path");

const PAYLOAD = JSON.stringify({ sub: "1234567890", name: "Zose", admin: true });
// jose v6 runs on WebCryptoAPI, which doesn't support secp256k1 (ES256K) -
// generate that one with node:crypto directly, raw (IEEE P1363) signature encoding.
const JOSE_ALGS = ["ES256", "ES384", "EdDSA"];

function es256k(payloadJson) {
  const { publicKey, privateKey } = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "secp256k1" });
  const header = { alg: "ES256K" };
  const headerB64 = base64url.encode(JSON.stringify(header));
  const payloadB64 = base64url.encode(payloadJson);
  const signingInput = `${headerB64}.${payloadB64}`;
  const signature = nodeCrypto.sign(null, Buffer.from(signingInput), { key: privateKey, dsaEncoding: "ieee-p1363" });
  const compactJws = `${signingInput}.${base64url.encode(signature)}`;

  // sanity: node can verify what it just produced
  const ok = nodeCrypto.verify(null, Buffer.from(signingInput), { key: publicKey, dsaEncoding: "ieee-p1363" }, signature);
  if (!ok) throw new Error("ES256K self-verification failed");

  const publicJwk = publicKey.export({ format: "jwk" });
  const privateJwk = privateKey.export({ format: "jwk" });
  publicJwk.alg = "ES256K";
  privateJwk.alg = "ES256K";
  return { alg: "ES256K", payload: payloadJson, publicJwk, privateJwk, compactJws };
}

async function main() {
  const out = {};
  for (const alg of JOSE_ALGS) {
    const crv = alg === "EdDSA" ? "Ed25519" : undefined;
    const { publicKey, privateKey } = await generateKeyPair(alg, { crv, extractable: true });
    const publicJwk = await exportJWK(publicKey);
    const privateJwk = await exportJWK(privateKey);
    publicJwk.alg = alg;
    privateJwk.alg = alg;

    const jws = await new CompactSign(new TextEncoder().encode(PAYLOAD))
      .setProtectedHeader({ alg })
      .sign(privateKey);

    // sanity: jose can verify what it just produced
    await compactVerify(jws, await importJWK(publicJwk, alg));

    out[alg] = { alg, payload: PAYLOAD, publicJwk, privateJwk, compactJws: jws };
    console.log(`generated ${alg}`);
  }
  out.ES256K = es256k(PAYLOAD);
  console.log("generated ES256K");

  const outPath = path.join(__dirname, "..", "..", "src", "testdata", "vectors", "jws-asymmetric.json");
  fs.writeFileSync(outPath, JSON.stringify(out, null, 2));
  console.log("wrote", outPath);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
