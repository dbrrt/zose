// jose 6.2.3's WebCryptoAPI runtime doesn't support Ed448 at all (its JWK<->CryptoKey
// mapping only handles Ed25519 for OKP/EdDSA - see node_modules/jose/dist/webapi/lib/
// jwk_to_key.js). Node's own WebCrypto/node:crypto DOES support Ed448, so this fixture
// is produced directly via node:crypto rather than jose, mirroring the ES256K approach.
const nodeCrypto = require("node:crypto");
const fs = require("fs");
const path = require("path");
const base64url = require("jose").base64url;

const PAYLOAD = JSON.stringify({ sub: "ed448-interop", iat: 1700000000 });

function main() {
  const { publicKey, privateKey } = nodeCrypto.generateKeyPairSync("ed448");
  const publicJwk = publicKey.export({ format: "jwk" });
  const privateJwk = privateKey.export({ format: "jwk" });
  publicJwk.alg = "EdDSA";
  privateJwk.alg = "EdDSA";

  const header = { alg: "EdDSA" };
  const headerB64 = base64url.encode(JSON.stringify(header));
  const payloadB64 = base64url.encode(PAYLOAD);
  const signingInput = `${headerB64}.${payloadB64}`;
  const signature = nodeCrypto.sign(null, Buffer.from(signingInput), privateKey);
  const compactJws = `${signingInput}.${base64url.encode(signature)}`;

  const ok = nodeCrypto.verify(null, Buffer.from(signingInput), publicKey, signature);
  if (!ok) throw new Error("Ed448 self-verification failed");

  const out = { Ed448: { alg: "EdDSA", payload: PAYLOAD, publicJwk, privateJwk, compactJws } };
  const outPath = path.join(__dirname, "..", "..", "src", "testdata", "vectors", "ed448.json");
  fs.writeFileSync(outPath, JSON.stringify(out, null, 2));
  console.log("wrote", outPath);
}

main();
