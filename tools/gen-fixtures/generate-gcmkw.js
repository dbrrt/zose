const { CompactEncrypt, compactDecrypt } = require("jose");
const nodeCrypto = require("node:crypto");
const fs = require("fs");
const path = require("path");

const PLAINTEXT = "A*GCMKW zose JWE interop message";

async function fixture(alg, enc, keyBytes) {
  const key = new Uint8Array(keyBytes);
  const jwe = await new CompactEncrypt(new TextEncoder().encode(PLAINTEXT)).setProtectedHeader({ alg, enc }).encrypt(key);
  const { plaintext } = await compactDecrypt(jwe, key, { keyManagementAlgorithms: [alg] });
  if (new TextDecoder().decode(plaintext) !== PLAINTEXT) throw new Error(`${alg}/${enc} self round trip failed`);
  return { alg, enc, key: Buffer.from(key).toString("base64url"), plaintext: PLAINTEXT, jwe };
}

async function main() {
  const out = {};
  out["A128GCMKW"] = await fixture("A128GCMKW", "A128GCM", nodeCrypto.randomBytes(16));
  out["A256GCMKW"] = await fixture("A256GCMKW", "A256GCM", nodeCrypto.randomBytes(32));
  console.log("generated:", Object.keys(out));
  const outPath = path.join(__dirname, "..", "..", "src", "testdata", "vectors", "gcmkw.json");
  fs.writeFileSync(outPath, JSON.stringify(out, null, 2));
  console.log("wrote", outPath);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
