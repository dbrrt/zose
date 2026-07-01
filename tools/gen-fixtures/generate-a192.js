const { CompactEncrypt, compactDecrypt } = require("jose");
const nodeCrypto = require("node:crypto");
const fs = require("fs");
const path = require("path");

const PLAINTEXT = "AES-192 zose JWE interop message";

async function symmetric(alg, enc, keyBytes, opts) {
  const key = new Uint8Array(keyBytes);
  const jwe = await new CompactEncrypt(new TextEncoder().encode(PLAINTEXT)).setProtectedHeader({ alg, enc }).encrypt(key);
  const { plaintext } = await compactDecrypt(jwe, key, opts);
  if (new TextDecoder().decode(plaintext) !== PLAINTEXT) throw new Error(`${alg}/${enc} self round trip failed`);
  return { alg, enc, key: Buffer.from(key).toString("base64url"), plaintext: PLAINTEXT, jwe };
}

async function pbes2(alg, enc) {
  const password = "correct horse battery staple A192";
  const key = new TextEncoder().encode(password);
  const jwe = await new CompactEncrypt(new TextEncoder().encode(PLAINTEXT)).setProtectedHeader({ alg, enc }).encrypt(key);
  const { plaintext } = await compactDecrypt(jwe, key, { keyManagementAlgorithms: [alg] });
  if (new TextDecoder().decode(plaintext) !== PLAINTEXT) throw new Error(`${alg}/${enc} self round trip failed`);
  return { alg, enc, password, plaintext: PLAINTEXT, jwe };
}

async function main() {
  const out = {};
  out.dir_A192GCM = await symmetric("dir", "A192GCM", nodeCrypto.randomBytes(24), undefined);
  out.A192KW_A128GCM = await symmetric("A192KW", "A128GCM", nodeCrypto.randomBytes(24), undefined);
  out.dir_A192CBC_HS384 = await symmetric("dir", "A192CBC-HS384", nodeCrypto.randomBytes(48), undefined);
  out.A192GCMKW_A128GCM = await symmetric("A192GCMKW", "A128GCM", nodeCrypto.randomBytes(24), { keyManagementAlgorithms: ["A192GCMKW"] });
  out["PBES2-HS384+A192KW"] = await pbes2("PBES2-HS384+A192KW", "A192GCM");

  console.log("generated:", Object.keys(out));
  const outPath = path.join(__dirname, "..", "..", "src", "testdata", "vectors", "a192.json");
  fs.writeFileSync(outPath, JSON.stringify(out, null, 2));
  console.log("wrote", outPath);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
