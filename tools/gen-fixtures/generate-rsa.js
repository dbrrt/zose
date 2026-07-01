const { generateKeyPair, exportJWK, CompactSign, compactVerify, importJWK, CompactEncrypt, compactDecrypt } = require("jose");
const fs = require("fs");
const path = require("path");

const PAYLOAD = JSON.stringify({ sub: "rsa-interop", iat: 1700000000 });
const SIG_ALGS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"];
const ENC_ALGS = ["RSA-OAEP", "RSA-OAEP-256"];
const PLAINTEXT = "RSA-OAEP zose JWE interop message";

async function sigFixture(alg) {
  const { publicKey, privateKey } = await generateKeyPair(alg, { modulusLength: 2048, extractable: true });
  const publicJwk = await exportJWK(publicKey);
  const privateJwk = await exportJWK(privateKey);
  publicJwk.alg = alg;
  privateJwk.alg = alg;

  const jws = await new CompactSign(new TextEncoder().encode(PAYLOAD)).setProtectedHeader({ alg }).sign(privateKey);
  await compactVerify(jws, await importJWK(publicJwk, alg));

  return { alg, payload: PAYLOAD, publicJwk, privateJwk, compactJws: jws };
}

async function encFixture(alg) {
  const enc = "A256GCM";
  const { publicKey, privateKey } = await generateKeyPair(alg, { modulusLength: 2048, extractable: true });
  const publicJwk = await exportJWK(publicKey);
  const privateJwk = await exportJWK(privateKey);

  const jwe = await new CompactEncrypt(new TextEncoder().encode(PLAINTEXT)).setProtectedHeader({ alg, enc }).encrypt(publicKey);
  const { plaintext } = await compactDecrypt(jwe, privateKey);
  if (new TextDecoder().decode(plaintext) !== PLAINTEXT) throw new Error(`${alg} self round trip failed`);

  return { alg, enc, plaintext: PLAINTEXT, publicJwk, privateJwk, jwe };
}

async function main() {
  const out = { sig: {}, enc: {} };
  for (const alg of SIG_ALGS) {
    out.sig[alg] = await sigFixture(alg);
    console.log("generated sig", alg);
  }
  for (const alg of ENC_ALGS) {
    out.enc[alg] = await encFixture(alg);
    console.log("generated enc", alg);
  }
  const outPath = path.join(__dirname, "..", "..", "src", "testdata", "vectors", "rsa.json");
  fs.writeFileSync(outPath, JSON.stringify(out, null, 2));
  console.log("wrote", outPath);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
