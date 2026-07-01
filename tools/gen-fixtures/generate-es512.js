const { generateKeyPair, exportJWK, CompactSign, compactVerify, importJWK } = require("jose");
const fs = require("fs");
const path = require("path");

const PAYLOAD = JSON.stringify({ sub: "es512-interop", iat: 1700000000 });

async function main() {
  const { publicKey, privateKey } = await generateKeyPair("ES512", { extractable: true });
  const publicJwk = await exportJWK(publicKey);
  const privateJwk = await exportJWK(privateKey);
  publicJwk.alg = "ES512";
  privateJwk.alg = "ES512";

  const jws = await new CompactSign(new TextEncoder().encode(PAYLOAD)).setProtectedHeader({ alg: "ES512" }).sign(privateKey);
  await compactVerify(jws, await importJWK(publicJwk, "ES512"));

  const out = { ES512: { alg: "ES512", payload: PAYLOAD, publicJwk, privateJwk, compactJws: jws } };
  const outPath = path.join(__dirname, "..", "..", "src", "testdata", "vectors", "es512.json");
  fs.writeFileSync(outPath, JSON.stringify(out, null, 2));
  console.log("wrote", outPath);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
