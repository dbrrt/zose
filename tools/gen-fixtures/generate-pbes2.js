const { CompactEncrypt, compactDecrypt } = require("jose");
const fs = require("fs");
const path = require("path");

const PASSWORD = "correct horse battery staple";
const PLAINTEXT = "PBES2 zose JWE interop message";

async function fixture(alg, enc) {
  const key = new TextEncoder().encode(PASSWORD);
  const jwe = await new CompactEncrypt(new TextEncoder().encode(PLAINTEXT))
    .setProtectedHeader({ alg, enc })
    .encrypt(key);
  const { plaintext } = await compactDecrypt(jwe, key, { keyManagementAlgorithms: [alg] });
  if (new TextDecoder().decode(plaintext) !== PLAINTEXT) throw new Error(`${alg}/${enc} self round trip failed`);
  return { alg, enc, password: PASSWORD, plaintext: PLAINTEXT, jwe };
}

async function main() {
  const out = {};
  out["PBES2-HS256+A128KW"] = await fixture("PBES2-HS256+A128KW", "A128GCM");
  out["PBES2-HS512+A256KW"] = await fixture("PBES2-HS512+A256KW", "A256GCM");
  console.log("generated:", Object.keys(out));
  const outPath = path.join(__dirname, "..", "..", "src", "testdata", "vectors", "pbes2.json");
  fs.writeFileSync(outPath, JSON.stringify(out, null, 2));
  console.log("wrote", outPath);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
