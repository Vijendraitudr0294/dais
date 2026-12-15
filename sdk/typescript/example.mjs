import { DaisCryptClient } from "./index.mjs";

const client = new DaisCryptClient({ baseUrl: "http://127.0.0.1:8443" });
console.log("healthz:", await client.healthz());
const enc = await client.encrypt("app-data", "sensitive payload", { aad: "tenant:42", receipt: true });
const dec = await client.decrypt("app-data", {
  ciphertext: enc.ciphertext,
  nonce: enc.nonce,
  keyVersion: enc.key_version,
  aad: "tenant:42",
});
console.log("decrypted:", dec.plaintext.toString("utf8"));
