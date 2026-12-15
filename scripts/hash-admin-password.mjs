import { webcrypto } from "node:crypto";
import { Buffer } from "node:buffer";

const password = process.argv[2];
if (!password || password.length < 12) {
  console.error("Password must be at least 12 characters.");
  process.exit(1);
}
const salt = webcrypto.getRandomValues(new Uint8Array(16));
const key = await webcrypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
const bits = await webcrypto.subtle.deriveBits({name:"PBKDF2",salt,iterations:210000,hash:"SHA-256"},key,256);
console.log(`pbkdf2$210000$${Buffer.from(salt).toString("base64")}$${Buffer.from(bits).toString("base64")}`);
