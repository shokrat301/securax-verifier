const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const os = require("os");

const keyDir = path.join(os.homedir(), ".securax");

if (!fs.existsSync(keyDir)) {
  fs.mkdirSync(keyDir, { recursive: true });
}

const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");

const pub = publicKey.export({ type: "spki", format: "pem" });
const priv = privateKey.export({ type: "pkcs8", format: "pem" });

const pubPath = path.join(keyDir, "securax_signing_public.key");
const privPath = path.join(keyDir, "securax_signing_private.key");

fs.writeFileSync(pubPath, pub);
fs.writeFileSync(privPath, priv, { mode: 0o600 });

console.log("\nSecuraX Signing Keypair Generated\n");
console.log("Public Key:", pubPath);
console.log("Private Key:", privPath);
console.log("\nKeep the private key secure.\n");