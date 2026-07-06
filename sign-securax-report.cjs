const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const os = require("os");

const SUPPORTED_HASH_SCOPE = "report.scan.v1";
const SUPPORTED_ALGORITHM = "sha256";

function stableStringify(value) {
  const sorter = (v, stack = []) => {
    if (v === null || typeof v !== "object") return v;
    if (stack.includes(v)) return "[Circular]";
    const nextStack = [...stack, v];

    if (Array.isArray(v)) return v.map((item) => sorter(item, nextStack));

    const out = {};
    Object.keys(v).sort().forEach((k) => {
      out[k] = sorter(v[k], nextStack);
    });
    return out;
  };

  return JSON.stringify(sorter(value));
}

function getHashScopeScan(scan) {
  return scan;
}

function sha256Hex(input) {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

function fail(message) {
  console.error(`\nError: ${message}\n`);
  process.exit(1);
}

function main() {
  const filePath = process.argv[2];
  if (!filePath) {
    fail("Usage: node verify/sign-securax-report.cjs verify/SecuraX_Report.json");
  }

  const absPath = path.resolve(filePath);
  if (!fs.existsSync(absPath)) {
    fail(`File not found: ${absPath}`);
  }

  const payload = JSON.parse(fs.readFileSync(absPath, "utf8"));

  const algorithm = payload?.integrity?.algorithm;
  const expectedHash = payload?.integrity?.hash;
  const scope = payload?.integrity?.scope;
  const metaHashScope = payload?.report?.meta?.hashScope;
  const scan = payload?.report?.scan;

  if (algorithm !== SUPPORTED_ALGORITHM) {
    fail(`Unsupported algorithm: ${algorithm}`);
  }

  if (scope !== SUPPORTED_HASH_SCOPE) {
    fail(`Unsupported integrity.scope: ${scope}`);
  }

  if (metaHashScope !== SUPPORTED_HASH_SCOPE) {
    fail(`report.meta.hashScope mismatch: ${metaHashScope}`);
  }

  if (typeof expectedHash !== "string" || !/^[a-f0-9]{64}$/i.test(expectedHash)) {
    fail("Missing or invalid integrity.hash");
  }

  if (!scan || typeof scan !== "object") {
    fail("Missing or invalid report.scan");
  }

  const canonical = stableStringify(getHashScopeScan(scan));
  const computedHash = sha256Hex(canonical);

  if (computedHash !== expectedHash) {
    fail("Integrity verification failed. Refusing to sign a modified artifact.");
  }

  const keyDir = path.join(os.homedir(), ".securax");
  const privateKeyPath = path.join(keyDir, "securax_signing_private.key");
  const publicKeyPath = path.join(keyDir, "securax_signing_public.key");

  if (!fs.existsSync(privateKeyPath)) {
    fail(`Private key not found: ${privateKeyPath}`);
  }

  if (!fs.existsSync(publicKeyPath)) {
    fail(`Public key not found: ${publicKeyPath}`);
  }

  const privateKeyPem = fs.readFileSync(privateKeyPath, "utf8");
  const publicKeyPem = fs.readFileSync(publicKeyPath, "utf8");

  const manifest = {
    reportHash: expectedHash,
    hashAlgorithm: SUPPORTED_ALGORITHM,
    hashScope: SUPPORTED_HASH_SCOPE,
    signedAt: new Date().toISOString(),
    signer: {
      type: "system-owner",
      keyId: "local-ed25519",
    },
  };

  const manifestCanonical = stableStringify(manifest);
  const signature = crypto.sign(
    null,
    Buffer.from(manifestCanonical, "utf8"),
    privateKeyPem
  );

  const signedPayload = {
    ...payload,
    signature: {
      algorithm: "ed25519",
      manifest,
      publicKey: Buffer.from(publicKeyPem, "utf8").toString("base64"),
      value: signature.toString("base64"),
    },
  };

  const dir = path.dirname(absPath);
  const ext = path.extname(absPath);
  const base = path.basename(absPath, ext);
  const outPath = path.join(dir, `${base}.signed${ext}`);

  fs.writeFileSync(outPath, JSON.stringify(signedPayload, null, 2), "utf8");

  console.log("\nSecuraX Report Signed Successfully\n");
  console.log(`Input:  ${absPath}`);
  console.log(`Output: ${outPath}`);
  console.log(`Hash:   ${expectedHash}`);
  console.log(`Scope:  ${SUPPORTED_HASH_SCOPE}\n`);
}

main();
