#!/usr/bin/env node

const fs = require('fs');
const crypto = require('crypto');

const SUPPORTED_HASH_SCOPE = 'report.scan.v1';
const SUPPORTED_ARTIFACT_SCOPE = 'export.payload.v1';
const SUPPORTED_ALGORITHM = 'sha256';

function stableStringify(value) {
  const sorter = (v, stack = []) => {
    if (v === null || typeof v !== 'object') return v;
    if (stack.includes(v)) return '[Circular]';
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

function getExportArtifactHashScope(payload) {
  return {
    app: payload?.app,
    version: payload?.version,
    generatedAt: payload?.generatedAt,
    policyPack: payload?.policyPack,
    report: payload?.report,
  };
}

function sha256Hex(input) {
  return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

function fail(message, extra) {
  console.error('\nSecuraX Report Verification\n');
  console.error('Result: INVALID');
  console.error(`Reason: ${message}`);
  if (extra) console.error(extra);
  process.exit(1);
}

function main() {
  const filePath = process.argv[2];
  if (!filePath) {
    fail('Missing file path.', 'Usage: node verify/verify-securax-report.cjs verify/SecuraX_Report.json');
  }

  let payload;
  try {
    payload = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch (err) {
    fail('Could not read or parse JSON file.', err.message);
  }

  const algorithm = payload?.integrity?.algorithm;
  const expectedHash = payload?.integrity?.hash;
  const scope = payload?.integrity?.scope;
  const expectedArtifactHash = payload?.integrity?.artifactHash;
  const artifactScope = payload?.integrity?.artifactScope;
  const metaHashScope = payload?.report?.meta?.hashScope;
  const scan = payload?.report?.scan;

  if (algorithm !== SUPPORTED_ALGORITHM) {
    fail(`Unsupported algorithm: ${algorithm || 'missing'}. Expected ${SUPPORTED_ALGORITHM}.`);
  }

  if (typeof expectedHash !== 'string' || !/^[a-f0-9]{64}$/i.test(expectedHash)) {
    fail('Missing or invalid integrity.hash.');
  }

  if (scope !== SUPPORTED_HASH_SCOPE) {
    fail(`Unsupported integrity.scope: ${scope || 'missing'}. Expected ${SUPPORTED_HASH_SCOPE}.`);
  }

  if (metaHashScope !== SUPPORTED_HASH_SCOPE) {
    fail(`report.meta.hashScope mismatch: ${metaHashScope || 'missing'}. Expected ${SUPPORTED_HASH_SCOPE}.`);
  }

  if (!scan || typeof scan !== 'object') {
    fail('Missing or invalid report.scan.');
  }

  const canonical = stableStringify(getHashScopeScan(scan));
  const computedHash = sha256Hex(canonical);
  const hashValid = computedHash === expectedHash;

  let computedArtifactHash = null;
  let artifactValid = null;
  if (expectedArtifactHash || artifactScope) {
    if (typeof expectedArtifactHash !== 'string' || !/^[a-f0-9]{64}$/i.test(expectedArtifactHash)) {
      fail('Missing or invalid integrity.artifactHash.');
    }

    if (artifactScope !== SUPPORTED_ARTIFACT_SCOPE) {
      fail(`Unsupported integrity.artifactScope: ${artifactScope || 'missing'}. Expected ${SUPPORTED_ARTIFACT_SCOPE}.`);
    }

    computedArtifactHash = sha256Hex(stableStringify(getExportArtifactHashScope(payload)));
    artifactValid = computedArtifactHash === expectedArtifactHash;
  }

  console.log('\nSecuraX Report Verification\n');
  console.log(`File: ${filePath}`);
  console.log(`Algorithm: ${algorithm}`);
  console.log(`Scope: ${scope}`);
  console.log(`Meta Hash Scope: ${metaHashScope}`);
  console.log(`Expected Hash: ${expectedHash}`);
  console.log(`Computed Hash: ${computedHash}`);
  if (expectedArtifactHash) {
    console.log(`Artifact Scope: ${artifactScope}`);
    console.log(`Expected Artifact Hash: ${expectedArtifactHash}`);
    console.log(`Computed Artifact Hash: ${computedArtifactHash}`);
    console.log(`Artifact Integrity Result: ${artifactValid ? 'VALID' : 'MISMATCH'}`);
  } else {
    console.log('Artifact Integrity Result: LEGACY SCAN-ONLY');
  }
  console.log(`Integrity Result: ${hashValid ? 'VALID' : 'MISMATCH'}`);

  if (artifactValid === false) {
    process.exit(2);
  }

  if (!hashValid) {
    process.exit(2);
  }

  const signature = payload?.signature;

  if (!signature) {
    console.log('Signature Result: NOT PRESENT');
    console.log('\nResult: VALID (unsigned report)\n');
    process.exit(0);
  }

  const sigAlgorithm = signature?.algorithm;
  const manifest = signature?.manifest;
  const publicKeyB64 = signature?.publicKey;
  const signatureB64 = signature?.value;

  if (sigAlgorithm !== 'ed25519') {
    fail(`Unsupported signature algorithm: ${sigAlgorithm || 'missing'}. Expected ed25519.`);
  }

  if (!manifest || typeof manifest !== 'object') {
    fail('Missing or invalid signature.manifest.');
  }

  if (typeof publicKeyB64 !== 'string' || typeof signatureB64 !== 'string') {
    fail('Missing signature publicKey or value.');
  }

  if (manifest.reportHash !== expectedHash) {
    fail('signature.manifest.reportHash does not match integrity.hash.');
  }

  if (manifest.hashAlgorithm !== SUPPORTED_ALGORITHM) {
    fail(`signature.manifest.hashAlgorithm mismatch: ${manifest.hashAlgorithm || 'missing'}.`);
  }

  if (manifest.hashScope !== SUPPORTED_HASH_SCOPE) {
    fail(`signature.manifest.hashScope mismatch: ${manifest.hashScope || 'missing'}.`);
  }

  const manifestCanonical = stableStringify(manifest);
  const publicKeyPem = Buffer.from(publicKeyB64, 'base64').toString('utf8');
  const signatureBuf = Buffer.from(signatureB64, 'base64');

  const signatureValid = crypto.verify(
    null,
    Buffer.from(manifestCanonical, 'utf8'),
    publicKeyPem,
    signatureBuf
  );

  console.log(`Signature Algorithm: ${sigAlgorithm}`);
  console.log(`Signer Type: ${manifest?.signer?.type || 'unknown'}`);
  console.log(`Signer Key ID: ${manifest?.signer?.keyId || 'unknown'}`);
  console.log(`Signed At: ${manifest?.signedAt || 'missing'}`);
  console.log(`Signature Result: ${signatureValid ? 'VALID' : 'INVALID'}`);
  console.log(`\nResult: ${signatureValid ? 'VALID (signed report)' : 'INVALID'}\n`);

  process.exit(signatureValid ? 0 : 3);
}

main();
