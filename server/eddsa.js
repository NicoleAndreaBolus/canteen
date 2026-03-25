/**
 * server/eddsa.js
 * ─────────────────────────────────────────────────────────────────
 * Real EdDSA (Ed25519) Digital Signature operations using Node.js
 * built-in crypto module — no external crypto library needed.
 *
 * Node.js >= 15.0 supports Ed25519 natively via crypto.generateKeyPair
 * Node.js >= 18.4 supports Ed25519 in WebCrypto (crypto.subtle)
 *
 * ALGORITHM: EdDSA — Edwards-curve Digital Signature Algorithm
 * VARIANT:   Ed25519 (RFC 8032)
 * CURVE:     Twisted Edwards over GF(2^255 - 19)
 * HASH:      SHA-512
 * SIG SIZE:  64 bytes (R=32B nonce point || S=32B scalar)
 * KEY SIZE:  32 bytes each (256-bit)
 * ─────────────────────────────────────────────────────────────────
 */

const crypto = require('crypto');

// ─────────────────────────────────────────────────────────────────
// KEY GENERATION
// Generates a real Ed25519 key pair.
//
// Algorithm:
//   1. Generate random 32-byte private scalar s (via OS CSPRNG)
//   2. Compute public key A = s * B
//      where B is the base point of the Ed25519 curve
//   3. Export keys in standard formats (DER/PEM)
//
// The one-way property of A = s*B (Elliptic Curve DLP) means
// the private key cannot be derived from the public key.
// ─────────────────────────────────────────────────────────────────
function generateKeyPair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519', {
    // Export formats for storage and transmission
    privateKeyEncoding: { type: 'pkcs8',  format: 'pem' },
    publicKeyEncoding:  { type: 'spki',   format: 'pem' },
  });

  // Also export raw bytes for display (32 bytes each)
  const privKeyObj = crypto.createPrivateKey(privateKey);
  const pubKeyObj  = crypto.createPublicKey(publicKey);

  const privRaw = privKeyObj.export({ type: 'pkcs8', format: 'der' });
  const pubRaw  = pubKeyObj.export({ type: 'spki',   format: 'der' });

  return {
    privateKeyPem: privateKey,          // Full PEM (for signing)
    publicKeyPem:  publicKey,           // Full PEM (for verifying + storage)
    privateKeyHex: privRaw.toString('hex').slice(-64),  // 32-byte raw hex
    publicKeyHex:  pubRaw.toString('hex').slice(-64),   // 32-byte raw hex
    publicKeyB64:  pubRaw.toString('base64'),            // Base64 (for DB storage)
  };
}

// ─────────────────────────────────────────────────────────────────
// CANONICAL SERIALIZATION
// Converts a feedback object to a deterministic JSON byte string.
// sort_keys equivalent — must be IDENTICAL on sign and verify.
//
// This is the "message M" in the EdDSA algorithm.
// Even one character difference changes the SHA-512 hash k,
// which breaks the verification equation 8*S*B == 8*R + 8*k*A.
// ─────────────────────────────────────────────────────────────────
function canonicalize(obj) {
  if (typeof obj !== 'object' || obj === null) return JSON.stringify(obj);
  if (Array.isArray(obj)) return '[' + obj.map(canonicalize).join(',') + ']';
  const sorted = Object.keys(obj).sort();
  return '{' + sorted.map(k => JSON.stringify(k) + ':' + canonicalize(obj[k])).join(',') + '}';
}

// ─────────────────────────────────────────────────────────────────
// SIGNING
// Produces a 64-byte EdDSA signature over a feedback object.
//
// Algorithm (RFC 8032 §5.1.6):
//   1. M = canonicalize(feedback)  →  the message bytes
//   2. r = SHA-512(second_half(privkey) || M) mod l  [deterministic nonce]
//   3. R = r * B                                     [nonce curve point, 32B]
//   4. k = SHA-512(R || A || M) mod l               [challenge hash]
//   5. S = (r + k * s) mod l                        [signature scalar, 32B]
//   6. sigma = R || S                               [64-byte output]
//
// The deterministic nonce r means EdDSA never needs external
// randomness at signing time — immune to RNG failures that have
// broken ECDSA in practice (e.g. PlayStation 3 hack).
// ─────────────────────────────────────────────────────────────────
function signFeedback(privateKeyPem, feedbackObj) {
  // Serialize feedback to canonical JSON bytes (message M)
  const messageBuffer = Buffer.from(canonicalize(feedbackObj), 'utf8');

  // crypto.sign(null, ...) uses the algorithm embedded in the key (Ed25519)
  // null = no hash algorithm specified; Ed25519 uses SHA-512 internally
  const privateKey = crypto.createPrivateKey(privateKeyPem);
  const signature  = crypto.sign(null, messageBuffer, privateKey);

  // signature is a 64-byte Buffer: first 32B = R, last 32B = S
  return {
    signatureHex:    signature.toString('hex'),      // 128 hex chars
    signatureBase64: signature.toString('base64'),
    messageHash:     crypto.createHash('sha256').update(messageBuffer).digest('hex'),
    signedAt:        new Date().toISOString(),
  };
}

// ─────────────────────────────────────────────────────────────────
// VERIFICATION
// Verifies an EdDSA signature against a feedback object.
//
// Algorithm (RFC 8032 §5.1.7):
//   1. M = canonicalize(feedback)  →  re-build message bytes
//   2. k = SHA-512(R || A || M) mod l              [recompute challenge]
//   3. Check: 8 * S * B  ==  8 * R + 8 * k * A
//      If equal  → VALID   (data authentic, unmodified)
//      If unequal→ INVALID (data tampered or forged)
//
// WHY TAMPERING IS DETECTED:
//   If any field of feedbackObj was changed after signing,
//   M is now M' (different bytes).
//   New k' = SHA-512(R || A || M') ≠ original k.
//   Therefore 8*S*B ≠ 8*R + 8*k'*A → verification fails.
//   The attacker cannot produce a new valid S without private key s.
// ─────────────────────────────────────────────────────────────────
function verifyFeedback(publicKeyPem, feedbackObj, signatureHex) {
  try {
    // Re-build message M (must be identical to what was signed)
    const messageBuffer = Buffer.from(canonicalize(feedbackObj), 'utf8');
    const signatureBuffer = Buffer.from(signatureHex, 'hex');

    // Reconstruct public key object from PEM
    const publicKey = crypto.createPublicKey(publicKeyPem);

    // crypto.verify() performs the full verification equation internally
    // Returns true if 8*S*B == 8*R + 8*k*A, false otherwise
    const isValid = crypto.verify(null, messageBuffer, publicKey, signatureBuffer);

    return {
      valid:   isValid,
      reason:  isValid ? 'Signature equation holds: 8·S·B = 8·R + 8·k·A' : 'Equation failed: data was modified or forged',
      algorithm: 'Ed25519 (EdDSA over Curve25519)',
      signatureBytes: signatureBuffer.length,
    };
  } catch (err) {
    return {
      valid:  false,
      reason: `Verification error: ${err.message}`,
    };
  }
}

// ─────────────────────────────────────────────────────────────────
// TAMPER SIMULATION
// Used in the admin verification demo.
// Modifies a copy of the feedback and attempts to verify it
// against the original signature — always fails.
// ─────────────────────────────────────────────────────────────────
function simulateTamper(publicKeyPem, originalFeedback, signatureHex, tamperField, tamperValue) {
  // Deep clone the feedback
  const tampered = JSON.parse(JSON.stringify(originalFeedback));

  // Apply the attacker's modification
  const originalValue = tampered[tamperField];
  tampered[tamperField] = tamperValue;

  // Attempt verification with original signature + modified data
  const result = verifyFeedback(publicKeyPem, tampered, signatureHex);

  return {
    ...result,
    tamperField,
    originalValue,
    tamperedValue: tamperValue,
    explanation: result.valid
      ? 'Unexpected: tampered data passed verification.'
      : `Tampering detected! Changing "${tamperField}" from ${originalValue} to ${tamperValue} ` +
        `produced a different message M'. The challenge hash k changed, ` +
        `breaking the equation 8·S·B ≠ 8·R + 8·k'·A.`,
  };
}

// ─────────────────────────────────────────────────────────────────
// BUILD FEEDBACK OBJECT
// Constructs the canonical feedback payload that will be signed.
// ALL fields are included in the signed message — changing any
// field after signing will break verification.
// ─────────────────────────────────────────────────────────────────
function buildFeedbackPayload({ customerName, date, ratings, comments }) {
  const scores = Object.values(ratings);
  const avg    = Math.round((scores.reduce((a,b)=>a+b,0) / scores.length) * 100) / 100;

  return {
    customer_name: customerName,
    date:          date,
    ratings: {
      food_quality:    ratings.food_quality,
      service_speed:   ratings.service_speed,
      staff_attitude:  ratings.staff_attitude,
      cleanliness:     ratings.cleanliness,
      value_for_money: ratings.value_for_money,
    },
    average_score: avg,
    comments:      comments || '',
  };
}

module.exports = {
  generateKeyPair,
  signFeedback,
  verifyFeedback,
  simulateTamper,
  buildFeedbackPayload,
  canonicalize,
};
