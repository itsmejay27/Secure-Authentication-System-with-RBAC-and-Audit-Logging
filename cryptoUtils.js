require('dotenv').config();
const crypto = require('crypto');
const bcrypt  = require('bcrypt');

// Keys: must be 64 hex chars (= 32 bytes) each
const ENCRYPTION_KEY    = Buffer.from(
  process.env.ENCRYPTION_KEY    || '4a7c1e9f2b5d8a3c6e0f1b4d7a2c5e8f1b4d7a2c5e8f1b4d7a2c5e8f1b4d7a20',
  'hex'
);
const DETERMINISTIC_KEY = Buffer.from(
  process.env.DETERMINISTIC_KEY || '9f2b5d8a3c6e0f1b4d7a2c5e8f1b4d7a2c5e8f1b4d7a2c5e8f1b4d7a2c5e8f00',
  'hex'
);

const BCRYPT_ROUNDS = 12;
const STATIC_IV     = Buffer.alloc(16, 0); // fixed IV for deterministic encryption

// ─── Bcrypt ────────────────────────────────────────────────────────────────

/**
 * Hash a plaintext string with bcrypt (password, security answer).
 */
const hashString = async (value) => bcrypt.hash(String(value), BCRYPT_ROUNDS);

/**
 * Compare plaintext against a bcrypt hash.
 */
const verifyHash = async (value, hash) => bcrypt.compare(String(value), hash);

// ─── AES-256-GCM (random IV) ───────────────────────────────────────────────
// Use for: full_name, contact_number, address, birthdate
// Authenticated encryption — tampering is detected.

/**
 * Encrypt a value with AES-256-GCM (random IV each time).
 * Returns "ivHex:authTagHex:ciphertextHex"
 */
const encrypt = (text) => {
  if (text === null || text === undefined) return text;
  const iv     = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('aes-256-gcm', ENCRYPTION_KEY, iv);
  let encrypted  = cipher.update(String(text), 'utf8', 'hex');
  encrypted     += cipher.final('hex');
  const authTag  = cipher.getAuthTag().toString('hex');
  return `${iv.toString('hex')}:${authTag}:${encrypted}`;
};

/**
 * Decrypt a value produced by encrypt().
 */
const decrypt = (text) => {
  if (!text || typeof text !== 'string') return text;
  const parts = text.split(':');
  if (parts.length !== 3) return text;
  try {
    const iv         = Buffer.from(parts[0], 'hex');
    const authTag    = Buffer.from(parts[1], 'hex');
    const ciphertext = Buffer.from(parts[2], 'hex');
    const decipher   = crypto.createDecipheriv('aes-256-gcm', ENCRYPTION_KEY, iv);
    decipher.setAuthTag(authTag);
    let decrypted  = decipher.update(ciphertext, 'hex', 'utf8');
    decrypted     += decipher.final('utf8');
    return decrypted;
  } catch {
    return '[DECRYPTION ERROR]';
  }
};

// ─── AES-256-CBC (static IV, deterministic) ───────────────────────────────
// Use for: email — must be searchable in the database.
// Trade-off: fixed IV is not semantically secure, but necessary for lookup.

/**
 * Deterministically encrypt an email so it can be looked up.
 * Normalizes to lowercase + trimmed before encrypting.
 */
const deterministicEncrypt = (text) => {
  if (!text) return text;
  const normalized = String(text).toLowerCase().trim();
  const cipher = crypto.createCipheriv('aes-256-cbc', DETERMINISTIC_KEY, STATIC_IV);
  let encrypted  = cipher.update(normalized, 'utf8', 'hex');
  encrypted     += cipher.final('hex');
  return encrypted;
};

/**
 * Decrypt a deterministically encrypted email.
 */
const deterministicDecrypt = (encryptedHex) => {
  if (!encryptedHex) return encryptedHex;
  try {
    const decipher = crypto.createDecipheriv('aes-256-cbc', DETERMINISTIC_KEY, STATIC_IV);
    let decrypted  = decipher.update(Buffer.from(encryptedHex, 'hex'), 'hex', 'utf8');
    decrypted     += decipher.final('utf8');
    return decrypted;
  } catch {
    return '[DECRYPT ERROR]';
  }
};

module.exports = {
  hashString,
  verifyHash,
  encrypt,
  decrypt,
  deterministicEncrypt,
  deterministicDecrypt,
};
