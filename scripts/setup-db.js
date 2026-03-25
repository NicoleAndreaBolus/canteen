/**
 * scripts/setup-db.js
 * ─────────────────────────────────────────────────────────────────
 * Creates all PostgreSQL tables for the CIT Canteen EdDSA System.
 * Run once before starting the server:  node scripts/setup-db.js
 * ─────────────────────────────────────────────────────────────────
 */

require('dotenv').config();
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');

const pool = new Pool({
  host:     process.env.DB_HOST     || 'localhost',
  port:     process.env.DB_PORT     || 5432,
  database: process.env.DB_NAME     || 'canteen_eddsa',
  user:     process.env.DB_USER     || 'postgres',
  password: process.env.DB_PASSWORD || '',
});

async function setup() {
  const client = await pool.connect();

  try {
    console.log('🔧 Setting up CIT Canteen EdDSA database...\n');

    // ── TABLE: admins ───────────────────────────────────────────────
    // Stores admin user accounts with hashed passwords
    await client.query(`
      CREATE TABLE IF NOT EXISTS admins (
        id          SERIAL PRIMARY KEY,
        username    VARCHAR(50) UNIQUE NOT NULL,
        password    TEXT NOT NULL,              -- bcrypt hashed
        full_name   VARCHAR(100),
        email       VARCHAR(100),
        created_at  TIMESTAMPTZ DEFAULT NOW()
      );
    `);
    console.log('✅ Table: admins');

    // ── TABLE: feedback_records ────────────────────────────────────
    // Core table: stores each customer submission with its EdDSA signature
    //
    // EdDSA fields:
    //   public_key_spki  — the Ed25519 public key in SPKI/base64 format
    //                      This is used to VERIFY the signature
    //   signature_hex    — the 64-byte Ed25519 signature as hex (128 chars)
    //                      Produced by: S = (r + k*s) mod l, sigma = (R,S)
    //   message_hash     — SHA-256 of the canonical JSON payload
    //                      For audit trail reference
    //   is_verified      — cached verification result (re-checked on read)
    await client.query(`
      CREATE TABLE IF NOT EXISTS feedback_records (
        id               SERIAL PRIMARY KEY,
        customer_name    VARCHAR(100) NOT NULL,
        submission_date  DATE NOT NULL DEFAULT CURRENT_DATE,
        submitted_at     TIMESTAMPTZ DEFAULT NOW(),

        -- Five rating categories (1-5 scale)
        food_quality     SMALLINT NOT NULL CHECK (food_quality BETWEEN 1 AND 5),
        service_speed    SMALLINT NOT NULL CHECK (service_speed BETWEEN 1 AND 5),
        staff_attitude   SMALLINT NOT NULL CHECK (staff_attitude BETWEEN 1 AND 5),
        cleanliness      SMALLINT NOT NULL CHECK (cleanliness BETWEEN 1 AND 5),
        value_for_money  SMALLINT NOT NULL CHECK (value_for_money BETWEEN 1 AND 5),

        -- Computed average (stored for query performance)
        average_score    NUMERIC(3,2) NOT NULL,
        comments         TEXT,

        -- ── EdDSA Cryptographic Fields ─────────────────────────────
        -- public_key_spki: The Ed25519 public key exported in SPKI format,
        --   base64-encoded. Used to verify the signature.
        --   Key derivation: A = s * B (scalar mult on Curve25519)
        public_key_spki  TEXT NOT NULL,

        -- signature_hex: The 64-byte EdDSA signature as lowercase hex.
        --   Format: R (32 bytes) || S (32 bytes)
        --   R = r*B (nonce point), S = (r + k*s) mod l
        signature_hex    TEXT NOT NULL,

        -- message_hash: SHA-256 of the canonical JSON that was signed.
        --   Used to detect if the stored payload matches what was signed.
        message_hash     TEXT NOT NULL,

        -- is_verified: Result of last signature verification check.
        --   Updated each time the record is loaded or audited.
        is_verified      BOOLEAN DEFAULT TRUE
      );
    `);
    console.log('✅ Table: feedback_records');

    // ── TABLE: audit_log ──────────────────────────────────────────
    // Logs every verification attempt with timestamp and result
    await client.query(`
      CREATE TABLE IF NOT EXISTS audit_log (
        id            SERIAL PRIMARY KEY,
        record_id     INTEGER REFERENCES feedback_records(id) ON DELETE SET NULL,
        action        VARCHAR(50) NOT NULL,   -- 'VERIFY', 'TAMPER_TEST', 'SUBMIT'
        result        VARCHAR(20) NOT NULL,   -- 'VALID', 'INVALID', 'SUCCESS'
        performed_by  VARCHAR(50),            -- admin username or 'customer'
        ip_address    VARCHAR(50),
        details       TEXT,
        performed_at  TIMESTAMPTZ DEFAULT NOW()
      );
    `);
    console.log('✅ Table: audit_log');

    // ── INDEXES for performance ────────────────────────────────────
    await client.query(`
      CREATE INDEX IF NOT EXISTS idx_feedback_date    ON feedback_records(submission_date);
      CREATE INDEX IF NOT EXISTS idx_feedback_avg     ON feedback_records(average_score);
      CREATE INDEX IF NOT EXISTS idx_audit_record     ON audit_log(record_id);
      CREATE INDEX IF NOT EXISTS idx_audit_performed  ON audit_log(performed_at);
    `);
    console.log('✅ Indexes created');

    // ── Seed default admin account ─────────────────────────────────
    const adminUser = process.env.ADMIN_USERNAME || 'admin';
    const adminPass = process.env.ADMIN_PASSWORD || 'Admin@CIT2024';
    const hash = await bcrypt.hash(adminPass, 12);

    await client.query(`
      INSERT INTO admins (username, password, full_name, email)
      VALUES ($1, $2, 'CIT Administrator', 'admin@cit.edu.ph')
      ON CONFLICT (username) DO NOTHING;
    `, [adminUser, hash]);
    console.log(`✅ Admin account created: ${adminUser}`);

    console.log('\n🎉 Database setup complete!\n');
    console.log('Next steps:');
    console.log('  1. npm install');
    console.log('  2. npm run seed    (optional — adds demo records)');
    console.log('  3. npm start');

  } catch (err) {
    console.error('❌ Setup failed:', err.message);
    process.exit(1);
  } finally {
    client.release();
    await pool.end();
  }
}

setup();
