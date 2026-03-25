/**
 * server/index.js
 * ─────────────────────────────────────────────────────────────────
 * CIT Canteen Customer Evaluation System — Express API Server
 *
 * Routes:
 *   POST /api/auth/login         → Admin login → JWT token
 *   POST /api/feedback           → Submit + sign feedback (public)
 *   GET  /api/feedback           → List all records (admin)
 *   GET  /api/feedback/:id       → Get single record (admin)
 *   POST /api/feedback/:id/verify  → Re-verify signature (admin)
 *   POST /api/feedback/:id/tamper  → Simulate tamper (admin demo)
 *   GET  /api/dashboard          → Aggregate stats (admin)
 *   GET  /api/audit              → Audit log (admin)
 *   GET  /api/feedback/:id/qr   → QR code PNG (public)
 * ─────────────────────────────────────────────────────────────────
 */

require('dotenv').config();
const express      = require('express');
const cors         = require('cors');
const helmet       = require('helmet');
const morgan       = require('morgan');
const rateLimit    = require('express-rate-limit');
const path         = require('path');
const bcrypt       = require('bcryptjs');
const QRCode       = require('qrcode');

const db           = require('./db');
const eddsa        = require('./eddsa');
const { requireAuth, issueToken } = require('./auth');

const app  = express();
const PORT = process.env.PORT || 3000;

// ═══════════════════════════════════════════════════════════════════
// MIDDLEWARE
// ═══════════════════════════════════════════════════════════════════
app.use(helmet({ contentSecurityPolicy: false }));  // Security headers
app.use(cors({ origin: process.env.CLIENT_URL || '*' }));
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true }));
app.use(morgan('dev'));

// Serve static frontend files
app.use(express.static(path.join(__dirname, '../public')));

// Rate limiting — prevent brute-force on login
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,  // 15 minutes
  max: 10,
  message: { error: 'Too many login attempts. Try again in 15 minutes.' }
});

// Rate limiting — submission endpoint
const submitLimiter = rateLimit({
  windowMs: 60 * 1000,  // 1 minute
  max: 5,
  message: { error: 'Too many submissions. Please wait a moment.' }
});

// ═══════════════════════════════════════════════════════════════════
// ROUTE: POST /api/auth/login
// Validates admin credentials and returns a JWT token
// ═══════════════════════════════════════════════════════════════════
app.post('/api/auth/login', loginLimiter, async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password are required.' });
  }
  try {
    const result = await db.query(
      'SELECT * FROM admins WHERE username = $1', [username]
    );
    const admin = result.rows[0];
    if (!admin) {
      return res.status(401).json({ error: 'Invalid credentials.' });
    }
    const match = await bcrypt.compare(password, admin.password);
    if (!match) {
      return res.status(401).json({ error: 'Invalid credentials.' });
    }
    const token = issueToken(admin);
    res.json({
      token,
      admin: { id: admin.id, username: admin.username, fullName: admin.full_name, email: admin.email }
    });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Server error during login.' });
  }
});

// ═══════════════════════════════════════════════════════════════════
// ROUTE: POST /api/feedback
// Customer submits feedback.
// Server generates an Ed25519 key pair, signs the payload,
// stores everything in PostgreSQL.
//
// EdDSA process:
//   1. Build canonical payload (message M)
//   2. generateKeyPair() → private key s, public key A = s*B
//   3. signFeedback(privKey, payload) → 64-byte signature
//   4. verifyFeedback(pubKey, payload, sig) → confirm valid
//   5. Store: feedback fields + public_key_spki + signature_hex
//   (Private key is discarded — never stored)
// ═══════════════════════════════════════════════════════════════════
app.post('/api/feedback', submitLimiter, async (req, res) => {
  const { customerName, ratings, comments } = req.body;

  // Validate input
  if (!customerName || !ratings) {
    return res.status(400).json({ error: 'Customer name and ratings are required.' });
  }
  const required = ['food_quality','service_speed','staff_attitude','cleanliness','value_for_money'];
  for (const field of required) {
    const v = parseInt(ratings[field]);
    if (!v || v < 1 || v > 5) {
      return res.status(400).json({ error: `Invalid rating for ${field}. Must be 1-5.` });
    }
  }

  try {
    const date = new Date().toISOString().slice(0, 10);

    // ── STEP 1: Build the feedback payload (message M) ──────────────
    const payload = eddsa.buildFeedbackPayload({
      customerName, date,
      ratings: {
        food_quality:    parseInt(ratings.food_quality),
        service_speed:   parseInt(ratings.service_speed),
        staff_attitude:  parseInt(ratings.staff_attitude),
        cleanliness:     parseInt(ratings.cleanliness),
        value_for_money: parseInt(ratings.value_for_money),
      },
      comments: comments || '',
    });

    // ── STEP 2: KEY GENERATION ──────────────────────────────────────
    // Generate fresh Ed25519 key pair for this submission.
    // A = s * B (Edwards curve scalar multiplication)
    // Private key s is used only for signing — NEVER stored.
    const keyPair = eddsa.generateKeyPair();

    // ── STEP 3: SIGNING ────────────────────────────────────────────
    // sigma = (R, S) where:
    //   r = SHA-512(half_privkey || M) mod l  [deterministic nonce]
    //   R = r * B                             [nonce point, 32 bytes]
    //   k = SHA-512(R || A || M) mod l        [challenge hash]
    //   S = (r + k * s) mod l                 [signature scalar, 32 bytes]
    const signed = eddsa.signFeedback(keyPair.privateKeyPem, payload);

    // ── STEP 4: IMMEDIATE VERIFICATION ─────────────────────────────
    // Verify our own signature right after signing.
    // Checks: 8*S*B == 8*R + 8*k*A
    const verification = eddsa.verifyFeedback(
      keyPair.publicKeyPem, payload, signed.signatureHex
    );
    if (!verification.valid) {
      return res.status(500).json({ error: 'Signature self-verification failed. Please try again.' });
    }

    // ── STEP 5: STORE IN POSTGRESQL ────────────────────────────────
    // Store all feedback fields + public key (SPKI PEM) + signature hex.
    // Private key is NOT stored — it is discarded here.
    const insertResult = await db.query(`
      INSERT INTO feedback_records
        (customer_name, submission_date, food_quality, service_speed,
         staff_attitude, cleanliness, value_for_money, average_score,
         comments, public_key_spki, signature_hex, message_hash, is_verified)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
      RETURNING id, submitted_at
    `, [
      payload.customer_name,
      date,
      payload.ratings.food_quality,
      payload.ratings.service_speed,
      payload.ratings.staff_attitude,
      payload.ratings.cleanliness,
      payload.ratings.value_for_money,
      payload.average_score,
      payload.comments,
      keyPair.publicKeyPem,     // Full SPKI PEM for future verification
      signed.signatureHex,       // 64-byte signature as hex
      signed.messageHash,        // SHA-256 of signed message
      true,                      // verified = true (just verified above)
    ]);

    const recordId = insertResult.rows[0].id;

    // Log to audit trail
    await db.query(`
      INSERT INTO audit_log (record_id, action, result, performed_by, details)
      VALUES ($1, 'SUBMIT', 'SUCCESS', 'customer', $2)
    `, [recordId, `EdDSA signed by ${keyPair.publicKeyHex.slice(0,16)}…`]);

    // ── STEP 6: RESPOND ────────────────────────────────────────────
    // Return the record details + crypto output for the receipt
    res.status(201).json({
      success: true,
      record: {
        id:            recordId,
        customerName:  payload.customer_name,
        date:          date,
        ratings:       payload.ratings,
        averageScore:  payload.average_score,
        comments:      payload.comments,
        submittedAt:   insertResult.rows[0].submitted_at,
      },
      crypto: {
        // Public key returned for frontend display (never private key)
        publicKeyHex:  keyPair.publicKeyHex,
        signatureHex:  signed.signatureHex,
        messageHash:   signed.messageHash,
        algorithm:     'Ed25519 (EdDSA)',
        signatureSize: `${signed.signatureHex.length / 2} bytes`,
        verified:      verification.valid,
        verifyEquation:'8·S·B = 8·R + 8·k·A',
      },
    });

  } catch (err) {
    console.error('Submit feedback error:', err);
    res.status(500).json({ error: 'Failed to submit feedback.' });
  }
});

// ═══════════════════════════════════════════════════════════════════
// ROUTE: GET /api/feedback  (admin only)
// Returns paginated list of all feedback records with live verification
// ═══════════════════════════════════════════════════════════════════
app.get('/api/feedback', requireAuth, async (req, res) => {
  const page   = Math.max(1, parseInt(req.query.page)  || 1);
  const limit  = Math.min(50, parseInt(req.query.limit) || 20);
  const offset = (page - 1) * limit;
  const search = req.query.search || '';
  const filter = req.query.filter || 'all'; // all | valid | invalid

  try {
    let whereClause = search ? `WHERE customer_name ILIKE $3` : '';
    const params = [limit, offset];
    if (search) params.push(`%${search}%`);

    const countRes = await db.query(
      `SELECT COUNT(*) FROM feedback_records ${whereClause}`,
      search ? [`%${search}%`] : []
    );

    const rowsRes = await db.query(`
      SELECT id, customer_name, submission_date, submitted_at,
             food_quality, service_speed, staff_attitude,
             cleanliness, value_for_money, average_score,
             comments, signature_hex, message_hash, is_verified,
             LEFT(public_key_spki, 60) AS public_key_preview
      FROM feedback_records
      ${whereClause}
      ORDER BY submitted_at DESC
      LIMIT $1 OFFSET $2
    `, params);

    // Re-verify each record live
    const verifiedRows = await Promise.all(rowsRes.rows.map(async row => {
      // Rebuild the payload as it was when signed
      const payload = {
        customer_name: row.customer_name,
        date:          row.submission_date.toISOString().slice(0,10),
        ratings: {
          food_quality:    row.food_quality,
          service_speed:   row.service_speed,
          staff_attitude:  row.staff_attitude,
          cleanliness:     row.cleanliness,
          value_for_money: row.value_for_money,
        },
        average_score: parseFloat(row.average_score),
        comments:      row.comments || '',
      };
      // Fetch full public key for verification
      const pkRes = await db.query('SELECT public_key_spki FROM feedback_records WHERE id=$1', [row.id]);
      const verification = eddsa.verifyFeedback(pkRes.rows[0].public_key_spki, payload, row.signature_hex);
      return { ...row, liveVerified: verification.valid };
    }));

    // Apply filter
    const filtered = filter === 'valid'   ? verifiedRows.filter(r => r.liveVerified)
                   : filter === 'invalid' ? verifiedRows.filter(r => !r.liveVerified)
                   : verifiedRows;

    res.json({
      records: filtered,
      pagination: { page, limit, total: parseInt(countRes.rows[0].count) },
    });
  } catch (err) {
    console.error('Get records error:', err);
    res.status(500).json({ error: 'Failed to fetch records.' });
  }
});

// ═══════════════════════════════════════════════════════════════════
// ROUTE: GET /api/feedback/:id  (admin only)
// Returns a single record with full details + live verification
// ═══════════════════════════════════════════════════════════════════
app.get('/api/feedback/:id', requireAuth, async (req, res) => {
  const id = parseInt(req.params.id);
  if (!id) return res.status(400).json({ error: 'Invalid record ID.' });

  try {
    const result = await db.query(
      'SELECT * FROM feedback_records WHERE id = $1', [id]
    );
    if (!result.rows.length) {
      return res.status(404).json({ error: 'Record not found.' });
    }
    const row = result.rows[0];

    // Build payload and verify
    const payload = {
      customer_name: row.customer_name,
      date:          row.submission_date.toISOString().slice(0,10),
      ratings: {
        food_quality:    row.food_quality,
        service_speed:   row.service_speed,
        staff_attitude:  row.staff_attitude,
        cleanliness:     row.cleanliness,
        value_for_money: row.value_for_money,
      },
      average_score: parseFloat(row.average_score),
      comments:      row.comments || '',
    };

    const verification = eddsa.verifyFeedback(row.public_key_spki, payload, row.signature_hex);

    res.json({
      record: {
        ...row,
        average_score: parseFloat(row.average_score),
        liveVerified:  verification.valid,
        verifyReason:  verification.reason,
      },
      payload,
    });
  } catch (err) {
    console.error('Get record error:', err);
    res.status(500).json({ error: 'Failed to fetch record.' });
  }
});

// ═══════════════════════════════════════════════════════════════════
// ROUTE: POST /api/feedback/:id/verify  (admin only)
// Re-runs EdDSA verification on a stored record
// ═══════════════════════════════════════════════════════════════════
app.post('/api/feedback/:id/verify', requireAuth, async (req, res) => {
  const id = parseInt(req.params.id);
  try {
    const result = await db.query('SELECT * FROM feedback_records WHERE id=$1', [id]);
    if (!result.rows.length) return res.status(404).json({ error: 'Record not found.' });
    const row = result.rows[0];

    const payload = {
      customer_name: row.customer_name,
      date:          row.submission_date.toISOString().slice(0,10),
      ratings: {
        food_quality:    row.food_quality,
        service_speed:   row.service_speed,
        staff_attitude:  row.staff_attitude,
        cleanliness:     row.cleanliness,
        value_for_money: row.value_for_money,
      },
      average_score: parseFloat(row.average_score),
      comments:      row.comments || '',
    };

    const verification = eddsa.verifyFeedback(row.public_key_spki, payload, row.signature_hex);

    // Update stored verification status
    await db.query('UPDATE feedback_records SET is_verified=$1 WHERE id=$2', [verification.valid, id]);

    // Audit log
    await db.query(`
      INSERT INTO audit_log (record_id, action, result, performed_by, ip_address, details)
      VALUES ($1,'VERIFY',$2,$3,$4,$5)
    `, [id, verification.valid?'VALID':'INVALID', req.admin.username,
        req.ip, verification.reason]);

    res.json({
      recordId:   id,
      valid:      verification.valid,
      reason:     verification.reason,
      algorithm:  verification.algorithm,
      sigBytes:   verification.signatureBytes,
      verifiedAt: new Date().toISOString(),
      verifiedBy: req.admin.username,
    });
  } catch (err) {
    console.error('Verify error:', err);
    res.status(500).json({ error: 'Verification failed.' });
  }
});

// ═══════════════════════════════════════════════════════════════════
// ROUTE: POST /api/feedback/:id/tamper  (admin only)
// Simulates a data tampering attack for demonstration
// ═══════════════════════════════════════════════════════════════════
app.post('/api/feedback/:id/tamper', requireAuth, async (req, res) => {
  const id = parseInt(req.params.id);
  const { tamperField = 'average_score', tamperValue = 5.0 } = req.body;

  try {
    const result = await db.query('SELECT * FROM feedback_records WHERE id=$1', [id]);
    if (!result.rows.length) return res.status(404).json({ error: 'Record not found.' });
    const row = result.rows[0];

    const payload = {
      customer_name: row.customer_name,
      date:          row.submission_date.toISOString().slice(0,10),
      ratings: {
        food_quality:    row.food_quality,
        service_speed:   row.service_speed,
        staff_attitude:  row.staff_attitude,
        cleanliness:     row.cleanliness,
        value_for_money: row.value_for_money,
      },
      average_score: parseFloat(row.average_score),
      comments:      row.comments || '',
    };

    // Simulate attack: modify field, try to verify with original signature
    const tamperResult = eddsa.simulateTamper(
      row.public_key_spki, payload, row.signature_hex,
      tamperField, tamperValue
    );

    // Audit log the tamper attempt
    await db.query(`
      INSERT INTO audit_log (record_id, action, result, performed_by, ip_address, details)
      VALUES ($1,'TAMPER_TEST',$2,$3,$4,$5)
    `, [id, tamperResult.valid?'PASSED':'DETECTED',
        req.admin.username, req.ip, tamperResult.explanation]);

    res.json({
      recordId:     id,
      tamperField,
      originalValue: tamperResult.originalValue,
      tamperedValue: tamperValue,
      detected:     !tamperResult.valid,
      explanation:  tamperResult.explanation,
      algorithm:    'Ed25519 verification equation: 8·S·B ≠ 8·R + 8·k\'·A',
      testedAt:     new Date().toISOString(),
    });
  } catch (err) {
    console.error('Tamper test error:', err);
    res.status(500).json({ error: 'Tamper test failed.' });
  }
});

// ═══════════════════════════════════════════════════════════════════
// ROUTE: GET /api/dashboard  (admin only)
// Returns aggregated stats for the dashboard
// ═══════════════════════════════════════════════════════════════════
app.get('/api/dashboard', requireAuth, async (req, res) => {
  try {
    const [totals, catAvgs, byDate, dist] = await Promise.all([
      db.query(`
        SELECT COUNT(*) as total,
               COUNT(*) FILTER (WHERE is_verified) as verified,
               ROUND(AVG(average_score),2) as overall_avg,
               ROUND(AVG(food_quality),2)    as avg_food,
               ROUND(AVG(service_speed),2)   as avg_speed,
               ROUND(AVG(staff_attitude),2)  as avg_staff,
               ROUND(AVG(cleanliness),2)     as avg_clean,
               ROUND(AVG(value_for_money),2) as avg_value
        FROM feedback_records
      `),
      db.query(`
        SELECT
          ROUND(AVG(food_quality),2)    as food_quality,
          ROUND(AVG(service_speed),2)   as service_speed,
          ROUND(AVG(staff_attitude),2)  as staff_attitude,
          ROUND(AVG(cleanliness),2)     as cleanliness,
          ROUND(AVG(value_for_money),2) as value_for_money
        FROM feedback_records
      `),
      db.query(`
        SELECT DATE(submitted_at) as date, COUNT(*) as count
        FROM feedback_records
        GROUP BY DATE(submitted_at)
        ORDER BY date DESC LIMIT 14
      `),
      db.query(`
        SELECT ROUND(average_score) as score, COUNT(*) as count
        FROM feedback_records
        GROUP BY ROUND(average_score)
        ORDER BY score
      `),
    ]);

    res.json({
      totals: totals.rows[0],
      categoryAverages: catAvgs.rows[0],
      byDate:  byDate.rows.reverse(),
      distribution: dist.rows,
    });
  } catch (err) {
    console.error('Dashboard error:', err);
    res.status(500).json({ error: 'Failed to load dashboard data.' });
  }
});

// ═══════════════════════════════════════════════════════════════════
// ROUTE: GET /api/audit  (admin only)
// Returns the audit log
// ═══════════════════════════════════════════════════════════════════
app.get('/api/audit', requireAuth, async (req, res) => {
  try {
    const result = await db.query(`
      SELECT a.*, f.customer_name
      FROM audit_log a
      LEFT JOIN feedback_records f ON a.record_id = f.id
      ORDER BY a.performed_at DESC LIMIT 100
    `);
    res.json({ logs: result.rows });
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch audit log.' });
  }
});

// ═══════════════════════════════════════════════════════════════════
// ROUTE: GET /api/feedback/:id/qr
// Generates a QR code PNG for a feedback record ID
// ═══════════════════════════════════════════════════════════════════
app.get('/api/feedback/:id/qr', async (req, res) => {
  const id = parseInt(req.params.id);
  try {
    const url = `${process.env.CLIENT_URL || 'http://localhost:' + PORT}/receipt?id=${id}`;
    const qr  = await QRCode.toBuffer(url, {
      width: 200, margin: 2,
      color: { dark: '#1A3A2A', light: '#F7F3EE' }
    });
    res.setHeader('Content-Type', 'image/png');
    res.send(qr);
  } catch {
    res.status(500).json({ error: 'QR generation failed.' });
  }
});

// ═══════════════════════════════════════════════════════════════════
// ROUTE: GET /api/feedback/:id/receipt  (public — for receipt page)
// Returns public receipt data (no sensitive crypto fields)
// ═══════════════════════════════════════════════════════════════════
app.get('/api/feedback/:id/receipt', async (req, res) => {
  const id = parseInt(req.params.id);
  try {
    const result = await db.query(`
      SELECT id, customer_name, submission_date, submitted_at,
             food_quality, service_speed, staff_attitude,
             cleanliness, value_for_money, average_score,
             comments, LEFT(signature_hex,32) as sig_preview, is_verified
      FROM feedback_records WHERE id=$1
    `, [id]);
    if (!result.rows.length) return res.status(404).json({ error: 'Record not found.' });
    res.json({ record: result.rows[0] });
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch receipt.' });
  }
});

// SPA fallback — serve index.html for all non-API routes
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, '../public/index.html'));
});

// ═══════════════════════════════════════════════════════════════════
// START SERVER
// ═══════════════════════════════════════════════════════════════════
app.listen(PORT, () => {
  console.log(`\n🚀 CIT Canteen EdDSA System running at http://localhost:${PORT}`);
  console.log(`   Algorithm : Ed25519 (EdDSA) — Node.js built-in crypto`);
  console.log(`   Database  : PostgreSQL`);
  console.log(`   Admin     : ${process.env.ADMIN_USERNAME || 'admin'}`);
  console.log(`\n   Press Ctrl+C to stop.\n`);
});

module.exports = app;
