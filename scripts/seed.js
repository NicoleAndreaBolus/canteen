/**
 * scripts/seed.js
 * Seeds the database with demo feedback records using REAL EdDSA signatures.
 * Run: node scripts/seed.js
 */

require('dotenv').config();
const { Pool } = require('pg');
const eddsa = require('../server/eddsa');

const pool = new Pool({
  host: process.env.DB_HOST || 'localhost',
  port: process.env.DB_PORT || 5432,
  database: process.env.DB_NAME || 'canteen_eddsa',
  user: process.env.DB_USER || 'postgres',
  password: process.env.DB_PASSWORD || '',
});

const DEMO_RECORDS = [
  { name:'Maria Santos',   ratings:{food_quality:5,service_speed:4,staff_attitude:5,cleanliness:5,value_for_money:4}, comments:'Great food, very fresh and tasty!' },
  { name:'Juan Dela Cruz', ratings:{food_quality:4,service_speed:3,staff_attitude:4,cleanliness:4,value_for_money:3}, comments:'Service could be faster but food is good.' },
  { name:'Ana Reyes',      ratings:{food_quality:5,service_speed:5,staff_attitude:5,cleanliness:5,value_for_money:5}, comments:'Excellent all around! Best canteen in CIT.' },
  { name:'Carlos Mendoza', ratings:{food_quality:3,service_speed:4,staff_attitude:4,cleanliness:3,value_for_money:4}, comments:'Decent food. Cleanliness can be improved.' },
  { name:'Rosa Garcia',    ratings:{food_quality:4,service_speed:4,staff_attitude:5,cleanliness:4,value_for_money:4}, comments:'Staff is very friendly and helpful.' },
];

async function seed() {
  const client = await pool.connect();
  try {
    console.log('🌱 Seeding demo records with real EdDSA signatures...\n');

    for (const demo of DEMO_RECORDS) {
      const date = new Date().toISOString().slice(0,10);
      const payload = eddsa.buildFeedbackPayload({
        customerName: demo.name, date,
        ratings: demo.ratings,
        comments: demo.comments,
      });
      const keyPair = eddsa.generateKeyPair();
      const signed  = eddsa.signFeedback(keyPair.privateKeyPem, payload);

      await client.query(`
        INSERT INTO feedback_records
          (customer_name, submission_date, food_quality, service_speed,
           staff_attitude, cleanliness, value_for_money, average_score,
           comments, public_key_spki, signature_hex, message_hash, is_verified)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
      `, [
        payload.customer_name, date,
        payload.ratings.food_quality, payload.ratings.service_speed,
        payload.ratings.staff_attitude, payload.ratings.cleanliness,
        payload.ratings.value_for_money, payload.average_score,
        payload.comments, keyPair.publicKeyPem, signed.signatureHex, signed.messageHash, true
      ]);
      console.log(`  ✅ ${demo.name} — sig: ${signed.signatureHex.slice(0,20)}…`);
    }

    console.log('\n🎉 Seeded', DEMO_RECORDS.length, 'demo records with real Ed25519 signatures.');
  } finally {
    client.release();
    await pool.end();
  }
}

seed().catch(err => { console.error('❌ Seed failed:', err.message); process.exit(1); });
