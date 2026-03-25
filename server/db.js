/**
 * server/db.js
 * PostgreSQL connection pool using the 'pg' library.
 * All queries go through this shared pool for efficiency.
 */

require('dotenv').config();
const { Pool } = require('pg');

const pool = new Pool({
  host:            process.env.DB_HOST     || 'localhost',
  port:            parseInt(process.env.DB_PORT) || 5432,
  database:        process.env.DB_NAME     || 'canteen_eddsa',
  user:            process.env.DB_USER     || 'postgres',
  password:        process.env.DB_PASSWORD || '',
  max:             20,        // max pool connections
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 2000,
  ssl: process.env.NODE_ENV === 'production'
    ? { rejectUnauthorized: false }  // required for Render/Railway SSL
    : false,
});

// Test connection on startup
pool.connect((err, client, release) => {
  if (err) {
    console.error('❌ PostgreSQL connection failed:', err.message);
    console.error('   Check your .env DB_* settings.');
  } else {
    console.log('✅ PostgreSQL connected successfully');
    release();
  }
});

module.exports = pool;
