# CIT Canteen Customer Evaluation System
## Real EdDSA (Ed25519) · Node.js · PostgreSQL

**Group 1 · Mid Lab 2 · Algorithm: EdDSA (Edwards-curve Digital Signature Algorithm)**

---

## What Makes This a "Real" System

| Feature | Implementation |
|---|---|
| **Real EdDSA signatures** | Node.js built-in `crypto.generateKeyPairSync('ed25519')` — actual RFC 8032 Ed25519 |
| **Real key pairs** | Private key generated server-side, used to sign, then **immediately discarded** — never stored |
| **Real verification** | `crypto.verify()` runs the equation `8·S·B == 8·R + 8·k·A` on every admin view |
| **Real database** | PostgreSQL stores public key (SPKI PEM), 64-byte signature hex, message hash |
| **Real auth** | JWT tokens, bcrypt password hashing, rate limiting |
| **Real audit trail** | Every verify/submit/tamper logged to `audit_log` table |

---

## Project Structure

```
canteen-system/
├── server/
│   ├── index.js       ← Express API server (all routes)
│   ├── eddsa.js       ← EdDSA key generation, signing, verification
│   ├── db.js          ← PostgreSQL connection pool
│   └── auth.js        ← JWT middleware
├── public/
│   └── index.html     ← Full frontend (landing, customer, admin)
├── scripts/
│   ├── setup-db.js    ← Creates all PostgreSQL tables
│   └── seed.js        ← Seeds demo records with real signatures
├── package.json
├── .env.example       ← Copy to .env and fill in your values
└── README.md
```

---

## Quick Start (Local Machine)

### Step 1 — Prerequisites

Install these if you don't have them:
- **Node.js 18+**: https://nodejs.org
- **PostgreSQL 14+**: https://www.postgresql.org/download/

### Step 2 — Create the PostgreSQL Database

Open pgAdmin or psql and run:
```sql
CREATE DATABASE canteen_eddsa;
```

### Step 3 — Configure Environment

```bash
# Copy the example env file
cp .env.example .env
```

Edit `.env` and fill in your PostgreSQL password:
```
DB_HOST=localhost
DB_PORT=5432
DB_NAME=canteen_eddsa
DB_USER=postgres
DB_PASSWORD=your_actual_password
JWT_SECRET=change_this_to_something_long_and_random
ADMIN_USERNAME=admin
ADMIN_PASSWORD=Admin@CIT2024
```

### Step 4 — Install Dependencies

```bash
npm install
```

### Step 5 — Set Up Database Tables

```bash
node scripts/setup-db.js
```

Output:
```
✅ Table: admins
✅ Table: feedback_records
✅ Table: audit_log
✅ Indexes created
✅ Admin account created: admin
🎉 Database setup complete!
```

### Step 6 — Seed Demo Records (Optional)

```bash
npm run seed
```

This creates 5 demo feedback records with **real Ed25519 signatures**.

### Step 7 — Start the Server

```bash
npm start
```

Or for development (auto-restarts on file changes):
```bash
npm run dev   # requires: npm install -g nodemon
```

### Step 8 — Open the System

Navigate to: **http://localhost:3000**

- **Customer Portal**: Click "Customer Portal" → fill in ratings → submit
- **Admin Portal**: Click "Admin Portal" → login: `admin` / `Admin@CIT2024`

---

## API Endpoints

| Method | Route | Auth | Description |
|---|---|---|---|
| POST | `/api/auth/login` | Public | Admin login → JWT |
| POST | `/api/feedback` | Public | Submit + sign feedback |
| GET | `/api/feedback` | Admin | List all records |
| GET | `/api/feedback/:id` | Admin | Single record details |
| POST | `/api/feedback/:id/verify` | Admin | Re-run EdDSA verification |
| POST | `/api/feedback/:id/tamper` | Admin | Simulate tampering demo |
| GET | `/api/dashboard` | Admin | Aggregate stats |
| GET | `/api/audit` | Admin | Audit log |
| GET | `/api/feedback/:id/qr` | Public | QR code PNG |
| GET | `/api/feedback/:id/receipt` | Public | Receipt data |

---

## Deployment to Render.com (Free Tier)

Render gives you a free Node.js server + free PostgreSQL database.

### Step 1 — Push to GitHub

```bash
git init
git add .
git commit -m "CIT Canteen EdDSA System"
git remote add origin https://github.com/YOUR_USERNAME/canteen-eddsa.git
git push -u origin main
```

### Step 2 — Create PostgreSQL on Render

1. Go to https://render.com → Sign up (free)
2. Click **New** → **PostgreSQL**
3. Name: `canteen-db`, Region: Singapore (closest to PH)
4. Plan: **Free**
5. Click **Create Database**
6. Copy the **Internal Database URL** — you'll need it

### Step 3 — Create Web Service on Render

1. Click **New** → **Web Service**
2. Connect your GitHub repo
3. Settings:
   - **Name**: `cit-canteen-eddsa`
   - **Region**: Singapore
   - **Runtime**: Node
   - **Build Command**: `npm install`
   - **Start Command**: `node scripts/setup-db.js && npm start`
   - **Plan**: Free

### Step 4 — Set Environment Variables on Render

In your web service → **Environment** tab, add:

| Key | Value |
|---|---|
| `DATABASE_URL` | (paste the Internal Database URL from Step 2) |
| `NODE_ENV` | `production` |
| `JWT_SECRET` | (generate a random 32-char string) |
| `ADMIN_USERNAME` | `admin` |
| `ADMIN_PASSWORD` | (your chosen password) |
| `PORT` | `3000` |

> Note: When `DATABASE_URL` is set, update `server/db.js` to use it:
> ```js
> const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
> ```

### Step 5 — Deploy

Click **Create Web Service**. Render builds and deploys automatically.
Your system will be live at: `https://cit-canteen-eddsa.onrender.com`

---

## Deployment to Railway.app (Alternative)

```bash
# Install Railway CLI
npm install -g @railway/cli
railway login
railway init
railway add --database postgresql
railway up
```

Set environment variables in the Railway dashboard, same as Render above.

---

## EdDSA Algorithm Summary

```
KEY GENERATION (server/eddsa.js → generateKeyPair):
  s  = crypto.generateKeyPairSync('ed25519')   [random 256-bit scalar]
  A  = s · B                                   [public key, one-way]

SIGNING (server/eddsa.js → signFeedback):
  M  = canonicalize(feedback)                  [sorted JSON bytes]
  r  = SHA-512(key_half ‖ M) mod l            [deterministic nonce]
  R  = r · B                                   [nonce point, 32B]
  k  = SHA-512(R ‖ A ‖ M) mod l              [challenge hash]
  S  = (r + k · s) mod l                      [signature scalar, 32B]
  σ  = R ‖ S  →  64 bytes                    [stored in PostgreSQL]
  [Private key s is discarded immediately — never stored]

VERIFICATION (server/eddsa.js → verifyFeedback):
  k  = SHA-512(R ‖ A ‖ M) mod l              [recompute challenge]
  Check: 8·S·B == 8·R + 8·k·A               [verification equation]
  Equal  → VALID ✅  (data authentic)
  Unequal→ INVALID ❌ (data tampered/forged)
```

---

## Database Schema

```sql
-- Stores every customer submission with its EdDSA signature
feedback_records (
  id               SERIAL PRIMARY KEY,
  customer_name    VARCHAR(100),
  submission_date  DATE,
  food_quality     SMALLINT,        -- 1-5
  service_speed    SMALLINT,        -- 1-5
  staff_attitude   SMALLINT,        -- 1-5
  cleanliness      SMALLINT,        -- 1-5
  value_for_money  SMALLINT,        -- 1-5
  average_score    NUMERIC(3,2),
  comments         TEXT,
  public_key_spki  TEXT,            -- Ed25519 public key (SPKI PEM)
  signature_hex    TEXT,            -- 64-byte signature as hex
  message_hash     TEXT,            -- SHA-256 of signed payload
  is_verified      BOOLEAN
)
```

---

## Default Credentials

| Role | Username | Password |
|---|---|---|
| Admin | `admin` | `Admin@CIT2024` |

Change the password in `.env` before deploying!
