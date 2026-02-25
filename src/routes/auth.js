const router   = require('express').Router();
const bcrypt   = require('bcrypt');
const jwt      = require('jsonwebtoken');
const crypto   = require('crypto');
const { query, getClient } = require('../config/db');
const { authenticate } = require('../middleware/auth');

const SALT_ROUNDS      = 12;
const ACCESS_TOKEN_TTL = '15m';
const REFRESH_TTL_DAYS = 7;

// ── Helpers ─────────────────────────────────────────────────────

const signAccessToken = (user) =>
  jwt.sign(
    { sub: user.id, org: user.org_id, role: user.role },
    process.env.JWT_SECRET,
    { expiresIn: ACCESS_TOKEN_TTL }
  );

const generateRefreshToken = () => crypto.randomBytes(40).toString('hex');

// ── POST /api/auth/register ──────────────────────────────────────
// Creates a new org + its first org_admin user + 14-day trial license
router.post('/register', async (req, res, next) => {
  const { org_name, email, password, first_name, last_name, phone } = req.body;

  if (!org_name || !email || !password || !first_name || !last_name) {
    return res.status(400).json({ error: 'All fields required' });
  }
  if (password.length < 8) {
    return res.status(400).json({ error: 'Password must be at least 8 characters' });
  }

  const client = await getClient();
  try {
    await client.query('BEGIN');

    // Check email uniqueness (across all orgs for super-uniqueness — debatable,
    // but prevents confusion. Remove UNIQUE constraint on (org_id, email) in schema
    // if you want to allow same email in different orgs.)
    const existing = await query('SELECT id FROM users WHERE email = $1', [email.toLowerCase()]);
    if (existing.rows.length > 0) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'Email already registered' });
    }

    // Create org
    const slug = org_name.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 80)
      + '-' + crypto.randomBytes(3).toString('hex');

    const { rows: [org] } = await client.query(
      `INSERT INTO organizations (name, slug) VALUES ($1, $2) RETURNING id`,
      [org_name, slug]
    );

    // Create user
    const hash = await bcrypt.hash(password, SALT_ROUNDS);
    const { rows: [user] } = await client.query(
      `INSERT INTO users (org_id, email, password_hash, first_name, last_name, phone, role, email_verified)
       VALUES ($1, $2, $3, $4, $5, $6, 'org_admin', true)
       RETURNING id, org_id, email, role`,
      [org.id, email.toLowerCase(), hash, first_name, last_name, phone || null]
    );

    // Find starter plan & create trial license (14 days)
    const { rows: [plan] } = await client.query(
      `SELECT id FROM plans WHERE name = 'starter'`
    );
    const trialEnd = new Date(Date.now() + 14 * 86400 * 1000);
    await client.query(
      `INSERT INTO licenses (org_id, plan_id, status, expires_at, trial_ends_at, billing_method)
       VALUES ($1, $2, 'trial', $3, $3, 'trial')`,
      [org.id, plan.id, trialEnd]
    );

    await client.query('COMMIT');

    // Issue tokens
    const accessToken  = signAccessToken(user);
    const refreshToken = generateRefreshToken();
    const tokenHash    = await bcrypt.hash(refreshToken, 10);
    const refreshExpiry = new Date(Date.now() + REFRESH_TTL_DAYS * 86400 * 1000);

    await query(
      `INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, $3)`,
      [user.id, tokenHash, refreshExpiry]
    );

    res.status(201).json({
      access_token:  accessToken,
      refresh_token: refreshToken,
      expires_in:    900, // 15 minutes in seconds
      user: { id: user.id, email: user.email, role: user.role, org_id: user.org_id },
    });
  } catch (err) {
    await client.query('ROLLBACK');
    next(err);
  } finally {
    client.release();
  }
});

// ── POST /api/auth/login ─────────────────────────────────────────
router.post('/login', async (req, res, next) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password required' });
    }

    const { rows } = await query(
      `SELECT u.id, u.org_id, u.email, u.password_hash, u.role, u.is_active,
              o.is_active AS org_active
       FROM   users u
       JOIN   organizations o ON o.id = u.org_id
       WHERE  u.email = $1`,
      [email.toLowerCase()]
    );

    const user = rows[0];
    // Always run bcrypt even if user not found (timing attack prevention)
    const dummyHash = '$2b$12$invalidhashfortimingprotection000000000000000000000';
    const isValid = user
      ? await bcrypt.compare(password, user.password_hash)
      : await bcrypt.compare(password, dummyHash).then(() => false);

    if (!user || !isValid) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }
    if (!user.is_active) return res.status(401).json({ error: 'Account deactivated' });
    if (!user.org_active) return res.status(403).json({ error: 'Organization suspended' });

    // Update last login
    await query('UPDATE users SET last_login_at = NOW() WHERE id = $1', [user.id]);

    const accessToken  = signAccessToken(user);
    const refreshToken = generateRefreshToken();
    const tokenHash    = await bcrypt.hash(refreshToken, 10);
    const refreshExpiry = new Date(Date.now() + REFRESH_TTL_DAYS * 86400 * 1000);

    await query(
      `INSERT INTO refresh_tokens (user_id, token_hash, expires_at, device_hint)
       VALUES ($1, $2, $3, $4)`,
      [user.id, tokenHash, refreshExpiry, req.headers['user-agent']?.slice(0, 200) || null]
    );

    res.json({
      access_token:  accessToken,
      refresh_token: refreshToken,
      expires_in:    900,
      user: { id: user.id, email: user.email, role: user.role, org_id: user.org_id },
    });
  } catch (err) {
    next(err);
  }
});

// ── POST /api/auth/refresh ────────────────────────────────────────
router.post('/refresh', async (req, res, next) => {
  try {
    const { refresh_token } = req.body;
    if (!refresh_token) return res.status(400).json({ error: 'refresh_token required' });

    // Load all non-expired refresh tokens (we'll bcrypt compare each)
    // For scale, store a SHA-256 index alongside the bcrypt hash
    const { rows } = await query(
      `SELECT rt.id, rt.token_hash, rt.expires_at, u.id AS user_id,
              u.org_id, u.email, u.role, u.is_active
       FROM   refresh_tokens rt
       JOIN   users u ON u.id = rt.user_id
       WHERE  rt.expires_at > NOW()
       LIMIT  500`
    );

    let matched = null;
    for (const row of rows) {
      if (await bcrypt.compare(refresh_token, row.token_hash)) {
        matched = row;
        break;
      }
    }

    if (!matched || !matched.is_active) {
      return res.status(401).json({ error: 'Invalid or expired refresh token' });
    }

    // Rotate: delete old, issue new
    await query('DELETE FROM refresh_tokens WHERE id = $1', [matched.id]);

    const newRefresh = generateRefreshToken();
    const newHash    = await bcrypt.hash(newRefresh, 10);
    const newExpiry  = new Date(Date.now() + REFRESH_TTL_DAYS * 86400 * 1000);

    await query(
      `INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, $3)`,
      [matched.user_id, newHash, newExpiry]
    );

    const accessToken = signAccessToken({
      id: matched.user_id, org_id: matched.org_id, role: matched.role
    });

    res.json({
      access_token:  accessToken,
      refresh_token: newRefresh,
      expires_in:    900,
    });
  } catch (err) {
    next(err);
  }
});

// ── POST /api/auth/logout ─────────────────────────────────────────
router.post('/logout', authenticate, async (req, res, next) => {
  try {
    const { refresh_token } = req.body;
    if (refresh_token) {
      // Best-effort: delete the matching token
      // (same bcrypt loop as /refresh — acceptable for logout)
      const { rows } = await query(
        `SELECT id, token_hash FROM refresh_tokens WHERE user_id = $1 AND expires_at > NOW()`,
        [req.user.id]
      );
      for (const row of rows) {
        if (await bcrypt.compare(refresh_token, row.token_hash)) {
          await query('DELETE FROM refresh_tokens WHERE id = $1', [row.id]);
          break;
        }
      }
    }
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// ── GET /api/auth/me ──────────────────────────────────────────────
router.get('/me', authenticate, async (req, res, next) => {
  try {
    const { rows } = await query(
      `SELECT u.id, u.email, u.first_name, u.last_name, u.role, u.avatar_url,
              o.id AS org_id, o.name AS org_name, o.slug AS org_slug
       FROM   users u
       JOIN   organizations o ON o.id = u.org_id
       WHERE  u.id = $1`,
      [req.user.id]
    );
    if (!rows[0]) return res.status(404).json({ error: 'User not found' });
    res.json(rows[0]);
  } catch (err) {
    next(err);
  }
});

module.exports = router;
