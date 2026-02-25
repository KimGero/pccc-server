const jwt       = require('jsonwebtoken');
const { query } = require('../config/db');

const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) throw new Error('JWT_SECRET env var is required');

/**
 * authenticate — verifies the Bearer JWT and attaches:
 *   req.user   = { id, org_id, role, email }
 *
 * Must be called before tenant() and license() middleware.
 */
const authenticate = async (req, res, next) => {
  try {
    const header = req.headers.authorization;
    if (!header || !header.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Missing or invalid Authorization header' });
    }

    const token = header.slice(7);
    let payload;
    try {
      payload = jwt.verify(token, JWT_SECRET);
    } catch (err) {
      return res.status(401).json({ error: 'Token expired or invalid' });
    }

    // Fetch fresh user from DB — catches deactivated accounts
    const { rows } = await query(
      `SELECT id, org_id, email, role, is_active FROM users WHERE id = $1`,
      [payload.sub]
    );

    const user = rows[0];
    if (!user || !user.is_active) {
      return res.status(401).json({ error: 'Account not found or deactivated' });
    }

    req.user = user;
    next();
  } catch (err) {
    next(err);
  }
};

/**
 * tenant — loads the organization record and attaches:
 *   req.tenant = { id, name, slug, is_active }
 *
 * Also enforces org is active (not suspended by platform admin).
 * Must come after authenticate().
 */
const tenant = async (req, res, next) => {
  try {
    const { rows } = await query(
      `SELECT id, name, slug, is_active FROM organizations WHERE id = $1`,
      [req.user.org_id]
    );

    const org = rows[0];
    if (!org) {
      return res.status(403).json({ error: 'Organization not found' });
    }
    if (!org.is_active) {
      return res.status(403).json({ error: 'Organization account is suspended' });
    }

    req.tenant = org;
    next();
  } catch (err) {
    next(err);
  }
};

/**
 * requireRole(...roles) — RBAC gate.
 * Usage: router.delete('/...', authenticate, tenant, requireRole('org_admin'), handler)
 */
const requireRole = (...roles) => (req, res, next) => {
  if (!roles.includes(req.user.role)) {
    return res.status(403).json({
      error: `Requires one of roles: ${roles.join(', ')}`,
    });
  }
  next();
};

/**
 * optionalAuth — like authenticate but doesn't fail if no token.
 * Useful for public-facing summary endpoints.
 */
const optionalAuth = async (req, res, next) => {
  try {
    const header = req.headers.authorization;
    if (!header || !header.startsWith('Bearer ')) return next();
    const token = header.slice(7);
    const payload = jwt.verify(token, JWT_SECRET);
    const { rows } = await query(
      `SELECT id, org_id, email, role, is_active FROM users WHERE id = $1`,
      [payload.sub]
    );
    if (rows[0]?.is_active) req.user = rows[0];
    next();
  } catch {
    next();
  }
};

module.exports = { authenticate, tenant, requireRole, optionalAuth };
