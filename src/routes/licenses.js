/**
 * License admin routes — accessible only to super_admins.
 * Mounted at: /api/admin/licenses
 *
 * These routes use a separate super_admin auth check, not
 * the regular tenant middleware, since super_admins manage ALL orgs.
 */
const router  = require('express').Router();
const jwt     = require('jsonwebtoken');
const { query } = require('../config/db');

// ── Super-admin auth middleware ───────────────────────────────────
const superAdminAuth = async (req, res, next) => {
  try {
    const header = req.headers.authorization;
    if (!header?.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Unauthorized' });
    }
    const payload = jwt.verify(header.slice(7), process.env.JWT_SECRET);
    if (payload.type !== 'super_admin') {
      return res.status(403).json({ error: 'Super-admin access required' });
    }
    const { rows: [admin] } = await query(
      `SELECT id, email, name FROM super_admins WHERE id = $1 AND is_active = true`,
      [payload.sub]
    );
    if (!admin) return res.status(401).json({ error: 'Admin account not found' });
    req.admin = admin;
    next();
  } catch (err) {
    if (err.name === 'JsonWebTokenError') return res.status(401).json({ error: 'Invalid token' });
    next(err);
  }
};

// ── GET /api/admin/licenses ───────────────────────────────────────
// List all licenses across all orgs
router.get('/', superAdminAuth, async (req, res, next) => {
  try {
    const { rows } = await query(
      `SELECT l.*, o.name AS org_name, o.slug AS org_slug,
              p.name AS plan_name, p.display_name AS plan_display
       FROM   licenses l
       JOIN   organizations o ON o.id = l.org_id
       JOIN   plans p ON p.id = l.plan_id
       ORDER  BY l.created_at DESC`
    );
    res.json({ data: rows });
  } catch (err) { next(err); }
});

// ── POST /api/admin/licenses ──────────────────────────────────────
// Manually create/renew a license for an org
router.post('/', superAdminAuth, async (req, res, next) => {
  try {
    const { org_id, plan_name, months = 1, billing_ref, billing_method = 'manual', notes } = req.body;

    if (!org_id || !plan_name) {
      return res.status(400).json({ error: 'org_id and plan_name required' });
    }

    const { rows: [plan] } = await query(
      `SELECT id FROM plans WHERE name = $1`, [plan_name]
    );
    if (!plan) return res.status(404).json({ error: `Plan "${plan_name}" not found` });

    // Expire any existing active license for this org
    await query(
      `UPDATE licenses SET status = 'cancelled'
       WHERE org_id = $1 AND status IN ('active','trial')`,
      [org_id]
    );

    const expiresAt = new Date(Date.now() + months * 30 * 86400 * 1000);

    const { rows } = await query(
      `INSERT INTO licenses
         (org_id, plan_id, status, expires_at, billing_ref, billing_method, notes)
       VALUES ($1,$2,'active',$3,$4,$5,$6)
       RETURNING *`,
      [org_id, plan.id, expiresAt, billing_ref || null, billing_method, notes || null]
    );
    res.status(201).json(rows[0]);
  } catch (err) { next(err); }
});

// ── PATCH /api/admin/licenses/:id ────────────────────────────────
router.patch('/:id', superAdminAuth, async (req, res, next) => {
  try {
    const { status, expires_at, notes } = req.body;
    const updates = {};
    if (status)     updates.status = status;
    if (expires_at) updates.expires_at = expires_at;
    if (notes)      updates.notes = notes;

    if (!Object.keys(updates).length) return res.status(400).json({ error: 'No fields to update' });

    const setClauses = Object.keys(updates).map((k, i) => `${k} = $${i + 2}`);
    const { rows } = await query(
      `UPDATE licenses SET ${setClauses.join(', ')} WHERE id = $1 RETURNING *`,
      [req.params.id, ...Object.values(updates)]
    );
    if (!rows[0]) return res.status(404).json({ error: 'License not found' });
    res.json(rows[0]);
  } catch (err) { next(err); }
});

// ── GET /api/admin/licenses/orgs ─────────────────────────────────
// Summary: all orgs with license status for admin dashboard
router.get('/orgs', superAdminAuth, async (req, res, next) => {
  try {
    const { rows } = await query(
      `SELECT o.id, o.name, o.slug, o.is_active, o.created_at,
              l.status AS license_status, l.expires_at,
              p.name   AS plan_name,
              (SELECT COUNT(*) FROM users WHERE org_id = o.id AND is_active = true) AS user_count,
              (SELECT COUNT(*) FROM projects WHERE org_id = o.id AND status != 'cancelled') AS project_count
       FROM   organizations o
       LEFT JOIN LATERAL (
         SELECT * FROM licenses WHERE org_id = o.id ORDER BY created_at DESC LIMIT 1
       ) l ON true
       LEFT JOIN plans p ON p.id = l.plan_id
       ORDER  BY o.created_at DESC`
    );
    res.json({ data: rows });
  } catch (err) { next(err); }
});

module.exports = router;
