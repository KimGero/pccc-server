const router  = require('express').Router();
const bcrypt  = require('bcrypt');
const crypto  = require('crypto');
const { query } = require('../config/db');
const { authenticate, tenant, requireRole } = require('../middleware/auth');
const { requireLicense, checkUserLimit } = require('../middleware/license');

const base = [authenticate, tenant, requireLicense];

// ── GET /api/users ───────────────────────────────────────────────
// List all users in the org (org_admin only)
router.get('/', ...base, requireRole('org_admin', 'project_manager'), async (req, res, next) => {
  try {
    const { is_active, role, search } = req.query;
    const params = [req.user.org_id];
    const conds  = ['u.org_id = $1'];

    if (is_active !== undefined) {
      params.push(is_active === 'true');
      conds.push(`u.is_active = $${params.length}`);
    }
    if (role) {
      params.push(role);
      conds.push(`u.role = $${params.length}`);
    }
    if (search) {
      params.push(`%${search}%`);
      conds.push(`(u.first_name ILIKE $${params.length} OR u.last_name ILIKE $${params.length} OR u.email ILIKE $${params.length})`);
    }

    const { rows } = await query(
      `SELECT u.id, u.email, u.first_name, u.last_name, u.role,
              u.phone, u.is_active, u.avatar_url, u.last_login_at, u.created_at,
              COUNT(DISTINCT pm.project_id) AS project_count
       FROM   users u
       LEFT JOIN project_members pm ON pm.user_id = u.id
       WHERE  ${conds.join(' AND ')}
       GROUP  BY u.id
       ORDER  BY u.first_name, u.last_name`,
      params
    );
    res.json({ data: rows });
  } catch (err) { next(err); }
});

// ── GET /api/users/:id ───────────────────────────────────────────
router.get('/:id', ...base, async (req, res, next) => {
  try {
    // Users can view their own profile; admins/PMs can view anyone in org
    const targetId = req.params.id === 'me' ? req.user.id : req.params.id;
    const isOwnProfile = targetId === req.user.id;

    if (!isOwnProfile && !['org_admin', 'project_manager'].includes(req.user.role)) {
      return res.status(403).json({ error: 'Forbidden' });
    }

    const { rows: [user] } = await query(
      `SELECT u.id, u.email, u.first_name, u.last_name, u.role,
              u.phone, u.is_active, u.avatar_url, u.last_login_at, u.created_at,
              o.name AS org_name, o.slug AS org_slug
       FROM   users u
       JOIN   organizations o ON o.id = u.org_id
       WHERE  u.id = $1 AND u.org_id = $2`,
      [targetId, req.user.org_id]
    );
    if (!user) return res.status(404).json({ error: 'User not found' });

    // Include assigned projects
    const { rows: projects } = await query(
      `SELECT p.id, p.code, p.name, p.status, pm.role AS project_role
       FROM   project_members pm
       JOIN   projects p ON p.id = pm.project_id
       WHERE  pm.user_id = $1`,
      [targetId]
    );

    res.json({ ...user, projects });
  } catch (err) { next(err); }
});

// ── POST /api/users/invite ───────────────────────────────────────
// Create a new user in the org (sends them a set-password link)
router.post('/invite', ...base, requireRole('org_admin'), checkUserLimit, async (req, res, next) => {
  try {
    const { email, first_name, last_name, role = 'engineer', phone } = req.body;

    if (!email || !first_name || !last_name) {
      return res.status(400).json({ error: 'email, first_name, and last_name are required' });
    }
    if (!['project_manager', 'engineer', 'viewer'].includes(role)) {
      return res.status(400).json({ error: 'Invalid role. Must be: project_manager, engineer, viewer' });
    }

    // Check email not already used in this org
    const { rows: existing } = await query(
      `SELECT id FROM users WHERE email = $1 AND org_id = $2`,
      [email.toLowerCase(), req.user.org_id]
    );
    if (existing.length > 0) return res.status(409).json({ error: 'Email already registered in this organization' });

    // Create user with a random temp password (they must reset via link)
    const tempPassword = crypto.randomBytes(20).toString('hex');
    const hash = await bcrypt.hash(tempPassword, 12);

    const { rows: [user] } = await query(
      `INSERT INTO users (org_id, email, password_hash, first_name, last_name, role, phone, email_verified)
       VALUES ($1,$2,$3,$4,$5,$6,$7, false)
       RETURNING id, email, first_name, last_name, role`,
      [req.user.org_id, email.toLowerCase(), hash, first_name, last_name, role, phone || null]
    );

    // Create a password reset token to use as invitation link
    const inviteToken = crypto.randomBytes(32).toString('hex');
    const tokenHash   = await bcrypt.hash(inviteToken, 10);
    const expiry      = new Date(Date.now() + 7 * 86400 * 1000); // 7 days

    await query(
      `INSERT INTO password_resets (user_id, token_hash, expires_at)
       VALUES ($1, $2, $3)`,
      [user.id, tokenHash, expiry]
    );

    // In production: send email with invite link containing raw inviteToken
    // await emailService.sendInvite({ to: email, name: first_name, token: inviteToken, orgName: req.tenant.name });
    // For now: return the token so the client can display a setup link
    const setupLink = `${process.env.CLIENT_URL}/set-password?token=${inviteToken}`;

    res.status(201).json({
      user,
      setup_link: setupLink,
      message: 'User invited. Share the setup link or configure email sending to auto-deliver.',
    });
  } catch (err) { next(err); }
});

// ── PATCH /api/users/:id ─────────────────────────────────────────
router.patch('/:id', ...base, async (req, res, next) => {
  try {
    const targetId   = req.params.id;
    const isOwnProfile = targetId === req.user.id;
    const isAdmin    = req.user.role === 'org_admin';

    if (!isOwnProfile && !isAdmin) {
      return res.status(403).json({ error: 'Forbidden' });
    }

    // What fields are editable — admins can also change role and is_active
    const selfFields  = ['first_name', 'last_name', 'phone', 'avatar_url'];
    const adminFields = [...selfFields, 'role', 'is_active'];
    const allowed     = isAdmin ? adminFields : selfFields;

    const updates = {};
    allowed.forEach(k => { if (req.body[k] !== undefined) updates[k] = req.body[k]; });

    // Prevent org_admin from downgrading themselves if they're the last admin
    if (updates.role && isOwnProfile) {
      const { rows: [ct] } = await query(
        `SELECT COUNT(*) AS cnt FROM users WHERE org_id = $1 AND role = 'org_admin' AND is_active = true`,
        [req.user.org_id]
      );
      if (parseInt(ct.cnt) <= 1) {
        return res.status(409).json({ error: 'Cannot change role: you are the only active admin.' });
      }
    }

    if (!Object.keys(updates).length) return res.status(400).json({ error: 'No valid fields to update' });

    const setClauses = Object.keys(updates).map((k, i) => `${k} = $${i + 3}`);
    const { rows } = await query(
      `UPDATE users SET ${setClauses.join(', ')}
       WHERE id = $1 AND org_id = $2
       RETURNING id, email, first_name, last_name, role, phone, is_active, avatar_url`,
      [targetId, req.user.org_id, ...Object.values(updates)]
    );
    if (!rows[0]) return res.status(404).json({ error: 'User not found' });
    res.json(rows[0]);
  } catch (err) { next(err); }
});

// ── PATCH /api/users/me/password ─────────────────────────────────
router.patch('/me/password', ...base, async (req, res, next) => {
  try {
    const { current_password, new_password } = req.body;
    if (!current_password || !new_password) {
      return res.status(400).json({ error: 'current_password and new_password required' });
    }
    if (new_password.length < 8) {
      return res.status(400).json({ error: 'New password must be at least 8 characters' });
    }

    const { rows: [user] } = await query(
      `SELECT password_hash FROM users WHERE id = $1`,
      [req.user.id]
    );
    const valid = await bcrypt.compare(current_password, user.password_hash);
    if (!valid) return res.status(401).json({ error: 'Current password is incorrect' });

    const newHash = await bcrypt.hash(new_password, 12);
    await query(`UPDATE users SET password_hash = $1 WHERE id = $2`, [newHash, req.user.id]);

    // Invalidate all refresh tokens (force re-login on other devices)
    await query(`DELETE FROM refresh_tokens WHERE user_id = $1`, [req.user.id]);

    res.json({ ok: true, message: 'Password updated. Please log in again on other devices.' });
  } catch (err) { next(err); }
});

module.exports = router;
