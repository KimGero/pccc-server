const router = require('express').Router();
const { query } = require('../config/db');
const { authenticate, tenant, requireRole } = require('../middleware/auth');
const { requireLicense, checkProjectLimit } = require('../middleware/license');

// All routes require auth + tenant + license
const base = [authenticate, tenant, requireLicense];

// ── GET /api/projects ─────────────────────────────────────────────
// Returns projects visible to the current user.
// org_admin + project_manager see all; engineer/viewer see assigned only.
router.get('/', ...base, async (req, res, next) => {
  try {
    const { org_id, id: user_id, role } = req.user;
    const { status, search, page = 1, limit = 20 } = req.query;

    const offset = (parseInt(page) - 1) * parseInt(limit);
    const params = [org_id];
    const conditions = ['p.org_id = $1'];

    if (status) {
      params.push(status);
      conditions.push(`p.status = $${params.length}`);
    }

    if (search) {
      params.push(`%${search}%`);
      conditions.push(`(p.name ILIKE $${params.length} OR p.code ILIKE $${params.length})`);
    }

    // Scope to assigned projects for non-admin roles
    if (!['org_admin', 'project_manager'].includes(role)) {
      params.push(user_id);
      conditions.push(
        `EXISTS (SELECT 1 FROM project_members pm WHERE pm.project_id = p.id AND pm.user_id = $${params.length})`
      );
    }

    const where = conditions.join(' AND ');

    const countResult = await query(
      `SELECT COUNT(*) FROM projects p WHERE ${where}`,
      params
    );

    params.push(parseInt(limit), offset);
    const { rows } = await query(
      `SELECT p.id, p.code, p.name, p.status, p.location, p.start_date, p.end_date,
              p.contract_value, p.currency, p.client_name, p.cover_image_url,
              p.created_at,
              -- Aggregate phase progress
              ROUND(AVG(ph.progress)) AS overall_progress,
              COUNT(DISTINCT ph.id)  AS phase_count,
              COUNT(DISTINCT t.id)   AS task_count,
              COUNT(DISTINCT t.id) FILTER (WHERE t.status = 'done') AS done_tasks
       FROM   projects p
       LEFT JOIN phases ph ON ph.project_id = p.id
       LEFT JOIN work_packages wp ON wp.phase_id = ph.id
       LEFT JOIN tasks t ON t.work_package_id = wp.id
       WHERE  ${where}
       GROUP  BY p.id
       ORDER  BY p.created_at DESC
       LIMIT  $${params.length - 1} OFFSET $${params.length}`,
      params
    );

    res.json({
      data:  rows,
      total: parseInt(countResult.rows[0].count),
      page:  parseInt(page),
      limit: parseInt(limit),
    });
  } catch (err) {
    next(err);
  }
});

// ── POST /api/projects ────────────────────────────────────────────
router.post('/', ...base, requireRole('org_admin', 'project_manager'), checkProjectLimit,
  async (req, res, next) => {
    try {
      const {
        code, name, description, location,
        contract_value, currency = 'KES',
        client_name, contractor_name,
        start_date, end_date,
      } = req.body;

      if (!code || !name) {
        return res.status(400).json({ error: 'code and name are required' });
      }

      const { rows } = await query(
        `INSERT INTO projects
           (org_id, code, name, description, location, contract_value, currency,
            client_name, contractor_name, start_date, end_date, created_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
         RETURNING *`,
        [req.user.org_id, code, name, description, location,
         contract_value, currency, client_name, contractor_name,
         start_date, end_date, req.user.id]
      );

      res.status(201).json(rows[0]);
    } catch (err) {
      if (err.code === '23505') {
        return res.status(409).json({ error: 'Project code already exists in this organization' });
      }
      next(err);
    }
  }
);

// ── GET /api/projects/:id ─────────────────────────────────────────
router.get('/:id', ...base, async (req, res, next) => {
  try {
    const { rows } = await query(
      `SELECT p.*,
              u.first_name || ' ' || u.last_name AS created_by_name,
              ROUND(AVG(ph.progress)) AS overall_progress
       FROM   projects p
       JOIN   users u ON u.id = p.created_by
       LEFT JOIN phases ph ON ph.project_id = p.id
       WHERE  p.id = $1 AND p.org_id = $2
       GROUP  BY p.id, u.first_name, u.last_name`,
      [req.params.id, req.user.org_id]
    );

    if (!rows[0]) return res.status(404).json({ error: 'Project not found' });

    // Fetch members
    const { rows: members } = await query(
      `SELECT pm.role, u.id, u.first_name, u.last_name, u.email, u.avatar_url
       FROM   project_members pm
       JOIN   users u ON u.id = pm.user_id
       WHERE  pm.project_id = $1`,
      [req.params.id]
    );

    res.json({ ...rows[0], members });
  } catch (err) {
    next(err);
  }
});

// ── PATCH /api/projects/:id ───────────────────────────────────────
router.patch('/:id', ...base, requireRole('org_admin', 'project_manager'),
  async (req, res, next) => {
    try {
      const allowed = [
        'name','description','location','status','start_date','end_date',
        'actual_end_date','contract_value','currency','client_name',
        'contractor_name','cover_image_url',
      ];
      const updates = {};
      allowed.forEach(k => { if (req.body[k] !== undefined) updates[k] = req.body[k]; });

      if (Object.keys(updates).length === 0) {
        return res.status(400).json({ error: 'No valid fields to update' });
      }

      const setClauses = Object.keys(updates).map((k, i) => `${k} = $${i + 3}`);
      const values = [req.params.id, req.user.org_id, ...Object.values(updates)];

      const { rows } = await query(
        `UPDATE projects SET ${setClauses.join(', ')}
         WHERE id = $1 AND org_id = $2
         RETURNING *`,
        values
      );

      if (!rows[0]) return res.status(404).json({ error: 'Project not found' });
      res.json(rows[0]);
    } catch (err) {
      next(err);
    }
  }
);

// ── DELETE /api/projects/:id ──────────────────────────────────────
router.delete('/:id', ...base, requireRole('org_admin'),
  async (req, res, next) => {
    try {
      // Soft delete: set status to 'cancelled'
      const { rows } = await query(
        `UPDATE projects SET status = 'cancelled' WHERE id = $1 AND org_id = $2 RETURNING id`,
        [req.params.id, req.user.org_id]
      );
      if (!rows[0]) return res.status(404).json({ error: 'Project not found' });
      res.json({ ok: true });
    } catch (err) {
      next(err);
    }
  }
);

// ── POST /api/projects/:id/members ───────────────────────────────
router.post('/:id/members', ...base, requireRole('org_admin', 'project_manager'),
  async (req, res, next) => {
    try {
      const { user_id, role = 'engineer' } = req.body;
      if (!user_id) return res.status(400).json({ error: 'user_id required' });

      // Verify user belongs to same org
      const { rows: [user] } = await query(
        `SELECT id FROM users WHERE id = $1 AND org_id = $2`,
        [user_id, req.user.org_id]
      );
      if (!user) return res.status(404).json({ error: 'User not found in organization' });

      await query(
        `INSERT INTO project_members (project_id, user_id, role)
         VALUES ($1, $2, $3)
         ON CONFLICT (project_id, user_id) DO UPDATE SET role = EXCLUDED.role`,
        [req.params.id, user_id, role]
      );
      res.status(201).json({ ok: true });
    } catch (err) {
      next(err);
    }
  }
);

// ── GET /api/projects/:id/dashboard ──────────────────────────────
// Aggregated dashboard stats for a single project
router.get('/:id/dashboard', ...base, async (req, res, next) => {
  try {
    const projectId = req.params.id;
    const orgId = req.user.org_id;

    const [projectRes, phaseRes, taskRes, riskRes] = await Promise.all([
      query(
        `SELECT p.*, ROUND(AVG(ph.progress)) AS overall_progress
         FROM projects p LEFT JOIN phases ph ON ph.project_id = p.id
         WHERE p.id = $1 AND p.org_id = $2 GROUP BY p.id`,
        [projectId, orgId]
      ),
      query(
        `SELECT id, code, name, status, progress, planned_start, planned_end, budget, spent
         FROM phases WHERE project_id = $1 AND org_id = $2 ORDER BY sequence`,
        [projectId, orgId]
      ),
      query(
        `SELECT
           COUNT(*) FILTER (WHERE status != 'cancelled') AS total,
           COUNT(*) FILTER (WHERE status = 'done')       AS done,
           COUNT(*) FILTER (WHERE status = 'in_progress') AS in_progress,
           COUNT(*) FILTER (WHERE status = 'blocked')    AS blocked,
           COUNT(*) FILTER (WHERE due_date < CURRENT_DATE AND status != 'done') AS overdue
         FROM tasks WHERE project_id = $1 AND org_id = $2`,
        [projectId, orgId]
      ),
      query(
        `SELECT
           COUNT(*) FILTER (WHERE status = 'open')       AS open,
           COUNT(*) FILTER (WHERE probability * impact >= 6) AS high_risks
         FROM risks WHERE project_id = $1 AND org_id = $2`,
        [projectId, orgId]
      ),
    ]);

    if (!projectRes.rows[0]) return res.status(404).json({ error: 'Project not found' });

    res.json({
      project:  projectRes.rows[0],
      phases:   phaseRes.rows,
      tasks:    taskRes.rows[0],
      risks:    riskRes.rows[0],
    });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
