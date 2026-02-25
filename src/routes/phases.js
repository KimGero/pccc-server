const router = require('express').Router();
const { query } = require('../config/db');
const { authenticate, tenant, requireRole } = require('../middleware/auth');
const { requireLicense } = require('../middleware/license');

const base = [authenticate, tenant, requireLicense];

// ── GET /api/phases?project_id= ──────────────────────────────────
router.get('/', ...base, async (req, res, next) => {
  try {
    const { project_id } = req.query;
    if (!project_id) return res.status(400).json({ error: 'project_id required' });

    const { rows } = await query(
      `SELECT ph.*,
              COUNT(DISTINCT wp.id)                              AS wp_count,
              COUNT(DISTINCT t.id)                               AS task_count,
              COUNT(DISTINCT t.id) FILTER (WHERE t.status='done') AS done_tasks,
              COALESCE(SUM(wp.budget), 0)                        AS total_wp_budget,
              COALESCE(SUM(wp.spent),  0)                        AS total_wp_spent
       FROM   phases ph
       LEFT JOIN work_packages wp ON wp.phase_id = ph.id
       LEFT JOIN tasks t          ON t.work_package_id = wp.id
       WHERE  ph.project_id = $1 AND ph.org_id = $2
       GROUP  BY ph.id
       ORDER  BY ph.sequence, ph.planned_start`,
      [project_id, req.user.org_id]
    );
    res.json({ data: rows });
  } catch (err) { next(err); }
});

// ── POST /api/phases ─────────────────────────────────────────────
router.post('/', ...base, requireRole('org_admin', 'project_manager'), async (req, res, next) => {
  try {
    const {
      project_id, code, name, description, sequence = 0,
      planned_start, planned_end, budget,
    } = req.body;

    if (!project_id || !code || !name) {
      return res.status(400).json({ error: 'project_id, code, and name are required' });
    }

    // Verify project belongs to org
    const { rows: [proj] } = await query(
      `SELECT id FROM projects WHERE id = $1 AND org_id = $2`,
      [project_id, req.user.org_id]
    );
    if (!proj) return res.status(404).json({ error: 'Project not found' });

    const { rows } = await query(
      `INSERT INTO phases
         (org_id, project_id, code, name, description, sequence,
          planned_start, planned_end, budget)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
       RETURNING *`,
      [req.user.org_id, project_id, code, name, description,
       sequence, planned_start || null, planned_end || null, budget || null]
    );
    res.status(201).json(rows[0]);
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ error: 'Phase code already exists in this project' });
    next(err);
  }
});

// ── PATCH /api/phases/:id ────────────────────────────────────────
router.patch('/:id', ...base, requireRole('org_admin', 'project_manager', 'engineer'), async (req, res, next) => {
  try {
    const allowed = [
      'name', 'description', 'sequence', 'status', 'progress',
      'planned_start', 'planned_end', 'actual_start', 'actual_end',
      'budget', 'spent',
    ];
    const updates = {};
    allowed.forEach(k => { if (req.body[k] !== undefined) updates[k] = req.body[k]; });

    if (!Object.keys(updates).length) return res.status(400).json({ error: 'No valid fields to update' });

    // Auto-set actual_start when status moves to in_progress
    if (req.body.status === 'in_progress' && !updates.actual_start) {
      updates.actual_start = new Date().toISOString().slice(0, 10);
    }
    if (req.body.status === 'completed' && !updates.actual_end) {
      updates.actual_end = new Date().toISOString().slice(0, 10);
      updates.progress = 100;
    }

    const setClauses = Object.keys(updates).map((k, i) => `${k} = $${i + 3}`);
    const { rows } = await query(
      `UPDATE phases SET ${setClauses.join(', ')}
       WHERE id = $1 AND org_id = $2 RETURNING *`,
      [req.params.id, req.user.org_id, ...Object.values(updates)]
    );
    if (!rows[0]) return res.status(404).json({ error: 'Phase not found' });
    res.json(rows[0]);
  } catch (err) { next(err); }
});

// ── DELETE /api/phases/:id ───────────────────────────────────────
router.delete('/:id', ...base, requireRole('org_admin'), async (req, res, next) => {
  try {
    // Prevent deleting phases that have work packages with tasks
    const { rows: [ct] } = await query(
      `SELECT COUNT(t.id) AS task_count
       FROM   work_packages wp
       LEFT JOIN tasks t ON t.work_package_id = wp.id
       WHERE  wp.phase_id = $1`,
      [req.params.id]
    );
    if (parseInt(ct.task_count) > 0) {
      return res.status(409).json({
        error: 'Cannot delete a phase that contains tasks. Complete or reassign tasks first.',
      });
    }

    const { rows } = await query(
      `DELETE FROM phases WHERE id = $1 AND org_id = $2 RETURNING id`,
      [req.params.id, req.user.org_id]
    );
    if (!rows[0]) return res.status(404).json({ error: 'Phase not found' });
    res.json({ ok: true });
  } catch (err) { next(err); }
});

// ── GET /api/phases/:id/work-packages ────────────────────────────
// Convenience: get all WPs under a phase in one call
router.get('/:id/work-packages', ...base, async (req, res, next) => {
  try {
    const { rows } = await query(
      `SELECT wp.*,
              u.first_name || ' ' || u.last_name AS assignee_name,
              COUNT(t.id)                               AS task_count,
              COUNT(t.id) FILTER (WHERE t.status='done') AS done_tasks
       FROM   work_packages wp
       LEFT JOIN users u ON u.id = wp.assignee_id
       LEFT JOIN tasks t ON t.work_package_id = wp.id
       WHERE  wp.phase_id = $1 AND wp.org_id = $2
       GROUP  BY wp.id, u.first_name, u.last_name
       ORDER  BY wp.planned_start, wp.code`,
      [req.params.id, req.user.org_id]
    );
    res.json({ data: rows });
  } catch (err) { next(err); }
});

module.exports = router;
