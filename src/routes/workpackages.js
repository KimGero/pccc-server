const router = require('express').Router();
const { query, getClient } = require('../config/db');
const { authenticate, tenant, requireRole } = require('../middleware/auth');
const { requireLicense, requireFeature } = require('../middleware/license');

const base = [authenticate, tenant, requireLicense];

// ── GET /api/work-packages?project_id=&phase_id=&status= ─────────
router.get('/', ...base, async (req, res, next) => {
  try {
    const { project_id, phase_id, status, assignee_id } = req.query;
    const params = [req.user.org_id];
    const conds  = ['wp.org_id = $1'];

    if (project_id)  { params.push(project_id);  conds.push(`wp.project_id = $${params.length}`); }
    if (phase_id)    { params.push(phase_id);     conds.push(`wp.phase_id = $${params.length}`); }
    if (status)      { params.push(status);       conds.push(`wp.status = $${params.length}`); }
    if (assignee_id) { params.push(assignee_id);  conds.push(`wp.assignee_id = $${params.length}`); }

    const { rows } = await query(
      `SELECT wp.*,
              u.first_name || ' ' || u.last_name AS assignee_name,
              u.avatar_url                        AS assignee_avatar,
              ph.name                             AS phase_name,
              ph.code                             AS phase_code,
              COUNT(t.id)                               AS task_count,
              COUNT(t.id) FILTER (WHERE t.status='done') AS done_tasks,
              COUNT(t.id) FILTER (WHERE t.status='blocked') AS blocked_tasks
       FROM   work_packages wp
       LEFT JOIN users u ON u.id = wp.assignee_id
       LEFT JOIN phases ph ON ph.id = wp.phase_id
       LEFT JOIN tasks t   ON t.work_package_id = wp.id
       WHERE  ${conds.join(' AND ')}
       GROUP  BY wp.id, u.first_name, u.last_name, u.avatar_url, ph.name, ph.code
       ORDER  BY ph.sequence, wp.planned_start, wp.code`,
      params
    );
    res.json({ data: rows });
  } catch (err) { next(err); }
});

// ── GET /api/work-packages/:id ───────────────────────────────────
router.get('/:id', ...base, async (req, res, next) => {
  try {
    const { rows: [wp] } = await query(
      `SELECT wp.*, u.first_name || ' ' || u.last_name AS assignee_name
       FROM   work_packages wp
       LEFT JOIN users u ON u.id = wp.assignee_id
       WHERE  wp.id = $1 AND wp.org_id = $2`,
      [req.params.id, req.user.org_id]
    );
    if (!wp) return res.status(404).json({ error: 'Work package not found' });

    // Fetch dependencies
    const { rows: preds } = await query(
      `SELECT wpdep.dep_type, wpdep.lag_days,
              wp2.id, wp2.code, wp2.name, wp2.status, wp2.progress
       FROM   work_package_dependencies wpdep
       JOIN   work_packages wp2 ON wp2.id = wpdep.predecessor_id
       WHERE  wpdep.successor_id = $1`,
      [req.params.id]
    );
    const { rows: succs } = await query(
      `SELECT wpdep.dep_type, wpdep.lag_days,
              wp2.id, wp2.code, wp2.name, wp2.status, wp2.progress
       FROM   work_package_dependencies wpdep
       JOIN   work_packages wp2 ON wp2.id = wpdep.successor_id
       WHERE  wpdep.predecessor_id = $1`,
      [req.params.id]
    );

    res.json({ ...wp, predecessors: preds, successors: succs });
  } catch (err) { next(err); }
});

// ── POST /api/work-packages ──────────────────────────────────────
router.post('/', ...base, requireRole('org_admin', 'project_manager'), async (req, res, next) => {
  try {
    const {
      phase_id, code, name, description, trade,
      assignee_id, planned_start, planned_end, budget,
    } = req.body;

    if (!phase_id || !code || !name) {
      return res.status(400).json({ error: 'phase_id, code, and name are required' });
    }

    // Verify phase belongs to org and get its project_id
    const { rows: [phase] } = await query(
      `SELECT id, project_id FROM phases WHERE id = $1 AND org_id = $2`,
      [phase_id, req.user.org_id]
    );
    if (!phase) return res.status(404).json({ error: 'Phase not found' });

    const { rows } = await query(
      `INSERT INTO work_packages
         (org_id, phase_id, project_id, code, name, description, trade,
          assignee_id, planned_start, planned_end, budget)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
       RETURNING *`,
      [req.user.org_id, phase_id, phase.project_id, code, name, description,
       trade || null, assignee_id || null,
       planned_start || null, planned_end || null, budget || null]
    );
    res.status(201).json(rows[0]);
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ error: 'Work package code already exists in this project' });
    next(err);
  }
});

// ── PATCH /api/work-packages/:id ─────────────────────────────────
router.patch('/:id', ...base, requireRole('org_admin', 'project_manager', 'engineer'), async (req, res, next) => {
  try {
    const allowed = [
      'name', 'description', 'trade', 'status', 'progress',
      'assignee_id', 'planned_start', 'planned_end',
      'actual_start', 'actual_end', 'budget', 'spent',
    ];
    const updates = {};
    allowed.forEach(k => { if (req.body[k] !== undefined) updates[k] = req.body[k]; });

    if (req.body.status === 'in_progress' && !updates.actual_start) {
      updates.actual_start = new Date().toISOString().slice(0, 10);
    }
    if (req.body.status === 'completed') {
      if (!updates.actual_end) updates.actual_end = new Date().toISOString().slice(0, 10);
      updates.progress = 100;
    }

    if (!Object.keys(updates).length) return res.status(400).json({ error: 'No valid fields' });

    const setClauses = Object.keys(updates).map((k, i) => `${k} = $${i + 3}`);
    const { rows } = await query(
      `UPDATE work_packages SET ${setClauses.join(', ')}
       WHERE id = $1 AND org_id = $2 RETURNING *`,
      [req.params.id, req.user.org_id, ...Object.values(updates)]
    );
    if (!rows[0]) return res.status(404).json({ error: 'Work package not found' });
    res.json(rows[0]);
  } catch (err) { next(err); }
});

// ── DELETE /api/work-packages/:id ────────────────────────────────
router.delete('/:id', ...base, requireRole('org_admin'), async (req, res, next) => {
  try {
    const { rows: [ct] } = await query(
      `SELECT COUNT(*) AS cnt FROM tasks WHERE work_package_id = $1`,
      [req.params.id]
    );
    if (parseInt(ct.cnt) > 0) {
      return res.status(409).json({ error: 'Cannot delete a work package that contains tasks.' });
    }
    const { rows } = await query(
      `DELETE FROM work_packages WHERE id = $1 AND org_id = $2 RETURNING id`,
      [req.params.id, req.user.org_id]
    );
    if (!rows[0]) return res.status(404).json({ error: 'Work package not found' });
    res.json({ ok: true });
  } catch (err) { next(err); }
});

// ── POST /api/work-packages/:id/dependencies ─────────────────────
// Requires WBS feature (Pro+)
router.post('/:id/dependencies', ...base,
  requireFeature('wbs'),
  requireRole('org_admin', 'project_manager'),
  async (req, res, next) => {
    try {
      const { predecessor_id, dep_type = 'FS', lag_days = 0 } = req.body;
      if (!predecessor_id) return res.status(400).json({ error: 'predecessor_id required' });
      if (predecessor_id === req.params.id) {
        return res.status(400).json({ error: 'A work package cannot depend on itself' });
      }

      // Check for circular dependency (simple: check if req.params.id is already a predecessor of predecessor_id)
      const { rows: circular } = await query(
        `WITH RECURSIVE dep_chain AS (
           SELECT successor_id FROM work_package_dependencies WHERE predecessor_id = $1
           UNION ALL
           SELECT d.successor_id FROM work_package_dependencies d
           JOIN dep_chain dc ON dc.successor_id = d.predecessor_id
         )
         SELECT 1 FROM dep_chain WHERE successor_id = $2 LIMIT 1`,
        [req.params.id, predecessor_id]
      );
      if (circular.length > 0) {
        return res.status(400).json({ error: 'This dependency would create a circular chain' });
      }

      const { rows } = await query(
        `INSERT INTO work_package_dependencies (org_id, predecessor_id, successor_id, dep_type, lag_days)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (predecessor_id, successor_id) DO UPDATE
           SET dep_type = EXCLUDED.dep_type, lag_days = EXCLUDED.lag_days
         RETURNING *`,
        [req.user.org_id, predecessor_id, req.params.id, dep_type, lag_days]
      );
      res.status(201).json(rows[0]);
    } catch (err) { next(err); }
  }
);

// ── DELETE /api/work-packages/:id/dependencies/:predecessor_id ───
router.delete('/:id/dependencies/:predecessor_id', ...base,
  requireFeature('wbs'),
  requireRole('org_admin', 'project_manager'),
  async (req, res, next) => {
    try {
      await query(
        `DELETE FROM work_package_dependencies
         WHERE predecessor_id = $1 AND successor_id = $2 AND org_id = $3`,
        [req.params.predecessor_id, req.params.id, req.user.org_id]
      );
      res.json({ ok: true });
    } catch (err) { next(err); }
  }
);

// ── GET /api/work-packages/project/:project_id/wbs ───────────────
// Full WBS tree: phases → work packages → task counts + dependency graph data
router.get('/project/:project_id/wbs', ...base, requireFeature('wbs'), async (req, res, next) => {
  try {
    const orgId = req.user.org_id;
    const { project_id } = req.params;

    const [phasesRes, wpsRes, depsRes] = await Promise.all([
      query(
        `SELECT id, code, name, status, progress, sequence, planned_start, planned_end, budget, spent
         FROM phases WHERE project_id = $1 AND org_id = $2 ORDER BY sequence`,
        [project_id, orgId]
      ),
      query(
        `SELECT wp.id, wp.phase_id, wp.code, wp.name, wp.status, wp.progress,
                wp.trade, wp.planned_start, wp.planned_end, wp.budget, wp.spent,
                wp.assignee_id,
                u.first_name || ' ' || u.last_name AS assignee_name,
                COUNT(t.id) AS task_count,
                COUNT(t.id) FILTER (WHERE t.status='done') AS done_tasks,
                COUNT(t.id) FILTER (WHERE t.status='blocked') AS blocked_tasks
         FROM   work_packages wp
         LEFT JOIN users u ON u.id = wp.assignee_id
         LEFT JOIN tasks t ON t.work_package_id = wp.id
         WHERE  wp.project_id = $1 AND wp.org_id = $2
         GROUP  BY wp.id, u.first_name, u.last_name
         ORDER  BY wp.planned_start, wp.code`,
        [project_id, orgId]
      ),
      query(
        `SELECT predecessor_id, successor_id, dep_type, lag_days
         FROM   work_package_dependencies
         WHERE  org_id = $1
           AND  predecessor_id IN (
             SELECT id FROM work_packages WHERE project_id = $2
           )`,
        [orgId, project_id]
      ),
    ]);

    // Build tree structure
    const wpsByPhase = {};
    wpsRes.rows.forEach(wp => {
      if (!wpsByPhase[wp.phase_id]) wpsByPhase[wp.phase_id] = [];
      wpsByPhase[wp.phase_id].push(wp);
    });

    const tree = phasesRes.rows.map(phase => ({
      ...phase,
      work_packages: wpsByPhase[phase.id] || [],
    }));

    res.json({
      tree,
      dependencies: depsRes.rows,
    });
  } catch (err) { next(err); }
});

module.exports = router;
