// ============================================================
// tasks.js
// ============================================================
const router = require('express').Router();
const { query } = require('../config/db');
const { authenticate, tenant, requireRole } = require('../middleware/auth');
const { requireLicense } = require('../middleware/license');

const base = [authenticate, tenant, requireLicense];

// GET /api/tasks?project_id=&work_package_id=&status=&assignee_id=
router.get('/', ...base, async (req, res, next) => {
  try {
    const { project_id, work_package_id, status, assignee_id, page = 1, limit = 50 } = req.query;
    const params = [req.user.org_id];
    const conds  = ['t.org_id = $1'];

    if (project_id)      { params.push(project_id);      conds.push(`t.project_id = $${params.length}`); }
    if (work_package_id) { params.push(work_package_id); conds.push(`t.work_package_id = $${params.length}`); }
    if (status)          { params.push(status);           conds.push(`t.status = $${params.length}`); }
    if (assignee_id)     { params.push(assignee_id);      conds.push(`t.assignee_id = $${params.length}`); }

    const offset = (parseInt(page) - 1) * parseInt(limit);
    params.push(parseInt(limit), offset);

    const { rows } = await query(
      `SELECT t.*,
              u.first_name || ' ' || u.last_name AS assignee_name,
              u.avatar_url AS assignee_avatar,
              wp.name AS work_package_name
       FROM   tasks t
       LEFT JOIN users u        ON u.id = t.assignee_id
       LEFT JOIN work_packages wp ON wp.id = t.work_package_id
       WHERE  ${conds.join(' AND ')}
       ORDER  BY t.created_at DESC
       LIMIT  $${params.length - 1} OFFSET $${params.length}`,
      params
    );
    res.json({ data: rows });
  } catch (err) { next(err); }
});

// POST /api/tasks
router.post('/', ...base, requireRole('org_admin','project_manager','engineer'), async (req, res, next) => {
  try {
    const { work_package_id, title, description, priority = 'medium',
            assignee_id, due_date, estimated_hours, tags } = req.body;

    if (!work_package_id || !title) {
      return res.status(400).json({ error: 'work_package_id and title required' });
    }

    // Verify WP belongs to same org
    const { rows: [wp] } = await query(
      `SELECT id, project_id FROM work_packages WHERE id = $1 AND org_id = $2`,
      [work_package_id, req.user.org_id]
    );
    if (!wp) return res.status(404).json({ error: 'Work package not found' });

    const { rows } = await query(
      `INSERT INTO tasks
         (org_id, work_package_id, project_id, title, description, priority,
          assignee_id, due_date, estimated_hours, tags, created_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
       RETURNING *`,
      [req.user.org_id, work_package_id, wp.project_id, title, description,
       priority, assignee_id || null, due_date || null, estimated_hours || null,
       tags || [], req.user.id]
    );
    res.status(201).json(rows[0]);
  } catch (err) { next(err); }
});

// PATCH /api/tasks/:id
router.patch('/:id', ...base, requireRole('org_admin','project_manager','engineer'), async (req, res, next) => {
  try {
    const allowed = ['title','description','status','priority','assignee_id',
                     'due_date','estimated_hours','logged_hours','tags'];
    const updates = {};
    allowed.forEach(k => { if (req.body[k] !== undefined) updates[k] = req.body[k]; });

    if (req.body.status === 'done') updates.completed_at = new Date();
    else if (req.body.status && req.body.status !== 'done') updates.completed_at = null;

    if (!Object.keys(updates).length) return res.status(400).json({ error: 'No valid fields' });

    const setClauses = Object.keys(updates).map((k, i) => `${k} = $${i + 3}`);
    const { rows } = await query(
      `UPDATE tasks SET ${setClauses.join(',')} WHERE id = $1 AND org_id = $2 RETURNING *`,
      [req.params.id, req.user.org_id, ...Object.values(updates)]
    );
    if (!rows[0]) return res.status(404).json({ error: 'Task not found' });
    res.json(rows[0]);
  } catch (err) { next(err); }
});

// POST /api/tasks/:id/comments
router.post('/:id/comments', ...base, async (req, res, next) => {
  try {
    const { body } = req.body;
    if (!body?.trim()) return res.status(400).json({ error: 'Comment body required' });

    const { rows } = await query(
      `INSERT INTO task_comments (task_id, org_id, author_id, body) VALUES ($1,$2,$3,$4) RETURNING *`,
      [req.params.id, req.user.org_id, req.user.id, body.trim()]
    );
    res.status(201).json(rows[0]);
  } catch (err) { next(err); }
});

module.exports = router;
