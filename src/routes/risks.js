const router = require('express').Router();
const { query } = require('../config/db');
const { authenticate, tenant, requireRole } = require('../middleware/auth');
const { requireLicense, requireFeature } = require('../middleware/license');

const base = [authenticate, tenant, requireLicense, requireFeature('risks')];

// GET /api/risks?project_id=&status=&min_score=
router.get('/', ...base, async (req, res, next) => {
  try {
    const { project_id, status, min_score } = req.query;
    const params = [req.user.org_id];
    const conds  = ['r.org_id = $1'];

    if (project_id) { params.push(project_id); conds.push(`r.project_id = $${params.length}`); }
    if (status)     { params.push(status);      conds.push(`r.status = $${params.length}`); }
    if (min_score)  {
      params.push(parseInt(min_score));
      conds.push(`(r.probability * r.impact) >= $${params.length}`);
    }

    const { rows } = await query(
      `SELECT r.*,
              (r.probability * r.impact) AS risk_score,
              u.first_name || ' ' || u.last_name AS owner_name
       FROM   risks r
       LEFT JOIN users u ON u.id = r.owner_id
       WHERE  ${conds.join(' AND ')}
       ORDER  BY risk_score DESC, r.raised_at DESC`,
      params
    );
    res.json({ data: rows });
  } catch (err) { next(err); }
});

// POST /api/risks
router.post('/', ...base, requireRole('org_admin','project_manager','engineer'), async (req, res, next) => {
  try {
    const {
      project_id, title, description, category,
      probability = 2, impact = 2, owner_id,
      mitigation, contingency, raised_at,
    } = req.body;

    if (!project_id || !title) return res.status(400).json({ error: 'project_id and title required' });

    // Auto-generate ref
    const { rows: [ct] } = await query(
      `SELECT COUNT(*) AS cnt FROM risks WHERE project_id = $1`,
      [project_id]
    );
    const ref = `RSK-${String(parseInt(ct.cnt) + 1).padStart(3, '0')}`;

    const { rows } = await query(
      `INSERT INTO risks
         (org_id, project_id, ref, title, description, category,
          probability, impact, owner_id, mitigation, contingency, raised_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
       RETURNING *`,
      [req.user.org_id, project_id, ref, title, description, category,
       probability, impact, owner_id || null, mitigation, contingency,
       raised_at || new Date().toISOString().slice(0, 10)]
    );
    res.status(201).json(rows[0]);
  } catch (err) { next(err); }
});

// PATCH /api/risks/:id
router.patch('/:id', ...base, requireRole('org_admin','project_manager','engineer'), async (req, res, next) => {
  try {
    const allowed = ['title','description','category','probability','impact',
                     'status','owner_id','mitigation','contingency','closed_at'];
    const updates = {};
    allowed.forEach(k => { if (req.body[k] !== undefined) updates[k] = req.body[k]; });
    if (req.body.status === 'closed') updates.closed_at = new Date().toISOString().slice(0, 10);

    if (!Object.keys(updates).length) return res.status(400).json({ error: 'No valid fields' });

    const setClauses = Object.keys(updates).map((k, i) => `${k} = $${i + 3}`);
    const { rows } = await query(
      `UPDATE risks SET ${setClauses.join(',')} WHERE id = $1 AND org_id = $2 RETURNING *`,
      [req.params.id, req.user.org_id, ...Object.values(updates)]
    );
    if (!rows[0]) return res.status(404).json({ error: 'Risk not found' });
    res.json(rows[0]);
  } catch (err) { next(err); }
});

module.exports = router;
