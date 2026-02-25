const { query } = require('../config/db');

/**
 * getLicense — fetches the active license for an org.
 * Throws a 402 if no valid license found.
 *
 * Returns: { plan_name, features[], max_projects, max_users, expires_at }
 */
const getLicense = async (orgId) => {
  const { rows } = await query(
    `SELECT l.id, l.status, l.expires_at, l.trial_ends_at,
            p.name AS plan_name, p.features, p.max_projects, p.max_users
     FROM   licenses l
     JOIN   plans    p ON p.id = l.plan_id
     WHERE  l.org_id = $1
       AND  l.status IN ('active','trial')
     ORDER  BY l.started_at DESC
     LIMIT  1`,
    [orgId]
  );

  const license = rows[0];
  if (!license) return null;

  // Check expiry
  const now = new Date();
  const expiry = license.status === 'trial'
    ? new Date(license.trial_ends_at)
    : new Date(license.expires_at);

  if (now > expiry) return null;

  return license;
};

/**
 * requireLicense — gate: org must have a valid, non-expired license.
 * Attach license info to req.license for downstream use.
 */
const requireLicense = async (req, res, next) => {
  try {
    const license = await getLicense(req.user.org_id);
    if (!license) {
      return res.status(402).json({
        error: 'No active license. Please subscribe to continue.',
        upgrade_url: `${process.env.CLIENT_URL}/settings/billing`,
      });
    }
    req.license = license;
    next();
  } catch (err) {
    next(err);
  }
};

/**
 * requireFeature(featureName) — gate: plan must include this feature.
 *
 * Must come after requireLicense.
 * Usage: router.get('/gantt', authenticate, tenant, requireLicense, requireFeature('gantt'), handler)
 */
const requireFeature = (featureName) => (req, res, next) => {
  const features = req.license?.features || [];
  if (!features.includes(featureName)) {
    return res.status(403).json({
      error: `Feature "${featureName}" is not available on your current plan.`,
      current_plan: req.license?.plan_name,
      upgrade_url: `${process.env.CLIENT_URL}/settings/billing`,
    });
  }
  next();
};

/**
 * checkProjectLimit — must be called before creating a new project.
 * Counts existing active projects for the org and compares to plan limit.
 */
const checkProjectLimit = async (req, res, next) => {
  try {
    const { max_projects } = req.license;
    if (max_projects === -1) return next(); // unlimited

    const { rows } = await query(
      `SELECT COUNT(*) AS cnt FROM projects WHERE org_id = $1 AND status != 'cancelled'`,
      [req.user.org_id]
    );

    if (parseInt(rows[0].cnt) >= max_projects) {
      return res.status(403).json({
        error: `Your ${req.license.plan_name} plan allows a maximum of ${max_projects} active projects.`,
        upgrade_url: `${process.env.CLIENT_URL}/settings/billing`,
      });
    }
    next();
  } catch (err) {
    next(err);
  }
};

/**
 * checkUserLimit — must be called before inviting a new user.
 */
const checkUserLimit = async (req, res, next) => {
  try {
    const { max_users } = req.license;
    if (max_users === -1) return next();

    const { rows } = await query(
      `SELECT COUNT(*) AS cnt FROM users WHERE org_id = $1 AND is_active = true`,
      [req.user.org_id]
    );

    if (parseInt(rows[0].cnt) >= max_users) {
      return res.status(403).json({
        error: `Your ${req.license.plan_name} plan allows a maximum of ${max_users} users.`,
        upgrade_url: `${process.env.CLIENT_URL}/settings/billing`,
      });
    }
    next();
  } catch (err) {
    next(err);
  }
};

module.exports = {
  getLicense,
  requireLicense,
  requireFeature,
  checkProjectLimit,
  checkUserLimit,
};
