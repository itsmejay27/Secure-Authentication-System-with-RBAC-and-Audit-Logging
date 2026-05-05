/**
 * middleware/rbac.js
 * Role-Based Access Control middleware.
 */

/**
 * requireRole(...roles)
 * Usage: router.get('/admin-only', requireAuth, requireRole('admin'), handler)
 */
const requireRole = (...roles) => (req, res, next) => {
  if (!req.session || !req.session.user) {
    return res.status(401).json({ error: 'Unauthorized: Please log in first.' });
  }
  if (!roles.includes(req.session.user.role)) {
    return res.status(403).json({
      error: 'Forbidden: You do not have permission to access this resource.',
    });
  }
  next();
};

module.exports = { requireRole };
