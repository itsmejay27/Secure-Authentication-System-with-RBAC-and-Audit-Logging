/**
 * middleware/auth.js
 * Ensures the user is authenticated (has an active session).
 */
const requireAuth = (req, res, next) => {
  if (!req.session || !req.session.user) {
    return res.status(401).json({ error: 'Unauthorized: Please log in first.' });
  }
  next();
};

/**
 * Ensures the user is a guest (not logged in).
 * Redirect logged-in users away from login/signup pages.
 */
const requireGuest = (req, res, next) => {
  if (req.session && req.session.user) {
    const role = req.session.user.role;
    return res.redirect(role === 'admin' ? '/admin.html' : '/dashboard.html');
  }
  next();
};

module.exports = { requireAuth, requireGuest };
