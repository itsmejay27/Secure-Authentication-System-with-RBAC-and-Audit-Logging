/**
 * routes/user.js
 * User CRUD: GET /api/user/profile, PUT /api/user/profile, DELETE /api/user/account
 * All routes require authentication. Users can only access their own data.
 */
const express = require('express');
const router  = express.Router();
const validator = require('validator');

const db          = require('../db');
const {
  hashString, verifyHash,
  encrypt, decrypt,
  deterministicDecrypt,
} = require('../cryptoUtils');
const { requireAuth } = require('../middleware/auth');

function getClientIp(req) {
  return (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
}

async function auditLog(conn, { userId, userEmail, action, status, details, ip, ua }) {
  await conn.execute(
    `INSERT INTO audit_logs
       (user_id, user_email, action, status, details, ip_address, user_agent)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [userId || null, userEmail || null, action, status, details || null, ip || null, ua || null]
  );
}

// Helper: fetch & decrypt a user row
function decryptUser(row) {
  return {
    id:                row.id,
    full_name:         decrypt(row.full_name),
    email:             deterministicDecrypt(row.email),
    contact_number:    decrypt(row.contact_number),
    address:           decrypt(row.address),
    birthdate:         decrypt(row.birthdate),
    security_question: row.security_question,
    role:              row.role,
    created_at:        row.created_at,
    updated_at:        row.updated_at,
  };
}

// ─── GET /api/user/profile ─────────────────────────────────────────────────
router.get('/profile', requireAuth, async (req, res) => {
  const conn = await db.getConnection();
  try {
    const [rows] = await conn.execute(
      'SELECT * FROM users WHERE id = ? AND is_active = 1', [req.session.user.id]
    );
    if (!rows.length) return res.status(404).json({ error: 'User not found.' });
    res.json({ user: decryptUser(rows[0]) });
  } catch (err) {
    console.error('[GET profile]', err);
    res.status(500).json({ error: 'Could not fetch profile.' });
  } finally {
    conn.release();
  }
});

// ─── PUT /api/user/profile ─────────────────────────────────────────────────
// Requires the user's current password for verification before any update.
router.put('/profile', requireAuth, async (req, res) => {
  const conn = await db.getConnection();
  const ip   = getClientIp(req);
  const ua   = req.headers['user-agent'] || '';
  const { id: userId, email } = req.session.user;

  try {
    const { current_password, full_name, contact_number, address, birthdate, new_password } = req.body;

    if (!current_password)
      return res.status(400).json({ error: 'Current password is required to make changes.' });

    // Verify current password
    const [rows] = await conn.execute('SELECT * FROM users WHERE id = ?', [userId]);
    if (!rows.length) return res.status(404).json({ error: 'User not found.' });

    const user  = rows[0];
    const valid = await verifyHash(current_password, user.password_hash);
    if (!valid) {
      await auditLog(conn, {
        userId, userEmail: email,
        action: 'UPDATE_PROFILE', status: 'FAILED',
        details: 'Incorrect current password.', ip, ua,
      });
      return res.status(401).json({ error: 'Incorrect current password.' });
    }

    // Build update fields
    const updates = [];
    const params  = [];

    if (full_name && full_name.trim().length >= 2) {
      updates.push('full_name = ?');
      params.push(encrypt(full_name.trim()));
    }
    if (contact_number && /^\+?[0-9\s\-()]{7,20}$/.test(contact_number)) {
      updates.push('contact_number = ?');
      params.push(encrypt(contact_number.trim()));
    }
    if (address && address.trim().length >= 5) {
      updates.push('address = ?');
      params.push(encrypt(address.trim()));
    }
    if (birthdate && validator.isDate(birthdate, { format: 'YYYY-MM-DD' })) {
      updates.push('birthdate = ?');
      params.push(encrypt(birthdate));
    }
    if (new_password) {
      if (new_password.length < 8 ||
          !/[A-Z]/.test(new_password) ||
          !/[0-9]/.test(new_password) ||
          !/[^A-Za-z0-9]/.test(new_password)) {
        return res.status(400).json({
          error: 'New password must be at least 8 chars with 1 uppercase, 1 number, and 1 special character.',
        });
      }
      updates.push('password_hash = ?');
      params.push(await hashString(new_password));
    }

    if (updates.length === 0)
      return res.status(400).json({ error: 'No valid fields provided to update.' });

    params.push(userId);
    await conn.execute(`UPDATE users SET ${updates.join(', ')} WHERE id = ?`, params);

    // Refresh session name if full_name changed
    if (full_name) req.session.user.name = full_name.trim();

    await auditLog(conn, {
      userId, userEmail: email,
      action: 'UPDATE_PROFILE', status: 'SUCCESS',
      details: `Updated fields: ${updates.map(u => u.split(' ')[0]).join(', ')}.`, ip, ua,
    });

    res.json({ message: 'Profile updated successfully.' });
  } catch (err) {
    console.error('[PUT profile]', err);
    res.status(500).json({ error: 'Could not update profile.' });
  } finally {
    conn.release();
  }
});

// ─── DELETE /api/user/account ──────────────────────────────────────────────
// Requires current password + security answer verification.
router.delete('/account', requireAuth, async (req, res) => {
  const conn = await db.getConnection();
  const ip   = getClientIp(req);
  const ua   = req.headers['user-agent'] || '';
  const { id: userId, email } = req.session.user;

  try {
    const { current_password, security_answer } = req.body;

    if (!current_password || !security_answer)
      return res.status(400).json({ error: 'Password and security answer are required.' });

    const [rows] = await conn.execute('SELECT * FROM users WHERE id = ?', [userId]);
    if (!rows.length) return res.status(404).json({ error: 'User not found.' });

    const user = rows[0];

    const [pwValid, ansValid] = await Promise.all([
      verifyHash(current_password, user.password_hash),
      verifyHash(security_answer.trim().toLowerCase(), user.security_answer_hash),
    ]);

    if (!pwValid || !ansValid) {
      await auditLog(conn, {
        userId, userEmail: email,
        action: 'DELETE_ACCOUNT', status: 'FAILED',
        details: 'Verification failed (password or security answer incorrect).', ip, ua,
      });
      return res.status(401).json({ error: 'Verification failed. Check your password and security answer.' });
    }

    // Soft-delete: mark inactive instead of hard delete so audit logs remain intact
    await conn.execute('UPDATE users SET is_active = 0 WHERE id = ?', [userId]);

    await auditLog(conn, {
      userId, userEmail: email,
      action: 'DELETE_ACCOUNT', status: 'SUCCESS',
      details: 'Account deactivated by user.', ip, ua,
    });

    req.session.destroy(() => res.clearCookie('connect.sid'));
    res.json({ message: 'Account deleted successfully.' });
  } catch (err) {
    console.error('[DELETE account]', err);
    res.status(500).json({ error: 'Could not delete account.' });
  } finally {
    conn.release();
  }
});

module.exports = router;
