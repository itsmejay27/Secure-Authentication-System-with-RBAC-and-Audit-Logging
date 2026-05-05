/**
 * routes/admin.js
 * Admin-only routes:
 *   GET  /api/admin/users          - list all users
 *   GET  /api/admin/logs           - view all audit logs
 *   PUT  /api/admin/users/:id/role - change a user's role
 *   POST /api/admin/seed           - create the default admin account (run once)
 */
const express = require('express');
const router  = express.Router();

const db          = require('../db');
const {
  hashString, encrypt, decrypt,
  deterministicEncrypt, deterministicDecrypt,
} = require('../cryptoUtils');
const { requireAuth } = require('../middleware/auth');
const { requireRole  } = require('../middleware/rbac');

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

// ─── GET /api/admin/users ──────────────────────────────────────────────────
router.get('/users', requireAuth, requireRole('admin'), async (req, res) => {
  const conn = await db.getConnection();
  try {
    const [rows] = await conn.execute(
      'SELECT id, full_name, email, contact_number, address, birthdate, security_question, role, is_active, created_at, updated_at FROM users ORDER BY created_at DESC'
    );
    const users = rows.map(u => ({
      id:                u.id,
      full_name:         decrypt(u.full_name),
      email:             deterministicDecrypt(u.email),
      contact_number:    decrypt(u.contact_number),
      address:           decrypt(u.address),
      birthdate:         decrypt(u.birthdate),
      security_question: u.security_question,
      role:              u.role,
      is_active:         u.is_active,
      created_at:        u.created_at,
      updated_at:        u.updated_at,
    }));
    res.json({ users });
  } catch (err) {
    console.error('[admin GET users]', err);
    res.status(500).json({ error: 'Could not fetch users.' });
  } finally {
    conn.release();
  }
});

// ─── GET /api/admin/logs ───────────────────────────────────────────────────
router.get('/logs', requireAuth, requireRole('admin'), async (req, res) => {
  const conn = await db.getConnection();
  const ip   = getClientIp(req);
  const ua   = req.headers['user-agent'] || '';
  try {
    const { action, status, limit = 200, offset = 0 } = req.query;

    let sql    = 'SELECT * FROM audit_logs WHERE 1=1';
    const args = [];
    if (action) { sql += ' AND action = ?';  args.push(action); }
    if (status) { sql += ' AND status = ?';  args.push(status); }
    sql += ' ORDER BY created_at DESC LIMIT ? OFFSET ?';
    args.push(Number(limit), Number(offset));

    const [logs] = await conn.execute(sql, args);

    await auditLog(conn, {
      userId: req.session.user.id, userEmail: req.session.user.email,
      action: 'VIEW_LOGS', status: 'SUCCESS',
      details: `Admin viewed audit logs. Filters: action=${action||'all'}, status=${status||'all'}`,
      ip, ua,
    });

    res.json({ logs });
  } catch (err) {
    console.error('[admin GET logs]', err);
    res.status(500).json({ error: 'Could not fetch logs.' });
  } finally {
    conn.release();
  }
});

// ─── PUT /api/admin/users/:id/role ────────────────────────────────────────
router.put('/users/:id/role', requireAuth, requireRole('admin'), async (req, res) => {
  const conn = await db.getConnection();
  const ip   = getClientIp(req);
  const ua   = req.headers['user-agent'] || '';
  try {
    const targetId = parseInt(req.params.id, 10);
    const { role } = req.body;

    if (!['admin', 'user'].includes(role))
      return res.status(400).json({ error: 'Role must be "admin" or "user".' });

    if (targetId === req.session.user.id)
      return res.status(400).json({ error: 'You cannot change your own role.' });

    const [rows] = await conn.execute('SELECT id, email FROM users WHERE id = ?', [targetId]);
    if (!rows.length) return res.status(404).json({ error: 'User not found.' });

    await conn.execute('UPDATE users SET role = ? WHERE id = ?', [role, targetId]);

    await auditLog(conn, {
      userId: req.session.user.id, userEmail: req.session.user.email,
      action: 'ADMIN_ACTION', status: 'SUCCESS',
      details: `Changed user #${targetId} role to "${role}".`, ip, ua,
    });

    res.json({ message: `User #${targetId} role updated to "${role}".` });
  } catch (err) {
    console.error('[admin PUT role]', err);
    res.status(500).json({ error: 'Could not update role.' });
  } finally {
    conn.release();
  }
});

// ─── DELETE /api/admin/users/:id ──────────────────────────────────────────
router.delete('/users/:id', requireAuth, requireRole('admin'), async (req, res) => {
  const conn = await db.getConnection();
  const ip   = getClientIp(req);
  const ua   = req.headers['user-agent'] || '';
  try {
    const targetId = parseInt(req.params.id, 10);
    if (targetId === req.session.user.id)
      return res.status(400).json({ error: 'You cannot deactivate your own account.' });

    await conn.execute('UPDATE users SET is_active = 0 WHERE id = ?', [targetId]);

    await auditLog(conn, {
      userId: req.session.user.id, userEmail: req.session.user.email,
      action: 'ADMIN_ACTION', status: 'SUCCESS',
      details: `Admin deactivated user #${targetId}.`, ip, ua,
    });

    res.json({ message: `User #${targetId} deactivated.` });
  } catch (err) {
    console.error('[admin DELETE user]', err);
    res.status(500).json({ error: 'Could not deactivate user.' });
  } finally {
    conn.release();
  }
});

// ─── POST /api/admin/seed ─────────────────────────────────────────────────
// One-time: creates the default admin account.
// REMOVE or DISABLE this route after first use.
router.post('/seed', async (req, res) => {
  const conn = await db.getConnection();
  try {
    const encEmail = deterministicEncrypt('admin@system.local');
    const [existing] = await conn.execute('SELECT id FROM users WHERE email = ?', [encEmail]);
    if (existing.length > 0)
      return res.status(409).json({ error: 'Admin account already exists.' });

    const [result] = await conn.execute(
      `INSERT INTO users
         (full_name, email, password_hash, contact_number, address,
          birthdate, security_question, security_answer_hash, role)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'admin')`,
      [
        encrypt('System Administrator'),
        encEmail,
        await hashString('Admin@123456'),
        encrypt('00000000000'),
        encrypt('System Address'),
        encrypt('2000-01-01'),
        "What was the name of your first pet?",
        await hashString('admin'),
      ]
    );

    res.status(201).json({
      message: 'Default admin created.',
      credentials: { email: 'admin@system.local', password: 'Admin@123456' },
      note: 'Change these credentials immediately and disable this endpoint.',
    });
  } catch (err) {
    console.error('[admin seed]', err);
    res.status(500).json({ error: 'Could not seed admin.' });
  } finally {
    conn.release();
  }
});

module.exports = router;
