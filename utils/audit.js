/**
 * utils/audit.js
 * Shared audit logging utility.
 */
const db = require('../db');

async function auditLog({ userId, userEmail, action, status, details, ip, ua }) {
  const conn = await db.getConnection();
  try {
    await conn.execute(
      `INSERT INTO audit_logs
         (user_id, user_email, action, status, details, ip_address, user_agent)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [userId || null, userEmail || null, action, status, details || null, ip || null, ua || null]
    );
  } finally {
    conn.release();
  }
}

module.exports = { auditLog };