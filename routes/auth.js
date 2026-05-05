/**
 * routes/auth.js
 * Handles: POST /api/auth/signup, POST /api/auth/login, POST /api/auth/logout
 *          GET  /api/auth/me
 */
const express   = require('express');
const validator = require('validator');
const router    = express.Router();

const db          = require('../db');
const {
  hashString, verifyHash,
  encrypt, decrypt,
  deterministicEncrypt, deterministicDecrypt,
} = require('../cryptoUtils');
const { requireAuth } = require('../middleware/auth');

// ─── Helper: write an audit log row ────────────────────────────────────────
async function auditLog(conn, { userId, userEmail, action, status, details, ip, ua }) {
  await conn.execute(
    `INSERT INTO audit_logs
       (user_id, user_email, action, status, details, ip_address, user_agent)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [userId || null, userEmail || null, action, status, details || null, ip || null, ua || null]
  );
}

function getClientIp(req) {
  return (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
}

// ─── Input validators ──────────────────────────────────────────────────────
const SECURITY_QUESTIONS = [
  "What was the name of your first pet?",
  "What is your mother's maiden name?",
  "What city were you born in?",
  "What was the name of your elementary school?",
  "What is your oldest sibling's middle name?",
];

function validateSignupBody(body) {
  const errors = [];

  if (!body.full_name || body.full_name.trim().length < 2)
    errors.push('Full name must be at least 2 characters.');

  if (!body.email || !validator.isEmail(body.email))
    errors.push('A valid email address is required.');

  if (!body.password || body.password.length < 8 ||
      !/[A-Z]/.test(body.password) ||
      !/[0-9]/.test(body.password) ||
      !/[^A-Za-z0-9]/.test(body.password))
    errors.push('Password must be at least 8 chars with 1 uppercase, 1 number, and 1 special character.');

  if (!body.contact_number || !/^\+?[0-9\s\-()]{7,20}$/.test(body.contact_number))
    errors.push('A valid contact number is required (7-20 digits).');

  if (!body.address || body.address.trim().length < 5)
    errors.push('Address must be at least 5 characters.');

  if (!body.birthdate || !validator.isDate(body.birthdate, { format: 'YYYY-MM-DD' }))
    errors.push('A valid birthdate (YYYY-MM-DD) is required.');
  else {
    const age = Math.floor((Date.now() - new Date(body.birthdate)) / 31557600000);
    if (age < 13) errors.push('You must be at least 13 years old.');
  }

  if (!body.security_question || !SECURITY_QUESTIONS.includes(body.security_question))
    errors.push('Please select a valid security question.');

  if (!body.security_answer || body.security_answer.trim().length < 2)
    errors.push('Security answer must be at least 2 characters.');

  return errors;
}

// ─── POST /api/auth/signup ─────────────────────────────────────────────────
router.post('/signup', async (req, res) => {
  const conn = await db.getConnection();
  const ip   = getClientIp(req);
  const ua   = req.headers['user-agent'] || '';
  try {
    const errors = validateSignupBody(req.body);
    if (errors.length) return res.status(400).json({ errors });

    const {
      full_name, email, password,
      contact_number, address, birthdate,
      security_question, security_answer,
    } = req.body;

    // Check for duplicate email (deterministic lookup)
    const encEmail = deterministicEncrypt(email);
    const [existing] = await conn.execute(
      'SELECT id FROM users WHERE email = ?', [encEmail]
    );
    if (existing.length > 0) {
      await auditLog(conn, {
        userEmail: email, action: 'REGISTER', status: 'FAILED',
        details: 'Email already in use.', ip, ua,
      });
      return res.status(409).json({ error: 'An account with this email already exists.' });
    }

    // Protect each field
    const [
      pwHash, answerHash,
      encName, encContact, encAddress, encBirthdate,
    ] = await Promise.all([
      hashString(password),
      hashString(security_answer.trim().toLowerCase()),
      Promise.resolve(encrypt(full_name.trim())),
      Promise.resolve(encrypt(contact_number.trim())),
      Promise.resolve(encrypt(address.trim())),
      Promise.resolve(encrypt(birthdate)),
    ]);

    const [result] = await conn.execute(
      `INSERT INTO users
         (full_name, email, password_hash, contact_number, address,
          birthdate, security_question, security_answer_hash, role)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'user')`,
      [encName, encEmail, pwHash, encContact, encAddress,
       encBirthdate, security_question, answerHash]
    );

    await auditLog(conn, {
      userId: result.insertId, userEmail: email,
      action: 'REGISTER', status: 'SUCCESS',
      details: 'User registered successfully.', ip, ua,
    });

    res.status(201).json({ message: 'Account created successfully. Please log in.' });
  } catch (err) {
    console.error('[signup]', err);
    res.status(500).json({ error: 'Server error during registration.' });
  } finally {
    conn.release();
  }
});

// ─── POST /api/auth/login ──────────────────────────────────────────────────
router.post('/login', async (req, res) => {
  const conn = await db.getConnection();
  const ip   = getClientIp(req);
  const ua   = req.headers['user-agent'] || '';
  try {
    const { email, password } = req.body;
    if (!email || !password)
      return res.status(400).json({ error: 'Email and password are required.' });

    const encEmail = deterministicEncrypt(email);
    const [rows]   = await conn.execute(
      'SELECT * FROM users WHERE email = ?', [encEmail]
    );

    if (rows.length === 0) {
      await auditLog(conn, {
        userEmail: email, action: 'LOGIN_FAILED', status: 'FAILED',
        details: 'No account found with this email.', ip, ua,
      });
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    const user   = rows[0];
    const valid  = await verifyHash(password, user.password_hash);

    if (!valid) {
      await auditLog(conn, {
        userId: user.id, userEmail: email, action: 'LOGIN_FAILED', status: 'FAILED',
        details: 'Incorrect password.', ip, ua,
      });
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    if (!user.is_active) {
      return res.status(403).json({ error: 'Your account has been deactivated.' });
    }

    // Regenerate session to prevent fixation
    req.session.regenerate((err) => {
      if (err) return res.status(500).json({ error: 'Session error.' });

      req.session.user = {
        id:    user.id,
        email: deterministicDecrypt(user.email),
        name:  decrypt(user.full_name),
        role:  user.role,
      };

      auditLog(conn, {
        userId: user.id, userEmail: email,
        action: 'LOGIN_SUCCESS', status: 'SUCCESS',
        details: `Logged in as ${user.role}.`, ip, ua,
      }).catch(console.error);

      conn.release();
      res.json({
        message: 'Login successful.',
        user: req.session.user,
      });
    });
  } catch (err) {
    console.error('[login]', err);
    conn.release();
    res.status(500).json({ error: 'Server error during login.' });
  }
});

// ─── POST /api/auth/logout ─────────────────────────────────────────────────
router.post('/logout', requireAuth, async (req, res) => {
  const conn = await db.getConnection();
  const ip   = getClientIp(req);
  const ua   = req.headers['user-agent'] || '';
  const { id: userId, email } = req.session.user;
  try {
    await auditLog(conn, {
      userId, userEmail: email,
      action: 'LOGOUT', status: 'SUCCESS',
      details: 'User logged out.', ip, ua,
    });
    req.session.destroy((err) => {
      if (err) return res.status(500).json({ error: 'Could not end session.' });
      res.clearCookie('connect.sid');
      res.json({ message: 'Logged out successfully.' });
    });
  } catch (err) {
    console.error('[logout]', err);
    res.status(500).json({ error: 'Server error during logout.' });
  } finally {
    conn.release();
  }
});

// ─── GET /api/auth/me ──────────────────────────────────────────────────────
router.get('/me', requireAuth, (req, res) => {
  res.json({ user: req.session.user });
});

// ─── GET /api/auth/security-questions ─────────────────────────────────────
router.get('/security-questions', (req, res) => {
  res.json({ questions: SECURITY_QUESTIONS });
});

module.exports = router;
