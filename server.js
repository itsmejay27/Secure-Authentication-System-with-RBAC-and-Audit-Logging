require('dotenv').config();
const express      = require('express');
const session      = require('express-session');
const helmet       = require('helmet');
const cors         = require('cors');
const path         = require('path');
const rateLimit    = require('express-rate-limit');

const authRoutes  = require('./routes/auth');
const userRoutes  = require('./routes/user');
const adminRoutes = require('./routes/admin');

const app  = express();
const PORT = process.env.PORT || 3000;

// ─── Security Headers ──────────────────────────────────────────────────────
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc:  ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      styleSrc:   ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com", "https://fonts.gstatic.com"],
      fontSrc:    ["'self'", "https://fonts.gstatic.com"],
      imgSrc:     ["'self'", "data:"],
    },
  },
}));

// ─── Rate Limiting ─────────────────────────────────────────────────────────
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max:      100,  // Increased for development testing
  message:  { error: 'Too many requests from this IP, please try again later.' },
  standardHeaders: true,
  legacyHeaders:   false,
});

// ─── Body Parsing ──────────────────────────────────────────────────────────
app.use(express.json({ limit: '10kb' }));
app.use(express.urlencoded({ extended: true, limit: '10kb' }));

// ─── Session ───────────────────────────────────────────────────────────────
app.use(session({
  secret:            process.env.SESSION_SECRET || 'change-me-in-production',
  resave:            false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure:   process.env.NODE_ENV === 'production',
    sameSite: 'lax',
    maxAge:   60 * 60 * 1000, // 1 hour
  },
  name: 'sid',
}));

// ─── Static Files ──────────────────────────────────────────────────────────
app.use(express.static(path.join(__dirname, 'client')));

// ─── API Routes ────────────────────────────────────────────────────────────
app.use('/api/auth',  authLimiter, authRoutes);
app.use('/api/user',  userRoutes);
app.use('/api/admin', adminRoutes);

// ─── Page Routes (SPA-style guards handled client-side) ───────────────────
app.get('/',              (req, res) => res.sendFile(path.join(__dirname, 'client', 'index.html')));
app.get('/signup',        (req, res) => res.sendFile(path.join(__dirname, 'client', 'signup.html')));
app.get('/dashboard',     (req, res) => res.sendFile(path.join(__dirname, 'client', 'dashboard.html')));
app.get('/profile',       (req, res) => res.sendFile(path.join(__dirname, 'client', 'profile.html')));
app.get('/admin',         (req, res) => res.sendFile(path.join(__dirname, 'client', 'admin.html')));

// ─── 404 ───────────────────────────────────────────────────────────────────
app.use((req, res) => res.status(404).json({ error: 'Route not found.' }));

// ─── Global Error Handler ──────────────────────────────────────────────────
app.use((err, req, res, next) => {
  console.error('[UNHANDLED ERROR]', err);
  res.status(500).json({ error: 'An unexpected server error occurred.' });
});

// ─── Start ─────────────────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`\n🔐 Secure Auth System running at http://localhost:${PORT}`);
  console.log(`   NODE_ENV : ${process.env.NODE_ENV || 'development'}`);
  console.log(`   Database : ${process.env.DB_NAME}@${process.env.DB_HOST}`);
  console.log(`\n   First run? Hit POST http://localhost:${PORT}/api/admin/seed to create the admin account.\n`);
});
