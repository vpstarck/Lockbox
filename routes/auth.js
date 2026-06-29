// routes/auth.js — registration, login, 2FA, logout
const express = require('express');
const bcrypt = require('bcrypt');
const speakeasy = require('speakeasy');
const QRCode = require('qrcode');
const db = require('../db');

const router = express.Router();

const BCRYPT_ROUNDS = 12;
const MAX_FAILED_ATTEMPTS = 5;
const LOCK_TIME_MS = 15 * 60 * 1000; // 15 minutes

// ---- Validation helpers (defense against malformed/SQLi-style input) ----
// better-sqlite3 uses parameterized queries everywhere below, which is the
// real SQL-injection defense. These checks just reject obviously bad input
// early and give the user a clear error.
const USERNAME_RE = /^[a-zA-Z0-9_]{3,20}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function isStrongEnough(password) {
  return typeof password === 'string' && password.length >= 8;
}

function requireGuest(req, res, next) {
  if (req.session.userId) return res.redirect('/dashboard');
  next();
}

function requireAuth(req, res, next) {
  if (!req.session.userId) return res.redirect('/login');
  next();
}

// ---- Pages ----
router.get('/register', requireGuest, (req, res) => {
  res.render('register', { error: null });
});

router.get('/login', requireGuest, (req, res) => {
  res.render('login', { error: null });
});

// ---- Register ----
router.post('/register', requireGuest, async (req, res) => {
  const { username, email, password, confirmPassword } = req.body;

  if (!USERNAME_RE.test(username || '')) {
    return res.render('register', {
      error: 'Username must be 3-20 characters: letters, numbers, underscores only.',
    });
  }
  if (!EMAIL_RE.test(email || '')) {
    return res.render('register', { error: 'Please enter a valid email address.' });
  }
  if (!isStrongEnough(password)) {
    return res.render('register', { error: 'Password must be at least 8 characters.' });
  }
  if (password !== confirmPassword) {
    return res.render('register', { error: 'Passwords do not match.' });
  }

  const existing = db
    .prepare('SELECT id FROM users WHERE username = ? OR email = ?')
    .get(username, email);
  if (existing) {
    return res.render('register', { error: 'Username or email already in use.' });
  }

  const hash = await bcrypt.hash(password, BCRYPT_ROUNDS);

  db.prepare(
    'INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)'
  ).run(username, email, hash);

  res.redirect('/login');
});

// ---- Login (step 1: password) ----
router.post('/login', requireGuest, async (req, res) => {
  const { username, password } = req.body;

  const user = db
    .prepare('SELECT * FROM users WHERE username = ? OR email = ?')
    .get(username, username);

  const genericError = 'Invalid username or password.';

  if (!user) {
    // Still hash-compare against a dummy to keep timing roughly consistent.
    await bcrypt.compare(password || '', '$2b$12$abcdefghijklmnopqrstuv');
    return res.render('login', { error: genericError });
  }

  if (user.locked_until && user.locked_until > Date.now()) {
    const minutesLeft = Math.ceil((user.locked_until - Date.now()) / 60000);
    return res.render('login', {
      error: `Account locked due to repeated failed attempts. Try again in ${minutesLeft} minute(s).`,
    });
  }

  const valid = await bcrypt.compare(password || '', user.password_hash);

  if (!valid) {
    const attempts = user.failed_attempts + 1;
    let lockedUntil = null;
    if (attempts >= MAX_FAILED_ATTEMPTS) {
      lockedUntil = Date.now() + LOCK_TIME_MS;
    }
    db.prepare(
      'UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?'
    ).run(attempts, lockedUntil, user.id);
    return res.render('login', { error: genericError });
  }

  // Successful password check — reset failure counter.
  db.prepare(
    'UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?'
  ).run(user.id);

  if (user.totp_enabled) {
    // Don't log them in yet — stash a pending id and ask for the 2FA code.
    req.session.pendingUserId = user.id;
    return res.redirect('/login/2fa');
  }

  req.session.userId = user.id;
  res.redirect('/dashboard');
});

// ---- Login (step 2: TOTP, only if enabled) ----
router.get('/login/2fa', (req, res) => {
  if (!req.session.pendingUserId) return res.redirect('/login');
  res.render('login-2fa', { error: null });
});

router.post('/login/2fa', (req, res) => {
  const userId = req.session.pendingUserId;
  if (!userId) return res.redirect('/login');

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
  const { token } = req.body;

  const verified =
    user &&
    user.totp_secret &&
    speakeasy.totp.verify({
      secret: user.totp_secret,
      encoding: 'base32',
      token: (token || '').replace(/\s+/g, ''),
      window: 1,
    });

  if (!verified) {
    return res.render('login-2fa', { error: 'Invalid or expired code.' });
  }

  delete req.session.pendingUserId;
  req.session.userId = user.id;
  res.redirect('/dashboard');
});

// ---- Dashboard ----
router.get('/dashboard', requireAuth, (req, res) => {
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.session.userId);
  res.render('dashboard', { user });
});

// ---- 2FA setup ----
router.get('/2fa/setup', requireAuth, async (req, res) => {
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.session.userId);

  if (user.totp_enabled) {
    return res.redirect('/dashboard');
  }

  const secret = speakeasy.generateSecret({
    name: `Lockbox (${user.username})`,
  });

  // Store the secret unconfirmed; only flip totp_enabled once they verify.
  db.prepare('UPDATE users SET totp_secret = ? WHERE id = ?').run(
    secret.base32,
    user.id
  );

  const qrDataUrl = await QRCode.toDataURL(secret.otpauth_url);

  res.render('2fa-setup', { qrDataUrl, secret: secret.base32, error: null });
});

router.post('/2fa/setup', requireAuth, (req, res) => {
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.session.userId);
  const { token } = req.body;

  const verified =
    user.totp_secret &&
    speakeasy.totp.verify({
      secret: user.totp_secret,
      encoding: 'base32',
      token: (token || '').replace(/\s+/g, ''),
      window: 1,
    });

  if (!verified) {
    return res.render('2fa-setup', {
      error: 'That code did not match. Scan the QR code again and try the latest code.',
      qrDataUrl: null,
      secret: user.totp_secret,
    });
  }

  db.prepare('UPDATE users SET totp_enabled = 1 WHERE id = ?').run(user.id);
  res.redirect('/dashboard');
});

router.post('/2fa/disable', requireAuth, (req, res) => {
  db.prepare(
    'UPDATE users SET totp_enabled = 0, totp_secret = NULL WHERE id = ?'
  ).run(req.session.userId);
  res.redirect('/dashboard');
});

// ---- Logout ----
router.post('/logout', requireAuth, (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('connect.sid');
    res.redirect('/login');
  });
});

module.exports = router;
