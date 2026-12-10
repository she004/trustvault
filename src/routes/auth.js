const express = require('express');
const config = require('../config');
const { pool, transaction } = require('../db');
const audit = require('../audit');
const { hashPassword, verifyPassword } = require('../passwords');
const { COOKIE, cookieOptions, createSession } = require('../sessions');
const { requireLogin, csrf, createLimiter } = require('../security');

const router = express.Router();
const perAccount = createLimiter({ limit: 10, windowMs: 15 * 60 * 1000 });
const perAddress = createLimiter({ limit: 100, windowMs: 15 * 60 * 1000 });

const field = (req, name) => (typeof req.body?.[name] === 'string' ? req.body[name] : '');
const form = (res, view, status, error, values = {}) =>
  res.status(status).render(view, { title: view === 'login' ? 'Log in' : 'Create account', error, values, notice: null });

// Used when the email is unknown, so both failures take the same time.
const dummyHash = hashPassword('not-a-real-password');

router.get('/signup', (req, res) => form(res, 'signup', 200, null));

router.post('/signup', async (req, res) => {
  const name = field(req, 'name').replace(/\p{C}/gu, '').trim();
  const email = field(req, 'email').trim().toLowerCase();
  const password = field(req, 'password');
  const fail = (message) => form(res, 'signup', 400, message, { name, email });

  if (!perAddress(`signup:${req.ip}`)) return form(res, 'signup', 429, 'Too many attempts. Try again later.');
  if (!name || name.length > 80) return fail('Enter your name (up to 80 characters).');
  if (!/^[^\s@\p{C}]+@[^\s@\p{C}]+\.[^\s@\p{C}]+$/u.test(email) || email.length > 200) return fail('Enter a valid email address.');
  if (password.length < 10 || password.length > 200) return fail('Use a password of at least 10 characters.');
  if (email === config.adminEmail) return fail('That email cannot be registered.');

  const passwordHash = await hashPassword(password);
  const created = await transaction(async (client) => {
    const { rows } = await client.query(
      `INSERT INTO users (email, name, password_hash) VALUES ($1, $2, $3)
       ON CONFLICT (email) DO NOTHING RETURNING id, email`,
      [email, name, passwordHash],
    );
    if (!rows[0]) return false;
    await audit.record(client, { actor: rows[0], action: 'signup', ip: req.ip });
    return true;
  });
  if (!created) return fail('An account with that email already exists.');
  return res.redirect(303, '/login?created=1');
});

router.get('/login', (req, res) => {
  res.render('login', {
    title: 'Log in', error: null, values: {},
    notice: req.query.created ? 'Account created. Log in to continue.' : null,
  });
});

router.post('/login', async (req, res) => {
  const email = field(req, 'email').trim().toLowerCase();
  const password = field(req, 'password');
  if (!perAddress(`login:${req.ip}`) || !perAccount(`${req.ip}:${email}`)) {
    return form(res, 'login', 429, 'Too many attempts. Try again in a few minutes.', { email });
  }

  const user = (await pool.query(
    'SELECT id, email, password_hash FROM users WHERE email = $1', [email.replaceAll('\0', '')],
  )).rows[0];
  const valid = await verifyPassword(password.slice(0, 200), user ? user.password_hash : await dummyHash);

  if (!user || !valid) {
    await transaction((client) => audit.record(client, {
      actor: { id: user?.id, email: email || 'unknown' }, action: 'login_failed', ip: req.ip,
    }));
    return form(res, 'login', 401, 'Wrong email or password.', { email });
  }

  const token = await transaction(async (client) => {
    const created = await createSession(client, user.id);
    await audit.record(client, { actor: user, action: 'login', ip: req.ip });
    return created;
  });
  res.cookie(COOKIE, token, { ...cookieOptions, maxAge: config.sessionHours * 3600 * 1000 });
  return res.redirect(303, '/documents');
});

router.post('/logout', requireLogin, csrf, async (req, res) => {
  await transaction(async (client) => {
    await client.query('DELETE FROM sessions WHERE token_hash = $1', [req.user.token_hash]);
    await audit.record(client, { actor: req.user, action: 'logout', ip: req.ip });
  });
  res.clearCookie(COOKIE, cookieOptions);
  res.redirect(303, '/login');
});

module.exports = router;
