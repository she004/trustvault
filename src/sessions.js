const crypto = require('node:crypto');
const config = require('./config');
const { pool } = require('./db');

// __Host- makes the browser refuse the cookie unless it is Secure and host-only.
const COOKIE = config.production ? '__Host-tv_session' : 'tv_session';
const cookieOptions = { httpOnly: true, sameSite: 'lax', secure: config.production, path: '/' };

const sha256 = (value) => crypto.createHash('sha256').update(value).digest('hex');
const randomToken = () => crypto.randomBytes(32).toString('base64url');

// Only the hash is stored, so a leaked sessions table cannot be replayed.
async function createSession(client, userId) {
  const token = randomToken();
  await client.query(
    `INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at)
     VALUES ($1, $2, $3, now() + make_interval(hours => $4))`,
    [sha256(token), userId, randomToken(), config.sessionHours],
  );
  return token;
}

async function loadUser(req, res, next) {
  req.user = null;
  const token = req.cookies[COOKIE];
  if (typeof token === 'string') {
    const { rows } = await pool.query(
      `SELECT u.id, u.email, u.name, u.is_admin, s.csrf_token, s.token_hash
         FROM sessions s JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = $1 AND s.expires_at > now()`,
      [sha256(token)],
    );
    req.user = rows[0] || null;
  }
  res.locals.user = req.user;
  next();
}

module.exports = { COOKIE, cookieOptions, createSession, loadUser, randomToken };
