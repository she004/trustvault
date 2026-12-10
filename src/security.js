const crypto = require('node:crypto');

function requireLogin(req, res, next) {
  if (req.user) return next();
  return res.redirect(303, '/login');
}

// Refuses form posts that a browser says came from another site.
function sameOrigin(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const origin = req.get('origin');
  let foreign = req.get('sec-fetch-site') === 'cross-site';
  if (origin) {
    try {
      foreign ||= new URL(origin).host !== req.get('host');
    } catch {
      foreign = true;
    }
  }
  if (foreign) return res.status(403).render('error', { title: 'Request refused', message: 'Cross-site request.' });
  return next();
}

// Per-session token that every logged-in form must send back.
function csrf(req, res, next) {
  const field = req.body?._csrf;
  const sent = Buffer.from(typeof field === 'string' ? field : '');
  const expected = Buffer.from(req.user.csrf_token);
  if (sent.length === expected.length && crypto.timingSafeEqual(sent, expected)) return next();
  return res.status(403).render('error', { title: 'Request refused', message: 'Your form expired. Reload the page and try again.' });
}

// Small fixed-window limiter. State is per process, which is enough for one instance.
function createLimiter({ limit, windowMs }) {
  const hits = new Map();
  return (key) => {
    const now = Date.now();
    if (hits.size > 10000) hits.clear();
    const entry = hits.get(key);
    if (!entry || entry.resetAt < now) {
      hits.set(key, { count: 1, resetAt: now + windowMs });
      return true;
    }
    entry.count += 1;
    return entry.count <= limit;
  };
}

module.exports = { requireLogin, sameOrigin, csrf, createLimiter };
