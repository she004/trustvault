const path = require('node:path');
const express = require('express');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const multer = require('multer');
const config = require('./config');
const { pool } = require('./db');
const { loadUser } = require('./sessions');
const { sameOrigin } = require('./security');

function createApp() {
  const app = express();
  app.set('view engine', 'ejs');
  app.set('views', path.join(__dirname, '..', 'views'));
  app.set('trust proxy', config.production ? 1 : false);
  app.set('etag', false);

  app.use(helmet({
    contentSecurityPolicy: {
      useDefaults: false,
      // No JavaScript at all: pages are rendered on the server.
      directives: {
        defaultSrc: ["'none'"],
        styleSrc: ["'self'"],
        imgSrc: ["'self'", 'data:'],
        formAction: ["'self'"],
        baseUri: ["'none'"],
        frameAncestors: ["'none'"],
      },
    },
    // 'no-referrer' would make browsers send "Origin: null" on our own forms.
    referrerPolicy: { policy: 'same-origin' },
  }));

  app.locals.fmtSize = (bytes) => (bytes < 1024 ? `${bytes} B`
    : bytes < 1048576 ? `${(bytes / 1024).toFixed(1)} KB` : `${(bytes / 1048576).toFixed(1)} MB`);
  app.locals.fmtDate = (date) => `${new Date(date).toISOString().slice(0, 19).replace('T', ' ')} UTC`;

  app.use(express.static(path.join(__dirname, '..', 'public')));
  app.get('/healthz', async (req, res) => {
    await pool.query('SELECT 1');
    res.send('ok');
  });

  // Nothing private may be replayed from a browser or proxy cache after a revoke.
  app.use((req, res, next) => {
    res.set('Cache-Control', 'no-store');
    res.locals.user = null;
    next();
  });
  app.use(sameOrigin);
  app.use(express.urlencoded({ extended: false, limit: '20kb' }));
  app.use(cookieParser());
  app.use(loadUser);

  app.get('/', (req, res) => res.redirect(303, req.user ? '/documents' : '/login'));
  app.use(require('./routes/auth'));
  app.use(require('./routes/documents'));
  app.use(require('./routes/audit'));

  app.use((req, res) => res.status(404).render('error', { title: 'Not found', message: 'Page not found.' }));

  app.use((err, req, res, next) => {
    if (res.headersSent) return next(err);
    let status = err.status || 500;
    let message = err.message;
    if (err instanceof multer.MulterError) {
      status = err.code === 'LIMIT_FILE_SIZE' ? 413 : 400;
      message = status === 413 ? 'Files can be at most 5 MB.' : 'That upload could not be read.';
    }
    if (status >= 500) {
      console.error(err);
      message = 'Something went wrong on our side.';
    }
    const title = { 403: 'Not allowed', 404: 'Not found', 413: 'File too large' }[status] || 'Error';
    return res.status(status).render('error', { title, message });
  });

  return app;
}

module.exports = { createApp };
