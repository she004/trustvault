const express = require('express');
const multer = require('multer');
const config = require('../config');
const { pool, transaction } = require('../db');
const audit = require('../audit');
const { withDocument, parseId, RULES, Refused } = require('../access');
const { detectType, safeFilename, PREVIEWABLE } = require('../files');
const { renderPages } = require('../preview');
const { requireLogin, csrf } = require('../security');
const { randomToken } = require('../sessions');

const router = express.Router();
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: config.maxUploadBytes, files: 1, fields: 5, fieldSize: 1000 },
  defParamCharset: 'utf8',
});

const NOTICES = {
  uploaded: 'Document uploaded. Only you can reach it until you share it.',
  shared: 'Access granted.',
  revoked: 'Access revoked. It stopped working immediately.',
  deleted: 'Document deleted.',
};
const notice = (req) => (Object.hasOwn(NOTICES, req.query.msg) ? NOTICES[req.query.msg] : null);

// GET routes that write an audit entry must not run for HEAD requests.
const noHead = (req, res, next) => (req.method === 'HEAD' ? res.sendStatus(405) : next());

async function listPage(req, res, status = 200, error = null) {
  const owned = (await pool.query(
    `SELECT d.id, d.filename, d.size, d.created_at, count(s.user_id)::int AS shared_with
       FROM documents d LEFT JOIN shares s ON s.document_id = d.id
      WHERE d.owner_id = $1 AND d.deleted_at IS NULL
      GROUP BY d.id ORDER BY d.created_at DESC`,
    [req.user.id],
  )).rows;
  const shared = (await pool.query(
    `SELECT d.id, d.filename, d.size, s.level, s.created_at, u.name AS owner_name, u.email AS owner_email
       FROM shares s
       JOIN documents d ON d.id = s.document_id AND d.deleted_at IS NULL
       JOIN users u ON u.id = d.owner_id
      WHERE s.user_id = $1 ORDER BY s.created_at DESC`,
    [req.user.id],
  )).rows;
  res.status(status).render('documents', { title: 'My documents', owned, shared, error, notice: notice(req) });
}

router.get('/documents', requireLogin, (req, res) => listPage(req, res));

router.post('/documents', requireLogin, upload.single('file'), csrf, async (req, res) => {
  if (!req.file || req.file.size === 0) return listPage(req, res, 400, 'Choose a non-empty file to upload.');
  const filename = safeFilename(req.file.originalname);
  const contentType = detectType(req.file.buffer);

  const id = await transaction(async (client) => {
    // Serialises one user's uploads so parallel requests cannot pass the quota.
    await client.query('SELECT 1 FROM users WHERE id = $1 FOR NO KEY UPDATE', [req.user.id]);
    const { count } = (await client.query(
      'SELECT count(*)::int AS count FROM documents WHERE owner_id = $1 AND deleted_at IS NULL', [req.user.id],
    )).rows[0];
    if (count >= config.maxDocumentsPerUser) return null;
    const document = (await client.query(
      `INSERT INTO documents (owner_id, filename, content_type, size, content)
       VALUES ($1, $2, $3, $4, $5) RETURNING id, owner_id, filename`,
      [req.user.id, filename, contentType, req.file.size, req.file.buffer],
    )).rows[0];
    await audit.record(client, { actor: req.user, action: 'upload', document, ip: req.ip });
    return document.id;
  });
  if (!id) return listPage(req, res, 400, `You can keep up to ${config.maxDocumentsPerUser} documents. Delete one first.`);
  return res.redirect(303, `/documents/${id}?msg=uploaded`);
});

async function detailPage(req, res, rawId, status = 200, error = null) {
  const data = await withDocument(req, rawId, 'open', {}, async (client, document, role) => {
    const canManage = RULES.manage(role, req.user.is_admin);
    const shares = canManage ? (await client.query(
      `SELECT s.user_id, s.level, s.link_token, s.created_at, u.name, u.email
         FROM shares s JOIN users u ON u.id = s.user_id
        WHERE s.document_id = $1 ORDER BY s.created_at`,
      [document.id],
    )).rows : [];
    const owner = (await client.query('SELECT name, email FROM users WHERE id = $1', [document.owner_id])).rows[0];
    const myLink = (await client.query(
      'SELECT link_token FROM shares WHERE document_id = $1 AND user_id = $2', [document.id, req.user.id],
    )).rows[0]?.link_token;
    return {
      document, owner, shares, myLink, canManage,
      canView: RULES.view(role),
      canDownload: RULES.download(role),
      previewable: PREVIEWABLE.has(document.content_type),
      role: role || 'admin',
    };
  });
  const baseUrl = `${req.protocol}://${req.get('host')}`;
  res.status(status).render('document', { title: data.document.filename, ...data, baseUrl, error, notice: notice(req) });
}

router.get('/documents/:id', requireLogin, (req, res) => detailPage(req, res, req.params.id));

router.get('/documents/:id/view', requireLogin, noHead, async (req, res) => {
  const { document, content, role } = await withDocument(req, req.params.id, 'view', {}, async (client, doc, granted) => {
    const row = (await client.query('SELECT content FROM documents WHERE id = $1', [doc.id])).rows[0];
    await audit.record(client, { actor: req.user, action: 'view', document: doc, ip: req.ip });
    return { document: doc, content: row.content, role: granted };
  });

  // Rendering happens after commit, so a slow file never holds database locks.
  let preview = null;
  if (PREVIEWABLE.has(document.content_type)) {
    const stampText = `${req.user.email}  ${new Date().toISOString().slice(0, 16)}Z`;
    preview = await renderPages(content, document.content_type, stampText).catch((err) => {
      console.error(`Preview failed for ${document.id}: ${err.message}`);
      return null;
    });
  }
  res.render('view', { title: document.filename, document, preview, canDownload: RULES.download(role) });
});

router.get('/documents/:id/download', requireLogin, noHead, async (req, res) => {
  const { document, content } = await withDocument(req, req.params.id, 'download', {}, async (client, doc) => {
    const row = (await client.query('SELECT content FROM documents WHERE id = $1', [doc.id])).rows[0];
    await audit.record(client, { actor: req.user, action: 'download', document: doc, ip: req.ip });
    return { document: doc, content: row.content };
  });
  // Always an attachment of unknown type, so an uploaded file can never run as a page.
  res.attachment(document.filename);
  res.set('Content-Type', 'application/octet-stream');
  res.send(content);
});

router.post('/documents/:id/shares', requireLogin, csrf, async (req, res) => {
  const email = String(req.body.email ?? '').trim().toLowerCase().replaceAll('\0', '');
  const level = req.body.level;

  const problem = await withDocument(req, req.params.id, 'manage', { write: true, attempt: 'share' }, async (client, document) => {
    if (level !== 'view' && level !== 'download') return 'Choose view or download.';
    const target = (await client.query('SELECT id, email FROM users WHERE email = $1', [email])).rows[0];
    if (!target) return 'No account uses that email. Ask them to sign up first.';
    if (target.id === document.owner_id) return 'The owner already has full access.';
    if (target.id === req.user.id) return 'You cannot grant access to yourself.';
    await client.query(
      `INSERT INTO shares (document_id, user_id, level, link_token) VALUES ($1, $2, $3, $4)
       ON CONFLICT (document_id, user_id) DO UPDATE SET level = EXCLUDED.level`,
      [document.id, target.id, level, randomToken()],
    );
    await audit.record(client, { actor: req.user, action: 'share', document, detail: `${target.email} (${level})`, ip: req.ip });
    return null;
  });
  if (problem) return detailPage(req, res, req.params.id, 400, problem);
  return res.redirect(303, `/documents/${parseId(req.params.id)}?msg=shared`);
});

router.post('/documents/:id/shares/:userId/revoke', requireLogin, csrf, async (req, res) => {
  await withDocument(req, req.params.id, 'manage', { write: true, attempt: 'revoke' }, async (client, document) => {
    const userId = parseId(req.params.userId);
    const removed = userId && (await client.query(
      `DELETE FROM shares s USING users u
        WHERE s.user_id = u.id AND s.document_id = $1 AND s.user_id = $2 RETURNING u.email`,
      [document.id, userId],
    )).rows[0];
    // Nothing changed, so nothing is logged.
    if (!removed) throw new Refused(404, 'That person does not have access.');
    await audit.record(client, { actor: req.user, action: 'revoke', document, detail: removed.email, ip: req.ip });
  });
  res.redirect(303, `/documents/${parseId(req.params.id)}?msg=revoked`);
});

router.post('/documents/:id/delete', requireLogin, csrf, async (req, res) => {
  await withDocument(req, req.params.id, 'manage', { write: true, attempt: 'delete' }, async (client, document) => {
    await client.query('DELETE FROM shares WHERE document_id = $1', [document.id]);
    await client.query('UPDATE documents SET content = NULL, deleted_at = now() WHERE id = $1', [document.id]);
    await audit.record(client, { actor: req.user, action: 'delete', document, ip: req.ip });
  });
  res.redirect(303, '/documents?msg=deleted');
});

// A share link is a shortcut, not a key: it works only for the logged-in person it
// was made for, and the page it leads to checks access again.
router.get('/s/:token', requireLogin, noHead, async (req, res) => {
  const share = (await pool.query(
    'SELECT document_id FROM shares WHERE link_token = $1 AND user_id = $2',
    [String(req.params.token).replaceAll('\0', ''), req.user.id],
  )).rows[0];
  if (!share) {
    await transaction((client) => audit.record(client, {
      actor: req.user, action: 'denied', detail: 'attempted share link', ip: req.ip,
    }));
    throw new Refused(404, 'This link does not work for your account.');
  }
  res.redirect(303, `/documents/${share.document_id}`);
});

module.exports = router;
