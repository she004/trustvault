const express = require('express');
const { pool } = require('../db');
const audit = require('../audit');
const { withDocument } = require('../access');
const { requireLogin } = require('../security');

const router = express.Router();
const PAGE = 100;
const pageNumber = (req) => Math.min(Math.max(Number.parseInt(req.query.page, 10) || 1, 1), 100000);

// There are deliberately only GET routes here: nothing in the app edits the log.
async function show(req, res, { title, where, params, document = null }) {
  const page = pageNumber(req);
  const { rows } = await pool.query(
    `SELECT * FROM audit_log WHERE ${where} ORDER BY seq DESC LIMIT ${PAGE + 1} OFFSET ${(page - 1) * PAGE}`,
    params,
  );
  res.render('audit', {
    title, document, page,
    entries: rows.slice(0, PAGE),
    hasMore: rows.length > PAGE,
    chain: await audit.verifyChain(),
    showIp: req.user.is_admin,
  });
}

// Owners see their documents' history plus their own account activity.
router.get('/audit', requireLogin, (req, res) => show(req, res, req.user.is_admin
  ? { title: 'Audit trail (all activity)', where: 'true', params: [] }
  : { title: 'Audit trail', where: 'owner_id = $1 OR (actor_id = $1 AND document_id IS NULL)', params: [req.user.id] }));

router.get('/documents/:id/audit', requireLogin, async (req, res) => {
  const document = await withDocument(
    req, req.params.id, 'manage', { includeDeleted: true, attempt: 'read audit trail' },
    async (client, doc) => doc,
  );
  await show(req, res, { title: 'Document history', where: 'document_id = $1', params: [document.id], document });
});

router.get('/admin', requireLogin, async (req, res) => {
  if (!req.user.is_admin) return res.status(404).render('error', { title: 'Not found', message: 'Page not found.' });
  const { rows } = await pool.query(
    `SELECT d.id, d.filename, d.size, d.created_at, u.email AS owner_email
       FROM documents d JOIN users u ON u.id = d.owner_id
      WHERE d.deleted_at IS NULL ORDER BY d.created_at DESC LIMIT 200`,
  );
  return res.render('admin', { title: 'All documents', documents: rows });
});

module.exports = router;
