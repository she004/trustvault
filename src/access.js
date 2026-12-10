// The only place that decides who may do what with a document.
const { transaction } = require('./db');
const audit = require('./audit');

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const parseId = (value) => {
  const id = String(value).toLowerCase();
  return UUID.test(id) ? id : null;
};

// role is 'owner', 'download', 'view' or null. Admin is a separate flag because
// it grants management rights only, never the contents of a file.
const RULES = {
  open: (role, admin) => role !== null || admin,         // see the details page
  view: (role) => ['owner', 'download', 'view'].includes(role),
  download: (role) => ['owner', 'download'].includes(role),
  manage: (role, admin) => role === 'owner' || admin,    // share, revoke, delete, audit
};

// Reads the database on every call. Nothing is cached in the session or process,
// so a revoke applies to the very next request.
async function lookup(client, user, documentId, { lock, includeDeleted }) {
  if (!documentId) return { document: null, role: null };
  const { rows } = await client.query(
    `SELECT id, owner_id, filename, content_type, size, created_at, deleted_at
       FROM documents WHERE id = $1 ${includeDeleted ? '' : 'AND deleted_at IS NULL'}
       FOR ${lock}`,
    [documentId],
  );
  const document = rows[0];
  if (!document) return { document: null, role: null };
  if (document.owner_id === user.id) return { document, role: 'owner' };
  // A separate statement, run after the lock, so it sees any revoke just committed.
  const share = (await client.query(
    'SELECT level FROM shares WHERE document_id = $1 AND user_id = $2', [documentId, user.id],
  )).rows[0];
  return { document, role: share ? share.level : null };
}

class Refused extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

// Authorise, then run fn, in one transaction.
//   write: true    locks the document row exclusively. Reads lock it shared, so a
//                  revoke waits for reads in flight and later reads see the revoke.
//   Refusals are logged. Someone with no access gets 404, the same answer as for
//   an id that does not exist.
async function withDocument(req, rawId, permission, { write = false, includeDeleted = false, attempt = permission }, fn) {
  const documentId = parseId(rawId);
  const outcome = await transaction(async (client) => {
    const { document, role } = await lookup(client, req.user, documentId, {
      lock: write ? 'UPDATE' : 'SHARE', includeDeleted,
    });
    const admin = req.user.is_admin;
    if (!document || !RULES[permission](role, admin)) {
      const mayKnow = document && RULES.open(role, admin);
      await audit.record(client, {
        actor: req.user,
        action: 'denied',
        document: document || (documentId ? { id: documentId } : null),
        detail: `attempted ${attempt}`,
        ip: req.ip,
      });
      return { refused: mayKnow ? new Refused(403, 'You do not have permission to do that.') : new Refused(404, 'Document not found.') };
    }
    return { value: await fn(client, document, role) };
  });
  // Thrown after commit so the 'denied' entry is kept.
  if (outcome.refused) throw outcome.refused;
  return outcome.value;
}

module.exports = { withDocument, parseId, RULES, Refused };
