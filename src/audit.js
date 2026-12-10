const crypto = require('node:crypto');
const config = require('./config');
const { pool } = require('./db');

const AUDIT_LOCK = 727002;
const GENESIS = '0'.repeat(64);

// Postgres rejects NUL and silently rewrites broken UTF-16, which would make the
// stored row differ from the one that was hashed.
function clean(value, max = 300) {
  if (value === null || value === undefined) return null;
  return String(value).replaceAll('\0', '').slice(0, max).toWellFormed();
}

function computeHash(e) {
  const fields = [
    Number(e.seq), new Date(e.at).toISOString(), e.actor_id, e.actor_email, e.action,
    e.document_id, e.document_name, e.owner_id, e.detail, e.ip, e.prev_hash,
  ];
  return crypto.createHmac('sha256', config.auditSecret).update(JSON.stringify(fields)).digest('hex');
}

// Appends one entry. Must be called inside a transaction, as the last step.
// The advisory lock makes writers take turns, so the chain never forks.
async function record(client, { actor, action, document, detail, ip }) {
  await client.query('SELECT pg_advisory_xact_lock($1)', [AUDIT_LOCK]);
  const last = (await client.query('SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1')).rows[0];
  const entry = {
    seq: last ? Number(last.seq) + 1 : 1,
    at: new Date(),
    actor_id: actor?.id ?? null,
    actor_email: clean(actor?.email ?? 'anonymous'),
    action,
    document_id: document?.id ?? null,
    document_name: clean(document?.filename),
    owner_id: document?.owner_id ?? null,
    detail: clean(detail),
    ip: clean(ip, 60),
    prev_hash: last ? last.hash : GENESIS,
  };
  entry.hash = computeHash(entry);
  const columns = Object.keys(entry);
  await client.query(
    `INSERT INTO audit_log (${columns.join(', ')}) VALUES (${columns.map((_, i) => `$${i + 1}`).join(', ')})`,
    Object.values(entry),
  );
  // A copy of the chain head outside the database (in the host's logs). Deleting
  // the newest rows leaves a valid shorter chain; this is how that gets caught.
  if (config.production) {
    client.afterCommit?.push(() => console.log(`audit-head ${entry.seq}:${entry.hash}`));
  }
}

// Recomputes the whole chain. An edited, inserted or removed row breaks it, except
// removal of the newest rows, which needs an anchor { seq, hash } saved earlier.
async function verifyChain(anchor) {
  const { rows } = await pool.query('SELECT * FROM audit_log ORDER BY seq');
  let prev = GENESIS;
  for (let i = 0; i < rows.length; i += 1) {
    const row = rows[i];
    if (Number(row.seq) !== i + 1 || row.prev_hash !== prev || row.hash !== computeHash(row)) {
      return { ok: false, count: rows.length, brokenAt: i + 1, head: null };
    }
    prev = row.hash;
  }
  if (anchor && rows[anchor.seq - 1]?.hash !== anchor.hash) {
    return { ok: false, count: rows.length, brokenAt: Math.min(anchor.seq, rows.length + 1), head: null };
  }
  return { ok: true, count: rows.length, brokenAt: null, head: prev };
}

module.exports = { record, verifyChain };
