const test = require('node:test');
const assert = require('node:assert/strict');
const { start, stop, Client, newUser, auditCount, auditSince, pool } = require('./helpers');
const { verifyChain } = require('../src/audit');

let owner, friend;
test.before(async () => {
  await start();
  [owner, friend] = [await newUser('owner'), await newUser('friend')];
});
test.after(stop);

async function entriesFrom(action) {
  const before = await auditCount();
  const result = await action();
  return { result, entries: await auditSince(before) };
}

test('G5: every action writes exactly one entry with actor, action, document and time', async () => {
  let id;
  const steps = [
    ['login', owner, () => new Client().login(owner.email, 'long-password-123'), false],
    ['upload', owner, async () => { id = (await owner.upload('plan.txt', 'plan')).id; }, true],
    ['share', owner, () => owner.share(id, friend.email, 'download'), true],
    ['view', friend, () => friend.request(`/documents/${id}/view`), true],
    ['download', friend, () => friend.request(`/documents/${id}/download`), true],
    ['revoke', owner, () => owner.post(`/documents/${id}/shares/${friend.id}/revoke`), true],
    ['denied', friend, () => friend.request(`/documents/${id}/download`), true],
    ['delete', owner, () => owner.post(`/documents/${id}/delete`), true],
  ];
  for (const [action, actor, run, hasDocument] of steps) {
    const { entries } = await entriesFrom(run);
    assert.equal(entries.length, 1, `${action} wrote ${entries.length} entries`);
    assert.equal(entries[0].action, action);
    assert.equal(entries[0].actor_email, actor.email);
    assert.equal(entries[0].document_id, hasDocument ? id : null);
    assert.ok(entries[0].at instanceof Date);
  }
  assert.equal((await verifyChain()).ok, true);
});

test('G5: HEAD requests neither serve the file nor add entries', async () => {
  const id = (await owner.upload('head.txt', 'x')).id;
  const { result, entries } = await entriesFrom(() => owner.request(`/documents/${id}/download`, { method: 'HEAD' }));
  assert.equal(result.status, 405);
  assert.equal(entries.length, 0);
});

test('G5: no route edits or deletes the log', async () => {
  const before = await auditCount();
  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
    for (const path of ['/audit', '/audit/1']) {
      const res = await owner.request(path, { method, form: { _csrf: owner.csrf } });
      assert.equal(res.status, 404, `${method} ${path}`);
    }
  }
  assert.equal(await auditCount(), before);
});

test('G5: the database itself refuses UPDATE, DELETE and TRUNCATE', async () => {
  await assert.rejects(pool.query("UPDATE audit_log SET actor_email = 'x'"), /append-only/);
  await assert.rejects(pool.query('DELETE FROM audit_log'), /append-only/);
  await assert.rejects(pool.query('TRUNCATE audit_log'), /append-only/);
});

test('G5: tampering that bypasses the triggers is detected by the hash chain', async () => {
  await pool.query('ALTER TABLE audit_log DISABLE TRIGGER USER');
  const original = (await pool.query('SELECT * FROM audit_log WHERE seq = 3')).rows[0];

  await pool.query("UPDATE audit_log SET actor_email = 'someone.else@test.local' WHERE seq = 3");
  assert.deepEqual([(await verifyChain()).ok, (await verifyChain()).brokenAt], [false, 3]);
  assert.match((await owner.request('/audit')).text, /Integrity check FAILED/);
  await pool.query('UPDATE audit_log SET actor_email = $1 WHERE seq = 3', [original.actor_email]);
  assert.equal((await verifyChain()).ok, true);

  await pool.query('DELETE FROM audit_log WHERE seq = 3');
  assert.equal((await verifyChain()).ok, false);
  await pool.query('ALTER TABLE audit_log ENABLE TRIGGER USER');
});

test('G5: removing the newest entries is caught only with a saved anchor', async () => {
  await pool.query('ALTER TABLE audit_log DISABLE TRIGGER USER');
  await pool.query('TRUNCATE audit_log');
  await pool.query('ALTER TABLE audit_log ENABLE TRIGGER USER');
  await newUser('anchor');
  const before = await verifyChain();
  const anchor = { seq: before.count, hash: before.head };
  assert.equal((await verifyChain(anchor)).ok, true);

  await pool.query('ALTER TABLE audit_log DISABLE TRIGGER USER');
  await pool.query('DELETE FROM audit_log WHERE seq = $1', [anchor.seq]);
  await pool.query('ALTER TABLE audit_log ENABLE TRIGGER USER');
  assert.equal((await verifyChain()).ok, true, 'the chain alone cannot see this');
  assert.equal((await verifyChain(anchor)).ok, false);
});

test('G5: hostile text is stored without breaking the chain', async () => {
  await pool.query('ALTER TABLE audit_log DISABLE TRIGGER USER');
  await pool.query('TRUNCATE audit_log');
  await pool.query('ALTER TABLE audit_log ENABLE TRIGGER USER');
  await new Client().login(`a\0b\uD800<script>@x.com${'z'.repeat(400)}`, 'whatever-password');
  assert.equal((await verifyChain()).ok, true);
});

test('G5: concurrent writes keep one unbroken sequence', async () => {
  const id = (await owner.upload('busy.txt', 'x')).id;
  const { entries } = await entriesFrom(() => Promise.all(
    Array.from({ length: 20 }, () => owner.request(`/documents/${id}/download`)),
  ));
  assert.equal(entries.length, 20);
  assert.equal((await verifyChain()).ok, true);
});

test('G5: an upper-case id in the URL is logged consistently', async () => {
  const id = (await owner.upload('case.txt', 'x')).id;
  await friend.request(`/documents/${id.toUpperCase()}/download`);
  await friend.request('/documents/ABCDEF00-0000-4000-8000-000000000000/download');
  assert.equal((await verifyChain()).ok, true);
});
