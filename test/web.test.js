const test = require('node:test');
const assert = require('node:assert/strict');
const zlib = require('node:zlib');
const { start, stop, Client, newUser, pool } = require('./helpers');

let user;
test.before(async () => {
  await start();
  user = await newUser('web');
});
test.after(stop);

test('passwords and session tokens are never stored in the clear', async () => {
  const { password_hash: hash } = (await pool.query('SELECT password_hash FROM users WHERE id = $1', [user.id])).rows[0];
  assert.ok(!hash.includes('long-password-123'));
  const token = user.cookie.split('=')[1];
  const found = await pool.query('SELECT 1 FROM sessions WHERE token_hash = $1', [token]);
  assert.equal(found.rowCount, 0);
});

test('logout invalidates the session on the server, not just the cookie', async () => {
  const person = await newUser('bye');
  const stolen = person.cookie;
  await person.post('/logout');
  const replay = new Client();
  replay.cookie = stolen;
  assert.equal((await replay.request('/documents')).status, 303);
});

test('forms without the CSRF token, or from another site, are refused', async () => {
  assert.equal((await user.upload('x.txt', 'x', 'wrong-token')).status, 403);
  assert.equal((await user.request('/logout', { method: 'POST', form: {} })).status, 403);
  const res = await user.request('/logout', {
    method: 'POST', form: { _csrf: user.csrf }, headers: { origin: 'https://evil.example' },
  });
  assert.equal(res.status, 403);
  assert.equal((await user.request('/documents')).status, 200);
});

test('uploaded HTML and hostile filenames cannot run in the page', async () => {
  const { id } = await user.upload('<img src=x onerror=alert(1)>.html', '<script>alert(1)</script>');
  const page = await user.request(`/documents/${id}`);
  assert.ok(!page.text.includes('<img src=x'));
  const download = await user.request(`/documents/${id}/download`);
  assert.equal(download.headers.get('content-type'), 'application/octet-stream');
  assert.match(page.headers.get('content-security-policy'), /default-src 'none'/);
});

test('oversized uploads are rejected', async () => {
  assert.equal((await user.upload('big.bin', Buffer.alloc(5 * 1024 * 1024 + 1))).status, 413);
});

test('PDF and PNG files preview, unknown types do not', async () => {
  const pdf = '%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF';
  const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhWpUBAAAAABJRU5ErkJggg==', 'base64');
  for (const [name, content, previews] of [['a.pdf', pdf, true], ['a.png', png, true], ['a.bin', Buffer.from([0, 1, 2]), false]]) {
    const { id } = await user.upload(name, content);
    const view = await user.request(`/documents/${id}/view`);
    assert.equal(view.status, 200, name);
    assert.equal(view.text.includes('data:image/png'), previews, name);
  }
});

test('repeated wrong passwords are rate limited', async () => {
  const client = new Client();
  let last;
  for (let i = 0; i < 11; i += 1) last = await client.login('nobody@test.local', 'wrong-password');
  assert.equal(last.status, 429);
});

test('nobody can register the admin address', async () => {
  const res = await new Client().request('/signup', {
    method: 'POST', form: { name: 'x', email: 'ADMIN@test.local', password: 'long-password-123' },
  });
  assert.equal(res.status, 400);
});

// 15,000 full-page fills, compressed: about 1 KB that takes far too long to draw.
function slowPdf() {
  const stream = zlib.deflateSync(Buffer.from('0 0 600 600 re f\n'.repeat(60000)));
  return Buffer.concat([
    Buffer.from('%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n'
      + '3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 600 600]/Contents 4 0 R>>endobj\n'
      + `4 0 obj<</Length ${stream.length}/Filter/FlateDecode>>stream\n`),
    stream,
    Buffer.from('\nendstream endobj\ntrailer<</Root 1 0 R>>\n%%EOF'),
  ]);
}

test('a hostile file cannot freeze the server while it is previewed', async () => {
  const { id } = await user.upload('slow.pdf', slowPdf());
  const view = user.request(`/documents/${id}/view`);
  await new Promise((resolve) => setTimeout(resolve, 500));
  const started = Date.now();
  assert.equal((await new Client().request('/healthz')).status, 200);
  assert.ok(Date.now() - started < 1000, 'server was blocked by the preview');
  const res = await view;
  assert.equal(res.status, 200);
  assert.match(res.text, /cannot be previewed/);
});

test('huge image dimensions are rejected before decoding', async () => {
  const header = Buffer.alloc(33);
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(header);
  header.writeUInt32BE(16000, 16);
  header.writeUInt32BE(16000, 20);
  const { id } = await user.upload('bomb.png', header);
  assert.match((await user.request(`/documents/${id}/view`)).text, /cannot be previewed/);
});

test('a dropped database connection does not crash the server', async () => {
  const held = await pool.connect();
  const { pid } = (await held.query('SELECT pg_backend_pid() AS pid')).rows[0];
  await pool.query('SELECT pg_terminate_backend($1)', [pid]);
  await new Promise((resolve) => setTimeout(resolve, 200));
  held.release(true);
  assert.equal((await user.request('/documents')).status, 200);
});

test('a nested CSRF field is refused, not a server error', async () => {
  const body = new FormData();
  body.set('_csrf[a]', '1');
  body.set('file', new Blob(['x']), 'x.txt');
  assert.equal((await user.request('/documents', { method: 'POST', body })).status, 403);
});
