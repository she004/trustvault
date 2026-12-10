const test = require('node:test');
const assert = require('node:assert/strict');
const { start, stop, Client, newUser } = require('./helpers');

const SECRET = 'TOP-SECRET salary figures 4815162342';
let owner, viewer, downloader, stranger, admin, doc;

test.before(async () => {
  await start();
  [owner, viewer, downloader, stranger] = [await newUser('owner'), await newUser('viewer'), await newUser('downloader'), await newUser('stranger')];
  admin = new Client();
  await admin.login('admin@test.local', 'admin-password-123');
  doc = (await owner.upload('salaries.txt', SECRET)).id;
  await owner.share(doc, viewer.email, 'view');
  await owner.share(doc, downloader.email, 'download');
});
test.after(stop);

test('G1: a stranger is refused on every route, even with the right id', async () => {
  for (const path of [`/documents/${doc}`, `/documents/${doc}/view`, `/documents/${doc}/download`, `/documents/${doc}/audit`]) {
    const res = await stranger.request(path);
    assert.equal(res.status, 404, path);
    assert.ok(!res.text.includes('salaries'), `${path} leaked the filename`);
    assert.ok(!res.text.includes(SECRET));
  }
});

test('G1: a real id and a made-up id get the same answer', async () => {
  const real = await stranger.request(`/documents/${doc}/download`);
  const fake = await stranger.request('/documents/00000000-0000-4000-8000-000000000000/download');
  assert.equal(real.status, fake.status);
  assert.equal(real.text, fake.text);
});

test('G1: malformed and hostile ids are refused without errors', async () => {
  for (const id of ['1', 'abc', "' OR 1=1--", '%00', '..%2F..%2Fetc', `${doc}x`]) {
    const res = await stranger.request(`/documents/${encodeURIComponent(id)}/download`);
    assert.equal(res.status, 404, id);
  }
});

test('G1: anonymous and forged sessions get nothing', async () => {
  const anonymous = new Client();
  const forged = new Client();
  forged.cookie = 'tv_session=forged-value';
  for (const client of [anonymous, forged]) {
    const res = await client.request(`/documents/${doc}/download`);
    assert.equal(res.status, 303);
    assert.equal(res.headers.get('location'), '/login');
  }
});

test('G1: a share link is useless to anyone but its recipient', async () => {
  const page = await viewer.request(`/documents/${doc}`);
  const link = page.text.match(/\/s\/[\w-]+/)[0];
  assert.equal((await viewer.request(link)).status, 303);
  assert.equal((await stranger.request(link)).status, 404);
  assert.equal((await downloader.request(link)).status, 404);
  assert.equal((await new Client().request(link)).headers.get('location'), '/login');
});

test('G1: lists never mention other people\'s documents', async () => {
  for (const path of ['/documents', '/audit']) {
    assert.ok(!(await stranger.request(path)).text.includes('salaries'), path);
  }
  assert.equal((await stranger.request('/admin')).status, 404);
});

test('G3: view access cannot download, and viewing does not send the original', async () => {
  assert.equal((await viewer.request(`/documents/${doc}/download`)).status, 403);
  const view = await viewer.request(`/documents/${doc}/view`);
  assert.equal(view.status, 200);
  assert.match(view.text, /data:image\/png;base64,/);
  assert.ok(!view.text.includes(SECRET));
  assert.ok(!view.text.includes(Buffer.from(SECRET).toString('base64')));
});

test('G3: download access returns the exact file as an attachment', async () => {
  const res = await downloader.request(`/documents/${doc}/download`);
  assert.equal(res.status, 200);
  assert.equal(res.text, SECRET);
  assert.match(res.headers.get('content-disposition'), /^attachment/);
  assert.equal(res.headers.get('content-type'), 'application/octet-stream');
  assert.equal(res.headers.get('cache-control'), 'no-store');
});

test('G4: non-owners cannot share, revoke, delete or read history', async () => {
  for (const [client, expected] of [[viewer, 403], [downloader, 403], [stranger, 404]]) {
    assert.equal((await client.share(doc, stranger.email, 'download')).status, expected);
    assert.equal((await client.post(`/documents/${doc}/shares/${viewer.id}/revoke`)).status, expected);
    assert.equal((await client.post(`/documents/${doc}/delete`)).status, expected);
    assert.equal((await client.request(`/documents/${doc}/audit`)).status, expected);
  }
  assert.equal((await stranger.request(`/documents/${doc}/download`)).status, 404);
  assert.equal((await viewer.request(`/documents/${doc}/view`)).status, 200);
});

test('G4: owning one document gives no power over another through the revoke URL', async () => {
  const mine = (await stranger.upload('mine.txt', 'x')).id;
  const res = await stranger.post(`/documents/${mine}/shares/${viewer.id}/revoke`);
  assert.equal(res.status, 404);
  assert.equal((await viewer.request(`/documents/${doc}/view`)).status, 200);
});

test('G4: an admin can manage access but cannot read the file or grant it to themself', async () => {
  assert.equal((await admin.request(`/documents/${doc}/view`)).status, 403);
  assert.equal((await admin.request(`/documents/${doc}/download`)).status, 403);
  assert.equal((await admin.share(doc, 'admin@test.local', 'download')).status, 400);
  assert.equal((await admin.request(`/documents/${doc}/audit`)).status, 200);
  const temp = await newUser('temp');
  assert.equal((await admin.share(doc, temp.email, 'view')).status, 303);
  assert.equal((await admin.post(`/documents/${doc}/shares/${temp.id}/revoke`)).status, 303);
});

test('G2: revoke stops every path that worked a moment ago', async () => {
  const link = (await downloader.request(`/documents/${doc}`)).text.match(/\/s\/[\w-]+/)[0];
  const paths = [`/documents/${doc}`, `/documents/${doc}/view`, `/documents/${doc}/download`];
  for (const path of paths) assert.equal((await downloader.request(path)).status, 200, path);

  assert.equal((await owner.post(`/documents/${doc}/shares/${downloader.id}/revoke`)).status, 303);

  for (const path of [...paths, link]) assert.equal((await downloader.request(path)).status, 404, path);
  assert.ok(!(await downloader.request('/documents')).text.includes('salaries'));

  // Sharing again issues a new link; the revoked one stays dead.
  await owner.share(doc, downloader.email, 'view');
  assert.equal((await downloader.request(link)).status, 404);
  assert.equal((await downloader.request(`/documents/${doc}/download`)).status, 403);
});

test('G2: downloading down to view takes effect immediately', async () => {
  const person = await newUser('downgrade');
  await owner.share(doc, person.email, 'download');
  assert.equal((await person.request(`/documents/${doc}/download`)).status, 200);
  await owner.share(doc, person.email, 'view');
  assert.equal((await person.request(`/documents/${doc}/download`)).status, 403);
});

test('G2: no download succeeds after the revoke response, even under load', async () => {
  const person = await newUser('racer');
  await owner.share(doc, person.email, 'download');
  let revoked = false;
  const lateSuccesses = [];
  const hammer = async () => {
    for (let i = 0; i < 25; i += 1) {
      const startedAfterRevoke = revoked;
      const res = await person.request(`/documents/${doc}/download`);
      if (startedAfterRevoke && res.status === 200) lateSuccesses.push(i);
    }
  };
  const revoke = async () => {
    await new Promise((resolve) => setTimeout(resolve, 40));
    await owner.post(`/documents/${doc}/shares/${person.id}/revoke`);
    revoked = true;
  };
  await Promise.all([hammer(), hammer(), hammer(), hammer(), revoke()]);
  assert.deepEqual(lateSuccesses, []);
});

test('deleting a document ends all access', async () => {
  const id = (await owner.upload('gone.txt', 'bye')).id;
  await owner.share(id, viewer.email, 'download');
  assert.equal((await owner.post(`/documents/${id}/delete`)).status, 303);
  assert.equal((await viewer.request(`/documents/${id}/download`)).status, 404);
  assert.equal((await owner.request(`/documents/${id}/download`)).status, 404);
  assert.equal((await owner.request(`/documents/${id}/audit`)).status, 200);
});
