// Starts the real app against a real Postgres and talks to it over HTTP.
process.env.DATABASE_URL = process.env.TEST_DATABASE_URL || 'postgres://tv:tv@localhost:5432/trustvault_test';
process.env.ADMIN_EMAIL = 'admin@test.local';
process.env.ADMIN_PASSWORD = 'admin-password-123';

const { pool } = require('../src/db');
const { migrate } = require('../src/migrate');
const { ensureAdmin } = require('../src/bootstrap');
const { createApp } = require('../src/app');

let server;
let base;

async function start() {
  const { name } = (await pool.query('SELECT current_database() AS name')).rows[0];
  // The next line wipes the database, so refuse anything that is not a test one.
  if (!name.endsWith('_test')) throw new Error(`Refusing to wipe "${name}"`);
  await pool.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public');
  await migrate();
  await ensureAdmin();
  server = createApp().listen(0);
  base = `http://127.0.0.1:${server.address().port}`;
}

async function stop() {
  server.close();
  await pool.end();
}

class Client {
  cookie = '';
  csrf = '';

  async request(path, { method = 'GET', form, body, headers = {} } = {}) {
    const res = await fetch(base + path, {
      method,
      redirect: 'manual',
      headers: { ...(this.cookie && { cookie: this.cookie }), ...headers },
      body: form ? new URLSearchParams(form) : body,
    });
    const set = res.headers.getSetCookie()[0];
    if (set) this.cookie = set.split(';')[0];
    const buffer = Buffer.from(await res.arrayBuffer());
    return { status: res.status, headers: res.headers, buffer, text: buffer.toString() };
  }

  post(path, form = {}) {
    return this.request(path, { method: 'POST', form: { _csrf: this.csrf, ...form } });
  }

  async login(email, password) {
    const res = await this.request('/login', { method: 'POST', form: { email, password } });
    if (res.status === 303) {
      const page = await this.request('/documents');
      this.csrf = page.text.match(/name="_csrf" value="([^"]+)"/)[1];
    }
    return res;
  }

  async upload(filename, content, csrf = this.csrf) {
    const body = new FormData();
    body.set('_csrf', csrf);
    body.set('file', new Blob([content]), filename);
    const res = await this.request('/documents', { method: 'POST', body });
    return { ...res, id: res.headers.get('location')?.match(/documents\/([0-9a-f-]{36})/)?.[1] };
  }

  async share(documentId, email, level) {
    return this.post(`/documents/${documentId}/shares`, { email, level });
  }
}

let counter = 0;
async function newUser(label = 'user') {
  counter += 1;
  const email = `${label}${counter}@test.local`;
  const client = new Client();
  await client.request('/signup', { method: 'POST', form: { name: label, email, password: 'long-password-123' } });
  await client.login(email, 'long-password-123');
  client.email = email;
  client.id = (await pool.query('SELECT id FROM users WHERE email = $1', [email])).rows[0].id;
  return client;
}

const auditCount = async () => (await pool.query('SELECT count(*)::int AS n FROM audit_log')).rows[0].n;
const auditSince = async (n) => (await pool.query('SELECT * FROM audit_log WHERE seq > $1 ORDER BY seq', [n])).rows;

module.exports = { start, stop, Client, newUser, auditCount, auditSince, pool };
