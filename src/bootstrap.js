const config = require('./config');
const { transaction } = require('./db');
const audit = require('./audit');
const { hashPassword } = require('./passwords');

// Creates the admin from environment variables. It never promotes an existing account.
async function ensureAdmin() {
  const { adminEmail, adminPassword } = config;
  if (!adminEmail || !adminPassword) return;
  if (adminPassword.length < 10) throw new Error('ADMIN_PASSWORD must be at least 10 characters');
  const passwordHash = await hashPassword(adminPassword);
  await transaction(async (client) => {
    const { rows } = await client.query(
      `INSERT INTO users (email, name, password_hash, is_admin) VALUES ($1, 'Administrator', $2, true)
       ON CONFLICT (email) DO NOTHING RETURNING id, email`,
      [adminEmail, passwordHash],
    );
    if (rows[0]) await audit.record(client, { actor: rows[0], action: 'admin_created' });
  });
}

module.exports = { ensureAdmin };
