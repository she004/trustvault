const production = process.env.NODE_ENV === 'production';

function required(name, devDefault) {
  const value = process.env[name];
  if (value) return value;
  if (!production && devDefault) return devDefault;
  throw new Error(`Missing environment variable ${name}`);
}

const auditSecret = required('AUDIT_SECRET', 'dev-only-audit-secret-do-not-use-in-prod');
if (production && auditSecret.length < 32) {
  throw new Error('AUDIT_SECRET must be at least 32 characters');
}

module.exports = {
  production,
  port: Number(process.env.PORT) || 3000,
  // Proxies in front of the app, used to find the client's IP address.
  trustProxy: Number(process.env.TRUST_PROXY ?? (production ? 1 : 0)),
  databaseUrl: required('DATABASE_URL'),
  auditSecret,
  adminEmail: (process.env.ADMIN_EMAIL || '').trim().toLowerCase(),
  adminPassword: process.env.ADMIN_PASSWORD || '',
  sessionHours: 8,
  maxUploadBytes: 5 * 1024 * 1024,
  maxDocumentsPerUser: 25,
};
