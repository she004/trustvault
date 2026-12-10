const PREVIEWABLE = new Set(['application/pdf', 'image/png', 'image/jpeg', 'text/plain']);

// The type comes from the bytes. The browser's claimed type is ignored.
function detectType(buffer) {
  if (buffer.subarray(0, 5).toString('latin1') === '%PDF-') return 'application/pdf';
  if (buffer.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'image/png';
  if (buffer.subarray(0, 3).equals(Buffer.from([0xff, 0xd8, 0xff]))) return 'image/jpeg';
  if (!buffer.includes(0)) {
    try {
      new TextDecoder('utf-8', { fatal: true }).decode(buffer);
      return 'text/plain';
    } catch { /* not text */ }
  }
  return 'application/octet-stream';
}

function safeFilename(name) {
  const cleaned = String(name)
    .toWellFormed()
    .replace(/\p{C}/gu, '')          // control and bidi-override characters
    .replace(/[/\\]/g, '_')
    .trim()
    .slice(-150)
    .toWellFormed();
  return cleaned || 'document';
}

module.exports = { detectType, safeFilename, PREVIEWABLE };
