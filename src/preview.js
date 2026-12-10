// Turns a document into watermarked page images. People with view access only
// ever receive these pictures, never the original file.
const fs = require('node:fs');
const path = require('node:path');
const { fork } = require('node:child_process');

const WORKER = path.join(__dirname, 'preview-worker.js');
const TIMEOUT_MS = 10_000;
const MAX_MEMORY_MB = 300;
const MAX_PIXELS = 20_000_000;
const MAX_WAITING = 4;

let queue = Promise.resolve();
let waiting = 0;

// Reads width x height from the header, before anything tries to decode it.
function imagePixels(content, contentType) {
  if (contentType === 'image/png' && content.length >= 24) {
    return content.readUInt32BE(16) * content.readUInt32BE(20);
  }
  if (contentType === 'image/jpeg') {
    for (let i = 2; i + 9 < content.length;) {
      if (content[i] !== 0xff) { i += 1; continue; }
      const marker = content[i + 1];
      if (marker === 0xff || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd9)) { i += marker === 0xff ? 1 : 2; continue; }
      if (marker >= 0xc0 && marker <= 0xcf && ![0xc4, 0xc8, 0xcc].includes(marker)) {
        return content.readUInt16BE(i + 5) * content.readUInt16BE(i + 7);
      }
      i += 2 + content.readUInt16BE(i + 2);
    }
  }
  return 0;
}

// Resident memory of the child (Linux only; elsewhere the time limit still applies).
function memoryMb(pid) {
  try {
    return Number(fs.readFileSync(`/proc/${pid}/status`, 'utf8').match(/VmRSS:\s+(\d+)/)[1]) / 1024;
  } catch {
    return 0;
  }
}

function runWorker(job) {
  return new Promise((resolve, reject) => {
    // The child gets an empty environment: no database URL, no audit key.
    const child = fork(WORKER, [], { serialization: 'advanced', env: {}, execArgv: ['--max-old-space-size=200'] });
    let settled = false;
    const finish = (err, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearInterval(watch);
      child.kill('SIGKILL');
      if (err) reject(err);
      else resolve(result);
    };
    const timer = setTimeout(() => finish(new Error('preview took too long')), TIMEOUT_MS);
    const watch = setInterval(() => {
      if (memoryMb(child.pid) > MAX_MEMORY_MB) finish(new Error('preview used too much memory'));
    }, 25);
    child.on('message', (m) => finish(m.error ? new Error(m.error) : null, m.result));
    child.on('error', (err) => finish(err));
    child.on('exit', () => finish(new Error('preview process stopped')));
    child.send(job, (err) => err && finish(err));
  });
}

// One render at a time, with a short queue, so previews cannot swamp the server.
async function renderPages(content, contentType, watermark) {
  if (imagePixels(content, contentType) > MAX_PIXELS) throw new Error('image is too large to preview');
  if (waiting >= MAX_WAITING) throw new Error('too many previews at once');
  waiting += 1;
  const job = queue.then(() => runWorker({ content, contentType, watermark }));
  queue = job.catch(() => {});
  try {
    return await job;
  } finally {
    waiting -= 1;
  }
}

module.exports = { renderPages, imagePixels };
