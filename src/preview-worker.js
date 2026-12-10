// Runs in its own short-lived process (see preview.js), so a hostile file can
// only crash or stall this process, not the web server.
const MAX_PAGES = 10;
const MAX_WIDTH = 1400;

async function renderPages(content, contentType, watermark) {
  const mupdf = await import('mupdf');
  const document = mupdf.Document.openDocument(content, contentType);
  try {
    const total = document.countPages();
    const font = new mupdf.Font('Helvetica');
    const pages = [];
    for (let i = 0; i < Math.min(total, MAX_PAGES); i += 1) {
      const page = document.loadPage(i);
      const bounds = page.getBounds();
      const width = bounds[2] - bounds[0];
      const height = bounds[3] - bounds[1];
      const scale = Math.min(2, MAX_WIDTH / width, (MAX_WIDTH * 2) / height);
      const matrix = mupdf.Matrix.scale(scale, scale);
      const box = mupdf.Rect.transform(bounds, matrix).map(Math.round);
      const pixmap = new mupdf.Pixmap(mupdf.ColorSpace.DeviceRGB, box, false);
      pixmap.clear(255);
      const device = new mupdf.DrawDevice(mupdf.Matrix.identity, pixmap);
      page.run(device, matrix);
      stamp(mupdf, device, font, box, watermark);
      device.close();
      pages.push(`data:image/png;base64,${Buffer.from(pixmap.asPNG()).toString('base64')}`);
      device.destroy();
      pixmap.destroy();
      page.destroy();
    }
    return { pages, total };
  } finally {
    document.destroy();
  }
}

// Repeats the viewer's identity across the page, so a screenshot names its source.
function stamp(mupdf, device, font, [x0, y0, x1, y1], label) {
  const size = Math.max(10, (x1 - x0) / 45);
  const stepX = label.length * size * 0.65;
  const stepY = size * 9;
  const text = new mupdf.Text();
  for (let row = 0, y = y0 + stepY / 2; y < y1; row += 1, y += stepY) {
    for (let x = x0 - (row % 2) * (stepX / 2); x < x1; x += stepX) {
      text.showString(font, [size, 0, 0, -size, x, y], label);
    }
  }
  device.fillText(text, mupdf.Matrix.identity, mupdf.ColorSpace.DeviceRGB, [0.75, 0.1, 0.1], 0.22);
}

process.once('message', async ({ content, contentType, watermark }) => {
  try {
    const result = await renderPages(Buffer.from(content), contentType, watermark);
    process.send({ result }, () => process.exit(0));
  } catch (err) {
    process.send({ error: err.message }, () => process.exit(1));
  }
});
