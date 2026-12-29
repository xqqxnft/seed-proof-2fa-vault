// Copyright (c) 2026 XQ. All Rights Reserved.
// Local CORS-enabled HTTP server for MetaMask Flask local Snap installation (local:http://localhost:8080).

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const PORT = Number(process.env.SNAP_PORT ?? 8080);
const HOST = process.env.SNAP_HOST ?? '127.0.0.1';

const MIME = {
  '.json': 'application/json; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.html': 'text/html; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
};

const ALLOWED_PATHS = new Set([
  '/snap.manifest.json',
  '/dist/bundle.js',
  '/images/icon.svg',
  '/package.json',
]);

const server = http.createServer((req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, HEAD, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Cache-Control', 'no-store');

  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    res.end();
    return;
  }

  const urlPath = (req.url || '/').split('?')[0];

  if (urlPath === '/' || urlPath === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({
      ok: true,
      snapId: `local:http://localhost:${PORT}`,
      name: 'XQ 2FA Keyring Snap',
      copyright: '© 2026 XQ — All Rights Reserved',
      files: ['/snap.manifest.json', '/dist/bundle.js', '/images/icon.svg'],
    }));
    return;
  }

  if (!ALLOWED_PATHS.has(urlPath)) {
    res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: 'Not found' }));
    return;
  }

  const filePath = path.join(root, urlPath.slice(1));
  if (!fs.existsSync(filePath)) {
    res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: 'File missing — run npm run build first' }));
    return;
  }

  const ext = path.extname(filePath);
  res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
  if (req.method === 'HEAD') {
    res.end();
    return;
  }
  fs.createReadStream(filePath).pipe(res);
});

server.listen(PORT, HOST, () => {
  console.log(`XQ 2FA Keyring Snap server listening on http://${HOST}:${PORT} (snapId: local:http://localhost:${PORT})`);
});
