// Copyright (c) 2026 XQ. All Rights Reserved.
// Builds the XQ 2FA Keyring Snap bundle, runs MetaMask's official SES post-processor,
// and updates + verifies snap.manifest.json shasum via @metamask/snaps-utils/node.

import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const esbuild = require('esbuild');
const { postProcessBundle, checkManifest } = require('@metamask/snaps-utils/node');

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const entry = path.join(root, 'src', 'index.ts');
const outFile = path.join(root, 'dist', 'bundle.js');

fs.mkdirSync(path.dirname(outFile), { recursive: true });

const buildResult = await esbuild.build({
  entryPoints: [entry],
  bundle: true,
  platform: 'browser',
  format: 'cjs',
  target: 'es2022',
  outfile: outFile,
  write: false,
  minify: false,
  define: {
    'process.env.NODE_ENV': '"production"',
  },
});

const rawCode = buildResult.outputFiles[0].text;
const processed = postProcessBundle(rawCode, {
  stripComments: true,
  transformHtmlComments: true,
  transformDirectEval: true,
  transformRegeneratorRuntime: false,
});

if (processed.warnings && processed.warnings.length > 0) {
  console.warn('Post-process warnings:', processed.warnings);
}

fs.writeFileSync(outFile, processed.code, 'utf8');

// Update snap.manifest.json shasum via official MetaMask validator
const fixResult = await checkManifest(path.join(root, 'snap.manifest.json'), {
  updateAndWriteManifest: true,
  sourceCode: processed.code,
});

// Re-verify strictly with updateAndWriteManifest: false
const verifyResult = await checkManifest(path.join(root, 'snap.manifest.json'), {
  updateAndWriteManifest: false,
  sourceCode: processed.code,
});

const errors = verifyResult.reports.filter((r) => r.severity === 'error');
const warnings = verifyResult.reports.filter((r) => r.severity === 'warning');

console.log(`Built ${outFile} (${Buffer.byteLength(processed.code, 'utf8')} bytes)`);
const manifestJson = JSON.parse(fs.readFileSync(path.join(root, 'snap.manifest.json'), 'utf8'));
console.log(`Manifest shasum: ${manifestJson.source.shasum}`);
console.log(`Manifest verification: ${errors.length} error(s), ${warnings.length} warning(s)`);

for (const w of warnings) {
  console.warn('WARNING:', w.message);
}
if (errors.length > 0) {
  for (const e of errors) {
    console.error('ERROR:', e.message);
  }
  process.exit(1);
}
