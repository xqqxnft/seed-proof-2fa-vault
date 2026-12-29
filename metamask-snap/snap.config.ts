// Copyright (c) 2026 XQ. All Rights Reserved.
import type { SnapConfig } from '@metamask/snaps-cli';

const config: SnapConfig = {
  input: 'src/index.ts',
  output: {
    path: 'dist',
    filename: 'bundle.js',
  },
  server: {
    port: 8080,
  },
};

export default config;
