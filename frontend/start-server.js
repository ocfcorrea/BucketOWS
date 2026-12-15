#!/usr/bin/env node

const fs = require('node:fs');
const path = require('node:path');

// Define PORT a partir de PORT, WEB_PORT ou padrão 3010
if (!process.env.PORT) {
  process.env.PORT = process.env.WEB_PORT || '3010';
}

// Suporta tanto o layout standalone em container (./server.js) quanto o build local (./.next/standalone/server.js)
const entryPoint = fs.existsSync(path.join(__dirname, 'server.js'))
  ? './server.js'
  : './.next/standalone/server.js';

require(entryPoint);
