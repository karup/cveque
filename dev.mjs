// Development server for the CVE prioritizer page. Node built-ins only.
//
//   node dev.mjs                 serve site/ on 127.0.0.1:5173 and the data
//                                files of the mock set at /data/
//   node dev.mjs --mock          the same: the data comes from mock/data.json.gz
//   node dev.mjs --mock=slow     the data with a delay, to see the loading state
//   node dev.mjs --mock=error    the data that fails every ask (500)
//   node dev.mjs --mock=no_data  no index.json yet (404), like a set still loading
//   node dev.mjs --mock --built-at=<ISO>
//                                the same, but built_at in the served index is
//                                this value: the data has an age of
//                                its own, so a check does not depend on the day
//                                it runs. CVEQUE_BUILT_AT works the same.
//
// With CVEQUE_EXPORT set, /data/ serves that folder of real export files
// instead of the mock set. The page reads the data in its worker
// (site/local.js); there is no /api/ here any more, it answers 404.
//
// CVEQUE_FAIL_FILES names files the server answers 503 for a given number of
// times, for the end-to-end checks of a file that does not load:
// "app.js:2,local/worker.js:1" fails the first ask of each and then serves
// the files as usual. The names are the ones of the address: a site file like
// "app.js" or "local/worker.js", a data file like "index.json".
//
// Every ask of /data/ is a GET or HEAD of index.json or of a name index.json
// holds. index.json answers no-cache (the set can change); the hashed names
// answer immutable (their name carries their content). An unknown name is 404.

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath, pathToFileURL } from 'node:url';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)));
export const SLOW_MS = 500;

// The policy of the dev server, one directive per entry. The page carries the
// same policy as a meta tag in its own head (site/index.html), without
// frame-ancestors, which only works as a header; a test keeps the two the
// same (tests/page-policy.test.js).
export const CSP_DIRECTIVES = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "font-src 'self'",
  "img-src 'self'",
  "connect-src 'self' https://api.github.com https://raw.githubusercontent.com https://api.osv.dev",
  "manifest-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'self'",
  "object-src 'none'",
];

export const CSP = CSP_DIRECTIVES.join('; ');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.woff2': 'font/woff2',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
  '.bin': 'application/octet-stream',
};

// A data file name whose stem carries a 16 hex character hash: its content is
// fixed for that name, so it can be cached forever. index.json carries none.
const HASHED_RE = /[0-9a-f]{16}/;

/**
 * Map a URL pathname inside root. Returns null for anything that tries to
 * escape: plain and encoded dots, backslashes (plain and encoded), drive
 * letters and NUL bytes.
 */
export function safeJoin(root, pathname) {
  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return null;
  }
  if (decoded.includes('\\') || decoded.includes('\0')) return null;
  const segments = decoded.split('/');
  for (const segment of segments) {
    if (segment === '..' || segment.includes('\\') || /^[a-zA-Z]:/.test(segment)) {
      return null;
    }
  }
  const full = path.resolve(root, ...segments.filter((s) => s && s !== '.'));
  const rel = path.relative(root, full);
  if (rel.startsWith('..') || path.isAbsolute(rel)) return null;
  return full;
}

// The data source of /data/: the CVEQUE_EXPORT folder when it is set, else the
// mock set packed in mock/data.json.gz when --mock is given. get(name) gives
// the bytes or null. With neither there is no set and every ask is a 404.
function createDataSource(root, exportDir, mock) {
  if (exportDir) {
    return {
      kind: 'folder',
      dir: exportDir,
      get(name) {
        const full = safeJoin(exportDir, '/' + name);
        if (full === null) return null;
        try {
          const stat = fs.statSync(full);
          if (!stat.isFile()) return null;
          return fs.readFileSync(full);
        } catch {
          return null;
        }
      },
    };
  }
  if (!mock) return { kind: 'none', get: () => null };
  // The mock set: one gzip of {"files": {name: base64}}. It is unpacked once,
  // at the first ask, and the bytes are then held in memory.
  let files = null;
  return {
    kind: 'gz',
    get(name) {
      if (files === null) {
        files = new Map();
        const gzPath = path.join(root, 'mock', 'data.json.gz');
        try {
          const packed = JSON.parse(zlib.gunzipSync(fs.readFileSync(gzPath)).toString('utf8'));
          for (const [file, b64] of Object.entries(packed.files || {})) {
            files.set(file, Buffer.from(b64, 'base64'));
          }
        } catch {
          // no readable set: every ask is a 404
          files = new Map();
        }
      }
      return files.get(name) ?? null;
    },
  };
}

export function createDevServer(options = {}) {
  const {
    mock = false,
    mockMode = null,
    exportDir = null,
    root = REPO,
    record = false,
    builtAt = null,
    failFiles = null,
  } = options;
  const site = path.join(root, 'site');
  const data = createDataSource(root, exportDir, mock);
  // the request log for the end-to-end proof: every ask the server sees, the
  // page's and the worker's alike, is kept here and read at /__recorded. It is
  // opt-in so an ordinary dev server does not keep a log.
  // failures: the files that answer 503 while their count lasts, for the
  // checks of a file that does not load (CVEQUE_FAIL_FILES).
  const failures = new Map(
    failFiles instanceof Map ? failFiles : Object.entries(failFiles || {})
  );
  const ctx = { site, root, mock, mockMode, data, builtAt, requests: record ? [] : null, failures };

  const server = http.createServer((req, res) => {
    respond(req, res, ctx).catch((err) => {
      if (!res.headersSent) {
        res.writeHead(500, { 'content-type': 'application/json; charset=utf-8', 'content-security-policy': CSP });
      }
      res.end(JSON.stringify({ error: { code: 'internal', message: 'dev server failure' } }));
      console.error(err);
    });
  });
  return server;
}

// Only loopback Host headers are answered: a rebinding page on a foreign
// domain would otherwise reach the dev server as if it were same-origin.
function hostIsLoopback(header) {
  const h = String(header ?? '').trim().toLowerCase();
  if (!h) return false;
  const name = h.replace(/:\d+$/, '');
  return name === '127.0.0.1' || name === 'localhost' || name === '[::1]';
}

// Answers 503 for a named file while its count lasts, for the checks of a
// file that does not load. True when this ask is one of them; the count goes
// down, so the file serves as usual once the count is used up.
function takeFailure(ctx, name) {
  const left = ctx.failures.get(name);
  if (!left) return false; // absent or none left
  ctx.failures.set(name, left - 1);
  return true;
}

async function respond(req, res, ctx) {
  const url = new URL(req.url, 'http://127.0.0.1');
  const pathname = url.pathname;
  res.setHeader('content-security-policy', CSP);
  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('referrer-policy', 'no-referrer');
  if (!hostIsLoopback(req.headers.host)) {
    sendJson(res, 403, { error: { code: 'host_not_allowed', message: 'the dev server answers loopback hosts only' } });
    return;
  }
  // the request log endpoint: it gives the log and is not a part of it
  if (pathname === '/__recorded') {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      sendJson(res, 405, { error: { code: 'method_not_allowed', message: 'method not allowed' } });
      return;
    }
    sendJson(res, 200, { requests: ctx.requests || [] });
    return;
  }
  if (ctx.requests) ctx.requests.push({ method: req.method, url: req.url });

  // The page talks to its worker, never to a server: /api/ is gone.
  if (pathname === '/api' || pathname.startsWith('/api/')) {
    sendJson(res, 404, { error: { code: 'not_found', message: 'not found' } });
    return;
  }
  if (pathname === '/data' || pathname.startsWith('/data/')) {
    await serveData(req, res, ctx, pathname.slice('/data'.length));
    return;
  }
  // tests/e2e/shots holds the 390 px frame page; same-origin only, so the
  // iframe shots work with the strict CSP.
  if (pathname.startsWith('/shots/')) {
    serveStatic(req, res, pathname.slice('/shots'.length), path.join(ctx.root, 'tests', 'e2e', 'shots'));
    return;
  }
  serveStatic(req, res, pathname, ctx.site, ctx);
}

// The data files of the set. GET and HEAD only; the modes shape the answer:
// slow waits, error fails every ask, no_data hides index.json.
async function serveData(req, res, ctx, rel) {
  const { mockMode, data } = ctx;
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    sendJson(res, 405, { error: { code: 'method_not_allowed', message: 'method not allowed' } });
    return;
  }
  const name = rel.replace(/^\/+/, '');
  if (takeFailure(ctx, name)) {
    sendJson(res, 503, { error: { code: 'internal', message: 'the file did not answer' } });
    return;
  }
  if (mockMode === 'error') {
    sendJson(res, 500, { error: { code: 'internal', message: 'mock error mode: the data failed' } });
    return;
  }
  if (E2E_DELAY) await sleep(E2E_DELAY);
  if (mockMode === 'slow') {
    await sleep(SLOW_MS);
  }
  if (name === '' || name.includes('/') && name.split('/').some((s) => s === '')) {
    // an empty name or a double slash is not a file of the set
    sendJson(res, 404, { error: { code: 'not_found', message: 'not found' } });
    return;
  }
  if (mockMode === 'no_data' && name === 'index.json') {
    sendJson(res, 404, { error: { code: 'not_found', message: 'not found' } });
    return;
  }
  const held = data.get(name);
  if (held === null) {
    sendJson(res, 404, { error: { code: 'not_found', message: 'not found' } });
    return;
  }
  // The build date is a value of the test server: it replaces only
  // built_at in the index it serves, so no result of a check depends on the
  // day it runs. A plain dev server (no builtAt) serves the set as it is.
  const bytes = name === 'index.json' && ctx.builtAt ? withBuiltAt(held, ctx.builtAt) : held;
  const headers = {
    'content-type': MIME[path.extname(name).toLowerCase()] ?? 'application/octet-stream',
    'content-length': bytes.length,
  };
  if (name === 'index.json') {
    headers['cache-control'] = 'no-cache';
  } else if (HASHED_RE.test(name)) {
    headers['cache-control'] = 'public, max-age=31536000, immutable';
  } else {
    headers['cache-control'] = 'no-store';
  }
  res.writeHead(200, headers);
  res.end(req.method === 'HEAD' ? undefined : bytes);
}

function serveStatic(req, res, pathname, site, ctx) {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    sendJson(res, 405, { error: { code: 'method_not_allowed', message: 'method not allowed' } });
    return;
  }
  if (ctx && takeFailure(ctx, pathname.replace(/^\/+/, ''))) {
    sendJson(res, 503, { error: { code: 'internal', message: 'the file did not answer' } });
    return;
  }
  let full = safeJoin(site, pathname);
  if (full === null) {
    sendJson(res, 400, { error: { code: 'validation', message: 'bad path' } });
    return;
  }
  try {
    if (fs.statSync(full).isDirectory()) full = path.join(full, 'index.html');
  } catch {
    sendJson(res, 404, { error: { code: 'not_found', message: 'not found' } });
    return;
  }
  let body;
  try {
    body = fs.readFileSync(full);
  } catch {
    sendJson(res, 404, { error: { code: 'not_found', message: 'not found' } });
    return;
  }
  res.writeHead(200, {
    'content-type': MIME[path.extname(full).toLowerCase()] ?? 'application/octet-stream',
    'content-length': body.length,
    'cache-control': 'no-store',
  });
  res.end(req.method === 'HEAD' ? undefined : body);
}

function sendJson(res, status, value) {
  const body = JSON.stringify(value);
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(body);
}

// E2E_SLOW=3, as in tests/e2e/cdp.mjs: every data file comes later too
const E2E_DELAY = Math.min(2000, Math.max(0, (Number(process.env.E2E_SLOW) || 1) - 1) * 100);

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// The index with its built_at replaced by the given value, as UTF-8 bytes. The
// index is not a hashed file and no answer verifies its own bytes, so re-serialing
// it with one field changed is safe; a set that cannot be read is served as it is.
function withBuiltAt(bytes, builtAt) {
  try {
    const index = JSON.parse(Buffer.from(bytes).toString('utf8'));
    index.built_at = builtAt;
    return Buffer.from(JSON.stringify(index), 'utf8');
  } catch {
    return bytes;
  }
}

// --- command line ----------------------------------------------------

function parseArgs(argv) {
  const options = { mock: false, mockMode: null, port: 5173, builtAt: null };
  for (const arg of argv) {
    if (arg === '--mock') options.mock = true;
    else if (arg.startsWith('--mock=')) {
      options.mock = true;
      options.mockMode = arg.slice('--mock='.length);
      // the perf mode is gone: the set is real, hashed files now, so there is
      // no synthetic expansion to measure; the worker's own cost is measured by
      // tests/local-measure.mjs and the page's redraw by the ?perf probe.
      if (!['slow', 'error', 'no_data'].includes(options.mockMode)) {
        console.error('--mock takes slow, error or no_data');
        process.exit(2);
      }
    } else if (arg.startsWith('--port=')) options.port = Number(arg.slice('--port='.length));
    else if (arg.startsWith('--built-at=')) options.builtAt = arg.slice('--built-at='.length);
    else {
      console.error('unknown argument: ' + arg);
      process.exit(2);
    }
  }
  return options;
}

// CVEQUE_FAIL_FILES, "name:count,name:count": the files that answer 503 for
// their first asks, for the end-to-end checks of a file that does not load.
// The count is a whole number of asks; a name may stand with a leading slash.
// A wrong value throws; the caller on the command line turns it into an exit.
export function parseFailFiles(text) {
  const files = new Map();
  for (const part of String(text).split(',')) {
    const entry = part.trim();
    if (!entry) continue;
    const at = entry.lastIndexOf(':');
    const name = at === -1 ? entry : entry.slice(0, at).replace(/^\/+/, '');
    const count = at === -1 ? NaN : Number(entry.slice(at + 1));
    if (!name || !Number.isSafeInteger(count) || count < 1) {
      throw new Error('CVEQUE_FAIL_FILES is name:count pairs, like "app.js:2": ' + entry);
    }
    files.set(name, count);
  }
  return files;
}

const invokedDirectly =
  process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (invokedDirectly) {
  const options = parseArgs(process.argv.slice(2));
  // CVEQUE_EXPORT, when set, points /data/ at a folder of real export files
  // instead of the packed mock set. CVEQUE_DEV_RECORD keeps a log of every ask
  // for the end-to-end request proof. CVEQUE_BUILT_AT (or --built-at=) replaces
  // only built_at in the served index, so the test server's data has an age of
  // its own; a plain dev server stays as it is.
  const exportDir = process.env.CVEQUE_EXPORT || null;
  const record = process.env.CVEQUE_DEV_RECORD === '1';
  const builtAt = options.builtAt || process.env.CVEQUE_BUILT_AT || null;
  let failFiles = null;
  if (process.env.CVEQUE_FAIL_FILES) {
    try {
      failFiles = parseFailFiles(process.env.CVEQUE_FAIL_FILES);
    } catch (err) {
      console.error(err.message);
      process.exit(2);
    }
  }
  const server = createDevServer({ ...options, exportDir, record, builtAt, failFiles });
  server.listen(options.port, '127.0.0.1', () => {
    const mode = options.mock ? 'mock' + (options.mockMode ? '=' + options.mockMode : '') : 'plain';
    console.log(
      'CVE Prioritizer dev server on http://127.0.0.1:' + options.port + ' (' + mode + ')' +
        (exportDir ? ' -> ' + exportDir : '')
    );
  });
  for (const signal of ['SIGINT', 'SIGTERM']) {
    process.on(signal, () => server.close(() => process.exit(0)));
  }
}
