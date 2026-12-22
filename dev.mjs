// Development server for the CVE prioritizer page. Node built-ins only.
//
//   node dev.mjs                 serve site/ on 127.0.0.1:5173 and proxy
//                                /api/* to API_URL (default http://127.0.0.1:8765)
//   node dev.mjs --mock          answer /api/* from mock/ (no backend needed)
//   node dev.mjs --mock=slow     mock with a delay, to see the loading state
//   node dev.mjs --mock=error    mock that fails every /api call
//   node dev.mjs --mock=no_data  mock with no snapshot yet (/health says no_data)
//
// The mock is the one place that holds a copy of the priority ladder, so that
// re-scoring with new thresholds is visible: P1+ when the CVE is in KEV,
// Unscored when a score is missing, otherwise the CVSS/EPSS quadrant.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)));
export const SLOW_MS = 500;
const BODY_LIMIT = 1024 * 1024; // contract: over 1 MiB is body_too_large

const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "font-src 'self'",
  "img-src 'self'",
  "connect-src 'self'",
  "manifest-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'self'",
  "object-src 'none'",
].join('; ');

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
};

const CVE_RE = /^CVE-\d{4}-\d{4,19}$/;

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

export function createDevServer(options = {}) {
  const {
    mock = false,
    mockMode = null,
    apiUrl = process.env.API_URL || 'http://127.0.0.1:8765',
    root = REPO,
  } = options;
  const site = path.join(root, 'site');
  const mockData = mock ? loadMock(root) : null;
  // slow mode answers with a changing delay, first answer slowest, so a race
  // between two requests can be told apart
  const ctx = { site, root, mock, mockMode, mockData, apiUrl, slowCount: 0 };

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

function loadMock(root) {
  const dir = path.join(root, 'mock');
  const read = (name) => JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8'));
  const cves = read('cves.json');
  // dense.json holds the 620 synthetic records the big-list shots rank
  const densePath = path.join(dir, 'dense.json');
  if (fs.existsSync(densePath)) Object.assign(cves, read('dense.json'));
  return { health: read('health.json'), meta: read('meta.json'), cves };
}

// Only loopback Host headers are answered: a rebinding page on a foreign
// domain would otherwise reach the dev server as if it were same-origin.
function hostIsLoopback(header) {
  const h = String(header ?? '').trim().toLowerCase();
  if (!h) return false;
  const name = h.replace(/:\d+$/, '');
  return name === '127.0.0.1' || name === 'localhost' || name === '[::1]';
}

async function respond(req, res, ctx) {
  const url = new URL(req.url, 'http://127.0.0.1');
  const pathname = url.pathname;
  res.setHeader('content-security-policy', CSP);
  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('referrer-policy', 'no-referrer');
  res.setHeader('cache-control', 'no-store');
  if (!hostIsLoopback(req.headers.host)) {
    sendJson(res, 403, { error: { code: 'host_not_allowed', message: 'the dev server answers loopback hosts only' } });
    return;
  }

  if (pathname === '/api' || pathname.startsWith('/api/')) {
    if (ctx.mock) await mockApi(req, res, pathname, url.searchParams, ctx);
    else await proxyApi(req, res, pathname, url.search, ctx.apiUrl);
    return;
  }
  // tests/e2e/shots holds the 390 px frame page; same-origin only, so the
  // iframe shots work with the strict CSP.
  if (pathname.startsWith('/shots/')) {
    serveStatic(req, res, pathname.slice('/shots'.length), path.join(ctx.root, 'tests', 'e2e', 'shots'));
    return;
  }
  serveStatic(req, res, pathname, ctx.site);
}

function serveStatic(req, res, pathname, site) {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    sendJson(res, 405, { error: { code: 'method_not_allowed', message: 'method not allowed' } });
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
  res.writeHead(200, { 'content-type': MIME[path.extname(full).toLowerCase()] ?? 'application/octet-stream' });
  res.end(req.method === 'HEAD' ? undefined : body);
}

function sendJson(res, status, value) {
  const body = JSON.stringify(value);
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
  res.end(body);
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let tooLarge = false;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > limit) {
        // Keep draining so the answer can still reach the client.
        tooLarge = true;
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (tooLarge) reject({ tooLarge: true });
      else resolve(Buffer.concat(chunks));
    });
    req.on('error', reject);
  });
}

async function proxyApi(req, res, pathname, search, apiUrl) {
  const init = { method: req.method, headers: { accept: req.headers.accept ?? '' } };
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    const contentType = req.headers['content-type'];
    if (contentType) init.headers['content-type'] = contentType;
    try {
      init.body = await readBody(req, BODY_LIMIT);
    } catch (err) {
      if (err && err.tooLarge) sendJson(res, 413, { error: { code: 'body_too_large', message: 'request body too large' } });
      else sendJson(res, 500, { error: { code: 'internal', message: 'dev server failure' } });
      return;
    }
  }
  let upstream;
  try {
    upstream = await fetch(apiUrl.replace(/\/+$/, '') + pathname + search, init);
  } catch {
    sendJson(res, 502, { error: { code: 'internal', message: 'could not reach the API at ' + apiUrl } });
    return;
  }
  const headers = { 'content-security-policy': CSP };
  const type = upstream.headers.get('content-type');
  if (type) headers['content-type'] = type;
  res.writeHead(upstream.status, headers);
  res.end(req.method === 'HEAD' ? undefined : Buffer.from(await upstream.arrayBuffer()));
}

// --- mock ------------------------------------------------------------

async function mockApi(req, res, pathname, search, ctx) {
  const { mockMode, mockData } = ctx;
  if (mockMode === 'slow') {
    // score answers: 500 ms, then one long answer so two requests can be in
    // flight and the earlier one finishes last, then fast: a deterministic
    // race for tests. Other endpoints get a plain 500 ms.
    const delays = [500, 1600];
    const isScore = pathname === '/api/v1/score';
    const delay = isScore ? (ctx.slowCount < delays.length ? delays[ctx.slowCount++] : 400) : 500;
    await sleep(delay);
  }
  if (mockMode === 'error') {
    sendJson(res, 500, { error: { code: 'internal', message: 'mock error mode: the backend failed' } });
    return;
  }
  if (mockMode === 'no_data') {
    if (pathname === '/api/v1/health') {
      sendJson(res, 503, { status: 'no_data', refreshing: true });
    } else {
      sendJson(res, 503, { error: { code: 'no_data', message: 'no snapshot loaded yet' } });
    }
    return;
  }

  if (pathname === '/api/v1/health' && req.method === 'GET') {
    sendJson(res, 200, mockData.health);
    return;
  }
  if (pathname === '/api/v1/meta' && req.method === 'GET') {
    sendJson(res, 200, mockData.meta);
    return;
  }
  if (pathname === '/api/v1/score') {
    if (req.method !== 'POST') {
      sendJson(res, 405, { error: { code: 'method_not_allowed', message: 'method not allowed' } });
      return;
    }
    await mockScore(req, res, mockData);
    return;
  }
  const detail = /^\/api\/v1\/cves\/([^/]+)$/.exec(pathname);
  if (detail) {
    if (req.method !== 'GET') {
      sendJson(res, 405, { error: { code: 'method_not_allowed', message: 'method not allowed' } });
      return;
    }
    mockDetail(res, detail[1], search, mockData);
    return;
  }
  sendJson(res, 404, { error: { code: 'not_found', message: 'not found' } });
}

function readThresholds(source, defaults) {
  const cvss = source.cvss_threshold ?? defaults.cvss_threshold;
  const epss = source.epss_threshold ?? defaults.epss_threshold;
  const version = source.cvss_version ?? defaults.cvss_version;
  if (typeof cvss !== 'number' || !Number.isFinite(cvss) || cvss < 0 || cvss > 10) return null;
  if (typeof epss !== 'number' || !Number.isFinite(epss) || epss < 0 || epss > 1) return null;
  if (![3, 4].includes(version)) return null;
  return { cvss_threshold: cvss, epss_threshold: epss, cvss_version: version };
}

async function mockScore(req, res, mockData) {
  const defaults = mockData.meta.defaults;
  let body;
  try {
    body = await readBody(req, BODY_LIMIT);
  } catch (err) {
    if (err && err.tooLarge) sendJson(res, 413, { error: { code: 'body_too_large', message: 'request body too large' } });
    else sendJson(res, 500, { error: { code: 'internal', message: 'dev server failure' } });
    return;
  }
  let parsed;
  try {
    parsed = JSON.parse(body.toString('utf8'));
  } catch {
    sendJson(res, 422, { error: { code: 'validation', message: 'body is not JSON' } });
    return;
  }
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.cves)) {
    sendJson(res, 422, { error: { code: 'validation', message: 'cves must be an array' } });
    return;
  }
  const thresholds = readThresholds(parsed, defaults);
  if (!thresholds) {
    sendJson(res, 422, { error: { code: 'validation', message: 'bad thresholds' } });
    return;
  }

  const invalid = [];
  const seen = new Set();
  const valid = [];
  for (const entry of parsed.cves) {
    // Invalid entries keep what the user typed (trimmed), so the page can
    // show them back; valid ids are uppercased and deduplicated.
    const typed = typeof entry === 'string' ? entry.trim() : String(entry ?? '');
    const id = typed.toUpperCase();
    if (!CVE_RE.test(id)) {
      invalid.push(typed.slice(0, 64));
      continue;
    }
    if (!seen.has(id)) {
      seen.add(id);
      valid.push(id);
    }
  }
  if (valid.length > mockData.meta.limits.max_cves) {
    sendJson(res, 413, { error: { code: 'too_many_cves', message: 'at most ' + mockData.meta.limits.max_cves + ' CVEs per request' } });
    return;
  }

  const results = valid.map((id) => mockResult(mockData, id, thresholds));
  const summary = { submitted: valid.length, 'P1+': 0, P1: 0, P2: 0, P3: 0, P4: 0, Unscored: 0 };
  for (const row of results) summary[row.priority] += 1;
  sendJson(res, 200, {
    meta: {
      built_at: mockData.meta.built_at,
      epss_date: mockData.meta.epss_date,
      cvss_threshold: thresholds.cvss_threshold,
      epss_threshold: thresholds.epss_threshold,
      cvss_version: thresholds.cvss_version,
    },
    summary,
    invalid,
    results,
  });
}

function mockDetail(res, rawId, search, mockData) {
  const defaults = mockData.meta.defaults;
  const id = decodeURIComponent(rawId).trim().toUpperCase();
  if (!CVE_RE.test(id)) {
    sendJson(res, 422, { error: { code: 'validation', message: 'malformed CVE id' } });
    return;
  }
  const thresholds = readThresholds(
    {
      cvss_threshold: search.has('cvss_threshold') ? Number(search.get('cvss_threshold')) : undefined,
      epss_threshold: search.has('epss_threshold') ? Number(search.get('epss_threshold')) : undefined,
      cvss_version: search.has('cvss_version') ? Number(search.get('cvss_version')) : undefined,
    },
    defaults
  );
  if (!thresholds) {
    sendJson(res, 422, { error: { code: 'validation', message: 'bad thresholds' } });
    return;
  }
  const record = mockData.cves[id];
  if (!record) {
    sendJson(res, 404, { error: { code: 'not_found', message: 'unknown CVE' } });
    return;
  }
  const row = mockResult(mockData, id, thresholds);
  sendJson(res, 200, {
    ...row,
    description: record.description,
    published: record.published,
    modified: record.modified,
  });
}

// The mock's copy of the ladder. The real backend owns this; the page never
// computes a priority itself.
function mockResult(mockData, id, thresholds) {
  const record = mockData.cves[id];
  if (!record) {
    return {
      cve: id,
      priority: 'Unscored',
      reason: 'Not in the local snapshot.',
      status: 'not found',
      cvss: null,
      epss: null,
      kev: null,
      vendor: null,
      product: null,
    };
  }
  let priority;
  let reason;
  if (record.kev) {
    priority = 'P1+';
    reason = 'Listed in CISA KEV: attackers are known to use it.';
  } else if (!record.cvss || !record.epss) {
    priority = 'Unscored';
    reason = 'Not enough data to rank: check by hand.';
  } else if (record.cvss.score >= thresholds.cvss_threshold && record.epss.score >= thresholds.epss_threshold) {
    priority = 'P1';
    reason = 'Severe and likely: both scores are at or above your limits.';
  } else if (record.cvss.score >= thresholds.cvss_threshold) {
    priority = 'P2';
    reason = 'Severe but unlikely: EPSS is below your limit.';
  } else if (record.epss.score >= thresholds.epss_threshold) {
    priority = 'P3';
    reason = 'Likely but less severe: CVSS is below your limit.';
  } else {
    priority = 'P4';
    reason = 'Below both of your limits.';
  }
  return {
    cve: id,
    priority,
    reason,
    status: 'ok',
    cvss: record.cvss,
    epss: record.epss,
    kev: record.kev,
    vendor: record.vendor,
    product: record.product,
  };
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// --- command line ----------------------------------------------------

function parseArgs(argv) {
  const options = { mock: false, mockMode: null, apiUrl: undefined, port: 5173 };
  for (const arg of argv) {
    if (arg === '--mock') options.mock = true;
    else if (arg.startsWith('--mock=')) {
      options.mock = true;
      options.mockMode = arg.slice('--mock='.length);
      if (!['slow', 'error', 'no_data'].includes(options.mockMode)) {
        console.error('--mock takes slow, error or no_data');
        process.exit(2);
      }
    } else if (arg.startsWith('--port=')) options.port = Number(arg.slice('--port='.length));
    else if (arg.startsWith('--api=')) options.apiUrl = arg.slice('--api='.length);
    else {
      console.error('unknown argument: ' + arg);
      process.exit(2);
    }
  }
  return options;
}

const invokedDirectly =
  process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (invokedDirectly) {
  const options = parseArgs(process.argv.slice(2));
  const server = createDevServer(options);
  server.listen(options.port, '127.0.0.1', () => {
    const mode = options.mock ? 'mock' + (options.mockMode ? '=' + options.mockMode : '') : 'proxy';
    console.log(
      'CVE Prioritizer dev server on http://127.0.0.1:' + options.port + ' (' + mode + ')' +
        (options.mock ? '' : ' -> ' + (options.apiUrl ?? 'http://127.0.0.1:8765'))
    );
  });
  for (const signal of ['SIGINT', 'SIGTERM']) {
    process.on(signal, () => server.close(() => process.exit(0)));
  }
}
