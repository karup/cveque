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
  // the perf mode: 25 synthetic CVEs per product, so a drawing of 40 systems
  // carries around a thousand findings
  if (mockData && mockMode === 'perf') perfExpand(mockData);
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

// The perf mode: 30 synthetic CVEs per product, so a drawing of 40 systems
// carries around a thousand findings. The records follow the shape of the
// real ones, so the ladder and the lookup work as always.
function perfExpand(mockData) {
  let n = 0;
  for (const entry of Object.values(mockData.products.data)) {
    for (let i = 0; i < 30; i++) {
      const id = 'CVE-2020-' + String(++n).padStart(5, '0');
      const score = 3 + ((n * 7) % 70) / 10;
      const epss = (((n * 13) % 95) / 100) + 0.01;
      mockData.cves[id] = {
        cvss: {
          score,
          version: '3.1',
          severity: 'MEDIUM',
          vector: 'AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N',
          source: 'NVD',
        },
        epss: { score: epss, percentile: epss },
        kev: null,
        vendor: 'Perf',
        product: 'perf',
      };
      entry.cves.push({ cve: id, since: null, fixed: '9.9.9', cvss: score, epss, kev: null });
    }
  }
}

function loadMock(root) {
  const dir = path.join(root, 'mock');
  const read = (name) => JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8'));
  const cves = read('cves.json');
  // dense.json holds the 620 synthetic records the big-list shots rank
  const densePath = path.join(dir, 'dense.json');
  if (fs.existsSync(densePath)) Object.assign(cves, read('dense.json'));
  // the first page: the overviews by period and the layouts. A period whose
  // file is missing answers 503 no_data, like a backend without a snapshot.
  const overviews = {};
  for (const period of ['week', 'month', 'year']) {
    const file = path.join(dir, 'overview-' + period + '.json');
    if (fs.existsSync(file)) overviews[period] = read('overview-' + period + '.json');
  }
  const layoutsPath = path.join(dir, 'layouts.json');
  const sourcesPath = path.join(dir, 'sources.json');
  // the real entities and products (tags, aliases, order, icon paths) when the
  // file is there, over the smaller built-in set
  const entitiesPath = path.join(dir, 'entities.json');
  const environment = read('environment.json');
  if (fs.existsSync(entitiesPath)) {
    const real = read('entities.json');
    environment.entities = real.entities;
    environment.products = real.products;
  }
  // the library's words for what attackers can do, by CWE number
  const doesPath = path.join(dir, 'does.json');
  if (fs.existsSync(doesPath)) environment.does = read('does.json');
  // the real request and answer of the example company, so the environment,
  // the queue and the compare are looked at with real data
  const examplePath = path.join(dir, 'lookup-example.json');
  return {
    health: read('health.json'),
    meta: read('meta.json'),
    cves,
    products: read('products.json'),
    environment,
    layouts: fs.existsSync(layoutsPath) ? read('layouts.json') : null,
    sources: fs.existsSync(sourcesPath) ? read('sources.json') : null,
    overviews,
    lookupExample: fs.existsSync(examplePath) ? read('lookup-example.json') : null,
  };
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
    // score and lookup answers: 500 ms, then one long answer so two requests
    // can be in flight and the earlier one finishes last, then fast: a
    // deterministic race for tests. Other endpoints get a plain 500 ms.
    const delays = [500, 1600];
    const isScore = pathname === '/api/v1/score' || pathname === '/api/v1/lookup';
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
  if (pathname === '/api/v1/environment') {
    if (req.method !== 'GET') {
      sendJson(res, 405, { error: { code: 'method_not_allowed', message: 'method not allowed' } });
      return;
    }
    // the layouts of the first page travel with the environment answer
    sendJson(
      res,
      200,
      mockData.layouts ? Object.assign({}, mockData.environment, { layouts: mockData.layouts }) : mockData.environment
    );
    return;
  }
  if (pathname === '/api/v1/overview') {
    if (req.method !== 'GET') {
      sendJson(res, 405, { error: { code: 'method_not_allowed', message: 'method not allowed' } });
      return;
    }
    const period = search.get('period') || 'week';
    if (!['week', 'month', 'year'].includes(period)) {
      sendJson(res, 422, { error: { code: 'validation', message: 'period must be week, month or year' } });
      return;
    }
    const data = mockData.overviews[period];
    if (!data) {
      sendJson(res, 503, { error: { code: 'no_data', message: 'no snapshot for that period yet' } });
      return;
    }
    sendJson(res, 200, data);
    return;
  }
  if (pathname === '/api/v1/products') {
    if (req.method !== 'GET') {
      sendJson(res, 405, { error: { code: 'method_not_allowed', message: 'method not allowed' } });
      return;
    }
    mockProducts(res, search, mockData);
    return;
  }
  if (pathname === '/api/v1/sources') {
    if (req.method !== 'GET') {
      sendJson(res, 405, { error: { code: 'method_not_allowed', message: 'method not allowed' } });
      return;
    }
    sendJson(res, 200, mockData.sources || { sources: [] });
    return;
  }
  if (pathname === '/api/v1/lookup') {
    if (req.method !== 'POST') {
      sendJson(res, 405, { error: { code: 'method_not_allowed', message: 'method not allowed' } });
      return;
    }
    await mockLookup(req, res, mockData);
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

// GET /products?q=…&limit=… : the NVD product names, searched by id, vendor
// or product. q is 2 to 64 characters; limit defaults to 20 and is capped.
function mockProducts(res, search, mockData) {
  const q = String(search.get('q') ?? '').trim();
  if (q.length < 2 || q.length > 64) {
    sendJson(res, 422, { error: { code: 'validation', message: 'q must be 2 to 64 characters' } });
    return;
  }
  let limit = Number(search.get('limit') ?? 20);
  if (!Number.isInteger(limit) || limit < 1) limit = 20;
  if (limit > 100) limit = 100;
  const needle = q.toLowerCase();
  const out = mockData.products.products
    .filter(
      (p) =>
        p.id.toLowerCase().includes(needle) ||
        p.vendor.toLowerCase().includes(needle) ||
        p.product.toLowerCase().includes(needle)
    )
    .slice(0, limit);
  sendJson(res, 200, { products: out });
}

// Two dotted numbers compared part by part; a letter after the digits (as in
// "1.0.1f") is read as the number before it, so the mock can compare any tag.
function compareVersions(a, b) {
  const pa = String(a).split('.').map((n) => parseInt(n, 10) || 0);
  const pb = String(b).split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i += 1) {
    const x = pa[i] || 0;
    const y = pb[i] || 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

// True while the version sits in the range a CVE covers: at or after "since"
// (from the start when there is none) and before "fixed" (never when there is
// no fix).
function isAffected(version, cve) {
  if (cve.since != null && compareVersions(version, cve.since) < 0) return false;
  if (cve.fixed != null && compareVersions(version, cve.fixed) >= 0) return false;
  return true;
}

function severityOf(score) {
  if (score == null) return null;
  if (score >= 9) return 'CRITICAL';
  if (score >= 7) return 'HIGH';
  if (score >= 4) return 'MEDIUM';
  return 'LOW';
}

// The facts of one CVE, worked out from its score the way the backend does:
// automatable when the score is high, total control at 9 and up.
function factsOf(cve) {
  return {
    kev: !!cve.kev,
    automatable: cve.cvss != null && cve.cvss >= 7.5,
    impact: cve.cvss != null && cve.cvss >= 9 ? 'total' : 'partial',
    estimated: cve.estimated || [],
    network: cve.network === false ? false : true,
    weakness: cve.weakness || null,
  };
}

// POST /lookup : for each system, the CVEs its products and version are
// affected by, the ones that are not, the update that would repair them, the
// ones to check by hand, and the score result of every affected CVE.
// The request may name the plugin metrics it wants (at most 20); every
// result then carries them in `extra`, null when the record does not know.
const SOURCE_METRICS = [
  'kev.ransomware',
  'kev.required_action',
  'nvd.cwe',
  'nvd.exploit',
  'nvd.references',
];

function metricValue(id, h) {
  switch (id) {
    case 'kev.ransomware':
      return h % 2 === 0;
    case 'kev.required_action':
      return ['patch', 'workaround', 'none'][h % 3];
    case 'nvd.cwe':
      return ['CWE-89', 'CWE-79', 'CWE-285', 'CWE-416'][h % 4];
    case 'nvd.exploit':
      return ['none', 'poc', 'active'][h % 3];
    case 'nvd.references':
      return h % 40;
    default:
      return null;
  }
}

// The plugin metrics of one CVE, worked out from its id: the same CVE always
// answers the same, and some answers are unknown on purpose.
function extraFor(cve, wanted) {
  const out = {};
  for (const id of wanted) {
    if (!SOURCE_METRICS.includes(id)) continue;
    let h = 7;
    const key = cve + '|' + id;
    for (let i = 0; i < key.length; i++) h = (h * 31 + key.charCodeAt(i)) % 997;
    out[id] = h % 7 === 0 ? null : metricValue(id, h);
  }
  return out;
}

// The recorded answer, true to the version asked for: with the update (or the
// smaller one) installed, the CVEs that version repairs are no longer there.
function recordedAnswer(example, asked) {
  const versionOf = new Map(asked.map((s) => [s.ref, s.version]));
  const systems = example.response.systems.map((sys) => {
    const version = versionOf.get(sys.ref);
    const by = ['update', 'near'].find(
      (k) => sys[k] && !sys[k].later_than && sys[k].version === version
    );
    if (!by) return sys;
    const affected = sys.affected.filter((r) => !(r.repaired_by && r.repaired_by[by]));
    return {
      ...sys,
      affected,
      not_affected: (sys.not_affected || 0) + sys.affected.length - affected.length,
      update: null,
      near: null,
    };
  });
  return { ...example.response, systems };
}

async function mockLookup(req, res, mockData) {
  let body;
  try {
    body = await readBody(req, BODY_LIMIT);
  } catch (err) {
    if (err.tooLarge) {
      sendJson(res, 413, { error: { code: 'body_too_large', message: 'request body too large' } });
    } else {
      sendJson(res, 500, { error: { code: 'internal', message: 'dev server failure' } });
    }
    return;
  }
  let parsed;
  try {
    parsed = JSON.parse(body.toString('utf8'));
  } catch {
    sendJson(res, 422, { error: { code: 'validation', message: 'body is not JSON' } });
    return;
  }
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.systems)) {
    sendJson(res, 422, { error: { code: 'validation', message: 'systems must be an array' } });
    return;
  }
  if (parsed.systems.length > 100) {
    sendJson(res, 422, { error: { code: 'validation', message: 'at most 100 systems per request' } });
    return;
  }
  for (const sys of parsed.systems) {
    if (!sys || typeof sys !== 'object' || typeof sys.ref !== 'string' || !sys.ref) {
      sendJson(res, 422, { error: { code: 'validation', message: 'each system needs a ref' } });
      return;
    }
    if (!Array.isArray(sys.products) || sys.products.length > 10) {
      sendJson(res, 422, {
        error: { code: 'validation', message: 'each system holds at most 10 products' },
      });
      return;
    }
  }
  // The example company is answered from the real request and answer recorded
  // in mock/lookup-example.json, so the environment, the queue and the compare
  // are looked at with real data. Any other request is generated as before.
  if (mockData.lookupExample && mockData.lookupExample[0]) {
    const want = new Set(mockData.lookupExample[0].request.systems.map((s) => s.ref));
    const got = parsed.systems.map((s) => s.ref);
    if (got.length && got.every((r) => want.has(r))) {
      sendJson(res, 200, recordedAnswer(mockData.lookupExample[0], parsed.systems));
      return;
    }
  }
  const thresholds = readThresholds(parsed, mockData.meta.defaults);
  if (!thresholds) {
    sendJson(res, 422, { error: { code: 'validation', message: 'bad thresholds' } });
    return;
  }
  if (Array.isArray(parsed.metrics) && parsed.metrics.length > 20) {
    sendJson(res, 422, { error: { code: 'validation', message: 'at most 20 metrics per request' } });
    return;
  }
  const wanted = Array.isArray(parsed.metrics) ? parsed.metrics.slice(0, 20) : null;

  const data = mockData.products.data;
  const info = new Map(mockData.products.products.map((p) => [p.id, p]));
  // an alias NVD name points at the product it is another name of
  const alias = new Map();
  for (const p of mockData.products.products) {
    for (const a of p.aliases || []) alias.set(a, p.id);
  }
  const systemsOut = [];
  const byCve = new Map(); // cve -> {product, cve}
  for (const sys of parsed.systems) {
    const version = typeof sys.version === 'string' ? sys.version : null;
    const unknown = [];
    const affected = [];
    const maybe = [];
    let notAffected = 0;
    let latest = null;
    // the products of this system, each known one once under its first name
    const primaries = new Map();
    for (const pid of sys.products) {
      const primary = alias.get(pid) || pid;
      if (!data[primary]) {
        unknown.push(pid);
        continue;
      }
      primaries.set(primary, true);
    }
    const seenCve = new Set();
    for (const primary of primaries.keys()) {
      const entry = data[primary];
      if (!latest || compareVersions(entry.latest, latest) > 0) latest = entry.latest;
      for (const cve of entry.cves) {
        if (seenCve.has(cve.cve)) continue;
        seenCve.add(cve.cve);
        if (cve.maybe) {
          maybe.push({ cve: cve.cve, why: cve.maybe, fixed_in: null });
          continue;
        }
        if (version != null && !isAffected(version, cve)) {
          notAffected += 1;
          continue;
        }
        affected.push({ cve: cve.cve, fixed_in: cve.fixed ?? null });
        if (!byCve.has(cve.cve)) byCve.set(cve.cve, { product: primary, cve });
      }
    }
    // The update that would repair the affected CVEs. The library tells the
    // page which CVE each version repairs (repaired_by), and the page never
    // works that out; the mock stands in for the library, so it works it out
    // here and says so on every row.
    let repairs = 0;
    for (const row of affected) {
      const byUpdate = !!latest && row.fixed_in != null && compareVersions(row.fixed_in, latest) <= 0;
      row.last_affected = null;
      row.repaired_by = { update: byUpdate, near: false };
      if (byUpdate) repairs += 1;
    }
    systemsOut.push({
      ref: sys.ref,
      unknown_products: unknown,
      not_affected: notAffected,
      update:
        affected.length && repairs
          ? { version: latest, repairs, maybe: maybe.length, of: affected.length + maybe.length }
          : null,
      affected,
      maybe,
    });
  }

  if (byCve.size > 10000) {
    sendJson(res, 422, { error: { code: 'too_many_results', message: 'more than 10,000 CVEs' } });
    return;
  }

  const results = [];
  for (const [cve, { product, cve: row }] of byCve) {
    const owner = info.get(product);
    const { priority, reason } = ladder(row.cvss, row.epss, row.kev, thresholds);
    results.push({
      cve,
      priority,
      reason,
      status: 'ok',
      cvss:
        row.cvss == null
          ? null
          : {
              score: row.cvss,
              version: '3.1',
              severity: severityOf(row.cvss),
              vector: 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
              source: 'NVD',
            },
      epss: row.epss == null ? null : { score: row.epss, percentile: 0.5 },
      kev: row.kev ? { added: '2024-01-01', due: '2024-01-22', ransomware: false, name: null } : null,
      vendor: owner ? owner.vendor : null,
      product: owner ? owner.product : null,
      published: '20' + cve.slice(4, 8) + '-06-15',
      facts: factsOf(row),
      extra: wanted ? extraFor(cve, wanted) : undefined,
    });
  }

  sendJson(res, 200, {
    meta: {
      built_at: mockData.products.meta.built_at,
      epss_date: mockData.products.meta.epss_date,
      without_products: mockData.products.meta.without_products,
      cvss_threshold: thresholds.cvss_threshold,
      epss_threshold: thresholds.epss_threshold,
      cvss_version: thresholds.cvss_version,
    },
    systems: systemsOut,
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
  const { priority, reason } = ladder(
    record.cvss && record.cvss.score,
    record.epss && record.epss.score,
    record.kev,
    thresholds
  );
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

// The ladder alone: KEV first, then a missing score, then the CVSS/EPSS
// quadrant against the thresholds. Shared by /score and /lookup.
function ladder(cvssScore, epssScore, kev, thresholds) {
  if (kev) {
    return { priority: 'P1+', reason: 'Listed in CISA KEV: attackers are known to use it.' };
  }
  if (cvssScore == null || epssScore == null) {
    return { priority: 'Unscored', reason: 'Not enough data to rank: check by hand.' };
  }
  if (cvssScore >= thresholds.cvss_threshold && epssScore >= thresholds.epss_threshold) {
    return { priority: 'P1', reason: 'Severe and likely: both scores are at or above your limits.' };
  }
  if (cvssScore >= thresholds.cvss_threshold) {
    return { priority: 'P2', reason: 'Severe but unlikely: EPSS is below your limit.' };
  }
  if (epssScore >= thresholds.epss_threshold) {
    return { priority: 'P3', reason: 'Likely but less severe: CVSS is below your limit.' };
  }
  return { priority: 'P4', reason: 'Below both of your limits.' };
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
      if (!['slow', 'error', 'no_data', 'perf'].includes(options.mockMode)) {
        console.error('--mock takes slow, error, no_data or perf');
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
