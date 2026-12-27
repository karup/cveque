// The local worker in a real browser: the start, the first page answer,
// 10,000 CVEs and 13 systems, each timed, the longest block of the page and
// the memory. It serves the site, this check's page (local-worker-page.html)
// and the export, opens the page over CDP, and closes everything again.
//
//   node tests/e2e/local-worker.mjs
//
// The export: CVEQUE_EXPORT, or the export2 folder beside the repo. It skips
// when neither holds a format 2 export. No packages, no network beyond the
// loopback server it starts itself.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { open, sleep, findChrome } from './cdp.mjs';
import { safeJoin } from '../../dev.mjs';
import { parseScores } from '../../site/local/scores.js';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const EXPORT = process.env.CVEQUE_EXPORT || path.join(REPO, '..', 'work', 'export2');

// The export must be there and be format 2, like the other export tests.
let index = null;
try {
  index = JSON.parse(fs.readFileSync(path.join(EXPORT, 'index.json'), 'utf8'));
} catch {
  index = null;
}
if (!index || index.format !== 2) {
  console.log('SKIP: no format 2 export at ' + EXPORT + '; set CVEQUE_EXPORT to run this');
  process.exit(0);
}
const chrome = findChrome();
if (!chrome) {
  console.error('No Chrome found. Set CHROME_PATH or install Chrome.');
  process.exit(1);
}

// The first 10,000 CVE ids of the table, read here so the page ranks real rows.
const scoresName = Object.keys(index.files).find((n) => /^scores\.[0-9a-f]+\.bin$/.test(n));
const table = parseScores(new Uint8Array(fs.readFileSync(path.join(EXPORT, scoresName))));
const ids = [];
for (let i = 0; i < 10000; i++) ids.push(table.idAt(i));

// The 13 systems of the example company, with their real products and versions.
const systems = JSON.parse(
  fs.readFileSync(path.join(REPO, 'mock', 'lookup-example.json'), 'utf8')
)[0].request.systems;

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.bin': 'application/octet-stream',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.woff2': 'font/woff2',
};

// The same content policy the page runs under: script-src 'self' and
// connect-src 'self'; the worker starts from a file of the site.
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

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://127.0.0.1');
  res.setHeader('content-security-policy', CSP);
  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('cache-control', 'no-store');
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405, { 'content-type': 'application/json; charset=utf-8' });
    res.end('{"error":{"code":"method_not_allowed","message":"method not allowed"}}');
    return;
  }
  let root;
  let rel;
  if (url.pathname === '/') {
    root = path.join(REPO, 'tests', 'e2e');
    rel = '/local-worker-page.html';
  } else if (url.pathname === '/local-worker-page.js') {
    root = path.join(REPO, 'tests', 'e2e');
    rel = '/local-worker-page.js';
  } else if (url.pathname === '/favicon.ico') {
    // the site's own icon, so the browser asks for nothing else
    root = path.join(REPO, 'site');
    rel = '/favicon.svg';
  } else if (url.pathname.startsWith('/site/')) {
    root = path.join(REPO, 'site');
    rel = url.pathname.slice('/site'.length);
  } else if (url.pathname.startsWith('/data/')) {
    root = EXPORT;
    rel = url.pathname.slice('/data'.length);
  } else {
    res.writeHead(404, { 'content-type': 'application/json; charset=utf-8' });
    res.end('{"error":{"code":"not_found","message":"not found"}}');
    return;
  }
  const full = safeJoin(root, rel);
  let body;
  try {
    body = fs.readFileSync(full);
  } catch {
    res.writeHead(404, { 'content-type': 'application/json; charset=utf-8' });
    res.end('{"error":{"code":"not_found","message":"not found"}}');
    return;
  }
  res.writeHead(200, { 'content-type': MIME[path.extname(full).toLowerCase()] ?? 'application/octet-stream' });
  res.end(req.method === 'HEAD' ? undefined : body);
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const base = 'http://127.0.0.1:' + server.address().port;

let failures = 0;
function check(name, got, detail = '') {
  // an expression that threw comes back as a text "ERR ...": no "yes"
  const ok = got && !(typeof got === 'string' && got.startsWith('ERR '));
  console.log((ok ? 'PASS ' : 'FAIL ') + name + (detail ? ' - ' + detail : ''));
  if (!ok) failures += 1;
}
const mb = (n) => Math.round(n / 1024 / 1024 * 10) / 10;

// An evaluation that must come back an object: an 'ERR ...' string means the
// page threw, and the run stops with that text instead of a crash later.
function answerOf(value, name) {
  if (!value || typeof value !== 'object') {
    check(name, false, String(value));
    throw new Error(name + ' did not answer: ' + String(value));
  }
  return value;
}

const page = await open(base + '/');
try {
  for (let i = 0; i < 60 && (await page.ev('window.__ready === true')) !== true; i++) {
    await sleep(100);
  }
  const ready = (await page.ev('window.__ready === true')) === true;
  check('the page is ready', ready, ready ? '' : page.log.join(' | '));
  if (!ready) throw new Error('the page never became ready; see the log above');

  const mem0 = await page.ev('window.__mem()');

  // the start: the worker begins and the index answers
  const start = answerOf(
    await page.ev(`(async () => {
    const began = performance.now();
    const health = await window.__api.getHealth();
    return { ms: performance.now() - began, health };
  })()`),
    'the worker starts and answers health'
  );
  check(
    'the worker starts and answers health',
    start.health && start.health.status === 'ok',
    Math.round(start.ms) + ' ms'
  );

  // the first page: the metadata and the week overview, the index already there
  const firstPage = answerOf(
    await page.ev(`(async () => {
    window.__phase();
    const began = performance.now();
    const meta = await window.__api.getMeta();
    const overview = await window.__api.getOverview('week');
    return {
      ms: performance.now() - began,
      stale: meta.stale,
      period: overview.period,
      total: overview.total,
      gap: window.__gap,
    };
  })()`),
    'the first page answers'
  );
  check(
    'the first page answers',
    firstPage.period === 'week' && firstPage.total > 0,
    Math.round(firstPage.ms) + ' ms, stale ' + firstPage.stale
  );

  // 10,000 CVEs: the whole core loads at the first need, the answer comes in parts
  const score = answerOf(
    await page.ev(
      'window.__scoreRun(' + JSON.stringify(ids) + ', { cvss_threshold: 6.0, epss_threshold: 0.2 })'
    ),
    '10,000 CVEs score'
  );
  check('10,000 CVEs score', score.rows === 10000, Math.round(score.ms) + ' ms');

  // 13 systems: the lookup over the real products and versions
  const look = answerOf(
    await page.ev('window.__lookupRun(' + JSON.stringify(systems) + ')'),
    '13 systems look up'
  );
  check(
    '13 systems look up',
    look.systems === 13 && look.named > 0,
    Math.round(look.ms) + ' ms, ' + look.named + ' named CVEs, ' + look.results + ' results'
  );

  const mem1 = await page.ev('window.__mem()');

  // the longest block of the page: no long task over 50 ms in the heavy
  // phases, and the heartbeat gap as the measured block
  const heavy = [...score.longTasks, ...look.longTasks];
  const over50 = heavy.filter((t) => t.duration > 50);
  check('no block over 50 ms in the heavy phases', over50.length === 0, over50.map((t) => Math.round(t.duration) + ' ms').join(', '));
  const longest = Math.max(
    score.gap,
    look.gap,
    firstPage.gap || 0,
    ...heavy.map((t) => t.duration),
    0
  );
  console.log('times: start ' + Math.round(start.ms) + ' ms, first page ' + Math.round(firstPage.ms) + ' ms, 10,000 CVEs ' + Math.round(score.ms) + ' ms, 13 systems ' + Math.round(look.ms) + ' ms');
  console.log('longest block of the page: ' + Math.round(longest) + ' ms (heartbeat gap and long tasks)');
  if (mem0 && mem1) {
    console.log('memory: page heap ' + mb(mem0.used) + ' MB -> ' + mb(mem1.used) + ' MB (grew ' + mb(mem1.used - mem0.used) + ' MB); the worker heap is its own and this harness does not read it');
  }

  // every request the page saw: same origin, and every /data/ ask a name of the index
  const allowed = new Set(['index.json', ...Object.keys(index.files)]);
  const dataAsks = page.requests.filter((r) => r.url.startsWith(base + '/data/'));
  const badAsks = dataAsks.filter((r) => {
    const name = decodeURIComponent(new URL(r.url).pathname).slice('/data/'.length);
    return !allowed.has(name);
  });
  check('every data ask is a name of the index', badAsks.length === 0, badAsks.map((r) => r.url).join(', '));
  check(
    'no console errors',
    page.log.filter((l) => l.startsWith('EXC') || l.startsWith('error')).length === 0,
    page.log.join(' | ')
  );
} finally {
  page.close();
  server.close();
}

if (failures > 0) {
  console.error('local-worker e2e: ' + failures + ' check(s) failed');
  process.exit(1);
}
console.log('local-worker e2e: all checks passed');
