import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createDevServer, safeJoin, SLOW_MS } from '../dev.mjs';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SAMPLE = [
  'CVE-2021-44228',
  'CVE-2024-3094',
  'CVE-2023-4863',
  'CVE-2020-1472',
  'CVE-2019-0708',
  'CVE-2023-38545',
  'CVE-2014-0160',
  'CVE-2022-0001',
  'CVE-1999-0001',
];

async function start(options) {
  const server = createDevServer({ root: REPO, ...options });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  return {
    base: 'http://127.0.0.1:' + port,
    port,
    get: (p) => rawRequest(port, 'GET', p),
    post: (p, body, headers) => rawRequest(port, 'POST', p, body, headers),
    raw: (method, p, body, headers) => rawRequest(port, method, p, body, headers),
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

// Sends the path verbatim: URL normalization would erase the attacks.
function rawRequest(port, method, rawPath, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        path: rawPath,
        method,
        headers: {
          'content-type': 'application/json',
          ...headers,
        },
      },
      (res) => {
        let text = '';
        res.on('data', (chunk) => (text += chunk));
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text }));
      }
    );
    req.on('error', reject);
    req.end(body);
  });
}

test('wrong methods answer 405 with method_not_allowed', async () => {
  const srv = await start({ mock: true });
  try {
    const get = await srv.raw('GET', '/api/v1/score');
    assert.equal(get.status, 405);
    assert.equal(JSON.parse(get.text).error.code, 'method_not_allowed');
    const post = await srv.raw('POST', '/logic.js', '{}');
    assert.equal(post.status, 405);
    assert.equal(JSON.parse(post.text).error.code, 'method_not_allowed');
  } finally {
    await srv.close();
  }
});

test('dev server only answers loopback Host headers', async () => {
  const srv = await start({ mock: true });
  try {
    for (const host of ['evil.example.com', '127.0.0.1.evil.example.com', 'null', 'localhost.evil.com']) {
      const res = await srv.raw('GET', '/', undefined, { Host: host });
      assert.equal(res.status, 403, 'host ' + host + ' answered ' + res.status);
    }
    // an empty Host header needs a raw socket: the http client fills one in
    const emptyHost = await new Promise((resolve) => {
      const sock = net.connect(srv.port, '127.0.0.1', () => {
        sock.write('GET / HTTP/1.1\r\nHost:\r\nConnection: close\r\n\r\n');
      });
      let text = '';
      sock.on('data', (d) => (text += d));
      sock.on('close', () => resolve(Number(text.split(' ')[1])));
    });
    assert.equal(emptyHost, 403);
    for (const host of ['127.0.0.1:' + srv.port, 'localhost:8080', '[::1]:5173', 'localhost', '[::1]']) {
      const res = await srv.raw('GET', '/', undefined, { Host: host });
      assert.equal(res.status, 200, 'host ' + host + ' answered ' + res.status);
    }
  } finally {
    await srv.close();
  }
});

test('static serving answers from site/ and sets the CSP', async () => {
  const srv = await start({ mock: true });
  try {
    const res = await srv.get('/logic.js');
    assert.equal(res.status, 200);
    assert.match(res.headers['content-type'], /text\/javascript/);
    assert.match(res.headers['content-security-policy'], /script-src 'self'/);
    const home = await srv.get('/');
    assert.equal(home.status, 200);
    assert.match(home.headers['content-type'], /text\/html/);
    assert.ok(home.text.includes('CVE Prioritizer'));
    assert.ok(home.text.includes('styles.css'));
    assert.ok(!/onclick=|style=/.test(home.text), 'no inline handlers or style attributes');
    const missing = await srv.get('/nope.js');
    assert.equal(missing.status, 404);
  } finally {
    await srv.close();
  }
});

test('dev server blocks path traversal, plain and encoded, slashes and all', async () => {
  const srv = await start({ mock: true });
  try {
    const attacks = [
      '/../../dev.mjs',
      '/%2e%2e/dev.mjs',
      '/%2E%2E%2Fdev.mjs',
      '/.%2e/.%2e/dev.mjs',
      '/..\\dev.mjs',
      '/%5c..%5cdev.mjs',
      '/site/../../dev.mjs',
      '/C:/Windows/win.ini',
      '/%00/dev.mjs',
    ];
    for (const attack of attacks) {
      const res = await srv.get(attack);
      assert.ok(
        res.status === 400 || res.status === 404,
        attack + ' should be refused, got ' + res.status
      );
      assert.ok(!res.text.includes('Development server'), attack + ' leaked a file');
    }
    const ok = await srv.get('/logic.js');
    assert.equal(ok.status, 200);
  } finally {
    await srv.close();
  }
});

test('the shots route serves the frame page and stays inside its folder', async () => {
  const srv = await start({ mock: true });
  try {
    const page = await srv.get('/shots/phone.html');
    assert.equal(page.status, 200);
    assert.match(page.headers['content-type'], /text\/html/);
    const escaped = await srv.get('/shots/../dev.mjs');
    assert.ok(escaped.status === 400 || escaped.status === 404);
    const encoded = await srv.get('/shots/%2e%2e%2fdev.mjs');
    assert.ok(encoded.status === 400 || encoded.status === 404);
  } finally {
    await srv.close();
  }
});

test('safeJoin refuses escapes and accepts normal paths', () => {
  assert.equal(safeJoin(REPO, '/site/logic.js'), path.join(REPO, 'site', 'logic.js'));
  assert.equal(safeJoin(REPO, '/../dev.mjs'), null);
  assert.equal(safeJoin(REPO, '/..\\dev.mjs'), null);
  assert.equal(safeJoin(REPO, '/%2e%2e/dev.mjs'), null);
  assert.equal(safeJoin(REPO, '/site/../site/logic.js'), null);
});

test('mock answers /health and /meta in contract shape', async () => {
  const srv = await start({ mock: true });
  try {
    const health = await srv.get('/api/v1/health');
    assert.equal(health.status, 200);
    assert.deepEqual(JSON.parse(health.text), { status: 'ok', refreshing: false });
    const meta = await srv.get('/api/v1/meta');
    assert.equal(meta.status, 200);
    const value = JSON.parse(meta.text);
    assert.equal(value.cve_count, 330000);
    assert.equal(value.stale, false);
    assert.equal(value.limits.max_cves, 10000);
    assert.deepEqual(value.defaults, { cvss_threshold: 6.0, epss_threshold: 0.2, cvss_version: 3 });
    assert.ok(value.notice.includes('NVD'));
  } finally {
    await srv.close();
  }
});

test('mock score returns a row per submitted id and lists invalid ones', async () => {
  const srv = await start({ mock: true });
  try {
    const res = await srv.post(
      '/api/v1/score',
      JSON.stringify({ cves: [...SAMPLE, 'not-a-cve', 'cve-2021-44228'] })
    );
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text);
    assert.deepEqual(body.invalid, ['not-a-cve']);
    assert.equal(body.summary.submitted, SAMPLE.length);
    assert.equal(body.summary['P1+'], 5);
    assert.equal(body.results.length, SAMPLE.length);
    assert.deepEqual(
      body.results.map((r) => r.cve),
      SAMPLE
    );
    for (const row of body.results) {
      assert.ok(row.priority);
      assert.ok(row.reason);
      assert.ok(['ok', 'rejected', 'awaiting analysis', 'not found'].includes(row.status));
    }
    const log4j = body.results.find((r) => r.cve === 'CVE-2021-44228');
    // KEV rows keep proper vendor case in the mock, the rest stays lowercase
    assert.equal(log4j.vendor, 'Apache');
    assert.equal(log4j.kev.due, '2021-12-24');
    const xz = body.results.find((r) => r.cve === 'CVE-2024-3094');
    assert.equal(xz.vendor, 'tukaani');
    assert.deepEqual(body.meta.cvss_threshold, 6.0);
  } finally {
    await srv.close();
  }
});

test('mock applies sent thresholds so re-scoring is visible', async () => {
  const srv = await start({ mock: true });
  try {
    const res = await srv.post(
      '/api/v1/score',
      JSON.stringify({ cves: ['CVE-2024-3094', 'CVE-2021-44228', 'CVE-2022-0001'], cvss_threshold: 9.9, epss_threshold: 0.99 })
    );
    const body = JSON.parse(res.text);
    const byId = Object.fromEntries(body.results.map((r) => [r.cve, r.priority]));
    // KEV wins whatever the limits: "it goes first, wherever it sits"
    assert.equal(byId['CVE-2021-44228'], 'P1+');
    // CVSS above, EPSS below the new limits
    assert.equal(byId['CVE-2024-3094'], 'P2');
    assert.equal(byId['CVE-2022-0001'], 'P4');
    assert.deepEqual(body.meta.cvss_threshold, 9.9);
    assert.deepEqual(body.meta.epss_threshold, 0.99);
  } finally {
    await srv.close();
  }
});

test('mock marks unknown ids not found and score-less ids Unscored', async () => {
  const srv = await start({ mock: true });
  try {
    const res = await srv.post(
      '/api/v1/score',
      JSON.stringify({ cves: ['CVE-2099-0001', 'CVE-2025-99999'] })
    );
    const body = JSON.parse(res.text);
    const missing = body.results.find((r) => r.cve === 'CVE-2099-0001');
    assert.equal(missing.status, 'not found');
    assert.equal(missing.priority, 'Unscored');
    assert.equal(missing.vendor, null);
    const noScore = body.results.find((r) => r.cve === 'CVE-2025-99999');
    assert.equal(noScore.status, 'ok');
    assert.equal(noScore.priority, 'Unscored');
    assert.equal(noScore.cvss, null);
  } finally {
    await srv.close();
  }
});

test('mock rejects bad input in contract shape', async () => {
  const srv = await start({ mock: true });
  try {
    const bad = await srv.post('/api/v1/score', JSON.stringify({ cves: ['CVE-2021-44228'], epss_threshold: 5 }));
    assert.equal(bad.status, 422);
    assert.equal(JSON.parse(bad.text).error.code, 'validation');
    const notArray = await srv.post('/api/v1/score', JSON.stringify({ cves: 'x' }));
    assert.equal(notArray.status, 422);
    const many = await srv.post(
      '/api/v1/score',
      JSON.stringify({ cves: Array.from({ length: 10001 }, (_, i) => 'CVE-2024-' + String(i).padStart(4, '0')) })
    );
    assert.equal(many.status, 413);
    assert.equal(JSON.parse(many.text).error.code, 'too_many_cves');
    const big = await srv.post('/api/v1/score', JSON.stringify({ cves: ['a'.repeat(2 * 1024 * 1024)] }));
    assert.equal(big.status, 413);
    assert.equal(JSON.parse(big.text).error.code, 'body_too_large');
    const manyInvalid = await srv.post(
      '/api/v1/score',
      JSON.stringify({ cves: Array.from({ length: 150 }, (_, i) => 'bad-' + i) })
    );
    assert.equal(manyInvalid.status, 200);
    assert.equal(JSON.parse(manyInvalid.text).invalid.length, 150, 'the mock must not cap the invalid list');
  } finally {
    await srv.close();
  }
});

test('mock detail endpoint follows the contract', async () => {
  const srv = await start({ mock: true });
  try {
    const ok = await srv.get('/api/v1/cves/CVE-2021-44228');
    assert.equal(ok.status, 200);
    const body = JSON.parse(ok.text);
    assert.equal(body.cve, 'CVE-2021-44228');
    assert.ok(body.description.length > 0);
    assert.equal(body.published, '2021-12-10');
    const missing = await srv.get('/api/v1/cves/CVE-2099-0001');
    assert.equal(missing.status, 404);
    assert.equal(JSON.parse(missing.text).error.code, 'not_found');
    const malformed = await srv.get('/api/v1/cves/not-an-id');
    assert.equal(malformed.status, 422);
    assert.equal(JSON.parse(malformed.text).error.code, 'validation');
  } finally {
    await srv.close();
  }
});

test('mock environment endpoint answers the knowledge and the deadline table', async () => {
  const srv = await start({ mock: true });
  try {
    const res = await srv.get('/api/v1/environment');
    assert.equal(res.status, 200);
    const body = JSON.parse(res.text);
    assert.equal(body.decision.rows.length, 16);
    assert.ok(Array.isArray(body.entities) && body.entities.length > 0);
    assert.ok(Array.isArray(body.products) && body.products.length > 0);
    assert.ok(body.weakness_groups && typeof body.weakness_groups === 'object');
    assert.deepEqual(body.parsers, []);
    const wrong = await srv.raw('POST', '/api/v1/environment', '{}');
    assert.equal(wrong.status, 405);
  } finally {
    await srv.close();
  }
});

test('mock products endpoint searches and validates q', async () => {
  const srv = await start({ mock: true });
  try {
    const ok = await srv.get('/api/v1/products?q=ngin&limit=20');
    assert.equal(ok.status, 200);
    const body = JSON.parse(ok.text);
    assert.ok(body.products.some((p) => p.id === 'f5:nginx'));
    assert.ok(body.products.every((p) => typeof p.cves === 'number'));
    // a search finds by vendor and by product too
    const byVendor = await srv.get('/api/v1/products?q=apache');
    assert.ok(JSON.parse(byVendor.text).products.some((p) => p.id === 'apache:tomcat'));
    // q of one character or too many are refused
    const short = await srv.get('/api/v1/products?q=n');
    assert.equal(short.status, 422);
    assert.equal(JSON.parse(short.text).error.code, 'validation');
    const long = await srv.get('/api/v1/products?q=' + 'n'.repeat(65));
    assert.equal(long.status, 422);
    const missing = await srv.get('/api/v1/products');
    assert.equal(missing.status, 422);
    const wrong = await srv.raw('POST', '/api/v1/products', '{}');
    assert.equal(wrong.status, 405);
  } finally {
    await srv.close();
  }
});

test('mock lookup answers affected, not affected, update and maybe', async () => {
  const srv = await start({ mock: true });
  try {
    const body = {
      systems: [
        { ref: 't1', products: ['apache:log4j'], version: '2.14.1' },
        { ref: 't2', products: ['apache:log4j'], version: '2.24.3' },
        { ref: 't3', products: ['made:up'], version: null },
      ],
      facts: true,
    };
    const res = await srv.post('/api/v1/lookup', JSON.stringify(body));
    assert.equal(res.status, 200);
    const answer = JSON.parse(res.text);
    assert.equal(answer.meta.without_products, 100240);
    const [old, patched, unknown] = answer.systems;
    // the old version is affected by Log4Shell and the KEV fact is set
    assert.ok(old.affected.some((a) => a.cve === 'CVE-2021-44228'));
    assert.equal(old.update.version, '2.24.3');
    assert.ok(old.update.repairs >= 1 && old.update.of >= 1);
    const log4shell = answer.results.find((r) => r.cve === 'CVE-2021-44228');
    assert.equal(log4shell.facts.kev, true);
    assert.equal(log4shell.priority, 'P1+');
    // the patched version is not affected and has no update to suggest
    assert.equal(patched.affected.length, 0);
    assert.equal(patched.update, null);
    assert.ok(patched.not_affected >= 1);
    // an unknown product is named back
    assert.deepEqual(unknown.unknown_products, ['made:up']);
    assert.equal(unknown.affected.length, 0);
  } finally {
    await srv.close();
  }
});

test('mock lookup validates the request and carries the maybe entries', async () => {
  const srv = await start({ mock: true });
  try {
    const noSystems = await srv.post('/api/v1/lookup', JSON.stringify({}));
    assert.equal(noSystems.status, 422);
    const tooMany = await srv.post(
      '/api/v1/lookup',
      JSON.stringify({ systems: Array.from({ length: 101 }, (_, i) => ({ ref: 't' + i, products: [] })) })
    );
    assert.equal(tooMany.status, 422);
    const tooManyProducts = await srv.post(
      '/api/v1/lookup',
      JSON.stringify({ systems: [{ ref: 't1', products: Array.from({ length: 11 }, (_, i) => 'p' + i) }] })
    );
    assert.equal(tooManyProducts.status, 422);
    // a maybe entry comes back with its doubt and no fix
    const res = await srv.post(
      '/api/v1/lookup',
      JSON.stringify({ systems: [{ ref: 't1', products: ['atlassian:confluence_server'], version: '8.5.3' }] })
    );
    const answer = JSON.parse(res.text);
    const maybe = answer.systems[0].maybe;
    assert.ok(maybe.length >= 1);
    assert.ok(['platform', 'update', 'version'].includes(maybe[0].why));
    assert.equal(maybe[0].fixed_in, null);
  } finally {
    await srv.close();
  }
});

test('the new endpoints fail with the other mock error modes', async () => {
  const err = await start({ mock: true, mockMode: 'error' });
  try {
    for (const p of ['/api/v1/environment', '/api/v1/products?q=ngin', '/api/v1/overview?period=week']) {
      const res = await err.get(p);
      assert.equal(res.status, 500);
      assert.equal(JSON.parse(res.text).error.code, 'internal');
    }
    const lookup = await err.post('/api/v1/lookup', JSON.stringify({ systems: [] }));
    assert.equal(lookup.status, 500);
  } finally {
    await err.close();
  }
  const noData = await start({ mock: true, mockMode: 'no_data' });
  try {
    const res = await noData.get('/api/v1/environment');
    assert.equal(res.status, 503);
    assert.equal(JSON.parse(res.text).error.code, 'no_data');
    const lookup = await noData.post('/api/v1/lookup', JSON.stringify({ systems: [] }));
    assert.equal(lookup.status, 503);
  } finally {
    await noData.close();
  }
});

test('the overview answers the periods it has and refuses the others', async () => {
  const srv = await start({ mock: true });
  try {
    const def = await srv.get('/api/v1/overview');
    assert.equal(def.status, 200);
    const week = JSON.parse(def.text);
    assert.equal(week.period, 'week', 'week is the default period');
    assert.equal(week.first_total, week.first.length);
    assert.ok(week.first.length <= 1000);
    for (const period of ['month', 'year']) {
      const res = await srv.get('/api/v1/overview?period=' + period);
      assert.equal(res.status, 200);
      assert.equal(JSON.parse(res.text).period, period);
    }
    const bad = await srv.get('/api/v1/overview?period=day');
    assert.equal(bad.status, 422);
    assert.equal(JSON.parse(bad.text).error.code, 'validation');
    // the layouts travel with the environment answer
    const env = await srv.get('/api/v1/environment');
    const layouts = JSON.parse(env.text).layouts;
    assert.ok(Array.isArray(layouts) && layouts.length >= 1);
    for (const layout of layouts) {
      assert.ok(Array.isArray(layout.rows));
      for (const row of layout.rows) assert.ok(Array.isArray(row));
    }
  } finally {
    await srv.close();
  }
});

test('an overview period without a snapshot answers 503 no_data', async () => {
  const os = await import('node:os');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cpv-mock-'));
  try {
    fs.cpSync(path.join(REPO, 'mock'), path.join(root, 'mock'), {
      recursive: true,
      filter: (src) => !src.endsWith('overview-year.json'),
    });
    const srv = await start({ mock: true, root });
    try {
      const gone = await srv.get('/api/v1/overview?period=year');
      assert.equal(gone.status, 503);
      assert.equal(JSON.parse(gone.text).error.code, 'no_data');
      const there = await srv.get('/api/v1/overview?period=week');
      assert.equal(there.status, 200);
    } finally {
      await srv.close();
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('mock=slow delays answers so the loading state is visible', async () => {
  const srv = await start({ mock: true, mockMode: 'slow' });
  try {
    const began = Date.now();
    const res = await srv.get('/api/v1/health');
    assert.equal(res.status, 200);
    assert.ok(Date.now() - began >= SLOW_MS * 0.8, 'answer came back too fast for slow mode');
  } finally {
    await srv.close();
  }
});

test('mock=error fails every api call', async () => {
  const srv = await start({ mock: true, mockMode: 'error' });
  try {
    for (const p of ['/api/v1/health', '/api/v1/meta']) {
      const res = await srv.get(p);
      assert.equal(res.status, 500);
      assert.equal(JSON.parse(res.text).error.code, 'internal');
    }
    const score = await srv.post('/api/v1/score', JSON.stringify({ cves: ['CVE-2021-44228'] }));
    assert.equal(score.status, 500);
  } finally {
    await srv.close();
  }
});

test('mock=no_data reports a refreshing first download', async () => {
  const srv = await start({ mock: true, mockMode: 'no_data' });
  try {
    const health = await srv.get('/api/v1/health');
    assert.equal(health.status, 503);
    assert.deepEqual(JSON.parse(health.text), { status: 'no_data', refreshing: true });
    const meta = await srv.get('/api/v1/meta');
    assert.equal(meta.status, 503);
  } finally {
    await srv.close();
  }
});

test('proxy mode forwards /api/* to API_URL', async () => {
  const target = http.createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => (body += chunk));
    req.on('end', () => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ seen: { method: req.method, url: req.url, body } }));
    });
  });
  await new Promise((resolve) => target.listen(0, '127.0.0.1', resolve));
  const targetBase = 'http://127.0.0.1:' + target.address().port;
  const srv = await start({ mock: false, apiUrl: targetBase });
  try {
    const meta = await srv.get('/api/v1/meta?x=1');
    assert.equal(meta.status, 200);
    assert.equal(JSON.parse(meta.text).seen.url, '/api/v1/meta?x=1');
    assert.equal(JSON.parse(meta.text).seen.method, 'GET');
    assert.equal(meta.headers['x-content-type-options'], 'nosniff');
    assert.equal(meta.headers['cache-control'], 'no-store');
    const score = await srv.post('/api/v1/score', JSON.stringify({ cves: ['CVE-2021-44228'] }));
    assert.equal(JSON.parse(score.text).seen.method, 'POST');
    assert.equal(JSON.parse(score.text).seen.body, JSON.stringify({ cves: ['CVE-2021-44228'] }));
  } finally {
    await srv.close();
    await new Promise((resolve) => target.close(resolve));
  }
});

test('proxy mode answers 502 when the backend is gone', async () => {
  const srv = await start({ mock: false, apiUrl: 'http://127.0.0.1:1' });
  try {
    const res = await srv.get('/api/v1/health');
    assert.equal(res.status, 502);
    assert.equal(JSON.parse(res.text).error.code, 'internal');
  } finally {
    await srv.close();
  }
});

test('site/ stays compatible with a strict CSP and frame-ancestors none', () => {
  const dir = path.resolve(REPO, 'site');
  const files = [
    'index.html',
    'app.js',
    'api.js',
    'logic.js',
    'styles.css',
  ].map((name) => ({ name, text: fs.readFileSync(path.join(dir, name), 'utf8') }));
  for (const { name, text } of files) {
    assert.ok(!/<iframe/i.test(text), name + ' frames something');
    assert.ok(!/\son[a-z]+\s*=/i.test(text), name + ' has an inline handler');
    assert.ok(!/style\s*=\s*"/.test(text) && !/style\s*=\s*'/.test(text), name + ' has a style attribute');
    assert.ok(!/<style[\s>]/i.test(text), name + ' has an inline style block');
    assert.ok(!/innerHTML/.test(text), name + ' mentions innerHTML');
    if (name.endsWith('.html')) {
      assert.ok(!/<script(?![^>]*\bsrc=)/i.test(text), name + ' has an inline script');
    }
  }
});
