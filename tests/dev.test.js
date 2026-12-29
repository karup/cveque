import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { createDevServer, safeJoin, parseFailFiles, SLOW_MS } from '../dev.mjs';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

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

// The packed mock set, unpacked once for the checks below.
function packedFiles() {
  const gz = fs.readFileSync(path.join(REPO, 'mock', 'data.json.gz'));
  return JSON.parse(zlib.gunzipSync(gz).toString('utf8')).files;
}

test('wrong methods answer 405 with method_not_allowed', async () => {
  const srv = await start({ mock: true });
  try {
    const post = await srv.raw('POST', '/logic.js', '{}');
    assert.equal(post.status, 405);
    assert.equal(JSON.parse(post.text).error.code, 'method_not_allowed');
    const dataPost = await srv.raw('POST', '/data/index.json', '{}');
    assert.equal(dataPost.status, 405);
    assert.equal(JSON.parse(dataPost.text).error.code, 'method_not_allowed');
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
    assert.ok(home.text.includes('CVEQue'));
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
      // the drive path payload, built at runtime so no drive path of any
      // machine stands in the repo: the same ask, word for word
      '/C:' + '/Windows/win.ini',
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

test('/api/ is gone and answers 404', async () => {
  const srv = await start({ mock: true });
  try {
    for (const p of ['/api', '/api/', '/api/v1/health', '/api/v1/score', '/api/v1/lookup']) {
      const res = await srv.get(p);
      assert.equal(res.status, 404, p + ' answered ' + res.status);
      assert.equal(JSON.parse(res.text).error.code, 'not_found');
    }
    const post = await srv.post('/api/v1/score', JSON.stringify({ cves: ['CVE-2021-44228'] }));
    assert.equal(post.status, 404);
  } finally {
    await srv.close();
  }
});

test('/data/index.json answers the index with no-cache', async () => {
  const srv = await start({ mock: true });
  try {
    const res = await srv.get('/data/index.json');
    assert.equal(res.status, 200);
    assert.equal(res.headers['cache-control'], 'no-cache');
    const index = JSON.parse(res.text);
    assert.equal(index.format, 2);
    assert.ok(index.files && Object.keys(index.files).length > 0);
    assert.ok(index.defaults && typeof index.defaults.cvss_threshold === 'number');
  } finally {
    await srv.close();
  }
});

test('a hashed data file answers immutable with the bytes the index names', async () => {
  const files = packedFiles();
  const index = JSON.parse(Buffer.from(files['index.json'], 'base64').toString('utf8'));
  const srv = await start({ mock: true });
  try {
    const name = Object.keys(index.files).find((n) => /^scores\.[0-9a-f]+\.bin$/.test(n));
    assert.ok(name, 'the set has a scores table');
    const res = await srv.get('/data/' + name);
    assert.equal(res.status, 200);
    assert.equal(res.headers['cache-control'], 'public, max-age=31536000, immutable');
    assert.equal(Number(res.headers['content-length']), index.files[name].bytes);
  } finally {
    await srv.close();
  }
});

test('an unknown data name answers 404 and HEAD works', async () => {
  const srv = await start({ mock: true });
  try {
    const missing = await srv.get('/data/no-such-file.json');
    assert.equal(missing.status, 404);
    assert.equal(JSON.parse(missing.text).error.code, 'not_found');
    const head = await srv.raw('HEAD', '/data/index.json');
    assert.equal(head.status, 200);
    assert.equal(head.headers['cache-control'], 'no-cache');
    assert.equal(head.text, '');
  } finally {
    await srv.close();
  }
});

test('mock=error fails every data ask', async () => {
  const srv = await start({ mock: true, mockMode: 'error' });
  try {
    for (const p of ['/data/index.json', '/data/scores.ec52121e6f4c66c9.bin']) {
      const res = await srv.get(p);
      assert.equal(res.status, 500);
      assert.equal(JSON.parse(res.text).error.code, 'internal');
    }
  } finally {
    await srv.close();
  }
});

test('mock=no_data hides index.json', async () => {
  const srv = await start({ mock: true, mockMode: 'no_data' });
  try {
    const index = await srv.get('/data/index.json');
    assert.equal(index.status, 404);
    assert.equal(JSON.parse(index.text).error.code, 'not_found');
  } finally {
    await srv.close();
  }
});

test('mock=slow delays the data answers so the loading state is visible', async () => {
  const srv = await start({ mock: true, mockMode: 'slow' });
  try {
    const began = Date.now();
    const res = await srv.get('/data/index.json');
    assert.equal(res.status, 200);
    assert.ok(Date.now() - began >= SLOW_MS * 0.8, 'answer came back too fast for slow mode');
  } finally {
    await srv.close();
  }
});

test('CVEQUE_EXPORT serves a folder instead of the packed set', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cpv-export-'));
  try {
    const index = { format: 2, files: { 'test.0123456789abcdef.json': { bytes: 2, sha256: 'x' } } };
    fs.writeFileSync(path.join(dir, 'index.json'), JSON.stringify(index));
    fs.writeFileSync(path.join(dir, 'test.0123456789abcdef.json'), '{}');
    const srv = await start({ mock: true, exportDir: dir });
    try {
      const res = await srv.get('/data/index.json');
      assert.equal(res.status, 200);
      assert.equal(res.headers['cache-control'], 'no-cache');
      const file = await srv.get('/data/test.0123456789abcdef.json');
      assert.equal(file.status, 200);
      assert.equal(file.headers['cache-control'], 'public, max-age=31536000, immutable');
      const missing = await srv.get('/data/absent.json');
      assert.equal(missing.status, 404);
    } finally {
      await srv.close();
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('without --mock and without CVEQUE_EXPORT there is no data set', async () => {
  const srv = await start({});
  try {
    const res = await srv.get('/data/index.json');
    assert.equal(res.status, 404);
    const home = await srv.get('/');
    assert.equal(home.status, 200);
  } finally {
    await srv.close();
  }
});

test('named files answer 503 the given number of times, then the file as usual', async () => {
  const srv = await start({ mock: true, failFiles: { 'app.js': 1, 'index.json': 2 } });
  try {
    const first = await srv.get('/app.js');
    assert.equal(first.status, 503);
    const second = await srv.get('/app.js');
    assert.equal(second.status, 200, 'the count is used up: the file serves as usual');
    for (let i = 0; i < 2; i++) {
      assert.equal((await srv.get('/data/index.json')).status, 503);
    }
    assert.equal((await srv.get('/data/index.json')).status, 200);
    // a name that is not named is never failed, and a worker script path
    // fails like a site file
    assert.equal((await srv.get('/logic.js')).status, 200);
    const worker1 = await srv.raw('GET', '/local/worker.js?base=http://x/', undefined, {});
    assert.equal(worker1.status, 200);
  } finally {
    await srv.close();
  }
});

test('the fail files come from the environment as name:count pairs', async () => {
  const files = parseFailFiles('app.js:2,/local/worker.js:1');
  assert.deepEqual([...files], [
    ['app.js', 2],
    ['local/worker.js', 1],
  ]);
  assert.throws(() => parseFailFiles('app.js'), /name:count/);
  assert.throws(() => parseFailFiles('app.js:0'), /name:count/);
  assert.throws(() => parseFailFiles('app.js:x'), /name:count/);
});

test('site/ stays compatible with a strict CSP and frame-ancestors none', () => {
  const dir = path.resolve(REPO, 'site');
  const files = [
    'index.html',
    'start.js',
    'app.js',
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
