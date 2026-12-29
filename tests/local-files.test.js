// The reader of the export: the index, the checksums, the sizes, the 404 and
// the new name, the abort signal, the packed sidecar, the cache, and the rule
// that every request is a GET of a name from index.json. Every file here is
// hand-made (tests/fixtures/local/bins.mjs); nothing leaves the machine and
// nothing touches the network.

import test from 'node:test';
import assert from 'node:assert/strict';
import { createDataFiles } from '../site/local/files.js';
import { LocalError } from '../site/local/errors.js';
import { buildScores, buildIndex, sha256Hex, gzip, memoryServer } from './fixtures/local/bins.mjs';

const BASE = 'https://data.test/';

function row(i) {
  return {
    year: 2026,
    number: 1000 + i,
    priority: 4,
    cvss10: 50,
    cvssVersion: 31,
    epss100000: 10000,
    percentile10000: 5000,
    flags: 0,
  };
}

async function fixtureSet() {
  const scores = buildScores([row(0), row(1), row(2)]);
  const scoresName = 'scores.0123456789abcdef.bin';
  const index = buildIndex({
    [scoresName]: { bytes: scores.length, sha256: await sha256Hex(scores) },
  });
  const server = memoryServer([['index.json', index], [scoresName, scores]]);
  return { scores, scoresName, server };
}

function isLocal(code) {
  return (err) => err instanceof LocalError && err.code === code;
}

test('a file the index names is read, checked and given back', async () => {
  const { scores, scoresName, server } = await fixtureSet();
  const files = createDataFiles({ fetch: server.fetch, baseUrl: BASE });
  const index = await files.loadIndex();
  assert.equal(index.format, 2);
  assert.equal(index.limits.max_cves, 10000);
  const bytes = await files.getFile(scoresName);
  assert.deepEqual(bytes, scores);
  const text = await files.getText('index.json').catch(() => null);
  assert.equal(text, null, 'index.json is not in files, so it is never asked for');
});

test('every request is a GET of index.json or a name from index.json', async () => {
  const { scores, scoresName, server } = await fixtureSet();
  const files = createDataFiles({ fetch: server.fetch, baseUrl: BASE });
  await files.loadIndex();
  await files.getFile(scoresName);
  await files.getFile(scoresName);
  assert.ok(server.seen.length >= 2);
  const allowed = new Set(['index.json', scoresName]);
  for (const req of server.seen) {
    assert.equal(req.method, 'GET', 'only GETs: ' + req.url);
    const url = new URL(req.url);
    assert.equal(url.origin, 'https://data.test', 'the address is our server');
    assert.ok(url.pathname.startsWith('/'), 'and a plain path');
    assert.equal(url.search, '', 'no query: nothing rides along');
    assert.equal(url.hash, '');
    const name = decodeURIComponent(url.pathname).replace(/^\/+/, '');
    assert.ok(allowed.has(name), 'the name is from the index: ' + name);
    assert.ok(!/CVE-/i.test(name), 'no CVE id in an address');
    assert.ok(!/\d+\.\d+/.test(name), 'no version in an address');
  }
});

test('the index is asked for afresh, the hashed names may come from the cache', async () => {
  const asked = [];
  const reader = createDataFiles({
    baseUrl: BASE,
    fetch: async (url, options) => {
      asked.push([url.slice(BASE.length), options.cache]);
      return new Response(null, { status: 404 });
    },
  });
  await assert.rejects(reader.loadIndex());
  assert.deepEqual(asked, [['index.json', 'no-cache']]);
  const set = JSON.stringify({
    format: 2,
    files: { 'kev.0123456789abcdef.json': { bytes: 1, sha256: '0'.repeat(64) } },
    limits: { max_cves: 10 },
    defaults: { cvss_threshold: 6, epss_threshold: 0.2, cvss_version: 3 },
  });
  const second = [];
  const other = createDataFiles({
    baseUrl: BASE,
    fetch: async (url, options) => {
      second.push([url.slice(BASE.length), options.cache]);
      return new Response(url.endsWith('index.json') ? set : 'x', { status: 200 });
    },
  });
  await assert.rejects(other.getFile('kev.0123456789abcdef.json')); // the checksum is wrong
  assert.deepEqual(second, [
    ['index.json', 'no-cache'],
    ['kev.0123456789abcdef.json', undefined],
  ]);
});

test('a file with a wrong checksum is never used', async () => {
  const { scores, scoresName, server } = await fixtureSet();
  // the server hands over cut bytes of another file under the same name
  const wrong = new Uint8Array(scores);
  wrong[wrong.length - 1] ^= 0xff;
  server.put(scoresName, wrong);
  const files = createDataFiles({ fetch: server.fetch, baseUrl: BASE });
  await files.loadIndex();
  await assert.rejects(files.getFile(scoresName), isLocal('validation'));
  // and it stays out: the second ask fails the same way, nothing is cached
  await assert.rejects(files.getFile(scoresName), isLocal('validation'));
});

test('a file of the wrong size is refused before it is read further', async () => {
  const { scores, scoresName, server } = await fixtureSet();
  const index = buildIndex({
    [scoresName]: { bytes: scores.length + 10, sha256: await sha256Hex(scores) },
  });
  server.put('index.json', index);
  const files = createDataFiles({ fetch: server.fetch, baseUrl: BASE });
  await files.loadIndex();
  await assert.rejects(files.getFile(scoresName), isLocal('validation'));
});

test('a 404 reads index.json again once, takes the new name and tries once more', async () => {
  const { scores, scoresName, server } = await fixtureSet();
  const files = createDataFiles({ fetch: server.fetch, baseUrl: BASE });
  await files.loadIndex();
  // the set moves on: the old name is gone, the new index names the new file
  server.remove(scoresName);
  const newName = 'scores.fedcba9876543210.bin';
  server.put(newName, scores);
  const freshIndex = buildIndex({
    [newName]: { bytes: scores.length, sha256: await sha256Hex(scores) },
  });
  server.put('index.json', freshIndex);
  const before = server.seen.length;
  const bytes = await files.getFile(scoresName);
  assert.deepEqual(bytes, scores, 'the new file answers for the old ask');
  const asked = server.seen.slice(before).map((r) => new URL(r.url).pathname);
  assert.equal(asked.filter((p) => p.endsWith('index.json')).length, 1, 'the index is read once more, not twice');
  assert.equal(asked.filter((p) => p.endsWith('.bin')).length, 2, 'the old name, then the new one, once each');
  // the pair is remembered: the next ask goes straight to the new file
  const beforeAgain = server.seen.length;
  const again = await files.getFile(scoresName);
  assert.deepEqual(again, scores);
  const askedAgain = server.seen.slice(beforeAgain).map((r) => new URL(r.url).pathname);
  assert.deepEqual(askedAgain, ['/' + newName], 'no second trip through the index');
});

test('a 404 twice is an error, and so is a name the set never held', async () => {
  const { scoresName, server } = await fixtureSet();
  const files = createDataFiles({ fetch: server.fetch, baseUrl: BASE });
  await files.loadIndex();
  server.remove(scoresName);
  const freshIndex = buildIndex({});
  server.put('index.json', freshIndex);
  await assert.rejects(files.getFile(scoresName), isLocal('not_found'));
  // a name that was never in any index: an error, and no request for it
  const before = server.seen.length;
  await assert.rejects(files.getFile('scores.1111222233334444.bin'), isLocal('not_found'));
  const after = server.seen.length;
  assert.equal(after - before, 1, 'only the one more index read, no request for the file');
});

test('a name that is not a plain file name is refused without a request', async () => {
  const { scoresName, server } = await fixtureSet();
  const files = createDataFiles({ fetch: server.fetch, baseUrl: BASE });
  await files.loadIndex();
  for (const bad of ['../secret.txt', '/absolute.txt', 'a..b', '', 'p/../../x', 'x?y=1', 'x#f']) {
    await assert.rejects(files.getFile(bad), isLocal('validation'), 'refused: ' + JSON.stringify(bad));
  }
  for (const req of server.seen) {
    assert.ok(!req.url.includes('..'), 'no request ever carried a way out: ' + req.url);
  }
  assert.ok(scoresName, 'the good name stands');
});

test('a wrong index is refused, and a format the page does not read stops it', async () => {
  const { scores, scoresName, server } = await fixtureSet();
  const cases = [
    [buildIndex({ [scoresName]: { bytes: scores.length, sha256: await sha256Hex(scores) } }, { format: 1 }), 'format'],
    [buildIndex({ [scoresName]: { bytes: scores.length, sha256: await sha256Hex(scores) } }, { format: 3 }), 'format'],
    [buildIndex({ [scoresName]: { bytes: scores.length, sha256: 'nothex' } }), 'checksum'],
    [buildIndex({ [scoresName]: { bytes: -1, sha256: await sha256Hex(scores) } }), 'size'],
    [buildIndex({ [scoresName]: { bytes: scores.length, sha256: await sha256Hex(scores) } }, { limits: { max_cves: 0 } }), 'limit'],
    [new TextEncoder().encode('not json'), 'json'],
  ];
  for (const [bytes, what] of cases) {
    server.put('index.json', bytes);
    const files = createDataFiles({ fetch: server.fetch, baseUrl: BASE });
    await assert.rejects(files.loadIndex(), isLocal('validation'), 'refused: ' + what);
  }
});

test('an abort signal stops the reader before it asks', async () => {
  const { server } = await fixtureSet();
  const files = createDataFiles({ fetch: server.fetch, baseUrl: BASE });
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(files.loadIndex(controller.signal), (err) => err.name === 'AbortError');
  assert.deepEqual(server.seen, [], 'nothing was asked after the abort');
});

test('a real abort from the fetch goes through as an AbortError', async () => {
  const { scoresName, server } = await fixtureSet();
  const controller = new AbortController();
  const files = createDataFiles({
    fetch: async (url, init) => {
      controller.abort();
      if (init.signal && init.signal.aborted) {
        const err = new Error('aborted');
        err.name = 'AbortError';
        throw err;
      }
      return server.fetch(url, init);
    },
    baseUrl: BASE,
  });
  await assert.rejects(files.loadIndex(controller.signal), (err) => err.name === 'AbortError');
});

test('a network failure is a plain sentence, not exception text', async () => {
  const files = createDataFiles({
    fetch: async () => {
      throw new TypeError('fetch failed ECONNREFUSED 10.0.0.1:8765 secret');
    },
    baseUrl: BASE,
    retryWait: 0,
  });
  await assert.rejects(files.loadIndex(), (err) => {
    assert.ok(err instanceof LocalError);
    assert.equal(err.code, 'network');
    assert.ok(!err.message.includes('ECONNREFUSED'), 'the sentence carries no detail');
    assert.ok(!err.message.includes('10.0.0.1'));
    return true;
  });
});

test('a server error is an error with the status, nothing more', async () => {
  const server = memoryServer([]);
  const files = createDataFiles({
    fetch: async () => new Response(null, { status: 503 }),
    baseUrl: BASE,
    retryWait: 0,
  });
  await assert.rejects(files.loadIndex(), (err) => {
    assert.equal(err.code, 'network');
    assert.equal(err.message, 'The data server answered 503.');
    return true;
  });
  assert.deepEqual(server.seen, []);
});

test('packed bytes are unpacked with DecompressionStream, then checked like any other', async () => {
  const { scores, scoresName } = await fixtureSet();
  const packed = await gzip(scores);
  const index = buildIndex({
    [scoresName]: { bytes: scores.length, sha256: await sha256Hex(scores) },
  });
  const server = memoryServer([['index.json', index], [scoresName, packed]]);
  const files = createDataFiles({ fetch: server.fetch, baseUrl: BASE });
  await files.loadIndex();
  const bytes = await files.getFile(scoresName);
  assert.deepEqual(bytes, scores, 'the unpacked bytes are the file');
  // packed but wrong inside: the checksum of the unpacked bytes fails
  const wrong = await gzip(new Uint8Array(scores).fill(7));
  const server2 = memoryServer([['index.json', index], [scoresName, wrong]]);
  const files2 = createDataFiles({ fetch: server2.fetch, baseUrl: BASE });
  await files2.loadIndex();
  await assert.rejects(files2.getFile(scoresName), isLocal('validation'));
});

test('a packed file over the cap is stopped while it is unpacked', async () => {
  // The unpacking reads the stream piece by piece and stops at the cap, as a
  // plain body is: a stream that would go on for ever is stopped near the cap
  // instead of filling the memory before its size is known.
  const real = globalThis.DecompressionStream;
  let yielded = 0;
  globalThis.DecompressionStream = function endlessGzip() {
    return {
      writable: new WritableStream({
        write() {
          // the packed bytes go in; the stand-in unpacks nothing
        },
      }),
      readable: new ReadableStream({
        pull(controller) {
          yielded++;
          controller.enqueue(new Uint8Array(600).fill(1));
        },
      }),
    };
  };
  try {
    const scores = buildScores([row(0)]);
    const scoresName = 'scores.0123456789abcdef.bin';
    const index = buildIndex({
      [scoresName]: { bytes: scores.length, sha256: await sha256Hex(scores) },
    });
    // the packed bytes carry the gzip magic, so the reader unpacks them
    const packed = new Uint8Array([0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0]);
    const server = memoryServer([['index.json', index], [scoresName, packed]]);
    const files = createDataFiles({
      fetch: server.fetch,
      baseUrl: BASE,
      maxFileBytes: 1000,
    });
    await files.loadIndex();
    await assert.rejects(files.getFile(scoresName), isLocal('validation'));
    // the read stopped near the cap instead of draining the endless stream
    // (which would hang); the bound is generous but far below "forever"
    assert.ok(yielded <= 5, 'the unpacking stopped early, after ' + yielded + ' pieces');
  } finally {
    globalThis.DecompressionStream = real;
  }
});

test('a real gzip bomb is refused at the cap', async () => {
  const scoresName = 'scores.0123456789abcdef.bin';
  const index = buildIndex({
    [scoresName]: { bytes: 100, sha256: 'a'.repeat(64) },
  });
  // packed small, unpacks to 5 MB: over the cap of 1000 bytes
  const packed = await gzip(new Uint8Array(5 * 1024 * 1024));
  const server = memoryServer([['index.json', index], [scoresName, packed]]);
  const files = createDataFiles({ fetch: server.fetch, baseUrl: BASE, maxFileBytes: 1000 });
  await files.loadIndex();
  await assert.rejects(files.getFile(scoresName), isLocal('validation'));
});

test('the cache remembers verified files and the reader never re-asks', async () => {
  const { scores, scoresName, server } = await fixtureSet();
  const cache = new Map();
  const files = createDataFiles({ fetch: server.fetch, baseUrl: BASE, cache });
  await files.loadIndex();
  await files.getFile(scoresName);
  const asked = server.seen.length;
  const again = await files.getFile(scoresName);
  assert.deepEqual(again, scores);
  assert.equal(server.seen.length, asked, 'no second request for a cached file');
  assert.ok(cache.has(scoresName));
});

test('a body over the cap is stopped while it is read, not after', async () => {
  const scores = buildScores([row(0)]);
  const scoresName = 'scores.0123456789abcdef.bin';
  const index = buildIndex({
    [scoresName]: { bytes: scores.length, sha256: await sha256Hex(scores) },
  });
  // a stream that would go on for ever, in chunks; the reader must stop it
  let yielded = 0;
  const endless = new ReadableStream({
    pull(controller) {
      yielded++;
      controller.enqueue(new Uint8Array(600).fill(1));
    },
  });
  const server = memoryServer([['index.json', index]]);
  const files = createDataFiles({
    fetch: async (url, init) =>
      url.endsWith('index.json') ? server.fetch(url, init) : new Response(endless),
    baseUrl: BASE,
    maxFileBytes: 1000,
  });
  await files.loadIndex();
  await assert.rejects(files.getFile(scoresName), isLocal('validation'));
  // the point is that the read stopped near the cap instead of draining an
  // endless stream (which would hang); the exact prefetch count belongs to
  // the stream, so the bound is generous but far below "forever"
  assert.ok(yielded <= 5, 'the read stopped early, after ' + yielded + ' chunks');
});

// --- the progress of the reads ---------------------------------------------
//
// The reader tells every piece it reads of a file the index names, against
// the unpacked size the index names. index.json is not in the index and a
// cached file is never asked, so neither tells a piece.

// A fetch stand-in that answers every ask with the bytes as a stream of the
// sizes the test names, so the reader reads it piece by piece, as over the
// wire.
function pieceServer(contents, sizes) {
  const files = new Map(contents);
  const seen = [];
  async function fetchImpl(url, init = {}) {
    seen.push({ url: String(url), method: init.method || 'GET' });
    let pathname = null;
    try {
      pathname = decodeURIComponent(new URL(String(url)).pathname).replace(/^\/+/, '');
    } catch {
      pathname = null;
    }
    const bytes = pathname !== null ? files.get(pathname) : undefined;
    if (bytes === undefined) return new Response(null, { status: 404 });
    const stream = new ReadableStream({
      start(controller) {
        let at = 0;
        for (const size of sizes) {
          if (at >= bytes.byteLength) break;
          controller.enqueue(bytes.subarray(at, at + size));
          at += size;
        }
        if (at < bytes.byteLength) controller.enqueue(bytes.subarray(at));
        controller.close();
      },
    });
    return new Response(stream, { headers: { 'content-type': 'application/octet-stream' } });
  }
  return { fetch: fetchImpl, seen };
}

test('the reader tells every piece of a file against the size the index names', async () => {
  const scores = buildScores([row(0), row(1), row(2)]);
  const scoresName = 'scores.0123456789abcdef.bin';
  const index = buildIndex({
    [scoresName]: { bytes: scores.length, sha256: await sha256Hex(scores) },
  });
  const server = pieceServer(
    [
      ['index.json', index],
      [scoresName, scores],
    ],
    [7, 7, scores.length]
  );
  const told = [];
  const files = createDataFiles({
    fetch: server.fetch,
    baseUrl: BASE,
    onProgress: (piece) => told.push(piece),
  });
  await files.loadIndex();
  assert.deepEqual(told, [], 'index.json is not in the index, so it tells no pieces');
  const bytes = await files.getFile(scoresName);
  assert.deepEqual(bytes, scores, 'the file still checks out');
  assert.deepEqual(told, [
    { name: scoresName, loaded: 7, total: scores.length },
    { name: scoresName, loaded: 14, total: scores.length },
    { name: scoresName, loaded: scores.length, total: scores.length },
  ]);
});

test('a cached file tells no pieces and is never asked', async () => {
  const { scores, scoresName, server } = await fixtureSet();
  const told = [];
  const cache = new Map([[scoresName, scores]]);
  const files = createDataFiles({
    fetch: server.fetch,
    baseUrl: BASE,
    cache,
    onProgress: (piece) => told.push(piece),
  });
  await files.loadIndex();
  const bytes = await files.getFile(scoresName);
  assert.deepEqual(bytes, scores);
  assert.deepEqual(told, [], 'the cache held the file: no piece was told');
  assert.equal(
    server.seen.filter((r) => r.url.endsWith(scoresName)).length,
    0,
    'the cached file was never asked of the server'
  );
});

test('an abort during the read stops the pieces', async () => {
  const scores = buildScores([row(0)]);
  const scoresName = 'scores.0123456789abcdef.bin';
  const index = buildIndex({
    [scoresName]: { bytes: scores.length, sha256: await sha256Hex(scores) },
  });
  let controller = null;
  // the stream the test pumps: one piece, then the abort, then the rest
  const gated = new ReadableStream({
    start(c) {
      controller = c;
    },
  });
  const told = [];
  const files = createDataFiles({
    fetch: async (url) =>
      String(url).endsWith('index.json')
        ? new Response(index)
        : new Response(gated),
    baseUrl: BASE,
    onProgress: (piece) => told.push(piece),
  });
  await files.loadIndex();
  const ac = new AbortController();
  const reading = files.getFile(scoresName, ac.signal);
  controller.enqueue(scores.subarray(0, 8));
  await new Promise((resolve) => setTimeout(resolve, 0)); // the piece is read and told
  ac.abort();
  controller.enqueue(scores.subarray(8));
  controller.close();
  await assert.rejects(reading, (err) => err.name === 'AbortError');
  assert.equal(told.length, 1, 'the piece after the abort is not told');
  assert.equal(told[0].loaded, 8);
});

test('getJson reads a JSON file of the set', async () => {
  const env = { entities: [], products: [] };
  const bytes = new TextEncoder().encode(JSON.stringify(env));
  const name = 'environment.abcdef0123456789.json';
  const index = buildIndex({ [name]: { bytes: bytes.length, sha256: await sha256Hex(bytes) } });
  const server = memoryServer([['index.json', index], [name, bytes]]);
  const files = createDataFiles({ fetch: server.fetch, baseUrl: BASE });
  await files.loadIndex();
  const got = await files.getJson(name);
  assert.deepEqual(got, env);
  // a JSON file that is not JSON is an error
  const bad = new TextEncoder().encode('{oops');
  const badName = 'sources.abcdef0123456789.json';
  const index2 = buildIndex({ [badName]: { bytes: bad.length, sha256: await sha256Hex(bad) } });
  const server2 = memoryServer([['index.json', index2], [badName, bad]]);
  const files2 = createDataFiles({ fetch: server2.fetch, baseUrl: BASE });
  await files2.loadIndex();
  await assert.rejects(files2.getJson(badName), isLocal('validation'));
});

// --- the one more ask of a file that did not load ----------------------------
//
// A 429 or a 5xx answer, and a server that cannot be reached: the reader
// waits a moment (the wait comes in as an option, so no real second passes)
// and asks once more; then the error of today. A 404 keeps its own way and a
// wrong checksum or size is never asked again.

test('a 429 or a 5xx answer is asked once more after a moment, and the good answer stands', async () => {
  for (const status of [429, 500, 503]) {
    const { scores, scoresName, server } = await fixtureSet();
    const asked = [];
    let refused = true;
    const files = createDataFiles({
      baseUrl: BASE,
      retryWait: 0,
      fetch: async (url, init) => {
        asked.push(String(url));
        if (refused && String(url).endsWith('.bin')) {
          refused = false;
          return new Response(null, { status });
        }
        return server.fetch(url, init);
      },
    });
    await files.loadIndex();
    const bytes = await files.getFile(scoresName);
    assert.deepEqual(bytes, scores, 'status ' + status + ' once, then the good answer');
    assert.equal(
      asked.filter((u) => u.endsWith('.bin')).length,
      2,
      'the name was asked twice in a row: the refusal and the one more ask'
    );
  }
});

test('a refusal twice is the error of today, and never a third ask', async () => {
  const { scoresName, server } = await fixtureSet();
  const asked = [];
  const files = createDataFiles({
    baseUrl: BASE,
    retryWait: 0,
    fetch: async (url, init) => {
      asked.push(String(url));
      if (String(url).endsWith('.bin')) return new Response(null, { status: 503 });
      return server.fetch(url, init);
    },
  });
  await files.loadIndex();
  await assert.rejects(files.getFile(scoresName), (err) => {
    assert.ok(err instanceof LocalError);
    assert.equal(err.code, 'network');
    assert.equal(err.message, 'The data server answered 503.');
    return true;
  });
  assert.equal(asked.filter((u) => u.endsWith('.bin')).length, 2, 'twice in a row, never more');
});

test('a server that cannot be reached is asked once more, then the error of today', async () => {
  const { scores, scoresName, server } = await fixtureSet();
  const asked = [];
  let down = true;
  const reach = async (url, init) => {
    asked.push(String(url));
    if (down && String(url).endsWith('.bin')) {
      throw new TypeError('fetch failed');
    }
    return server.fetch(url, init);
  };
  const files = createDataFiles({ baseUrl: BASE, retryWait: 0, fetch: reach });
  await files.loadIndex();
  down = false;
  const bytes = await files.getFile(scoresName);
  assert.deepEqual(bytes, scores, 'the second ask stands');

  const other = await fixtureSet();
  const asked2 = [];
  const files2 = createDataFiles({
    baseUrl: BASE,
    retryWait: 0,
    fetch: async (url, init) => {
      asked2.push(String(url));
      if (String(url).endsWith('.bin')) throw new TypeError('fetch failed');
      return other.server.fetch(url, init);
    },
  });
  await files2.loadIndex();
  await assert.rejects(files2.getFile(scoresName), (err) => {
    assert.equal(err.code, 'network');
    assert.equal(err.message, 'Could not reach the data server.');
    assert.ok(!err.message.includes('fetch failed'), 'the sentence carries no detail');
    return true;
  });
  assert.equal(asked2.filter((u) => u.endsWith('.bin')).length, 2, 'twice in a row, never more');
});

test('a 404 keeps its own way and is not asked again', async () => {
  const asked = [];
  const files = createDataFiles({
    baseUrl: BASE,
    retryWait: 0,
    fetch: async (url) => {
      asked.push(String(url));
      return new Response(null, { status: 404 });
    },
  });
  await assert.rejects(files.loadIndex(), isLocal('not_found'));
  assert.equal(asked.length, 1, 'the 404 ended it after the one ask');
});

test('a wrong checksum is not asked again', async () => {
  const { scores, scoresName, server } = await fixtureSet();
  const wrong = new Uint8Array(scores);
  wrong[wrong.length - 1] ^= 0xff;
  server.put(scoresName, wrong);
  const asked = [];
  const files = createDataFiles({
    baseUrl: BASE,
    retryWait: 0,
    fetch: async (url, init) => {
      asked.push(String(url));
      return server.fetch(url, init);
    },
  });
  await files.loadIndex();
  await assert.rejects(files.getFile(scoresName), isLocal('validation'));
  assert.equal(asked.filter((u) => u.endsWith('.bin')).length, 1, 'one ask: the bytes were whole, the checksum is not');
});

test('an abort during the wait ends at once with the abort error', async () => {
  const { scoresName, server } = await fixtureSet();
  const controller = new AbortController();
  const asked = [];
  const files = createDataFiles({
    baseUrl: BASE,
    // a wait that never ends by itself: only the abort can end it
    retryWait: () => new Promise(() => {}),
    fetch: async (url, init) => {
      asked.push(String(url));
      if (String(url).endsWith('.bin')) return new Response(null, { status: 503 });
      return server.fetch(url, init);
    },
  });
  await files.loadIndex();
  const call = files.getFile(scoresName, controller.signal);
  // let the first ask fail and the wait begin
  for (let i = 0; i < 100 && asked.filter((u) => u.endsWith('.bin')).length < 1; i++) {
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  assert.equal(asked.filter((u) => u.endsWith('.bin')).length, 1, 'the name was asked once');
  controller.abort();
  await assert.rejects(call, (err) => err.name === 'AbortError');
  assert.equal(asked.filter((u) => u.endsWith('.bin')).length, 1, 'no second ask after the abort');
});

test('the wait is a number or a function, and nothing else', () => {
  for (const bad of ['soon', -1, NaN, {}]) {
    assert.throws(
      () => createDataFiles({ baseUrl: BASE, retryWait: bad }),
      /retry wait/,
      'refused: ' + String(bad)
    );
  }
  // the number and the function both stand
  const okNumber = createDataFiles({ baseUrl: BASE, retryWait: 0 });
  assert.ok(okNumber);
  const okFunction = createDataFiles({ baseUrl: BASE, retryWait: () => Promise.resolve() });
  assert.ok(okFunction);
});
