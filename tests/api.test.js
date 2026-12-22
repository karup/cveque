import test from 'node:test';
import assert from 'node:assert/strict';
import { createApi, ApiError } from '../site/api.js';

function response(status, body) {
  return {
    ok: status >= 200 && status < 300,
    status,
    text: () => Promise.resolve(body === null ? '' : JSON.stringify(body)),
  };
}

function script(responses) {
  const calls = [];
  const fetchImpl = (url, init) => {
    calls.push({ url, init });
    const next = responses.shift();
    if (next instanceof Error) return Promise.reject(next);
    if (!next) return Promise.reject(new Error('no scripted response left'));
    return Promise.resolve(response(next.status ?? 200, next.body));
  };
  return { calls, fetchImpl };
}

const row = (cve, priority) => ({
  cve,
  priority,
  reason: 'because',
  status: 'ok',
  cvss: null,
  epss: null,
  kev: null,
  vendor: null,
  product: null,
});

test('getHealth returns the contract body, including the 503 no_data answer', async () => {
  const { fetchImpl, calls } = script([{ status: 200, body: { status: 'ok', refreshing: false } }]);
  const api = createApi(fetchImpl);
  assert.deepEqual(await api.getHealth(), { status: 'ok', refreshing: false });
  assert.equal(calls[0].url, '/api/v1/health');

  const { fetchImpl: f2 } = script([{ status: 503, body: { status: 'no_data', refreshing: true } }]);
  assert.deepEqual(await createApi(f2).getHealth(), { status: 'no_data', refreshing: true });
});

test('getHealth turns a 500 into an ApiError', async () => {
  const { fetchImpl } = script([{ status: 500, body: { error: { code: 'internal', message: 'boom' } } }]);
  await assert.rejects(
    createApi(fetchImpl).getHealth(),
    (err) => err instanceof ApiError && err.status === 500 && err.code === 'internal'
  );
});

test('getMeta returns the snapshot metadata', async () => {
  const meta = { built_at: '2026-12-21T08:15:10Z', limits: { max_cves: 10000 } };
  const { fetchImpl, calls } = script([{ body: meta }]);
  assert.deepEqual(await createApi(fetchImpl).getMeta(), meta);
  assert.equal(calls[0].url, '/api/v1/meta');
});

test('score sends the thresholds and returns the answer', async () => {
  const answer = {
    meta: { cvss_threshold: 6, epss_threshold: 0.2, cvss_version: 3 },
    summary: { submitted: 1, 'P1+': 1, P1: 0, P2: 0, P3: 0, P4: 0, Unscored: 0 },
    invalid: [],
    results: [row('CVE-2021-44228', 'P1+')],
  };
  const { fetchImpl, calls } = script([{ body: answer }]);
  const api = createApi(fetchImpl);
  const out = await api.score(['CVE-2021-44228'], { cvss_threshold: 6, epss_threshold: 0.2, cvss_version: 3 });
  assert.deepEqual(out.results, answer.results);
  assert.equal(calls[0].url, '/api/v1/score');
  assert.equal(calls[0].init.method, 'POST');
  assert.deepEqual(JSON.parse(calls[0].init.body), {
    cves: ['CVE-2021-44228'],
    cvss_threshold: 6,
    epss_threshold: 0.2,
    cvss_version: 3,
  });
});

test('score splits above the limit and merges in request order', async () => {
  const ids = ['CVE-2020-0001', 'CVE-2020-0002', 'CVE-2020-0003', 'CVE-2020-0004', 'CVE-2020-0005'];
  const part = (cves, submitted) => ({
    meta: null,
    summary: { submitted, 'P1+': 0, P1: submitted, P2: 0, P3: 0, P4: 0, Unscored: 0 },
    invalid: submitted === 1 ? ['odd one'] : [],
    results: cves.map((cve) => row(cve, 'P1')),
  });
  const { fetchImpl, calls } = script([
    { body: part(ids.slice(0, 2), 2) },
    { body: part(ids.slice(2, 4), 2) },
    { body: part(ids.slice(4), 1) },
  ]);
  const api = createApi(fetchImpl);
  const out = await api.score(ids, {}, { maxPerRequest: 2 });
  assert.equal(calls.length, 3);
  assert.deepEqual(
    calls.map((c) => JSON.parse(c.init.body).cves),
    [ids.slice(0, 2), ids.slice(2, 4), ids.slice(4)]
  );
  assert.deepEqual(out.results.map((r) => r.cve), ids);
  assert.equal(out.summary.submitted, 5);
  assert.equal(out.summary.P1, 5);
  assert.deepEqual(out.invalid, ['odd one']);
});

test('score with no ids sends nothing', async () => {
  const { fetchImpl, calls } = script([]);
  const out = await createApi(fetchImpl).score([], {});
  assert.equal(calls.length, 0);
  assert.equal(out.summary.submitted, 0);
  assert.deepEqual(out.results, []);
});

test('score keeps aborts as aborts so a newer request can replace an older one', async () => {
  const abort = new Error('aborted');
  abort.name = 'AbortError';
  const { fetchImpl } = script([abort, { body: { meta: null, summary: { submitted: 0 }, invalid: [], results: [] } }]);
  const api = createApi(fetchImpl);
  const controller = new AbortController();
  const first = api.score(['CVE-2020-0001'], {}, { signal: controller.signal });
  controller.abort();
  await assert.rejects(first, (err) => err.name === 'AbortError');
});

test('score turns a backend error into an ApiError with its code', async () => {
  const { fetchImpl } = script([
    { status: 422, body: { error: { code: 'validation', message: 'bad thresholds' } } },
  ]);
  await assert.rejects(
    createApi(fetchImpl).score(['CVE-2020-0001'], {}),
    (err) => err instanceof ApiError && err.code === 'validation' && err.status === 422
  );
});

test('getDetail asks for the thresholds as query parameters', async () => {
  const detail = { cve: 'CVE-2021-44228', description: 'x', published: '2021-12-10', modified: '2023-01-01' };
  const { fetchImpl, calls } = script([{ body: detail }]);
  const api = createApi(fetchImpl);
  assert.deepEqual(
    await api.getDetail('CVE-2021-44228', { cvss_threshold: 6, epss_threshold: 0.2, cvss_version: 4 }),
    detail
  );
  assert.equal(calls[0].url, '/api/v1/cves/CVE-2021-44228?cvss_threshold=6&epss_threshold=0.2&cvss_version=4');
});

test('getDetail maps 404 and 422 to ApiError', async () => {
  const { fetchImpl } = script([{ status: 404, body: { error: { code: 'not_found', message: 'unknown' } } }]);
  await assert.rejects(
    createApi(fetchImpl).getDetail('CVE-2099-0001'),
    (err) => err instanceof ApiError && err.code === 'not_found'
  );
  const { fetchImpl: f2 } = script([{ status: 422, body: { error: { code: 'validation', message: 'malformed' } } }]);
  await assert.rejects(
    createApi(f2).getDetail('nope'),
    (err) => err instanceof ApiError && err.code === 'validation'
  );
});

test('a dead network becomes an ApiError, not a crash', async () => {
  const { fetchImpl } = script([new Error('ECONNREFUSED')]);
  await assert.rejects(
    createApi(fetchImpl).getMeta(),
    (err) => err instanceof ApiError && err.code === 'network'
  );
});

test('getEnvironment returns the knowledge and the deadline table', async () => {
  const env = { decision: { rows: [] }, entities: [], products: [], parsers: [] };
  const { fetchImpl, calls } = script([{ body: env }]);
  assert.deepEqual(await createApi(fetchImpl).getEnvironment(), env);
  assert.equal(calls[0].url, '/api/v1/environment');
});

test('getProducts sends q and limit as query parameters', async () => {
  const { fetchImpl, calls } = script([{ body: { products: [] } }]);
  await createApi(fetchImpl).getProducts('ngin', { limit: 5 });
  assert.equal(calls[0].url, '/api/v1/products?q=ngin&limit=5');
  // the limit defaults to 20
  const { fetchImpl: f2, calls: c2 } = script([{ body: { products: [] } }]);
  await createApi(f2).getProducts('redis');
  assert.equal(c2[0].url, '/api/v1/products?q=redis&limit=20');
});

test('lookup posts the systems, facts and thresholds', async () => {
  const answer = { meta: { without_products: 1 }, systems: [], results: [] };
  const { fetchImpl, calls } = script([{ body: answer }]);
  const api = createApi(fetchImpl);
  const systems = [{ ref: 't1', products: ['f5:nginx'], version: '1.25.3' }];
  assert.deepEqual(
    await api.lookup(systems, { thresholds: { cvss_threshold: 6, epss_threshold: 0.2, cvss_version: 3 } }),
    answer
  );
  assert.equal(calls[0].url, '/api/v1/lookup');
  assert.equal(calls[0].init.method, 'POST');
  assert.deepEqual(JSON.parse(calls[0].init.body), {
    systems,
    facts: true,
    cvss_threshold: 6,
    epss_threshold: 0.2,
    cvss_version: 3,
  });
});

test('lookup turns a too_many_results answer into an ApiError with its code', async () => {
  const { fetchImpl } = script([
    { status: 422, body: { error: { code: 'too_many_results', message: 'more than 10,000 CVEs' } } },
  ]);
  await assert.rejects(
    createApi(fetchImpl).lookup([{ ref: 't1', products: [] }]),
    (err) => err instanceof ApiError && err.code === 'too_many_results' && err.status === 422
  );
});
