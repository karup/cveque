// createLocalApi over a fake worker: the messages it sends (numbers, names of
// the worker's fixed list), the answers it reassembles (parts and all), the
// errors it raises (ApiError with status and code), the abort that drops the
// answer of the worker, and the worker that dies and starts again. The worker
// core itself is in tests/local-worker.test.js; the real export against the
// recorded library answers is in tests/local-oracle-worker.test.js.

import test from 'node:test';
import assert from 'node:assert/strict';
import { createLocalApi } from '../site/local.js';
import { ApiError } from '../site/local/errors.js';
import { FUNCTIONS } from '../site/local/worker.js';

// A worker stand-in: it records every message and the test answers it.
function fakeFactory() {
  const workers = [];
  function makeWorker() {
    const w = {
      sent: [],
      listeners: new Map(),
      terminated: false,
      postMessage(message) {
        if (w.terminated) throw new Error('the worker is gone');
        w.sent.push(message);
      },
      addEventListener(type, fn) {
        if (!w.listeners.has(type)) w.listeners.set(type, []);
        w.listeners.get(type).push(fn);
      },
      removeEventListener(type, fn) {
        const list = w.listeners.get(type) || [];
        const at = list.indexOf(fn);
        if (at !== -1) list.splice(at, 1);
      },
      terminate() {
        w.terminated = true;
      },
      emit(message) {
        for (const fn of w.listeners.get('message') || []) fn({ data: message });
      },
      die() {
        for (const fn of w.listeners.get('error') || []) fn({});
      },
    };
    workers.push(w);
    return w;
  }
  return { makeWorker, workers };
}

function ok(id, data) {
  return { id, ok: true, data };
}

function bad(id, status, code, message) {
  return { id, ok: false, error: { status, code, message } };
}

function apiOf(factory) {
  return createLocalApi({ baseUrl: '/data/', makeWorker: factory.makeWorker });
}

test('every function sends a number, a name of the fixed list, and its args', async () => {
  const factory = fakeFactory();
  const api = apiOf(factory);

  const health = api.getHealth();
  const w0 = factory.workers[0];
  assert.deepEqual(w0.sent.at(-1), { id: 1, fn: 'getHealth', args: [] });
  w0.emit(ok(1, { status: 'ok', refreshing: false }));
  assert.deepEqual(await health, { status: 'ok', refreshing: false });

  const meta = api.getMeta();
  assert.equal(w0.sent.at(-1).fn, 'getMeta');
  w0.emit(ok(2, { built_at: 'x' }));
  assert.deepEqual(await meta, { built_at: 'x' });

  const env = api.getEnvironment();
  assert.equal(w0.sent.at(-1).fn, 'getEnvironment');
  w0.emit(ok(3, { decision: {} }));
  assert.deepEqual(await env, { decision: {} });

  const overview = api.getOverview();
  assert.deepEqual(w0.sent.at(-1), { id: 4, fn: 'getOverview', args: ['week'] });
  w0.emit(ok(4, { period: 'week' }));
  assert.deepEqual(await overview, { period: 'week' });

  const overview2 = api.getOverview('year', { signal: new AbortController().signal });
  assert.deepEqual(w0.sent.at(-1), { id: 5, fn: 'getOverview', args: ['year'] });
  w0.emit(ok(5, { period: 'year' }));
  await overview2;

  const products = api.getProducts('ngin', { limit: 5 });
  assert.deepEqual(w0.sent.at(-1), { id: 6, fn: 'getProducts', args: ['ngin', 5] });
  w0.emit(ok(6, { products: [] }));
  assert.deepEqual(await products, { products: [] });

  const systems = [{ ref: 't1', products: ['f5:nginx'], version: '1.25.3' }];
  const look = api.lookup(systems, { thresholds: { cvss_threshold: 6, epss_threshold: 0.2 } });
  assert.deepEqual(w0.sent.at(-1), {
    id: 7,
    fn: 'lookup',
    args: [systems, { facts: true, thresholds: { cvss_threshold: 6, epss_threshold: 0.2 } }],
  });
  // the metrics of lookup are not sent: the page does not use them
  assert.equal('metrics' in w0.sent.at(-1).args[1], false);
  w0.emit(ok(7, { meta: {}, systems: [], results: [] }));
  await look;

  const scored = api.score(['CVE-2021-44228'], { cvss_threshold: 6, epss_threshold: 0.2 });
  assert.deepEqual(w0.sent.at(-1), {
    id: 8,
    fn: 'score',
    args: [['CVE-2021-44228'], { cvss_threshold: 6, epss_threshold: 0.2 }],
  });
  w0.emit(ok(8, { meta: null, summary: { submitted: 1 }, invalid: [], results: [] }));
  await scored;

  const detail = api.getDetail('CVE-2021-44228', { cvss_threshold: 6, epss_threshold: 0.2 });
  assert.deepEqual(w0.sent.at(-1), {
    id: 9,
    fn: 'getDetail',
    args: ['CVE-2021-44228', { cvss_threshold: 6, epss_threshold: 0.2 }],
  });
  w0.emit(ok(9, { cve: 'CVE-2021-44228' }));
  assert.deepEqual(await detail, { cve: 'CVE-2021-44228' });

  // every name the client sent is one of the worker's fixed list
  const names = new Set(w0.sent.map((m) => m.fn));
  for (const name of names) assert.ok(FUNCTIONS.includes(name), name + ' is not in FUNCTIONS');
  assert.deepEqual([...names].sort(), [...FUNCTIONS].sort());
});

test('the ids are numbers and grow', async () => {
  const factory = fakeFactory();
  const api = apiOf(factory);
  const a = api.getHealth();
  const b = api.getMeta();
  const w0 = factory.workers[0];
  assert.equal(w0.sent[0].id, 1);
  assert.equal(w0.sent[1].id, 2);
  w0.emit(ok(1, {}));
  w0.emit(ok(2, {}));
  await Promise.all([a, b]);
});

test('an error answer becomes an ApiError with its status and code', async () => {
  const factory = fakeFactory();
  const api = apiOf(factory);
  const call = api.score(['CVE-2020-0001'], {});
  const w0 = factory.workers[0];
  w0.emit(bad(1, 422, 'validation', 'bad thresholds'));
  await assert.rejects(
    call,
    (err) => err instanceof ApiError && err.status === 422 && err.code === 'validation' && err.message === 'bad thresholds'
  );
});

test('a big results list in parts is put back together, in order', async () => {
  const factory = fakeFactory();
  const api = apiOf(factory);
  const rows = Array.from({ length: 5 }, (_, i) => ({ cve: 'CVE-2024-000' + i }));
  const call = api.score(rows, {});
  const w0 = factory.workers[0];
  // the parts come one message at a time; the shell first, the rows after
  const summary = { submitted: 5, 'P1+': 1, P1: 1, P2: 1, P3: 1, P4: 1, Unscored: 0 };
  w0.emit({ id: 1, ok: true, part: { index: 0, total: 2 }, data: { meta: null, summary, invalid: [] }, rows: rows.slice(0, 2) });
  w0.emit({ id: 1, ok: true, part: { index: 1, total: 2 }, data: null, rows: rows.slice(2) });
  const answer = await call;
  assert.deepEqual(answer, { meta: null, summary, invalid: [], results: rows });
});

test('the parts of another call are not mixed in', async () => {
  const factory = fakeFactory();
  const api = apiOf(factory);
  const rows = [{ cve: 'CVE-2024-0001' }, { cve: 'CVE-2024-0002' }];
  const first = api.score(rows, {});
  const second = api.score(rows, {});
  const w0 = factory.workers[0];
  w0.emit({ id: 1, ok: true, part: { index: 0, total: 2 }, data: { meta: 'one' }, rows: rows.slice(0, 1) });
  w0.emit(ok(2, { meta: 'two', results: [] }));
  w0.emit({ id: 1, ok: true, part: { index: 1, total: 2 }, data: null, rows: rows.slice(1) });
  const a = await first;
  const b = await second;
  assert.equal(a.meta, 'one');
  assert.equal(b.meta, 'two');
  assert.deepEqual(a.results, rows);
  assert.deepEqual(b.results, []);
});

test('a wrong part is an internal error, not a hang', async () => {
  const factory = fakeFactory();
  const api = apiOf(factory);
  const call = api.score(['CVE-2024-0001'], {});
  const w0 = factory.workers[0];
  w0.emit({ id: 1, ok: true, part: { index: 3, total: 2 }, data: {}, rows: [] });
  await assert.rejects(call, (err) => err instanceof ApiError && err.code === 'internal');
});

test('abort rejects at once and the answer of the worker is dropped', async () => {
  const factory = fakeFactory();
  const api = apiOf(factory);
  const controller = new AbortController();
  const call = api.getHealth(controller.signal);
  const w0 = factory.workers[0];
  controller.abort();
  await assert.rejects(call, (err) => err.name === 'AbortError');
  // the late answer finds nobody waiting
  w0.emit(ok(1, { status: 'ok' }));
  // and the next call works
  const next = api.getHealth();
  w0.emit(ok(2, { status: 'ok', refreshing: false }));
  assert.deepEqual(await next, { status: 'ok', refreshing: false });
  // a signal that is already aborted sends nothing
  const done = new AbortController();
  done.abort();
  const sent = w0.sent.length;
  await assert.rejects(api.getHealth(done.signal), (err) => err.name === 'AbortError');
  assert.equal(w0.sent.length, sent);
});

test('a worker that dies after it has spoken gives one ApiError to all waiting calls, then starts again', async () => {
  const factory = fakeFactory();
  const api = apiOf(factory);
  const a = api.getHealth();
  const b = api.getMeta();
  const first = factory.workers[0];
  // it has spoken: a progress message came from it, so a death now is the
  // error of today, not a start once more
  first.emit({ progress: { loaded: 1, total: 2, files: 1 } });
  first.die();
  const [errA, errB] = await Promise.all([
    a.catch((e) => e),
    b.catch((e) => e),
  ]);
  assert.ok(errA instanceof ApiError && errB instanceof ApiError);
  assert.equal(errA, errB, 'one ApiError for all waiting calls');
  assert.equal(errA.code, 'network');
  assert.equal(errA.status, 0);
  assert.equal(first.terminated, true);
  // the next call starts the worker again; the ids grow on, they do not start
  // over with the new worker
  const again = api.getHealth();
  const second = factory.workers[1];
  assert.ok(second, 'a new worker was made');
  assert.equal(second.sent.length, 1);
  second.emit(ok(second.sent[0].id, { status: 'ok', refreshing: false }));
  assert.deepEqual(await again, { status: 'ok', refreshing: false });
});

test('a worker that dies before it ever sent a message is started once more, and the same answers come', async () => {
  const factory = fakeFactory();
  const api = apiOf(factory);
  const a = api.getHealth();
  const b = api.getMeta();
  const first = factory.workers[0];
  assert.equal(first.sent.length, 2, 'both calls went to the first worker');
  first.die(); // its script did not load: no message ever came from it
  // no error came out; the worker is started once more by itself and the
  // waiting calls go to the new one, with the same ids
  const second = factory.workers[1];
  assert.ok(second, 'the worker is started once more by itself');
  assert.deepEqual(second.sent, [
    { id: 1, fn: 'getHealth', args: [] },
    { id: 2, fn: 'getMeta', args: [] },
  ]);
  assert.equal(first.terminated, true);
  second.emit(ok(1, { status: 'ok', refreshing: false }));
  second.emit(ok(2, { built_at: 'x' }));
  assert.deepEqual(await a, { status: 'ok', refreshing: false });
  assert.deepEqual(await b, { built_at: 'x' });
  // the worker that answered stands; no third is made
  const again = api.getHealth();
  assert.equal(factory.workers.length, 2);
  second.emit(ok(second.sent.at(-1).id, { status: 'ok', refreshing: false }));
  assert.deepEqual(await again, { status: 'ok', refreshing: false });
});

test('a worker that dies twice before a message gets the error of today', async () => {
  const factory = fakeFactory();
  const api = apiOf(factory);
  const a = api.getHealth();
  factory.workers[0].die(); // started once more by itself
  const second = factory.workers[1];
  assert.ok(second, 'the worker is started once more by itself');
  second.die(); // the second dies before a message too: the error of today
  await assert.rejects(
    a,
    (err) => err instanceof ApiError && err.code === 'network' && err.status === 0
  );
  assert.equal(second.terminated, true);
  // the next call starts a worker again, and that one answers as usual
  const again = api.getHealth();
  const third = factory.workers[2];
  assert.ok(third, 'a new worker was made');
  third.emit(ok(third.sent[0].id, { status: 'ok', refreshing: false }));
  assert.deepEqual(await again, { status: 'ok', refreshing: false });
});

test('an aborted call is not sent again to the new worker', async () => {
  const factory = fakeFactory();
  const api = apiOf(factory);
  const controller = new AbortController();
  const a = api.getHealth(controller.signal);
  const b = api.getMeta();
  const first = factory.workers[0];
  controller.abort(); // a rejects at once and leaves the waiting calls
  first.die(); // started once more by itself
  const second = factory.workers[1];
  assert.ok(second);
  assert.deepEqual(
    second.sent,
    [{ id: 2, fn: 'getMeta', args: [] }],
    'only the call that still waits goes to the new worker'
  );
  await assert.rejects(a, (err) => err.name === 'AbortError');
  second.emit(ok(2, { built_at: 'x' }));
  assert.deepEqual(await b, { built_at: 'x' });
});

test('score with no ids sends nothing, as createApi does', async () => {
  const factory = fakeFactory();
  const api = apiOf(factory);
  const answer = await api.score([], {});
  assert.equal(factory.workers.length, 0, 'no worker was made');
  assert.deepEqual(answer, {
    meta: null,
    summary: { submitted: 0, 'P1+': 0, P1: 0, P2: 0, P3: 0, P4: 0, Unscored: 0 },
    invalid: [],
    results: [],
  });
});

test('score above maxPerRequest goes in several messages and merges in request order', async () => {
  const factory = fakeFactory();
  const api = apiOf(factory);
  const ids = ['CVE-2020-0001', 'CVE-2020-0002', 'CVE-2020-0003', 'CVE-2020-0004', 'CVE-2020-0005'];
  const part = (cves, submitted) => ({
    meta: null,
    summary: { submitted, 'P1+': 0, P1: submitted, P2: 0, P3: 0, P4: 0, Unscored: 0 },
    invalid: submitted === 1 ? ['odd one'] : [],
    results: cves.map((cve) => ({ cve, priority: 'P1', reason: 'because', status: 'ok', cvss: null, epss: null, kev: null, vendor: null, product: null })),
  });
  const call = api.score(ids, {}, { maxPerRequest: 2 });
  const w0 = factory.workers[0];
  assert.equal(w0.sent.length, 3);
  assert.deepEqual(w0.sent.map((m) => m.args[0]), [ids.slice(0, 2), ids.slice(2, 4), ids.slice(4)]);
  // the answers come back out of order; the merge keeps the request order
  w0.emit(ok(3, part(ids.slice(4), 1)));
  w0.emit(ok(1, part(ids.slice(0, 2), 2)));
  w0.emit(ok(2, part(ids.slice(2, 4), 2)));
  const out = await call;
  assert.deepEqual(out.results.map((r) => r.cve), ids);
  assert.equal(out.summary.submitted, 5);
  assert.equal(out.summary.P1, 5);
  assert.deepEqual(out.invalid, ['odd one']);
});

test('createLocalApi needs the data address', () => {
  assert.throws(() => createLocalApi({}), /data address/);
  assert.throws(() => createLocalApi(), /data address/);
});

test('onProgress gets the progress messages and never disturbs an answer', async () => {
  const factory = fakeFactory();
  const api = apiOf(factory);
  const got = [];
  const health = api.getHealth(); // the worker is made; id 1, waiting
  const w0 = factory.workers[0];
  const takeAway = api.onProgress((p) => got.push(p));
  w0.emit({ progress: { loaded: 10, total: 100, files: 1 } });
  w0.emit({ progress: null });
  assert.deepEqual(got, [{ loaded: 10, total: 100, files: 1 }, null]);
  // the progress messages carry no id: the waiting call is untouched and its
  // own answer still comes
  w0.emit(ok(1, { status: 'ok', refreshing: false }));
  assert.deepEqual(await health, { status: 'ok', refreshing: false });
  // even a progress message that carries the id of a waiting call does not
  // answer it: the progress branch goes first, the call keeps waiting
  const meta = api.getMeta(); // id 2
  w0.emit({ id: 2, progress: { loaded: 1, total: 2, files: 1 } });
  w0.emit(ok(2, { built_at: 'x' }));
  assert.deepEqual(await meta, { built_at: 'x' });
  assert.deepEqual(got, [
    { loaded: 10, total: 100, files: 1 },
    null,
    { loaded: 1, total: 2, files: 1 },
  ]);
  // the listener is taken away
  takeAway();
  w0.emit({ progress: null });
  assert.equal(got.length, 3, 'the listener was taken away');
  // a second listener can be taken away on its own
  const other = [];
  const takeOther = api.onProgress((p) => other.push(p));
  w0.emit({ progress: { loaded: 3, total: 4, files: 1 } });
  assert.equal(got.length, 3);
  assert.deepEqual(other, [{ loaded: 3, total: 4, files: 1 }]);
  takeOther();
  assert.throws(() => api.onProgress('no'), /listener/);
});
