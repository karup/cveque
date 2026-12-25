import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createStore, effect, STORAGE_KEY, BROKEN_KEY } from '../site/env/store.js';
import { addSystem, connect, setVersion, setProducts, emptyDrawing } from '../site/env/graph.js';
import { toFile } from '../site/env/files.js';
import { uncheckedLine } from '../site/env-page/sentences.js';

// addSystem gives a new drawing; this returns the drawing and the new id.
function add(drawing, kind, options) {
  const next = addSystem(drawing, kind, options);
  return { drawing: next, id: next.systems[next.systems.length - 1].id };
}

const environment = JSON.parse(readFileSync(new URL('../mock/environment.json', import.meta.url), 'utf8'));

// A tiny product dataset for the fake lookup: two products, a few CVEs, one
// KEV that is never fixed, one maybe, one that needs a web filter.
const DATA = {
  'f5:nginx': {
    latest: '1.27.4',
    vendor: 'f5',
    product: 'nginx',
    cves: [
      { cve: 'CVE-2024-0001', since: null, fixed: '1.25.4', cvss: 8.6, epss: 0.4, kev: null },
      { cve: 'CVE-2023-0002', since: null, fixed: null, cvss: 9.8, epss: 0.9, kev: true },
      { cve: 'CVE-2022-0003', since: null, fixed: '1.23.2', cvss: 6.1, epss: 0.05, kev: null, weakness: 'CWE-89' },
    ],
  },
  'apache:tomcat': {
    latest: '9.0.99',
    vendor: 'apache',
    product: 'tomcat',
    cves: [
      { cve: 'CVE-2024-0010', since: null, fixed: '9.0.81', cvss: 6.1, epss: 0.05, kev: null },
      { cve: 'CVE-2024-0011', since: null, fixed: null, cvss: 6.5, epss: 0.03, kev: null, maybe: 'platform' },
      { cve: 'CVE-2024-0012', since: null, fixed: null, cvss: 6.2, epss: 0.02, kev: null, maybe: 'version' },
    ],
  },
};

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

function isAffected(version, cve) {
  if (cve.since != null && compareVersions(version, cve.since) < 0) return false;
  if (cve.fixed != null && compareVersions(version, cve.fixed) >= 0) return false;
  return true;
}

// The fake API: answers lookups from DATA, records every call, and lets a
// test make a call fail or hang. facts mirrors the mock. The lookup names
// every CVE it answers, the maybe ones too, so they carry a result like the
// affected ones; a CVE in noResultCves is the one the table does not know,
// with no result at all.
function makeApi({ failRefs = new Set(), hangRefs = new Set(), tooManyRefs = new Set(), nullFactsCves = new Set(), noResultCves = new Set() } = {}) {
  const calls = [];
  const deferred = new Map();
  // an alias NVD name points at the product it is another name of, as the
  // knowledge names some products by more than one name
  const alias = new Map();
  for (const prod of environment.products) {
    const cpe = prod.cpe || [];
    for (const a of cpe.slice(1)) alias.set(a, cpe[0]);
  }
  // One result row of the fake table, the shape the real worker answers.
  const resultFor = (cve, data) => ({
    cve: cve.cve,
    priority: cve.kev ? 'P1+' : 'P4',
    reason: 'because',
    status: 'ok',
    cvss: cve.cvss == null ? null : { score: cve.cvss },
    epss: cve.epss == null ? null : { score: cve.epss },
    kev: cve.kev ? { added: '2024-01-01', due: '2024-01-22', ransomware: false } : null,
    vendor: data.vendor,
    product: data.product,
    facts: nullFactsCves.has(cve.cve)
      ? null
      : {
          kev: !!cve.kev,
          automatable: cve.cvss != null && cve.cvss >= 7.5,
          impact: cve.cvss != null && cve.cvss >= 9 ? 'total' : 'partial',
          estimated: cve.estimated || [],
          network: cve.network === false ? false : true,
          weakness: cve.weakness || null,
        },
  });
  const api = {
    calls,
    deferred,
    async getEnvironment() {
      return environment;
    },
    async getProducts(q) {
      return { products: Object.keys(DATA).filter((id) => id.includes(q)).map((id) => ({ id })) };
    },
    async lookup(systems, options) {
      const entry = { systems, options };
      calls.push(entry);
      const hanging = systems.find((s) => hangRefs.has(s.ref));
      if (hanging) {
        await new Promise((resolve) => {
          deferred.set(hanging.ref, resolve);
        });
      }
      const tooMany = systems.find((s) => tooManyRefs.has(s.ref));
      if (tooMany) {
        const err = new Error('more than 10,000 CVEs');
        err.code = 'too_many_results';
        throw err;
      }
      const out = {
        meta: { built_at: '2026-12-21T08:15:10Z', without_products: 100240 },
        systems: [],
        results: [],
      };
      const seen = new Set();
      for (const sys of systems) {
        if (failRefs.has(sys.ref)) {
          const err = new Error('The data files could not be loaded. Try again.');
          err.code = 'network';
          throw err;
        }
        const unknown = [];
        const affected = [];
        const maybe = [];
        let notAffected = 0;
        let latest = null;
        // the products of this system, each known one once under its first name
        const primaries = new Map();
        for (const pid of sys.products) {
          const primary = alias.get(pid) || pid;
          if (!DATA[primary]) {
            unknown.push(pid);
            continue;
          }
          primaries.set(primary, true);
        }
        const seenCve = new Set();
        for (const primary of primaries.keys()) {
          const data = DATA[primary];
          if (!latest || compareVersions(data.latest, latest) > 0) latest = data.latest;
          for (const cve of data.cves) {
            if (seenCve.has(cve.cve)) continue;
            seenCve.add(cve.cve);
            if (cve.maybe) {
              maybe.push({ cve: cve.cve, why: cve.maybe, fixed_in: null });
              // the maybe ones are named too, so they carry a result like
              // the affected ones (task 60), unless the table does not know
              // the CVE at all
              if (!noResultCves.has(cve.cve) && !seen.has(cve.cve)) {
                seen.add(cve.cve);
                out.results.push(resultFor(cve, data));
              }
              continue;
            }
            if (sys.version != null && !isAffected(sys.version, cve)) {
              notAffected += 1;
              continue;
            }
            affected.push({ cve: cve.cve, fixed_in: cve.fixed ?? null });
            if (!seen.has(cve.cve)) {
              seen.add(cve.cve);
              out.results.push(resultFor(cve, data));
            }
          }
        }
        let repairs = 0;
        if (latest) {
          for (const row of affected) {
            if (row.fixed_in != null && compareVersions(row.fixed_in, latest) <= 0) repairs += 1;
          }
        }
        out.systems.push({
          ref: sys.ref,
          unknown_products: unknown,
          not_affected: notAffected,
          update: affected.length && repairs ? { version: latest, repairs, of: affected.length } : null,
          affected,
          maybe,
        });
      }
      return out;
    },
  };
  return api;
}

// A fake clock: timers are stored, the test fires them with flush().
function makeClock() {
  let id = 0;
  const timers = new Map();
  const drain = async () => {
    for (let i = 0; i < 300; i += 1) await Promise.resolve();
  };
  return {
    setTimeout: (fn) => {
      id += 1;
      timers.set(id, fn);
      return id;
    },
    clearTimeout: (tid) => {
      timers.delete(tid);
    },
    pending: () => timers.size,
    async flush() {
      const fns = [...timers.values()];
      timers.clear();
      for (const fn of fns) fn();
      await drain();
    },
    drain,
  };
}

function makeStorage() {
  const mem = new Map();
  return {
    mem,
    getItem: (k) => (mem.has(k) ? mem.get(k) : null),
    setItem: (k, v) => mem.set(k, String(v)),
    removeItem: (k) => mem.delete(k),
  };
}

// A store wired to a fake api, clock and storage. nginx on the internet, so
// it is exposed; the fake lookup answers from DATA.
function makeStore({ api = makeApi(), storage = makeStorage(), clock = makeClock(), delay = 300 } = {}) {
  const changes = [];
  const store = createStore({
    api,
    storage,
    delay,
    onChange: (state) => changes.push(state),
    setTimeout: clock.setTimeout,
    clearTimeout: clock.clearTimeout,
  });
  return { store, api, storage, clock, changes };
}

// Add an nginx system on the internet and judge it.
function withNginx(store, version = '1.25.3') {
  const net = add(emptyDrawing(), 'internet');
  const nginx = add(net.drawing, 'nginx', { version });
  const linked = connect(nginx.drawing, net.id, nginx.id);
  return { drawing: linked.drawing, nginxId: nginx.id };
}

test('start loads the environment once, builds the knowledge and opens the saved drawing', async () => {
  const { store, api, storage } = makeStore();
  // a saved drawing in storage
  const { drawing } = withNginx(store, '1.25.3');
  storage.setItem(STORAGE_KEY, toFile(drawing));
  await store.start();
  assert.equal(store.state.ready, true);
  assert.equal(store.state.knowledge !== null, true);
  assert.equal(store.state.drawing.systems.length, 2); // internet + nginx
  assert.equal(api.calls.filter((c) => c.systems).length, 0, 'no lookup before the delay');
  // the environment is asked for once
  assert.equal(store.state.environment, environment);
});

test('what was saved under the old cpv- key is still read, new saves use the new key', async () => {
  const { store, storage } = makeStore();
  const { drawing } = withNginx(store, '1.25.3');
  storage.setItem('cpv-environment', toFile(drawing)); // the old key
  await store.start();
  assert.equal(store.state.ready, true);
  assert.equal(store.state.drawing.systems.length, 2, 'the old drawing is open');
  store.change((d) => addSystem(d, 'tomcat', { name: 'Tomcat' }));
  assert.ok(storage.mem.get(STORAGE_KEY), 'the new key holds the save');
  assert.equal(storage.mem.get('cpv-environment'), toFile(drawing), 'the old key is left as it was');
});

test('start keeps a broken saved drawing under the broken key and reports it', async () => {
  const { store, storage } = makeStore();
  storage.setItem(STORAGE_KEY, 'this is not json');
  await store.start();
  assert.equal(store.state.ready, true);
  assert.equal(store.state.drawing.systems.length, 0, 'starts empty');
  assert.equal(store.state.broken, 'this is not json', 'the broken text is reported');
  assert.equal(storage.mem.get(BROKEN_KEY), 'this is not json', 'kept under the broken key');
});

test('change saves, judges at once and looks up after the delay', async () => {
  const { store, api, storage, clock } = makeStore();
  await store.start();
  const { drawing, nginxId } = withNginx(store, '1.25.3');
  store.change(() => drawing);
  // saved right away
  assert.equal(storage.mem.get(STORAGE_KEY), toFile(drawing));
  // the lookup has not gone out yet: the delay has not passed
  assert.equal(api.calls.length, 0);
  assert.equal(clock.pending(), 1, 'one lookup scheduled');
  await clock.flush();
  assert.equal(api.calls.length, 1);
  assert.equal(api.calls[0].systems.length, 1);
  // the finding is judged from the answer
  assert.equal(store.state.findings.length, 2); // two affected nginx CVEs
  assert.equal(store.state.systemInfo.get(nginxId).state, 'ok');
});

test('change looks up only the systems that have no answer yet', async () => {
  const { store, api, clock } = makeStore();
  await store.start();
  const first = withNginx(store, '1.25.3');
  store.change(() => first.drawing);
  await clock.flush();
  assert.equal(store.state.findings.length, 2);
  // add a tomcat system: only it is looked up, the nginx answer is kept
  const second = add(first.drawing, 'tomcat', { version: '9.0.80' });
  const secondDrawing = connect(second.drawing, first.drawing.systems[0].id, second.id).drawing;
  api.calls.length = 0;
  store.change(() => secondDrawing);
  await clock.flush();
  assert.equal(api.calls.length, 1);
  assert.deepEqual(api.calls[0].systems.map((s) => s.ref), [second.id]);
  // the tomcat answer adds its finding; the nginx ones are still there
  assert.ok(store.state.findings.some((f) => f.cve === 'CVE-2024-0010'));
  assert.ok(store.state.findings.some((f) => f.cve === 'CVE-2024-0001'));
});

test('an answer is kept per products and version, so a repeat needs no request', async () => {
  const { store, api, clock } = makeStore();
  await store.start();
  const { drawing, nginxId } = withNginx(store, '1.25.3');
  store.change(() => drawing);
  await clock.flush();
  const firstCalls = api.calls.length;
  // change something else, then change nginx back to the same version
  const renamed = { ...drawing, systems: drawing.systems.map((s) => (s.id === nginxId ? { ...s, name: 'Web' } : s)) };
  store.change(() => renamed);
  await clock.flush();
  assert.equal(api.calls.length, firstCalls, 'the same products and version need no new answer');
});

test('a late answer for a version that has changed since is dropped', async () => {
  const { store, api, clock } = makeStore();
  await store.start();
  const { drawing, nginxId } = withNginx(store, '1.25.3');
  store.change(() => drawing);
  await clock.flush();
  assert.equal(store.state.findings.length, 2);
  // now hang a lookup for 1.26.0 and change the version while it is in flight
  const hangApi = makeApi({ hangRefs: new Set([nginxId]) });
  const hangStore = createStore({
    api: hangApi,
    storage: makeStorage(),
    onChange: () => {},
    setTimeout: clock.setTimeout,
    clearTimeout: clock.clearTimeout,
  });
  await hangStore.start();
  hangStore.change(() => drawing);
  await clock.flush(); // the lookup for 1.25.3 is now hanging
  // change the version to 1.26.0 while the first answer is still out
  const changed = setVersion(drawing, nginxId, '1.26.0');
  hangStore.change(() => changed);
  // let the hanging answer resolve: it is for 1.25.3, which has changed
  const resolve = hangApi.deferred.get(nginxId);
  hangApi.deferred.delete(nginxId);
  resolve();
  await clock.drain();
  // the 1.25.3 answer is dropped; the system waits for its 1.26.0 answer
  const info = hangStore.state.systemInfo.get(nginxId);
  assert.equal(info.state, 'waiting');
  assert.equal(hangStore.state.findings.length, 0);
});

test('more than 100 systems go as several requests, one after the other', async () => {
  const { store, api, clock } = makeStore();
  await store.start();
  const net = add(emptyDrawing(), 'internet');
  let drawing = net.drawing;
  const ids = [];
  for (let i = 0; i < 150; i += 1) {
    const added = add(drawing, 'nginx', { version: '1.25.3' });
    drawing = added.drawing;
    ids.push(added.id);
  }
  // connect every system to the internet
  const netId = net.id;
  let wired = drawing;
  for (const id of ids) {
    const linked = connect(wired, netId, id);
    if (linked.drawing) wired = linked.drawing;
  }
  store.change(() => wired);
  await clock.flush();
  assert.equal(api.calls.length, 2, '150 systems are two requests');
  assert.equal(api.calls[0].systems.length, 100);
  assert.equal(api.calls[1].systems.length, 50);
  assert.equal(store.state.findings.length > 0, true);
});

test('too_many_results asks each system alone and marks the ones that fail', async () => {
  const bad = 't2';
  const api = makeApi({ tooManyRefs: new Set([bad]) });
  const { store, clock } = makeStore({ api });
  await store.start();
  const net = add(emptyDrawing(), 'internet');
  // two systems with different products, so they do not share an answer
  const a = add(net.drawing, 'nginx', { version: '1.25.3' });
  let drawing = connect(a.drawing, net.id, a.id).drawing;
  const b = add(drawing, 'tomcat', { version: '9.0.80' });
  drawing = connect(b.drawing, net.id, b.id).drawing;
  assert.equal(a.id, 't2');
  assert.equal(b.id, 't3');
  store.change(() => drawing);
  await clock.flush();
  // the batch failed with too_many, so each was asked alone
  const batch = api.calls.filter((c) => c.systems.length > 1);
  const alone = api.calls.filter((c) => c.systems.length === 1);
  assert.equal(batch.length, 1);
  assert.equal(alone.length, 2);
  assert.equal(store.state.systemInfo.get(bad).state, 'too_many');
  assert.equal(store.state.systemInfo.get(b.id).state, 'ok');
});

test('a system the lookup refuses leaves the answers of the others', async () => {
  const api = makeApi();
  const realLookup = api.lookup;
  api.lookup = async (systems, options) => {
    if (systems.some((s) => s.ref === 't2')) {
      const err = new Error('That is more products than one system takes.');
      err.code = 'validation';
      throw err;
    }
    return realLookup(systems, options);
  };
  const { store, clock } = makeStore({ api });
  await store.start();
  const net = add(emptyDrawing(), 'internet');
  const a = add(net.drawing, 'nginx', { version: '1.25.3' });
  const b = add(connect(a.drawing, net.id, a.id).drawing, 'tomcat', { version: '9.0.80' });
  store.change(() => connect(b.drawing, net.id, b.id).drawing);
  await clock.flush();
  assert.equal(store.state.systemInfo.get(a.id).state, 'failed');
  assert.equal(store.state.systemInfo.get(b.id).state, 'ok');
  assert.equal(uncheckedLine(store.state.summary), ' 1 system could not be checked.');
});

test('a failed system is marked and retry() looks at it again', async () => {
  const bad = 't2';
  let fail = true;
  const api = makeApi();
  const realLookup = api.lookup;
  api.lookup = async (systems, options) => {
    if (fail && systems.some((s) => s.ref === bad)) {
      const err = new Error('The data files could not be loaded. Try again.');
      err.code = 'network';
      throw err;
    }
    return realLookup(systems, options);
  };
  const { store, clock } = makeStore({ api });
  await store.start();
  const { drawing, nginxId } = withNginx(store, '1.25.3');
  assert.equal(nginxId, 't2');
  store.change(() => drawing);
  await clock.flush();
  assert.equal(store.state.systemInfo.get(bad).state, 'failed');
  fail = false;
  store.retry(bad);
  await clock.flush();
  assert.equal(store.state.systemInfo.get(bad).state, 'ok');
});

test('a system with no NVD name is no_product and the page can ask', async () => {
  const { store, clock } = makeStore();
  await store.start();
  const net = add(emptyDrawing(), 'internet');
  const linux = add(net.drawing, 'linux');
  const linked = connect(linux.drawing, net.id, linux.id);
  store.change(() => linked.drawing);
  await clock.flush();
  assert.equal(store.state.systemInfo.get(linux.id).state, 'no_product');
  assert.equal(store.state.summary.systems.no_product, 1);
});

test('an unknown product name is marked unknown_product', async () => {
  const { store, clock } = makeStore();
  await store.start();
  const net = add(emptyDrawing(), 'internet');
  const odd = add(net.drawing, 'box', { products: ['made:up'], version: '1.0' });
  const linked = connect(odd.drawing, net.id, odd.id);
  store.change(() => linked.drawing);
  await clock.flush();
  const info = store.state.systemInfo.get(odd.id);
  assert.equal(info.state, 'unknown_product');
  assert.deepEqual(info.unknown_products, ['made:up']);
});

test('findings come from facts through judge, and a maybe is sure:false with its why', async () => {
  const { store, clock } = makeStore();
  await store.start();
  const { drawing, nginxId } = withNginx(store, '1.25.3');
  // a tomcat system with the maybe CVE
  const tom = add(drawing, 'tomcat', { version: '9.0.80' });
  const both = connect(tom.drawing, drawing.systems[0].id, tom.id).drawing;
  store.change(() => both);
  await clock.flush();
  // the sure findings are judged: the unfixed KEV on nginx is 3 days
  const kev = store.state.findings.find((f) => f.cve === 'CVE-2023-0002');
  assert.ok(kev, 'the KEV finding is here');
  assert.equal(kev.days, 3);
  assert.equal(kev.triage, true);
  assert.equal(kev.attacked, true);
  // the maybe is judged but sure:false, with the why, and never in the counts
  const maybe = store.state.unsure.find((f) => f.cve === 'CVE-2024-0011');
  assert.ok(maybe, 'the maybe finding is here');
  assert.equal(maybe.sure, false);
  assert.equal(maybe.why, 'platform');
  // the two maybe CVEs of the fake tomcat, and nothing else
  assert.equal(store.state.summary.unsure, 2);
  assert.equal(store.state.summary.days3, 1, 'the maybe is not counted in the sure days');
});

test('a maybe with a result keeps its priority, its facts and its deadline', async () => {
  // the real lookup answers every named CVE, the maybe ones too; an attacked
  // maybe shows its real priority and its deadline, and is never silent
  // (task 60)
  const api = makeApi();
  const real = api.lookup;
  api.lookup = async (systems, options) => {
    const answer = await real(systems, options);
    for (const sys of answer.systems) {
      for (const m of sys.maybe) {
        if (m.cve !== 'CVE-2024-0011') continue;
        answer.results.push({
          cve: m.cve,
          priority: 'P1+',
          reason: 'because',
          status: 'ok',
          cvss: { score: 9.8 },
          epss: { score: 0.9 },
          kev: { added: '2024-01-01', due: '2024-01-22', ransomware: false },
          vendor: 'apache',
          product: 'tomcat',
          facts: { kev: true, automatable: true, impact: 'total', estimated: [], network: true, weakness: null },
        });
      }
    }
    return answer;
  };
  const { store, clock } = makeStore({ api });
  await store.start();
  const net = add(emptyDrawing(), 'internet');
  const tom = add(net.drawing, 'tomcat', { version: '9.0.80' });
  const linked = connect(tom.drawing, net.id, tom.id);
  store.change(() => linked.drawing);
  await clock.flush();
  const hand = store.state.unsure.find((r) => r.cve === 'CVE-2024-0011');
  assert.ok(hand, 'the maybe is here');
  assert.equal(hand.sure, false, 'it is still a maybe');
  assert.equal(hand.why, 'platform', 'and keeps its doubt');
  assert.equal(hand.priority, 'P1+', 'it keeps the priority of its result');
  assert.equal(hand.attacked, true, 'and the attack');
  assert.equal(hand.days, 3, 'with the deadline its facts give');
  assert.equal(hand.triage, true);
  // the summary counts it among the hand, never among the certain ones
  const sum = store.state.summary;
  assert.equal(sum.hand.p1plus, 1);
  assert.equal(sum.hand.systems, 1);
  assert.equal(sum.p1plus, 0, 'never among the certain ones');
  assert.equal(sum.unsure, 2, 'the two maybes of the fake tomcat');
  // the certain finding of the same system stands beside it (mixed)
  assert.equal(store.state.findings.some((f) => f.cve === 'CVE-2024-0010'), true);
});

test('a maybe without a result stays unknown, and is still listed', async () => {
  const api = makeApi({ noResultCves: new Set(['CVE-2024-0011', 'CVE-2024-0012']) });
  const { store, clock } = makeStore({ api });
  await store.start();
  const net = add(emptyDrawing(), 'internet');
  const tom = add(net.drawing, 'tomcat', { version: '9.0.80' });
  const linked = connect(tom.drawing, net.id, tom.id);
  store.change(() => linked.drawing);
  await clock.flush();
  const hand = store.state.unsure.find((r) => r.cve === 'CVE-2024-0011');
  assert.ok(hand, 'the maybe is still here');
  assert.equal(hand.sure, false);
  assert.equal(hand.why, 'platform');
  assert.equal(hand.priority, 'Unscored', 'without a result nothing is rated');
  assert.deepEqual(hand.estimated, ['kev', 'automatable', 'impact', 'network', 'weakness']);
  assert.equal(hand.epss, null);
  const sum = store.state.summary;
  assert.equal(sum.hand.p1plus, 0);
  assert.equal(sum.hand.rest, 2);
  assert.equal(sum.hand.systems, 0, 'no P1+ or P1 to check');
});

test('the ones to check by hand come most urgent first, each with its why', async () => {
  const api = makeApi();
  const real = api.lookup;
  api.lookup = async (systems, options) => {
    const answer = await real(systems, options);
    for (const sys of answer.systems) {
      for (const m of sys.maybe) {
        // the first maybe is attacked, the second is not: the order must
        // follow the priority, as the findings do (task 60)
        const attacked = m.cve === 'CVE-2024-0011';
        answer.results.push({
          cve: m.cve,
          priority: attacked ? 'P1+' : 'P4',
          reason: 'because',
          status: 'ok',
          cvss: { score: attacked ? 9.8 : 6.2 },
          epss: { score: attacked ? 0.9 : 0.02 },
          kev: attacked ? { added: '2024-01-01', due: '2024-01-22', ransomware: false } : null,
          vendor: 'apache',
          product: 'tomcat',
          facts: {
            kev: attacked,
            automatable: attacked,
            impact: attacked ? 'total' : 'partial',
            estimated: [],
            network: true,
            weakness: null,
          },
        });
      }
    }
    return answer;
  };
  const { store, clock } = makeStore({ api });
  await store.start();
  const net = add(emptyDrawing(), 'internet');
  const tom = add(net.drawing, 'tomcat', { version: '9.0.80' });
  const linked = connect(tom.drawing, net.id, tom.id);
  store.change(() => linked.drawing);
  await clock.flush();
  assert.equal(store.state.unsure.length, 2);
  assert.equal(store.state.unsure[0].cve, 'CVE-2024-0011', 'the attacked one leads');
  assert.equal(store.state.unsure[0].priority, 'P1+');
  assert.equal(store.state.unsure[0].why, 'platform');
  assert.equal(store.state.unsure[1].cve, 'CVE-2024-0012');
  assert.equal(store.state.unsure[1].priority, 'P4');
  assert.equal(store.state.unsure[1].why, 'version');
});

test('facts null counts as everything unknown', async () => {
  // a result whose facts are null: the store judges it with everything
  // unknown, names all of it estimated, and fills nothing but the names
  const api = makeApi({ nullFactsCves: new Set(['CVE-2024-0001']) });
  const { store, clock } = makeStore({ api });
  await store.start();
  const { drawing } = withNginx(store, '1.25.3');
  store.change(() => drawing);
  await clock.flush();
  const row = store.state.findings.find((f) => f.cve === 'CVE-2024-0001');
  assert.ok(row, 'the finding is here');
  assert.deepEqual(row.estimated, ['kev', 'automatable', 'impact', 'network', 'weakness']);
  // exposed, no attacks, automatable filled as no, impact filled as total: 14 days
  assert.equal(row.days, 14);
  assert.equal(row.attacked, false);
});

test('summary counts sure findings by deadline, triage, unsure, estimated and states', async () => {
  const { store, clock } = makeStore();
  await store.start();
  const { drawing } = withNginx(store, '1.25.3');
  store.change(() => drawing);
  await clock.flush();
  const sum = store.state.summary;
  assert.equal(sum.without_products, 100240);
  assert.equal(sum.systems.ok, 1);
  // CVE-2024-0001 (8.6, partial, fixed) and CVE-2023-0002 (KEV, total, unfixed)
  assert.ok(sum.days3 >= 1, 'the KEV is 3 days');
  assert.equal(sum.triage >= 1, true);
  assert.equal(sum.cves, 2, 'two different CVEs');
});

test('one CVE on two systems counts once, as the line and the counters do', async () => {
  const { store, clock } = makeStore();
  await store.start();
  const first = withNginx(store, '1.25.3');
  const second = add(first.drawing, 'nginx', { version: '1.25.3' });
  const netId = first.drawing.systems[0].id;
  const drawing = connect(second.drawing, netId, second.id).drawing;
  store.change(() => drawing);
  await clock.flush();
  const sum = store.state.summary;
  // both nginx systems share the same two CVEs: four findings, but every
  // number a person sees counts a CVE once (task 73), so the line and the
  // counters say two, while the lists keep the four rows.
  assert.ok(sum.days3 + sum.days14 + sum.days60 + sum.daysNull >= 2);
  assert.equal(sum.cves, 2);
  assert.equal(store.state.findings.length, 4, 'the list keeps one row per system');
});

test('the counters add up to the number in the sentence, and the hand stands beside them', async () => {
  // the CVE the table does not know stays a finding without a result, so it
  // is rated by nothing: the "not rated yet" counter (task 73)
  const withoutResult = (api) => {
    const real = api.lookup;
    api.lookup = async (systems, options) => {
      const answer = await real(systems, options);
      answer.results = answer.results.filter((r) => r.cve !== 'CVE-2024-0001');
      return answer;
    };
    return api;
  };
  // one drawing: nginx alone, with that CVE beside the attacked one. "not
  // rated yet" and P1+ stand beside each other, and together they are the
  // number in the sentence (task 73).
  const one = makeStore({ api: withoutResult(makeApi()) });
  await one.store.start();
  const d1 = withNginx(one.store, '1.25.3');
  one.store.change(() => d1.drawing);
  await one.clock.flush();
  const s1 = one.store.state.summary;
  assert.equal(s1.p1plus, 1);
  assert.equal(s1.unscored, 1, 'the CVE the table does not know is not rated yet');
  assert.equal(s1.p1plus + s1.p1 + s1.p2 + s1.p3 + s1.p4 + s1.unscored, s1.cves);
  assert.equal(s1.unsure, 0, 'the hand stands beside the counters, never in them');

  // a second drawing: the same CVEs on two nginx systems, and a tomcat with
  // two maybes. Five rows, three CVEs, and the two to check beside them.
  const two = makeStore({ api: withoutResult(makeApi()) });
  await two.store.start();
  const first = withNginx(two.store, '1.25.3');
  const second = add(first.drawing, 'nginx', { version: '1.25.3' });
  const tom = add(second.drawing, 'tomcat', { version: '9.0.80' });
  const netId = first.drawing.systems[0].id;
  let drawing = connect(tom.drawing, netId, tom.id).drawing;
  drawing = connect(drawing, netId, second.id).drawing;
  two.store.change(() => drawing);
  await two.clock.flush();
  const s2 = two.store.state.summary;
  assert.equal(two.store.state.findings.length, 5, 'the list keeps one row per system');
  assert.equal(s2.cves, 3);
  assert.equal(s2.p1plus + s2.p1 + s2.p2 + s2.p3 + s2.p4 + s2.unscored, s2.cves);
  assert.equal(s2.unsure, 2, 'the two maybes of the tomcat, beside the counters');
});

test('a CVE certain in one system and to check in another counts as certain only', async () => {
  // two tomcats: the CVE the first one runs certain (an attacked result the
  // test lends it) and the second one runs as a maybe. It stands in P1+ once,
  // and the hand counts the other maybe only (task 73).
  const api = makeApi();
  const real = api.lookup;
  api.lookup = async (systems, options) => {
    const answer = await real(systems, options);
    const versionOf = new Map(systems.map((s) => [s.ref, s.version]));
    for (const sys of answer.systems) {
      if (versionOf.get(sys.ref) !== '9.0.80') continue;
      const at = sys.maybe.findIndex((m) => m.cve === 'CVE-2024-0011');
      if (at === -1) continue;
      sys.maybe.splice(at, 1);
      sys.affected.push({ cve: 'CVE-2024-0011', fixed_in: null });
    }
    answer.results.push({
      cve: 'CVE-2024-0011',
      priority: 'P1+',
      reason: 'because',
      status: 'ok',
      cvss: { score: 9.8 },
      epss: { score: 0.9 },
      kev: { added: '2024-01-01', due: '2024-01-22', ransomware: false },
      vendor: 'apache',
      product: 'tomcat',
      facts: { kev: true, automatable: true, impact: 'total', estimated: [], network: true, weakness: null },
    });
    return answer;
  };
  const { store, clock } = makeStore({ api });
  await store.start();
  const net = add(emptyDrawing(), 'internet');
  const a = add(net.drawing, 'tomcat', { version: '9.0.80' });
  const b = add(a.drawing, 'tomcat', { version: '9.0.99' });
  let drawing = connect(b.drawing, net.id, b.id).drawing;
  drawing = connect(drawing, net.id, a.id).drawing;
  store.change(() => drawing);
  await clock.flush();
  const sum = store.state.summary;
  assert.equal(sum.p1plus, 1, 'the certain one stands in P1+ once');
  assert.equal(sum.p4, 1, 'and the certain P4 beside it');
  assert.equal(sum.p1plus + sum.p1 + sum.p2 + sum.p3 + sum.p4 + sum.unscored, sum.cves);
  assert.equal(sum.cves, 2);
  assert.equal(sum.unsure, 1, 'only the maybe that stands nowhere certain');
  assert.equal(sum.hand.p1plus, 0, 'the attacked maybe is certain on system a');
  assert.equal(sum.hand.rest, 1);
});

test('the store keeps the raw findings so the page can ask the brain', async () => {
  // whatWouldHelp and influence judge the findings, so they need the facts
  // (weakness and the rest). The judged rows drop them; the store keeps the
  // raw ones beside them.
  const { store, clock } = makeStore();
  await store.start();
  const { drawing } = withNginx(store, '1.23.0'); // affected by the CWE-89 flaw
  store.change(() => drawing);
  await clock.flush();
  const raw = store.state.rawFindings.find((f) => f.cve === 'CVE-2022-0003');
  assert.ok(raw, 'the raw finding is here');
  assert.equal(raw.weakness, 'CWE-89');
  const judged = store.state.findings.find((f) => f.cve === 'CVE-2022-0003');
  assert.ok(judged, 'the judged finding is here');
  assert.equal(judged.weakness, undefined, 'the judged row carries no weakness');
});

test('effect counts later, sooner, gone and new between two states', () => {
  const before = {
    summary: null,
    findings: [
      { system: 't1', cve: 'CVE-1', days: 3 },
      { system: 't1', cve: 'CVE-2', days: 14 },
      { system: 't1', cve: 'CVE-3', days: null },
    ],
  };
  const after = {
    summary: null,
    findings: [
      { system: 't1', cve: 'CVE-1', days: 14 }, // later
      { system: 't1', cve: 'CVE-2', days: 3 }, // sooner
      // CVE-3 is gone
      { system: 't1', cve: 'CVE-4', days: 60 }, // new
    ],
  };
  assert.deepEqual(effect(before, after), {
    later: 1,
    sooner: 1,
    gone: 1,
    new: 1,
    toHand: 0,
    lowered: 0,
    raised: 0,
    lowFrom: null,
    lowTo: null,
  });
});

test('a CVE that moves to check by hand is not gone', () => {
  const sure = { system: 'a', cve: 'CVE-2024-5', days: 3, priority: 'P1' };
  const hand = { system: 'a', cve: 'CVE-2024-5', days: 14, priority: 'P2', sure: false };
  // it left the sure findings for the hand: not gone, but to check by hand
  let e = effect({ findings: [sure] }, { findings: [], unsure: [hand] });
  assert.equal(e.gone, 0, 'it is not gone');
  assert.equal(e.toHand, 1, 'it needs a check by hand now');
  // still sure on another system: the CVE stands certain, and nothing moves
  // (task 73: a CVE certain in one system and to check in another counts as
  // certain only)
  const other = { system: 'b', cve: 'CVE-2024-5', days: 3, priority: 'P1' };
  e = effect({ findings: [sure, other] }, { findings: [other], unsure: [hand] });
  assert.equal(e.gone, 0);
  assert.equal(e.toHand, 0, 'the CVE stands certain on system b');
  // truly gone: in neither the findings nor the hand
  e = effect({ findings: [sure] }, { findings: [] });
  assert.equal(e.gone, 1);
  assert.equal(e.toHand, 0);
  // two systems, and the CVE leaves them all for the hand: it is one CVE to
  // check, never two rows gone
  const sure2 = { system: 'b', cve: 'CVE-2024-5', days: 3, priority: 'P1' };
  e = effect({ findings: [sure, sure2] }, { findings: [], unsure: [hand] });
  assert.equal(e.toHand, 1, 'one CVE needs a check by hand');
  assert.equal(e.gone, 0, 'the CVE stands, as a CVE to check');
});

test('undo and redo walk the history and keep at most 50 steps', async () => {
  const { store, clock } = makeStore();
  await store.start();
  const { drawing } = withNginx(store, '1.25.3');
  store.change(() => drawing);
  assert.equal(store.state.canUndo, true);
  assert.equal(store.state.drawing.systems.length, 2);
  store.undo();
  assert.equal(store.state.drawing.systems.length, 0, 'undo empties the drawing');
  assert.equal(store.state.canRedo, true);
  store.redo();
  assert.equal(store.state.drawing.systems.length, 2, 'redo brings it back');
  // 60 changes keep the last 50
  let d = emptyDrawing();
  for (let i = 0; i < 60; i += 1) {
    const added = addSystem(d, 'nginx');
    d = added;
    store.change(() => d);
  }
  assert.equal(store.state.canUndo, true);
  // undo 50 times reaches the start of the kept history, no further
  for (let i = 0; i < 60; i += 1) store.undo();
  assert.equal(store.state.canUndo, false);
});
test('effect counts lowered and later separately', () => {
  const row = (over) => ({ system: 'a', cve: 'CVE-2024-1', days: 3, priority: 'P1', ...over });
  // lowered only: the same deadline, the priority drops a step
  let e = effect({ findings: [row({})] }, { findings: [row({ priority: 'P2' })] });
  assert.equal(e.lowered, 1);
  assert.equal(e.later, 0);
  assert.equal(e.raised, 0);
  // later only: the same priority, the deadline grows
  e = effect({ findings: [row({})] }, { findings: [row({ days: 60 })] });
  assert.equal(e.later, 1);
  assert.equal(e.lowered, 0);
  // both, and the dominant drop is named for the sentence
  e = effect({ findings: [row({})] }, { findings: [row({ priority: 'P2', days: 60 })] });
  assert.equal(e.lowered, 1);
  assert.equal(e.later, 1);
  assert.equal(e.lowFrom, 'P1');
  assert.equal(e.lowTo, 'P2');
});

test('effect counts a CVE once, as the counters do', () => {
  // the same CVE on two systems is one CVE, in the counters and here (task 73)
  const onA = { system: 'a', cve: 'CVE-2024-9', days: 3, priority: 'P1' };
  const onB = { system: 'b', cve: 'CVE-2024-9', days: 3, priority: 'P1' };
  let e = effect({ findings: [] }, { findings: [onA, onB] });
  assert.equal(e.new, 1, 'it is one CVE');
  e = effect({ findings: [onA, onB] }, { findings: [] });
  assert.equal(e.gone, 1, 'the CVE is gone');
  const loweredA = { system: 'a', cve: 'CVE-2024-9', days: 3, priority: 'P2' };
  const loweredB = { system: 'b', cve: 'CVE-2024-9', days: 3, priority: 'P2' };
  e = effect({ findings: [onA, onB] }, { findings: [loweredA, loweredB] });
  assert.equal(e.lowered, 1, 'the CVE dropped once');
  // it leaves one system and stays on the other: the CVE stands still
  e = effect({ findings: [onA, onB] }, { findings: [onB] });
  assert.equal(e.gone, 0, 'it is gone from system a but stands as a CVE');
});
