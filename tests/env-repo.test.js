// The store of the repo systems: a fake api (a lookup and a score over one
// table, with the real priority rules) and a fake fetch (the asks of
// site/repos/ask.js), so no test touches the network. Every repo here has its
// own owner: ask.js keeps the states it has asked in the session.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createStore } from '../site/env/store.js';
import {
  addSystem,
  addRepoSystem,
  connect,
  removeSystem,
  setRepoRef,
  emptyDrawing,
} from '../site/env/graph.js';
import { toFile, fromFile } from '../site/env/files.js';
import { checkRepos } from '../site/repos/ask.js';
import { repoModel } from '../site/repos/results.js';
import { isClean, tileStateText, CLEAN_TEXT } from '../site/env-page/clean.js';
import { prioritize } from '../site/local/rules.js';

const environment = JSON.parse(readFileSync(new URL('../mock/environment.json', import.meta.url), 'utf8'));

const OSV_QUERY = 'https://api.osv.dev/v1/querybatch';
const OSV_VULNS = 'https://api.osv.dev/v1/vulns/';

// The fake table: one CVE of each kind, plus one the data does not know.
// The priorities are the real rules of site/local/rules.js at the limits of
// the request, so a test compares with the data, not with the store.
const TABLE = {
  'CVE-2024-0101': { cvss: 9.8, epss: 0.9, kev: true }, // P1+
  'CVE-2024-0102': { cvss: 8.1, epss: 0.55 }, // P1
  'CVE-2024-0103': { cvss: 7.2, epss: 0.05 }, // P2 at the defaults, P3 at a CVSS limit of 8
  'CVE-2024-0104': { cvss: 3.3, epss: 0.42 }, // P3
  'CVE-2024-0105': { cvss: 2.1, epss: 0.01, network: false, weakness: 'CWE-89' }, // P4
  'CVE-2024-0106': { cvss: 5.5, epss: null }, // Unscored: no EPSS
};
const ALL_CVES = [
  'CVE-2024-0101',
  'CVE-2024-0102',
  'CVE-2024-0103',
  'CVE-2024-0104',
  'CVE-2024-0105',
  'CVE-2024-0106',
  'CVE-2024-0107', // not in the table: our data does not know it
];

function factsFor(cve) {
  const row = TABLE[cve];
  if (!row) return null;
  return {
    kev: !!row.kev,
    automatable: row.cvss >= 7.5,
    impact: row.cvss >= 9 ? 'total' : 'partial',
    estimated: [],
    network: row.network === false ? false : true,
    weakness: row.weakness || null,
    exploit: null,
  };
}

// One result row, the shape the worker answers with, at the limits of the
// request: the priority from the real rules, the facts from the table.
function resultFor(cve, limits) {
  const row = TABLE[cve];
  if (!row) {
    return {
      cve,
      priority: 'Unscored',
      reason: 'CVSS and EPSS score missing',
      status: 'not found',
      cvss: null,
      epss: null,
      kev: null,
      facts: null,
    };
  }
  const named = prioritize(
    row.kev || false,
    false,
    row.cvss,
    row.epss,
    limits.cvss_threshold,
    limits.epss_threshold
  );
  return {
    cve,
    priority: named.priority,
    reason: named.reason,
    status: 'ok',
    cvss: { score: row.cvss, version: '3.1', severity: null, vector: null, source: null },
    epss: row.epss == null ? null : { score: row.epss },
    kev: row.kev ? { added: '2024-01-01', due: '2024-01-22', ransomware: false } : null,
    vendor: 'acme',
    product: 'app',
    facts: factsFor(cve),
  };
}

// The products the fake lookup knows.
const LOOKUP = {
  'f5:nginx': {
    latest: '1.27.4',
    vendor: 'f5',
    product: 'nginx',
    cves: [
      { cve: 'CVE-2024-0101', fixed: '1.25.4' },
      { cve: 'CVE-2024-0102', fixed: null },
    ],
  },
  'test:app': {
    latest: '2.0.0',
    vendor: 'acme',
    product: 'app',
    cves: ALL_CVES.map((cve) => ({ cve, fixed: '2.0.0' })),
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

function isAffected(version, fixed) {
  if (fixed != null && compareVersions(version, fixed) >= 0) return false;
  return true;
}

// The fake api: the lookup answers from LOOKUP, the score from TABLE, both
// with the real rules at the limits of the request; every call is recorded
// with the results it gave, so a test compares with the data itself.
function makeApi() {
  const calls = [];
  const alias = new Map();
  for (const prod of environment.products) {
    const cpe = prod.cpe || [];
    for (const a of cpe.slice(1)) alias.set(a, cpe[0]);
  }
  const limitsOf = (thresholds) => thresholds || { cvss_threshold: 6.0, epss_threshold: 0.2 };
  return {
    calls,
    async getEnvironment() {
      return environment;
    },
    async lookup(systems, options) {
      const limits = limitsOf(options && options.thresholds);
      const out = {
        meta: { built_at: '2026-12-21T08:15:10Z', without_products: 100240 },
        systems: [],
        results: [],
      };
      const seen = new Set();
      for (const sys of systems) {
        const unknown = [];
        const affected = [];
        let notAffected = 0;
        let latest = null;
        const primaries = new Map();
        for (const pid of sys.products) {
          const primary = alias.get(pid) || pid;
          if (!LOOKUP[primary]) {
            unknown.push(pid);
            continue;
          }
          primaries.set(primary, true);
        }
        for (const primary of primaries.keys()) {
          const data = LOOKUP[primary];
          if (!latest || compareVersions(data.latest, latest) > 0) latest = data.latest;
          for (const cve of data.cves) {
            if (!isAffected(sys.version, cve.fixed)) {
              notAffected += 1;
              continue;
            }
            affected.push({ cve: cve.cve, fixed_in: cve.fixed ?? null });
            if (!seen.has(cve.cve)) {
              seen.add(cve.cve);
              out.results.push(resultFor(cve.cve, limits));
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
          maybe: [],
        });
      }
      calls.push({ systems, options, results: out.results });
      return out;
    },
    async score(ids, thresholds) {
      const limits = limitsOf(thresholds);
      const results = ids.map((id) => resultFor(id, limits));
      calls.push({ ids, thresholds, results });
      return { meta: null, summary: {}, invalid: [], results };
    },
  };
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

function makeStore({ api = makeApi(), storage = makeStorage(), clock = makeClock(), thresholds = null } = {}) {
  const store = createStore({
    api,
    storage,
    thresholds,
    delay: 300,
    onChange: () => {},
    setTimeout: clock.setTimeout,
    clearTimeout: clock.clearTimeout,
  });
  return { store, api, storage, clock };
}

// Let everything settle: the async runs, then the scheduled lookups.
async function settle(clock) {
  for (let i = 0; i < 2; i += 1) {
    await clock.drain();
    await clock.flush();
  }
  await clock.drain();
}

// The summary without the count of the CVEs no product names: it is a number
// of the lookup, and a drawing without a lookup has none.
function summaryOf(store) {
  const { without_products, ...rest } = store.state.summary;
  return rest;
}

// The rows without the package fields, for the comparison with an ordinary
// system: everything else of a row must be the same.
function strip(rows) {
  return rows.map(({ pkg, also, ...rest }) => rest);
}

// --- the fake fetch, as tests/repos-ask.test.js builds it -------------------

// The file list of a repo: no test here holds a package list that cannot be
// read, so a repo without a rule of its own has an empty one.
const isTreeAsk = (url) => String(url).includes('/git/trees/HEAD');

function answer(status, body, headers) {
  const lower = {};
  if (headers) {
    for (const key of Object.keys(headers)) lower[key.toLowerCase()] = String(headers[key]);
  }
  const text = typeof body === 'string' ? body : JSON.stringify(body);
  return {
    status,
    headers: {
      get(name) {
        const value = lower[String(name).toLowerCase()];
        return value === undefined ? null : value;
      },
    },
    text: async () => text,
  };
}

function fakeFetch(rules) {
  const calls = [];
  const fetchFn = async (url, init) => {
    calls.push({ url, init });
    for (const rule of rules) {
      const hit = await rule(url, init, calls.length);
      if (hit) return hit;
    }
    if (isTreeAsk(url)) return answer(200, { tree: [], truncated: false });
    return answer(404, { message: 'Not found' });
  };
  return { fetch: fetchFn, calls };
}

// A fetch whose rules a test swaps between two checks.
function switchableFetch() {
  let rules = [];
  const calls = [];
  const fetchFn = async (url, init) => {
    calls.push({ url, init });
    for (const rule of rules) {
      const hit = await rule(url, init, calls.length);
      if (hit) return hit;
    }
    if (isTreeAsk(url)) return answer(200, { tree: [], truncated: false });
    return answer(404, { message: 'Not found' });
  };
  return {
    fetch: fetchFn,
    calls,
    set: (next) => {
      rules = next;
    },
  };
}

function sbomBody(locators) {
  return {
    sbom: {
      packages: locators.map((referenceLocator) => ({
        externalRefs: [{ referenceType: 'purl', referenceLocator }],
      })),
    },
  };
}

function sbomOf(owner, locators) {
  const prefix = 'https://api.github.com/repos/' + owner + '/';
  return (url) =>
    url.startsWith(prefix) && url.endsWith('/dependency-graph/sbom')
      ? answer(200, sbomBody(locators))
      : null;
}

// The OSV answer of one fixed list of vuln ids, for every question.
function osvVulns(ids) {
  return (url, init) => {
    if (url !== OSV_QUERY) return null;
    let body = null;
    try {
      body = JSON.parse(init.body);
    } catch {
      body = null;
    }
    const queries = body && Array.isArray(body.queries) ? body.queries : [];
    return answer(200, { results: queries.map(() => ({ vulns: ids.map((id) => ({ id })) })) });
  };
}

// The OSV answer of empty questions: one row per query, no vulns.
function osvEmpty() {
  return (url, init) => {
    if (url !== OSV_QUERY) return null;
    let body = null;
    try {
      body = JSON.parse(init.body);
    } catch {
      body = null;
    }
    const queries = body && Array.isArray(body.queries) ? body.queries : [];
    return answer(200, { results: queries.map(() => ({ vulns: [] })) });
  };
}

// The OSV answer by question: package name or "#commit" to a list of ids.
function osvByPackage(map) {
  return (url, init) => {
    if (url !== OSV_QUERY) return null;
    let body = null;
    try {
      body = JSON.parse(init.body);
    } catch {
      body = null;
    }
    const queries = body && Array.isArray(body.queries) ? body.queries : [];
    return answer(200, {
      results: queries.map((q) => {
        const ids = (q.package && map[q.package.name]) || (q.commit && map['#commit']) || [];
        return { vulns: ids.map((id) => ({ id })) };
      }),
    });
  };
}

function osvDetails(details) {
  return (url) => {
    if (!url.startsWith(OSV_VULNS)) return null;
    const id = decodeURIComponent(url.slice(OSV_VULNS.length));
    if (!Object.prototype.hasOwnProperty.call(details, id)) {
      return answer(404, { message: 'no such advisory' });
    }
    return answer(200, details[id]);
  };
}

// One OSV advisory: its aliases (the CVE ids) and one package stretch.
function advisory(id, aliases, ecosystem, name, fixed) {
  const events = [{ introduced: '0' }];
  if (fixed !== null) events.push({ fixed });
  return {
    id,
    aliases,
    summary: 's',
    affected: [{ package: { ecosystem, name }, ranges: [{ type: 'SEMVER', events }] }],
  };
}

function treeBlob(path) {
  return { path, type: 'blob', size: 100 };
}

// A fetch that waits for a gate before it answers, so a test can change the
// drawing while the check is in flight.
function gatedFetch(rules) {
  let open;
  const gate = new Promise((resolve) => {
    open = resolve;
  });
  const inner = fakeFetch(rules);
  return {
    fetch: async (url, init) => {
      await gate;
      return inner.fetch(url, init);
    },
    open: () => open(),
    calls: inner.calls,
  };
}

// A fetch that refuses with an AbortError when its signal is stopped.
function abortingFetch() {
  return (url, init) =>
    new Promise((resolve, reject) => {
      const fail = () => {
        const err = new Error('The ask was stopped.');
        err.name = 'AbortError';
        reject(err);
      };
      if (init.signal && init.signal.aborted) fail();
      else if (init.signal) init.signal.addEventListener('abort', fail);
    });
}

const noWait = () => Promise.resolve();

// addSystem gives a new drawing; this returns the drawing and the new id.
function add(drawing, kind, options) {
  const next = addSystem(drawing, kind, options);
  return { drawing: next, id: next.systems[next.systems.length - 1].id };
}

// The repo entry ask.js takes, with its key.
function repoEntry(owner, name, ref) {
  const key = ref == null ? owner + '/' + name : owner + '/' + name + '@' + ref;
  return { owner, name, ref: ref == null ? null : ref, key };
}

// A check that already ran, through the fake fetch.
async function ranCheck(rules, entries) {
  const { fetch } = fakeFetch(rules);
  return checkRepos(entries, { fetch, sleep: noWait });
}

// A store wired to the fake api, the fake fetch and the fake clock.
function repoStore({ api, fetchOutside, thresholds = null } = {}) {
  const clock = makeClock();
  const store = createStore({
    api: api || makeApi(),
    storage: makeStorage(),
    thresholds,
    delay: 300,
    onChange: () => {},
    fetchOutside: fetchOutside || null,
    setTimeout: clock.setTimeout,
    clearTimeout: clock.clearTimeout,
  });
  return { store, clock };
}

// Internet + one repo system on it; gives the id of the system.
function repoOnInternet(store, owner, name, ref) {
  const net = add(emptyDrawing(), 'internet');
  const added = addRepoSystem(net.drawing, { owner, name, ref: ref == null ? null : ref });
  const id = added.systems[added.systems.length - 1].id;
  store.change(() => connect(added, net.id, id).drawing);
  return id;
}

// ---------------------------------------------------------------------------
// adding and the states
// ---------------------------------------------------------------------------

test('addRepos adds the repos as not checked yet and asks nobody', async () => {
  const { store, api, clock, storage } = makeStore();
  await store.start();
  store.addRepos([
    { owner: 'add1', name: 'flask', ref: null },
    { owner: 'add1', name: 'flask', ref: 'v2' }, // the same repo, another ref
  ]);
  await settle(clock);
  const repos = store.state.drawing.systems.filter((s) => s.repo);
  assert.equal(repos.length, 2);
  assert.equal(api.calls.length, 0, 'adding asks nobody');
  for (const system of repos) {
    assert.equal(system.kind, 'webapp');
    assert.equal(system.repo.checked, null);
    assert.equal(system.repo.status, null);
    const info = store.state.systemInfo.get(system.id);
    assert.equal(info.state, 'unchecked');
    assert.equal(info.repo, true);
    assert.equal(info.reason, 'It has not been checked yet');
  }
  assert.equal(store.state.summary.systems.unchecked, 2);
  // and the saved drawing holds them
  const saved = JSON.parse(storage.mem.get('cveque-environment'));
  assert.equal(saved.systems.length, 3, 'the two repos and the internet');
  assert.equal(saved.systems[0].repo.owner, 'add1');
  // the same repo with the same ref is not added twice
  store.addRepos([{ owner: 'add1', name: 'flask', ref: null }]);
  assert.equal(store.state.drawing.systems.length, 3);
});

test('a repo system never goes to api.lookup, its CVE ids go to api.score', async () => {
  const api = makeApi();
  const sw = switchableFetch();
  sw.set([
    sbomOf('lkp1', ['pkg:npm/left-pad@1.0.0']),
    osvVulns(['GHSA-all']),
    osvDetails({ 'GHSA-all': advisory('GHSA-all', ALL_CVES, 'npm', 'left-pad', '2.0.0') }),
  ]);
  const { store, clock } = repoStore({ api, fetchOutside: sw.fetch });
  await store.start();
  const repoId = repoOnInternet(store, 'lkp1', 'flask', null);
  await settle(clock);
  assert.equal(api.calls.length, 0, 'nothing is asked before the check');
  store.checkRepos([repoId]);
  await settle(clock);
  // the check ran and its ids went to the score, not to the lookup
  assert.equal(api.calls.filter((c) => c.systems).length, 0);
  const scoreCalls = api.calls.filter((c) => c.ids);
  assert.equal(scoreCalls.length, 1);
  assert.deepEqual([...scoreCalls[0].ids].sort(), [...ALL_CVES].sort());
  // an ordinary system beside it is looked up, the repo is not
  const d = store.state.drawing;
  const plain = addSystem(d, 'webapp', { products: ['test:app'], version: '1.0.0' });
  const plainId = plain.systems[plain.systems.length - 1].id;
  store.change(() => connect(plain, d.systems[0].id, plainId).drawing);
  await settle(clock);
  const after = api.calls.filter((c) => c.systems);
  assert.equal(after.length, 1);
  assert.deepEqual(after[0].systems.map((s) => s.ref), [plainId]);
});

test('state.repoCheck walks the run and ends at null', async () => {
  const gated = gatedFetch([
    sbomOf('run1', ['pkg:npm/left-pad@1.0.0']),
    osvEmpty(),
  ]);
  const { store, clock } = repoStore({ fetchOutside: gated.fetch });
  await store.start();
  const repoId = repoOnInternet(store, 'run1', 'flask', null);
  store.checkRepos([repoId]);
  assert.deepEqual(store.state.repoCheck, { ids: [repoId], step: 'github', done: 0, total: 1 });
  await clock.drain();
  assert.ok(store.state.repoCheck, 'the check runs: state.repoCheck is not null');
  gated.open();
  await settle(clock);
  assert.equal(store.state.repoCheck, null, 'the run is over');
  const repo = store.state.drawing.systems.find((s) => s.id === repoId);
  assert.equal(repo.repo.status, 'ok');
  assert.deepEqual(repo.repo.cves, []);
  assert.equal(store.state.systemInfo.get(repoId).state, 'ok');
});

// ---------------------------------------------------------------------------
// the priorities after adding a repo, as the owner asked for this check
// ---------------------------------------------------------------------------

test('every repo CVE gets exactly the priority, the EPSS and the facts api.score gives', async () => {
  const api = makeApi();
  const sw = switchableFetch();
  sw.set([
    sbomOf('pri1', ['pkg:npm/left-pad@1.0.0']),
    osvVulns(['GHSA-all']),
    osvDetails({ 'GHSA-all': advisory('GHSA-all', ALL_CVES, 'npm', 'left-pad', '2.0.0') }),
  ]);
  const { store, clock } = repoStore({ api, fetchOutside: sw.fetch });
  await store.start();
  // on the internet, so nothing is lowered by the drawing
  const repoId = repoOnInternet(store, 'pri1', 'flask', null);
  store.checkRepos([repoId]);
  await settle(clock);
  assert.equal(store.state.systemInfo.get(repoId).state, 'ok');
  // the score was asked once, with every id of the repo, once
  const scoreCalls = api.calls.filter((c) => c.ids);
  assert.equal(scoreCalls.length, 1);
  assert.deepEqual([...scoreCalls[0].ids].sort(), [...ALL_CVES].sort());
  // each CVE gets exactly what the score gave for it
  for (const cve of ALL_CVES) {
    const result = scoreCalls[0].results.find((r) => r.cve === cve);
    assert.ok(result, cve + ' was scored');
    const row = store.state.findings.find((f) => f.system === repoId && f.cve === cve);
    assert.ok(row, cve + ' is never dropped');
    assert.equal(row.base, result.priority, cve + ' base');
    assert.equal(row.priority, result.priority, cve + ' priority');
    assert.equal(row.epss, result.epss ? result.epss.score : null, cve + ' epss');
    const raw = store.state.rawFindings.find((f) => f.system === repoId && f.cve === cve);
    if (result.facts) {
      assert.equal(raw.kev, result.facts.kev, cve + ' kev');
      assert.equal(raw.automatable, result.facts.automatable, cve + ' automatable');
      assert.equal(raw.impact, result.facts.impact, cve + ' impact');
      assert.equal(raw.network, result.facts.network, cve + ' network');
      assert.equal(raw.weakness, result.facts.weakness, cve + ' weakness');
      assert.deepEqual(raw.estimated, [], cve + ' estimated');
    } else {
      // our data does not know it: everything unknown, never dropped
      assert.equal(row.base, 'Unscored', cve + ' is Unscored');
      assert.deepEqual(raw.estimated, ['kev', 'automatable', 'impact', 'network', 'weakness']);
    }
  }
  assert.equal(store.state.summary.cves, 7);
  assert.equal(store.state.summary.p1plus, 1);
  assert.equal(store.state.summary.unscored, 2, 'no EPSS and not in the data');
});

test('changed limits change both the repo CVEs and the looked-up ones', async () => {
  // CVE-2024-0103: CVSS 7.2, EPSS 0.05. P2 at the default limits, P3 at a
  // CVSS limit of 8
  async function one(thresholds, owner) {
    const api = makeApi();
    const sw = switchableFetch();
    sw.set([
      sbomOf(owner, ['pkg:npm/left-pad@1.0.0']),
      osvVulns(['GHSA-all']),
      osvDetails({ 'GHSA-all': advisory('GHSA-all', ALL_CVES, 'npm', 'left-pad', '2.0.0') }),
    ]);
    const { store, clock } = repoStore({ api, fetchOutside: sw.fetch, thresholds });
    await store.start();
    const net = add(emptyDrawing(), 'internet');
    const added = addRepoSystem(net.drawing, { owner, name: 'flask', ref: null });
    const repoId = added.systems[added.systems.length - 1].id;
    store.change(() => connect(added, net.id, repoId).drawing);
    store.checkRepos([repoId]);
    await settle(clock);
    // the ordinary system beside it, looked up at the same limits: it comes
    // after the check, so the score is asked for the ids of the repo alone
    const app = add(store.state.drawing, 'webapp', { products: ['test:app'], version: '1.0.0' });
    const appId = app.id;
    store.change(() => connect(app.drawing, store.state.drawing.systems[0].id, appId).drawing);
    await settle(clock);
    const limits = thresholds || { cvss_threshold: 6.0, epss_threshold: 0.2 };
    const expected = prioritize(false, false, 7.2, 0.05, limits.cvss_threshold, limits.epss_threshold).priority;
    const row = (sysId) =>
      store.state.findings.find((f) => f.system === sysId && f.cve === 'CVE-2024-0103');
    return { store, api, repoId, appId, expected, row };
  }
  const a = await one(null, 'lim2');
  assert.equal(a.expected, 'P2');
  assert.equal(a.row(a.appId).base, 'P2', 'the looked-up one');
  assert.equal(a.row(a.repoId).base, 'P2', 'the repo one');
  const b = await one({ cvss_threshold: 8.0, epss_threshold: 0.05 }, 'lim3');
  assert.equal(b.expected, 'P3');
  assert.equal(b.row(b.appId).base, 'P3', 'the looked-up one');
  assert.equal(b.row(b.repoId).base, 'P3', 'the repo one');
  // the limits went to both api calls
  const scoreCall = b.api.calls.find((c) => c.ids);
  assert.deepEqual(scoreCall.thresholds, { cvss_threshold: 8.0, epss_threshold: 0.05 });
  const lookupCall = b.api.calls.find((c) => c.systems);
  assert.deepEqual(lookupCall.options.thresholds, { cvss_threshold: 8.0, epss_threshold: 0.05 });
});

test('what the drawing does to a repo it does to an ordinary web app, step by step', async () => {
  // three drawings: the system on the internet, behind a VPN, behind a box.
  // The repo system and the ordinary system are built the same way, with the
  // same CVEs and the same facts, so every row must come out the same.
  async function run(topology, withRepo, owner) {
    const api = makeApi();
    const sw = switchableFetch();
    if (withRepo) {
      sw.set([
        sbomOf(owner, ['pkg:npm/left-pad@1.0.0']),
        osvVulns(['GHSA-all']),
        osvDetails({ 'GHSA-all': advisory('GHSA-all', ALL_CVES, 'npm', 'left-pad', '2.0.0') }),
      ]);
    }
    const { store, clock } = repoStore({ api, fetchOutside: withRepo ? sw.fetch : null });
    await store.start();
    const net = add(emptyDrawing(), 'internet');
    let d = net.drawing;
    const added = withRepo
      ? addRepoSystem(d, { owner, name: 'flask', ref: null })
      : addSystem(d, 'webapp', { products: ['test:app'], version: '1.0.0' });
    const targetId = added.systems[added.systems.length - 1].id;
    d = added;
    if (topology === 'guard') {
      const guard = add(d, 'vpn');
      d = connect(guard.drawing, net.id, guard.id).drawing;
      d = connect(d, guard.id, targetId).drawing;
    } else if (topology === 'box') {
      const box = add(d, 'box');
      d = connect(box.drawing, net.id, box.id).drawing;
      d = connect(d, box.id, targetId).drawing;
    } else {
      d = connect(d, net.id, targetId).drawing;
    }
    store.change(() => d);
    if (withRepo) store.checkRepos([targetId]);
    await settle(clock);
    return store;
  }
  for (const topology of ['exposed', 'guard', 'box']) {
    const withIt = await run(topology, true, 'cmp' + topology);
    const withoutIt = await run(topology, false);
    assert.equal(
      withIt.state.systemInfo.get('t2').state,
      'ok',
      topology + ': the repo system answered'
    );
    // the same rows, in the same order, with the same numbers
    assert.deepEqual(strip(withIt.state.findings), strip(withoutIt.state.findings), topology + ': rows');
    assert.deepEqual(summaryOf(withIt), summaryOf(withoutIt), topology + ': summary');
    assert.deepEqual(withIt.state.unsure, withoutIt.state.unsure, topology + ': unsure');
    if (topology === 'guard') {
      // the VPN in front lowers the P1, as it lowers any web app's
      const row = withIt.state.findings.find((f) => f.cve === 'CVE-2024-0102');
      assert.equal(row.base, 'P1');
      assert.equal(row.priority, 'P2');
      assert.equal(row.exposed, false);
    }
  }
});

test('the repo CVEs stand among the others in the one order, and count once with nginx', async () => {
  // nginx carries CVE-2024-0101 and CVE-2024-0102; the repo carries all
  // seven. The two shared CVEs count once, and the rows of both stand in the
  // one order of the page, as in the drawing with an ordinary system.
  async function run(withRepo, owner) {
    const api = makeApi();
    const sw = switchableFetch();
    if (withRepo) {
      sw.set([
        sbomOf(owner, ['pkg:npm/left-pad@1.0.0']),
        osvVulns(['GHSA-all']),
        osvDetails({ 'GHSA-all': advisory('GHSA-all', ALL_CVES, 'npm', 'left-pad', '2.0.0') }),
      ]);
    }
    const { store, clock } = repoStore({ api, fetchOutside: withRepo ? sw.fetch : null });
    await store.start();
    const net = add(emptyDrawing(), 'internet');
    const nginx = add(net.drawing, 'nginx', { version: '1.0.0' });
    let d = connect(nginx.drawing, net.id, nginx.id).drawing;
    const added = withRepo
      ? addRepoSystem(d, { owner, name: 'flask', ref: null })
      : addSystem(d, 'webapp', { products: ['test:app'], version: '1.0.0' });
    const targetId = added.systems[added.systems.length - 1].id;
    d = connect(added, net.id, targetId).drawing;
    store.change(() => d);
    if (withRepo) store.checkRepos([targetId]);
    await settle(clock);
    return store;
  }
  const withIt = await run(true, 'cnt1');
  const withoutIt = await run(false);
  const sum = withIt.state.summary;
  assert.equal(sum.cves, 7, 'the two shared CVEs count once');
  assert.equal(withIt.state.findings.length, 9, 'the lists keep one row per system');
  assert.equal(sum.p1plus, 1);
  assert.equal(sum.p1, 1);
  assert.deepEqual(strip(withIt.state.findings), strip(withoutIt.state.findings));
  assert.deepEqual(summaryOf(withIt), summaryOf(withoutIt));
});

// ---------------------------------------------------------------------------
// the rows of a repo: packages, fixed versions, own flaws
// ---------------------------------------------------------------------------

test('one finding per CVE: the first package by name, also n, and its fixed version', async () => {
  const sw = switchableFetch();
  sw.set([
    sbomOf('two1', ['pkg:npm/left-pad@1.0.0', 'pkg:npm/aaa@1.0.0']),
    osvByPackage({ 'left-pad': ['GHSA-a'], 'aaa': ['GHSA-b'] }),
    osvDetails({
      'GHSA-a': advisory('GHSA-a', ['CVE-2024-0101'], 'npm', 'left-pad', '2.0.0'),
      'GHSA-b': advisory('GHSA-b', ['CVE-2024-0101'], 'npm', 'aaa', '3.0.0'),
    }),
  ]);
  const { store, clock } = repoStore({ fetchOutside: sw.fetch });
  await store.start();
  const repoId = repoOnInternet(store, 'two1', 'flask', null);
  store.checkRepos([repoId]);
  await settle(clock);
  const repo = store.state.drawing.systems.find((s) => s.id === repoId);
  assert.deepEqual(
    repo.repo.cves.map((r) => [r[0], r[1], r[3]]).sort(),
    [
      ['CVE-2024-0101', 'aaa', '3.0.0'],
      ['CVE-2024-0101', 'left-pad', '2.0.0'],
    ]
  );
  const rows = store.state.findings.filter((f) => f.cve === 'CVE-2024-0101');
  assert.equal(rows.length, 1, 'one finding');
  assert.equal(rows[0].pkg, 'aaa', 'the first package by name');
  assert.equal(rows[0].also, 1, 'and one more package holds it');
  assert.equal(store.state.fixedIn.get(repoId + '\u0000' + 'CVE-2024-0101'), '3.0.0');
});

test('a flaw of the project itself stands with the package ""', async () => {
  const sha = '0123456789abcdef0123456789abcdef01234567';
  const sw = switchableFetch();
  sw.set([
    (url) =>
      url === 'https://api.github.com/repos/own1/repo/commits/v1.2' ? answer(200, sha) : null,
    (url) =>
      url === 'https://api.github.com/repos/own1/repo/git/trees/' + sha + '?recursive=1'
        ? answer(200, { tree: [treeBlob('package.json')], truncated: false })
        : null,
    (url) =>
      url === 'https://raw.githubusercontent.com/own1/repo/' + sha + '/package.json'
        ? answer(200, '{"dependencies":{"left-pad":"1.0.0"}}')
        : null,
    osvByPackage({ 'left-pad': ['GHSA-a'], '#commit': ['GHSA-own'] }),
    osvDetails({
      'GHSA-a': advisory('GHSA-a', ['CVE-2024-0101'], 'npm', 'left-pad', '2.0.0'),
      'GHSA-own': advisory('GHSA-own', ['CVE-2024-0105'], 'npm', 'own1/repo', '1.0.0'),
    }),
  ]);
  const { store, clock } = repoStore({ fetchOutside: sw.fetch });
  await store.start();
  const repoId = repoOnInternet(store, 'own1', 'repo', 'v1.2');
  store.checkRepos([repoId]);
  await settle(clock);
  const repo = store.state.drawing.systems.find((s) => s.id === repoId);
  assert.ok(repo.repo.cves.some((r) => r[0] === 'CVE-2024-0105' && r[1] === '' && r[2] === 'v1.2' && r[3] === null));
  const row = store.state.findings.find((f) => f.system === repoId && f.cve === 'CVE-2024-0105');
  assert.ok(row, 'the own flaw is a finding');
  assert.equal(row.pkg, '', 'the package of the project itself is ""');
  assert.equal(row.also, 0);
});

test('the repo holds the counts, the harmful packages and the step of the check', async () => {
  const sw = switchableFetch();
  sw.set([
    sbomOf('fld1', ['pkg:npm/left-pad@1.0.0', 'pkg:npm/virus@1.0.0', 'pkg:pypi/django']),
    osvByPackage({ 'left-pad': ['GHSA-a'], 'virus': ['MAL-2026-0001'] }),
    osvDetails({
      'GHSA-a': advisory('GHSA-a', ['CVE-2024-0101'], 'npm', 'left-pad', '2.0.0'),
      'MAL-2026-0001': advisory('MAL-2026-0001', [], 'npm', 'virus', '1.0.0'),
    }),
  ]);
  const { store, clock } = repoStore({ fetchOutside: sw.fetch });
  await store.start();
  const repoId = repoOnInternet(store, 'fld1', 'flask', null);
  store.checkRepos([repoId]);
  await settle(clock);
  const repo = store.state.drawing.systems.find((s) => s.id === repoId);
  assert.equal(repo.repo.status, 'ok');
  assert.equal(repo.repo.packages, 3);
  assert.equal(repo.repo.noVersion, 1, 'django without a version');
  assert.equal(repo.repo.without, 1, 'the MAL advisory has no CVE number');
  // the advisory's range ends at 1.0.0 and does not hold the version: the
  // name is only suspected, never sure (task 114)
  assert.deepEqual(repo.repo.harmful, [{ name: 'virus', version: '1.0.0', sure: false }]);
  // the SBOM gave the packages: the mark of GitHub's own list stays (task 114)
  assert.equal(repo.repo.source, 'github');
  assert.deepEqual(repo.repo.step, { name: 'left-pad', version: '1.0.0', to: '2.0.0', clears: 1 });
  assert.deepEqual(repo.repo.cves, [['CVE-2024-0101', 'left-pad', '1.0.0', '2.0.0']]);
  // the info carries what clean.js reads, and the tick is withheld
  const info = store.state.systemInfo.get(repoId);
  assert.equal(info.state, 'ok');
  assert.equal(info.repo, true);
  assert.equal(info.without, 1);
  assert.equal(info.noVersion, 1);
  assert.deepEqual(info.notes, []);
  const counts = { p1plus: 1, p1: 0, p2: 0, p3: 0, p4: 0, unscored: 0, unsure: 0, total: 1 };
  assert.equal(isClean(info, counts), false);
  assert.equal(tileStateText(info, counts), '1 to fix first');
});

test('a repo read in full with no flaw of any kind is clean', async () => {
  const sw = switchableFetch();
  sw.set([sbomOf('cln1', ['pkg:npm/left-pad@1.0.0']), osvEmpty()]);
  const { store, clock } = repoStore({ fetchOutside: sw.fetch });
  await store.start();
  const repoId = repoOnInternet(store, 'cln1', 'flask', null);
  store.checkRepos([repoId]);
  await settle(clock);
  const repo = store.state.drawing.systems.find((s) => s.id === repoId);
  assert.equal(repo.repo.status, 'ok');
  assert.deepEqual(repo.repo.cves, []);
  assert.equal(repo.repo.without, 0);
  assert.equal(repo.repo.noVersion, 0);
  assert.deepEqual(repo.repo.notes, []);
  assert.equal(store.state.findings.length, 0);
  const info = store.state.systemInfo.get(repoId);
  assert.equal(info.state, 'ok');
  const empty = { p1plus: 0, p1: 0, p2: 0, p3: 0, p4: 0, unscored: 0, unsure: 0, total: 0 };
  assert.equal(isClean(info, empty), true);
  assert.equal(tileStateText(info, empty), CLEAN_TEXT);
});

// ---------------------------------------------------------------------------
// the checks: fewer, failed, stopped, late answers
// ---------------------------------------------------------------------------

test('a new check that finds fewer CVEs takes the old ones away', async () => {
  const sw = switchableFetch();
  sw.set([
    sbomOf('few1', ['pkg:npm/left-pad@1.0.0']),
    osvVulns(['GHSA-few']),
    osvDetails({
      'GHSA-few': advisory('GHSA-few', ['CVE-2024-0101', 'CVE-2024-0102'], 'npm', 'left-pad', '2.0.0'),
    }),
  ]);
  const { store, clock } = repoStore({ fetchOutside: sw.fetch });
  await store.start();
  const repoId = repoOnInternet(store, 'few1', 'flask', null);
  store.checkRepos([repoId]);
  await settle(clock);
  assert.equal(store.state.findings.length, 2);
  // the new check finds one CVE only
  sw.set([
    sbomOf('few1', ['pkg:npm/left-pad@1.0.0']),
    osvVulns(['GHSA-one']),
    osvDetails({ 'GHSA-one': advisory('GHSA-one', ['CVE-2024-0101'], 'npm', 'left-pad', '2.0.0') }),
  ]);
  store.checkRepos([repoId]);
  await settle(clock);
  const repo = store.state.drawing.systems.find((s) => s.id === repoId);
  assert.deepEqual(repo.repo.cves, [['CVE-2024-0101', 'left-pad', '1.0.0', '2.0.0']]);
  assert.equal(store.state.findings.length, 1, 'the old CVE is taken away');
  assert.equal(store.state.findings[0].cve, 'CVE-2024-0101');
});

test('a failed new check keeps the old CVEs and says why', async () => {
  // The first check is partial at GitHub itself (the file list was cut
  // short), so the state is not kept in the session and the second check
  // asks GitHub again. The second check fails there, and the old result
  // stays.
  const sha = '0123456789abcdef0123456789abcdef01234567';
  const sw = switchableFetch();
  sw.set([
    (url) =>
      url === 'https://api.github.com/repos/fail1/flask/commits/v1' ? answer(200, sha) : null,
    (url) =>
      url === 'https://api.github.com/repos/fail1/flask/git/trees/' + sha + '?recursive=1'
        ? answer(200, { tree: [treeBlob('package.json')], truncated: true })
        : null,
    (url) =>
      url === 'https://raw.githubusercontent.com/fail1/flask/' + sha + '/package.json'
        ? answer(200, '{"dependencies":{"left-pad":"1.0.0"}}')
        : null,
    osvByPackage({ 'left-pad': ['GHSA-f1'] }),
    osvDetails({
      'GHSA-f1': advisory('GHSA-f1', ['CVE-2024-0101'], 'npm', 'left-pad', '2.0.0'),
    }),
  ]);
  const { store, clock } = repoStore({ fetchOutside: sw.fetch });
  await store.start();
  const repoId = repoOnInternet(store, 'fail1', 'flask', 'v1');
  store.checkRepos([repoId]);
  await settle(clock);
  const before = store.state.drawing.systems.find((s) => s.id === repoId);
  assert.equal(before.repo.status, 'partial');
  assert.deepEqual(before.repo.cves, [['CVE-2024-0101', 'left-pad', '1.0.0', '2.0.0']]);
  assert.equal(store.state.findings.length, 1);
  // the new check fails at GitHub: the commits ask answers no plain sha
  sw.set([
    (url) =>
      url === 'https://api.github.com/repos/fail1/flask/commits/v1'
        ? answer(200, 'nonsense')
        : null,
  ]);
  store.checkRepos([repoId]);
  await settle(clock);
  const after = store.state.drawing.systems.find((s) => s.id === repoId);
  assert.equal(after.repo.status, 'partial', 'the old result stays');
  assert.deepEqual(after.repo.cves, before.repo.cves, 'the old CVEs stay');
  assert.equal(after.repo.checked, before.repo.checked, 'the old check time stays');
  assert.equal(store.state.repoFailed, 'GitHub answered no plain sha.');
  assert.equal(store.state.findings.length, 1, 'the findings stay');
  assert.equal(store.state.systemInfo.get(repoId).state, 'ok');
});

test('stopCheck stops the run and drops its answers', async () => {
  const { store, clock } = repoStore({ fetchOutside: abortingFetch() });
  await store.start();
  const repoId = repoOnInternet(store, 'stop1', 'flask', null);
  store.checkRepos([repoId]);
  await clock.drain();
  assert.ok(store.state.repoCheck);
  store.stopCheck();
  await settle(clock);
  assert.equal(store.state.repoCheck, null);
  const repo = store.state.drawing.systems.find((s) => s.id === repoId);
  assert.equal(repo.repo.status, null, 'nothing was applied');
  assert.deepEqual(repo.repo.cves, []);
  assert.equal(store.state.repoFailed, null, 'a stop is no failure');
  assert.equal(store.state.systemInfo.get(repoId).state, 'unchecked');
  // and the next check can run
  store.checkRepos([repoId]);
  await clock.drain();
  assert.ok(store.state.repoCheck, 'the run started again');
  store.stopCheck();
  await settle(clock);
  assert.equal(store.state.repoCheck, null);
});

test('a system removed meanwhile: its answer is dropped', async () => {
  const gated = gatedFetch([
    sbomOf('drop1', ['pkg:npm/left-pad@1.0.0']),
    osvVulns(['GHSA-a']),
    osvDetails({ 'GHSA-a': advisory('GHSA-a', ['CVE-2024-0101'], 'npm', 'left-pad', '2.0.0') }),
  ]);
  const { store, clock } = repoStore({ fetchOutside: gated.fetch });
  await store.start();
  const repoId = repoOnInternet(store, 'drop1', 'flask', null);
  store.checkRepos([repoId]);
  await clock.drain();
  // the system leaves while the check is in flight
  store.change((d) => removeSystem(d, repoId, null));
  gated.open();
  await settle(clock);
  assert.equal(store.state.drawing.systems.length, 1, 'only the internet stands');
  assert.equal(store.state.repoCheck, null);
  assert.equal(store.state.repoFailed, null);
  assert.equal(store.state.findings.length, 0);
});

test('a changed ref empties the old result', async () => {
  const sw = switchableFetch();
  sw.set([
    sbomOf('ref1', ['pkg:npm/left-pad@1.0.0']),
    osvVulns(['GHSA-a']),
    osvDetails({ 'GHSA-a': advisory('GHSA-a', ['CVE-2024-0101'], 'npm', 'left-pad', '2.0.0') }),
  ]);
  const { store, clock } = repoStore({ fetchOutside: sw.fetch });
  await store.start();
  const repoId = repoOnInternet(store, 'ref1', 'flask', null);
  store.checkRepos([repoId]);
  await settle(clock);
  assert.equal(store.state.findings.length, 1);
  // the ref changes: no CVE of the old version may stay
  store.change((d) => setRepoRef(d, repoId, 'v2'));
  await settle(clock);
  const repo = store.state.drawing.systems.find((s) => s.id === repoId);
  assert.equal(repo.repo.ref, 'v2');
  assert.deepEqual(repo.repo.cves, []);
  assert.equal(repo.repo.status, null);
  assert.equal(repo.repo.checked, null);
  assert.equal(store.state.findings.length, 0);
  assert.equal(store.state.systemInfo.get(repoId).state, 'unchecked');
  assert.equal(store.state.systemInfo.get(repoId).reason, 'It has not been checked yet');
});

test('a late answer for a ref that has changed is dropped', async () => {
  const gated = gatedFetch([
    sbomOf('late1', ['pkg:npm/left-pad@1.0.0']),
    osvVulns(['GHSA-a']),
    osvDetails({ 'GHSA-a': advisory('GHSA-a', ['CVE-2024-0101'], 'npm', 'left-pad', '2.0.0') }),
  ]);
  const { store, clock } = repoStore({ fetchOutside: gated.fetch });
  await store.start();
  const repoId = repoOnInternet(store, 'late1', 'flask', null);
  // the check of "late1/flask" is in flight when the ref changes to v2
  store.checkRepos([repoId]);
  await clock.drain();
  store.change((d) => setRepoRef(d, repoId, 'v2'));
  gated.open();
  await settle(clock);
  const repo = store.state.drawing.systems.find((s) => s.id === repoId);
  assert.equal(repo.repo.ref, 'v2');
  assert.deepEqual(repo.repo.cves, [], 'the answer of the old ref is dropped');
  assert.equal(repo.repo.status, null);
  assert.equal(store.state.findings.length, 0);
  assert.equal(store.state.repoCheck, null);
});

test('a check answer is no step of its own in the undo history', async () => {
  const gated = gatedFetch([
    sbomOf('his1', ['pkg:npm/left-pad@1.0.0']),
    osvVulns(['GHSA-all']),
    osvDetails({ 'GHSA-all': advisory('GHSA-all', ALL_CVES, 'npm', 'left-pad', '2.0.0') }),
  ]);
  const { store, clock } = repoStore({ fetchOutside: gated.fetch });
  await store.start();
  const net = add(emptyDrawing(), 'internet');
  store.change(() => net.drawing);
  const added = addRepoSystem(store.state.drawing, { owner: 'his1', name: 'flask', ref: null });
  const repoId = added.systems[added.systems.length - 1].id;
  store.change(() => connect(added, net.drawing.systems[0].id, repoId).drawing);
  store.checkRepos([repoId]);
  gated.open();
  await settle(clock);
  assert.equal(store.state.canUndo, true, 'the add is still undoable');
  store.undo();
  await settle(clock);
  assert.equal(store.state.drawing.systems.length, 1, 'undo of the add removes the system');
  assert.equal(store.state.repoCheck, null, 'no being checked comes back');
  assert.equal(store.state.findings.length, 0);
  store.redo();
  await settle(clock);
  const repo = store.state.drawing.systems.find((s) => s.id === repoId);
  assert.equal(repo.repo.status, 'ok', 'the answer belongs to the repo and comes back with it');
  assert.equal(store.state.findings.length, 7);
});

test('removing the repo, undo and adding it again give the same numbers', async () => {
  const sw = switchableFetch();
  const rules = [
    sbomOf('rem1', ['pkg:npm/left-pad@1.0.0']),
    osvVulns(['GHSA-rem']),
    osvDetails({
      'GHSA-rem': advisory('GHSA-rem', ['CVE-2024-0101', 'CVE-2024-0102'], 'npm', 'left-pad', '2.0.0'),
    }),
  ];
  sw.set(rules);
  const { store, clock } = repoStore({ fetchOutside: sw.fetch });
  await store.start();
  const repoId = repoOnInternet(store, 'rem1', 'flask', null);
  const out = await ranCheck(rules, [repoEntry('rem1', 'flask', null)]);
  store.addChecked(out.repos, out.advisories);
  await settle(clock);
  assert.equal(store.state.systemInfo.get(repoId).state, 'ok');
  // the numbers as they stand
  const numbers = {
    summary: store.state.summary,
    rows: store.state.findings.map((f) => [
      f.cve,
      f.base,
      f.priority,
      f.days,
      f.triage,
      f.exposed,
      f.held,
      f.value,
      f.epss,
      f.pkg,
      f.also,
    ]),
  };
  assert.equal(numbers.summary.cves, 2);
  // removing it takes its CVEs away
  store.change((d) => removeSystem(d, repoId, null));
  await settle(clock);
  assert.equal(store.state.summary.cves, 0);
  // undo brings the system and its check back: the same numbers as before
  store.undo();
  await settle(clock);
  assert.deepEqual(store.state.summary, numbers.summary);
  assert.deepEqual(
    store.state.findings.map((f) => [
      f.cve,
      f.base,
      f.priority,
      f.days,
      f.triage,
      f.exposed,
      f.held,
      f.value,
      f.epss,
      f.pkg,
      f.also,
    ]),
    numbers.rows
  );
  // removing again, adding it again and putting the same check in: the same
  // numbers once more (the new system may carry another id, the numbers do
  // not; it stands on the internet again, as the first one did)
  store.change((d) => removeSystem(d, repoId, null));
  await settle(clock);
  store.addRepos([{ owner: 'rem1', name: 'flask', ref: null }]);
  const again = store.state.drawing;
  const newId = again.systems[again.systems.length - 1].id;
  store.change((d) => connect(d, d.systems[0].id, newId).drawing);
  const out2 = await ranCheck(rules, [repoEntry('rem1', 'flask', null)]);
  store.addChecked(out2.repos, out2.advisories);
  await settle(clock);
  assert.deepEqual(store.state.summary, numbers.summary);
  assert.equal(store.state.findings.length, 2);
});

test('the ids are asked again whenever the page starts', async () => {
  const storage = makeStorage();
  // the first page: the repo checked
  const sw = switchableFetch();
  sw.set([
    sbomOf('start1', ['pkg:npm/left-pad@1.0.0']),
    osvVulns(['GHSA-start']),
    osvDetails({
      'GHSA-start': advisory('GHSA-start', ['CVE-2024-0101', 'CVE-2024-0102'], 'npm', 'left-pad', '2.0.0'),
    }),
  ]);
  const clock1 = makeClock();
  const store1 = createStore({
    api: makeApi(),
    storage,
    delay: 300,
    onChange: () => {},
    fetchOutside: sw.fetch,
    setTimeout: clock1.setTimeout,
    clearTimeout: clock1.clearTimeout,
  });
  await store1.start();
  const repoId = repoOnInternet(store1, 'start1', 'flask', null);
  store1.checkRepos([repoId]);
  await settle(clock1);
  const ids = store1.state.drawing.systems.find((s) => s.id === repoId).repo.cves.map((r) => r[0]);
  assert.equal(ids.length, 2);
  // the second page on the same saved drawing: the ids are asked again
  const api2 = makeApi();
  const clock2 = makeClock();
  const store2 = createStore({
    api: api2,
    storage,
    delay: 300,
    onChange: () => {},
    setTimeout: clock2.setTimeout,
    clearTimeout: clock2.clearTimeout,
  });
  await store2.start();
  await settle(clock2);
  const scoreCall = api2.calls.find((c) => c.ids);
  assert.ok(scoreCall, 'the score was asked');
  assert.deepEqual([...scoreCall.ids].sort(), [...ids].sort());
  assert.equal(store2.state.systemInfo.get(repoId).state, 'ok');
  assert.equal(store2.state.findings.length, 2);
});

test('addChecked renews the repos that are there and adds the others', async () => {
  const { store, clock } = makeStore();
  await store.start();
  const net = add(emptyDrawing(), 'internet');
  store.change(() => net.drawing);
  store.addRepos([
    { owner: 'ren1', name: 'app', ref: null },
    { owner: 'ren1', name: 'app', ref: 'v2' }, // the same repo, another ref
  ]);
  const out = await ranCheck(
    [
      sbomOf('ren1', ['pkg:npm/left-pad@1.0.0']),
      sbomOf('ren2', ['pkg:npm/left-pad@1.0.0']),
      osvVulns(['GHSA-a']),
      osvDetails({
        'GHSA-a': advisory('GHSA-a', ['CVE-2024-0101'], 'npm', 'left-pad', '2.0.0'),
      }),
    ],
    [repoEntry('ren1', 'app', null), repoEntry('ren2', 'new', null)]
  );
  store.addChecked(out.repos, out.advisories);
  await settle(clock);
  // the first system is renewed
  const first = store.state.drawing.systems.find((s) => s.repo && s.repo.ref === null);
  assert.equal(first.repo.owner, 'ren1');
  assert.equal(first.repo.status, 'ok');
  assert.deepEqual(first.repo.cves, [['CVE-2024-0101', 'left-pad', '1.0.0', '2.0.0']]);
  // the asked repo that was not there became a system of its own
  const second = store.state.drawing.systems.find((s) => s.repo && s.repo.owner === 'ren2');
  assert.ok(second, 'ren2/new was added');
  assert.equal(second.repo.status, 'ok');
  // the ref variant stands untouched: not checked yet
  const third = store.state.drawing.systems.find((s) => s.repo && s.repo.ref === 'v2');
  assert.ok(third);
  assert.equal(third.repo.status, null);
  assert.equal(store.state.systemInfo.get(third.id).state, 'unchecked');
  assert.equal(store.state.findings.length, 2, 'one row per system');
  assert.equal(store.state.summary.cves, 1, 'the same CVE counts once');
});

// ---------------------------------------------------------------------------
// a full storage, and names such as constructor
// ---------------------------------------------------------------------------

test('a full storage loses nothing on screen', async () => {
  const storage = {
    getItem: () => null,
    setItem: () => {
      throw new Error('The storage is full.');
    },
    removeItem: () => {},
  };
  const clock = makeClock();
  const store = createStore({
    api: makeApi(),
    storage,
    delay: 300,
    onChange: () => {},
    setTimeout: clock.setTimeout,
    clearTimeout: clock.clearTimeout,
  });
  await store.start();
  store.addRepos([{ owner: 'full1', name: 'flask', ref: null }]);
  assert.equal(store.state.drawing.systems.length, 2, 'the repo and the internet stand on screen');
  assert.equal(store.state.systemInfo.get('t1').state, 'unchecked');
  assert.equal(store.state.canUndo, true);
  store.undo();
  assert.equal(store.state.drawing.systems.length, 0);
  store.redo();
  assert.equal(store.state.drawing.systems.length, 2);
});

test('names such as constructor stay plain text in the store', async () => {
  const { store, clock } = makeStore();
  await store.start();
  store.addRepos([{ owner: 'constructor', name: 'constructor', ref: null }]);
  await settle(clock);
  const system = store.state.drawing.systems[0];
  assert.equal(system.repo.owner, 'constructor');
  assert.equal(system.repo.name, 'constructor');
  assert.equal(system.name, 'constructor');
  assert.equal({}.polluted, undefined);
  // the saved file holds them as text, and reads back
  const text = toFile(store.state.drawing);
  assert.ok(text.includes('"constructor"'));
  const back = fromFile(text);
  assert.equal(back.drawing.systems[0].repo.owner, 'constructor');
  assert.equal(back.drawing.systems[0].repo.name, 'constructor');
  assert.deepEqual(back.notes, []);
});
// ---------------------------------------------------------------------------
// the same first update everywhere, and nothing lost
// ---------------------------------------------------------------------------

test('the first update is chosen by priority, the same one "Your list" names', async () => {
  // aaa clears three CVEs of low priority, zzz clears the one attacked CVE
  const rules = (owner) => [
    sbomOf(owner, ['pkg:npm/aaa@1.0.0', 'pkg:npm/zzz@1.0.0']),
    osvByPackage({ aaa: ['GHSA-low'], zzz: ['GHSA-top'] }),
    osvDetails({
      'GHSA-low': advisory(
        'GHSA-low',
        ['CVE-2024-0104', 'CVE-2024-0105', 'CVE-2024-0106'],
        'npm',
        'aaa',
        '2.0.0'
      ),
      'GHSA-top': advisory('GHSA-top', ['CVE-2024-0101'], 'npm', 'zzz', '3.0.0'),
    }),
  ];
  const want = { name: 'zzz', version: '1.0.0', to: '3.0.0', clears: 1 };
  const sw = switchableFetch();
  sw.set(rules('stp1'));
  const { store, clock } = repoStore({ fetchOutside: sw.fetch });
  await store.start();
  const repoId = repoOnInternet(store, 'stp1', 'flask', null);
  store.checkRepos([repoId]);
  await settle(clock);
  assert.deepEqual(store.state.drawing.systems.find((s) => s.id === repoId).repo.step, want);

  // the results of "Your list", put into the drawing with their priorities
  const out = await ranCheck(rules('stp2'), [repoEntry('stp2', 'flask', null)]);
  const priorityOf = (cve) =>
    resultFor(cve, { cvss_threshold: 6.0, epss_threshold: 0.2 }).priority;
  const rows = Object.keys(TABLE).map((cve) => ({ cve, priority: priorityOf(cve) }));
  const listStep = repoModel(out, rows).entries[0].step;
  assert.equal(listStep.name, 'zzz');
  store.addChecked(out.repos, out.advisories, priorityOf);
  await settle(clock);
  const added = store.state.drawing.systems.find((s) => s.repo && s.repo.owner === 'stp2');
  assert.deepEqual(added.repo.step, want);
});

test('when the data gives no answer the repo says so, and retry asks again', async () => {
  const api = makeApi();
  const score = api.score;
  let down = true;
  api.score = async (ids, thresholds) => {
    if (down) throw new Error('no data');
    return score(ids, thresholds);
  };
  const { store, clock } = repoStore({ api });
  await store.start();
  const rules = [
    sbomOf('dwn1', ['pkg:npm/left-pad@1.0.0']),
    osvVulns(['GHSA-dwn']),
    osvDetails({ 'GHSA-dwn': advisory('GHSA-dwn', ['CVE-2024-0101'], 'npm', 'left-pad', '2.0.0') }),
  ];
  const out = await ranCheck(rules, [repoEntry('dwn1', 'flask', null)]);
  store.addChecked(out.repos, out.advisories);
  await settle(clock);
  const id = store.state.drawing.systems[0].id;
  assert.equal(store.state.systemInfo.get(id).state, 'failed');
  assert.equal(store.state.summary.systems.failed, 1);
  assert.equal(tileStateText(store.state.systemInfo.get(id), {}), 'could not be checked');
  down = false;
  store.retry();
  await settle(clock);
  assert.equal(store.state.systemInfo.get(id).state, 'ok');
  assert.equal(store.state.findings.length, 1);
});

test('undo and redo of another change keep the check of a repo', async () => {
  const sw = switchableFetch();
  sw.set([
    sbomOf('und1', ['pkg:npm/left-pad@1.0.0']),
    osvVulns(['GHSA-und']),
    osvDetails({ 'GHSA-und': advisory('GHSA-und', ['CVE-2024-0101'], 'npm', 'left-pad', '2.0.0') }),
  ]);
  const { store, clock } = repoStore({ fetchOutside: sw.fetch });
  await store.start();
  const repoId = repoOnInternet(store, 'und1', 'flask', null);
  store.change((d) => addSystem(d, 'webapp', { name: 'other' }));
  store.checkRepos([repoId]);
  await settle(clock);
  assert.equal(store.state.findings.length, 1);
  store.undo();
  await settle(clock);
  assert.equal(store.state.drawing.systems.some((s) => s.name === 'other'), false);
  assert.equal(store.state.systemInfo.get(repoId).state, 'ok', 'still checked');
  assert.equal(store.state.findings.length, 1, 'its CVE is still there');
  store.redo();
  await settle(clock);
  assert.equal(store.state.findings.length, 1);
});

test('the hourly limit of GitHub never takes the CVEs of an older check away', async () => {
  const rules = [
    sbomOf('lim1', ['pkg:npm/left-pad@1.0.0']),
    osvVulns(['GHSA-lim']),
    osvDetails({ 'GHSA-lim': advisory('GHSA-lim', ['CVE-2024-0101'], 'npm', 'left-pad', '2.0.0') }),
  ];
  const { store, clock } = repoStore();
  await store.start();
  const out = await ranCheck(rules, [repoEntry('lim1', 'flask', null)]);
  store.addChecked(out.repos, out.advisories);
  await settle(clock);
  const limited = { ...out.repos[0], status: 'limit', findings: [], packages: [] };
  store.addChecked([limited], new Map());
  await settle(clock);
  assert.equal(store.state.drawing.systems[0].repo.status, 'ok');
  assert.equal(store.state.findings.length, 1);
});

test('an added repo stands on the internet, so its CVEs keep the priority of the data', async () => {
  const rules = (owner) => [
    sbomOf(owner, ['pkg:npm/left-pad@1.0.0']),
    osvVulns(['GHSA-net']),
    osvDetails({ 'GHSA-net': advisory('GHSA-net', ALL_CVES, 'npm', 'left-pad', '2.0.0') }),
  ];
  const limits = { cvss_threshold: 6.0, epss_threshold: 0.2 };
  const same = (store, id) => {
    const own = store.state.findings.filter((f) => f.system === id);
    assert.equal(own.length, ALL_CVES.length);
    for (const f of own) assert.equal(f.priority, resultFor(f.cve, limits).priority, f.cve);
  };
  // added by its address, with another system there already, then checked
  const sw = switchableFetch();
  sw.set(rules('net1'));
  const { store, clock } = repoStore({ fetchOutside: sw.fetch });
  await store.start();
  const net = add(emptyDrawing(), 'internet');
  store.change(() => net.drawing);
  store.addRepos([{ owner: 'net1', name: 'flask', ref: null }]);
  const one = store.state.drawing.systems.find((s) => s.repo).id;
  store.checkRepos([one]);
  await settle(clock);
  same(store, one);
  // added from the results of "Your list"
  const out = await ranCheck(rules('net2'), [repoEntry('net2', 'flask', null)]);
  store.addChecked(out.repos, out.advisories);
  await settle(clock);
  same(store, store.state.drawing.systems.find((s) => s.repo && s.repo.owner === 'net2').id);
  assert.equal(store.state.drawing.systems.filter((s) => s.kind === 'internet').length, 1);
});

test('a repo asked for while a check runs is checked right after it, unless the check is stopped', async () => {
  for (const stop of [false, true]) {
    const owner = stop ? 'que2' : 'que1';
    const sw = switchableFetch();
    sw.set([sbomOf(owner, ['pkg:npm/left-pad@1.0.0']), osvVulns([]), osvDetails({})]);
    const { store, clock } = repoStore({ fetchOutside: sw.fetch });
    await store.start();
    store.addRepos([{ owner, name: 'first', ref: null }]);
    store.addRepos([{ owner, name: 'second', ref: null }]);
    const [first, second] = store.state.drawing.systems.filter((s) => s.repo).map((s) => s.id);
    store.checkRepos([first]);
    store.checkRepos([first, second]);
    assert.deepEqual(store.state.repoCheck.ids, [first], 'one check at a time');
    if (stop) store.stopCheck();
    await settle(clock);
    const checked = store.state.drawing.systems.filter((s) => s.repo && s.repo.checked).map((s) => s.id);
    assert.deepEqual(checked, stop ? [] : [first, second]);
    assert.equal(store.state.repoCheck, null);
  }
});

test('a ref that GitHub could not have never enters the drawing', () => {
  const drawing = addRepoSystem(emptyDrawing(), { owner: 'odd1', name: 'flask', ref: 'v1' });
  const id = drawing.systems[0].id;
  for (const ref of ['my tag', 'a..b', 'x@y z', '']) {
    assert.equal(setRepoRef(drawing, id, ref), drawing, JSON.stringify(ref));
  }
  // the same state of the same repo twice
  const two = addRepoSystem(drawing, { owner: 'odd1', name: 'flask', ref: 'v2' });
  assert.equal(setRepoRef(two, id, 'v2'), two);
  // what does enter is read back from the saved drawing
  const changed = setRepoRef(drawing, id, 'release/2.0');
  assert.equal(fromFile(toFile(changed)).drawing.systems[0].repo.ref, 'release/2.0');
  assert.equal(addRepoSystem(emptyDrawing(), { owner: 'odd 1', name: 'flask', ref: null }), null);
});
