// The product a repo is, in the store of the environment page: a fake api (a
// lookup and a score over one table) and a fake fetch (the asks of
// site/repos/ask.js), so no test touches the network. The data of the day
// names the repos that are a product: the mock environment with "repos" and
// "repo_tags" added to two of its products. Every repo here has its own
// owner: ask.js keeps the states it has asked in the session.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createStore, STORAGE_KEY } from '../site/env/store.js';
import { addSystem, addRepoSystem, connect, removeSystem, emptyDrawing } from '../site/env/graph.js';
import { checkRepos } from '../site/repos/ask.js';
import { prioritize } from '../site/local/rules.js';

const base = JSON.parse(readFileSync(new URL('../mock/environment.json', import.meta.url), 'utf8'));

// The environment of the tests: the mock one with the two fields of the data
// on two products. php names the repo that is a product; openssl names two.
const environment = {
  ...base,
  products: base.products.map((p) => {
    if (p.id === 'php') return { ...p, repos: ['php/php-src'], repo_tags: ['php-'] };
    if (p.id === 'openssl') return { ...p, repos: ['twn/app', 'twn/lib'], repo_tags: ['v'] };
    return p;
  }),
};

// The facts of every CVE the tests name, in the shape the worker answers.
const TABLE = {
  'CVE-2024-0201': { cvss: 8.6, epss: 0.4 },
  'CVE-2024-0202': { cvss: 9.8, epss: 0.9, kev: true },
  'CVE-2024-0203': { cvss: 6.1, epss: 0.05 },
  'CVE-2024-0204': { cvss: 5.5, epss: 0.1 },
  'CVE-2024-0301': { cvss: 8.1, epss: 0.55 },
  'CVE-2024-0401': { cvss: 7.2, epss: 0.05 },
  'CVE-2024-0402': { cvss: 5.5, epss: null },
};

// The products the fake lookup knows: php with the CVEs of the tests,
// openssl for the two repos of one product.
const LOOKUP = {
  'php:php': {
    latest: '8.4.0',
    vendor: 'php',
    product: 'php',
    cves: [
      { cve: 'CVE-2024-0201', fixed: '8.3.1', repaired: { update: true, near: false } },
      { cve: 'CVE-2024-0202', fixed: null },
      { cve: 'CVE-2024-0203', fixed: '8.3.0' },
      { cve: 'CVE-2024-0204', maybe: 'platform' },
    ],
  },
  'openssl:openssl': {
    latest: '3.0.15',
    vendor: 'openssl',
    product: 'openssl',
    cves: [
      { cve: 'CVE-2024-0401', fixed: '3.0.15' },
      { cve: 'CVE-2024-0402', maybe: 'version' },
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
  const named = prioritize(row.kev || false, false, row.cvss, row.epss, limits.cvss_threshold, limits.epss_threshold);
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
    facts: {
      kev: !!row.kev,
      automatable: row.cvss >= 7.5,
      impact: row.cvss >= 9 ? 'total' : 'partial',
      estimated: [],
      network: true,
      weakness: null,
      exploit: null,
    },
  };
}

// The fake api: the lookup answers from LOOKUP (a system without a version
// gets every CVE as a maybe, as the data says), the score from TABLE; a test
// makes a ref fail or hang through the knobs. Every call is recorded.
function makeApi() {
  const calls = [];
  const deferred = new Map();
  const knobs = { fail: new Set(), hang: new Set() };
  const limitsOf = (thresholds) => thresholds || { cvss_threshold: 6.0, epss_threshold: 0.2 };
  return {
    calls,
    deferred,
    knobs,
    async getEnvironment() {
      return environment;
    },
    async lookup(systems, options) {
      const entry = { systems, options };
      calls.push(entry);
      const hanging = systems.find((s) => knobs.hang.has(s.ref));
      if (hanging) {
        await new Promise((resolve) => {
          deferred.set(hanging.ref, resolve);
        });
      }
      const limits = limitsOf(options && options.thresholds);
      const out = {
        meta: { built_at: '2026-12-21T08:15:10Z', without_products: 100240 },
        systems: [],
        results: [],
      };
      const seen = new Set();
      for (const sys of systems) {
        if (knobs.fail.has(sys.ref)) {
          const err = new Error('The data files could not be loaded. Try again.');
          err.code = 'network';
          throw err;
        }
        const unknown = [];
        const affected = [];
        const maybe = [];
        let notAffected = 0;
        const primaries = new Map();
        for (const pid of sys.products) {
          if (!LOOKUP[pid]) {
            unknown.push(pid);
            continue;
          }
          primaries.set(pid, true);
        }
        for (const primary of primaries.keys()) {
          const data = LOOKUP[primary];
          for (const cve of data.cves) {
            if (cve.maybe) {
              maybe.push({ cve: cve.cve, why: cve.maybe });
              if (!seen.has(cve.cve)) {
                seen.add(cve.cve);
                out.results.push(resultFor(cve.cve, limits));
              }
              continue;
            }
            // no version: the data cannot say, so every CVE is a maybe
            if (sys.version == null) {
              maybe.push({ cve: cve.cve, why: 'version' });
              if (!seen.has(cve.cve)) {
                seen.add(cve.cve);
                out.results.push(resultFor(cve.cve, limits));
              }
              continue;
            }
            if (cve.fixed != null && compareVersions(sys.version, cve.fixed) >= 0) {
              notAffected += 1;
              continue;
            }
            const row = { cve: cve.cve, fixed_in: cve.fixed ?? null };
            if (cve.repaired) row.repaired_by = cve.repaired;
            affected.push(row);
            if (!seen.has(cve.cve)) {
              seen.add(cve.cve);
              out.results.push(resultFor(cve.cve, limits));
            }
          }
        }
        out.systems.push({
          ref: sys.ref,
          unknown_products: unknown,
          not_affected: notAffected,
          update: null,
          affected,
          maybe,
        });
      }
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

function makeStore({ api = makeApi(), storage = makeStorage(), clock = makeClock(), thresholds = null, fetchOutside = null } = {}) {
  const store = createStore({
    api,
    storage,
    thresholds,
    delay: 300,
    onChange: () => {},
    fetchOutside,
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

// addSystem gives a new drawing; this returns the drawing and the new id.
function add(drawing, kind, options) {
  const next = addSystem(drawing, kind, options);
  return { drawing: next, id: next.systems[next.systems.length - 1].id };
}

// A drawing with the internet and the systems given, every one connected to
// it. An entry with a repo becomes a repo system, else an ordinary one.
function wired(entries) {
  const net = add(emptyDrawing(), 'internet');
  let drawing = net.drawing;
  const ids = [];
  for (const entry of entries) {
    const added = entry.repo
      ? addRepoSystem(drawing, { owner: entry.owner, name: entry.name, ref: entry.ref == null ? null : entry.ref })
      : addSystem(drawing, entry.kind, { products: entry.products, version: entry.version });
    const id = added.systems[added.systems.length - 1].id;
    drawing = connect(added, net.id, id).drawing;
    ids.push(id);
  }
  return { drawing, ids };
}

// --- the fake fetch, as tests/env-repo.test.js builds it -------------------

const OSV_QUERY = 'https://api.osv.dev/v1/querybatch';
const OSV_VULNS = 'https://api.osv.dev/v1/vulns/';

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

function switchableFetch() {
  let rules = [];
  const calls = [];
  const fetchFn = async (url, init) => {
    calls.push({ url, init });
    for (const rule of rules) {
      const hit = await rule(url, init, calls.length);
      if (hit) return hit;
    }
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

function treeBlob(path) {
  return { path, type: 'blob', size: 100 };
}

// The OSV answer by question: package name to a list of ids. A question of a
// commit (the project itself) stands under its own key.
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

const noWait = () => Promise.resolve();

// The repo entry ask.js takes, with its key.
function repoEntry(owner, name, ref) {
  const key = ref == null ? owner + '/' + name : owner + '/' + name + '@' + ref;
  return { owner, name, ref: ref == null ? null : ref, key };
}

// A check that already ran, through the fake fetch.
async function ranCheck(rules, entries) {
  const { fetch } = fakeFetchOf(rules);
  return checkRepos(entries, { fetch, sleep: noWait });
}

function fakeFetchOf(rules) {
  const calls = [];
  const fetchFn = async (url, init) => {
    calls.push({ url, init });
    for (const rule of rules) {
      const hit = await rule(url, init, calls.length);
      if (hit) return hit;
    }
    return answer(404, { message: 'Not found' });
  };
  return { fetch: fetchFn, calls };
}

// ---------------------------------------------------------------------------
// the product of a repo, looked up before and without the repo check
// ---------------------------------------------------------------------------

test('a repo with no tag asks without a version and gets every CVE as a maybe', async () => {
  const api = makeApi();
  const { store, clock } = makeStore({ api });
  await store.start();
  const { drawing, ids } = wired([{ repo: true, owner: 'php', name: 'php-src', ref: null }]);
  store.change(() => drawing);
  await settle(clock);
  const repoId = ids[0];
  // the lookup asked with the names of the product and no version
  const lookupCalls = api.calls.filter((c) => c.systems);
  assert.equal(lookupCalls.length, 1);
  assert.deepEqual(lookupCalls[0].systems, [{ ref: repoId, products: ['php:php'], version: null }]);
  // every CVE of the product is a maybe, with the project itself as the package
  assert.equal(store.state.findings.length, 0);
  assert.equal(store.state.unsure.length, 4);
  for (const row of store.state.unsure) {
    assert.equal(row.system, repoId);
    assert.equal(row.sure, false);
    assert.equal(row.pkg, '');
    assert.equal(row.also, 0);
    assert.ok(row.why === 'version' || row.why === 'platform', row.why);
  }
  assert.equal(store.state.unsure.filter((f) => f.why === 'version').length, 3);
  assert.equal(store.state.unsure.filter((f) => f.why === 'platform').length, 1);
  // the repo itself was never checked: its state and reason stay, and the
  // product's findings are there all the same
  const info = store.state.systemInfo.get(repoId);
  assert.equal(info.state, 'unchecked');
  assert.equal(info.reason, 'It has not been checked yet');
  assert.equal(info.repo, true);
  assert.deepEqual(info.product, { id: 'php', name: 'PHP', version: null, state: 'ok' });
  assert.equal(store.state.summary.systems.unchecked, 1);
  assert.equal(store.state.summary.unsure, 4);
});

test('a repo with a tag asks with the version the tag holds and gets the certain CVEs', async () => {
  const api = makeApi();
  const { store, clock } = makeStore({ api });
  await store.start();
  const { drawing, ids } = wired([{ repo: true, owner: 'php', name: 'php-src', ref: 'php-8.3.0' }]);
  store.change(() => drawing);
  await settle(clock);
  const repoId = ids[0];
  const lookupCalls = api.calls.filter((c) => c.systems);
  assert.deepEqual(lookupCalls[0].systems, [{ ref: repoId, products: ['php:php'], version: '8.3.0' }]);
  // the certain ones are findings with the project itself as the package
  const sure = store.state.findings.filter((f) => f.system === repoId);
  assert.deepEqual(sure.map((f) => f.cve).sort(), ['CVE-2024-0201', 'CVE-2024-0202']);
  for (const row of sure) {
    assert.equal(row.pkg, '');
    assert.equal(row.also, 0);
  }
  // fixedIn and repairedBy are filled as for any system
  assert.equal(store.state.fixedIn.get(repoId + '\u0000' + 'CVE-2024-0201'), '8.3.1');
  assert.equal(store.state.fixedIn.get(repoId + '\u0000' + 'CVE-2024-0202'), null);
  assert.deepEqual(store.state.repairedBy.get(repoId + '\u0000' + 'CVE-2024-0201'), { update: true, near: false });
  // the maybe keeps its doubt, and the CVE fixed at the version is not affected
  const hand = store.state.unsure.find((f) => f.system === repoId);
  assert.equal(hand.cve, 'CVE-2024-0204');
  assert.equal(hand.why, 'platform');
  assert.equal(store.state.summary.not_affected, 1);
  const info = store.state.systemInfo.get(repoId);
  assert.deepEqual(info.product, { id: 'php', name: 'PHP', version: '8.3.0', state: 'ok' });
});

test('a CVE on both sides stands once and takes the fixed of the lookup when its own is none', async () => {
  // the repo check finds CVE-2024-0201 in a package, with no fixed version;
  // the product lookup holds the same CVE with a fixed one
  const sha = '0123456789abcdef0123456789abcdef01234567';
  const sw = switchableFetch();
  sw.set([
    (url) =>
      url === 'https://api.github.com/repos/php/php-src/commits/php-8.3.0' ? answer(200, sha) : null,
    (url) =>
      url === 'https://api.github.com/repos/php/php-src/git/trees/' + sha + '?recursive=1'
        ? answer(200, { tree: [treeBlob('package.json')], truncated: false })
        : null,
    (url) =>
      url === 'https://raw.githubusercontent.com/php/php-src/' + sha + '/package.json'
        ? answer(200, '{"dependencies":{"left-pad":"1.0.0"}}')
        : null,
    osvByPackage({ 'left-pad': ['GHSA-both'] }),
    osvDetails({ 'GHSA-both': advisory('GHSA-both', ['CVE-2024-0201'], 'npm', 'left-pad', null) }),
  ]);
  const { store, clock } = makeStore({ fetchOutside: sw.fetch });
  await store.start();
  const { drawing, ids } = wired([{ repo: true, owner: 'php', name: 'php-src', ref: 'php-8.3.0' }]);
  store.change(() => drawing);
  const repoId = ids[0];
  store.checkRepos([repoId]);
  await settle(clock);
  // the row of the repo holds the check's CVE, the product adds no second one
  const repo = store.state.drawing.systems.find((s) => s.id === repoId);
  assert.deepEqual(repo.repo.cves, [['CVE-2024-0201', 'left-pad', '1.0.0', null]]);
  const rows = store.state.findings.filter((f) => f.system === repoId && f.cve === 'CVE-2024-0201');
  assert.equal(rows.length, 1, 'one finding for the CVE');
  assert.equal(rows[0].pkg, 'left-pad', 'the row of the check keeps its package');
  // its fixed is the one of the lookup, because the check names none
  assert.equal(store.state.fixedIn.get(repoId + '\u0000' + 'CVE-2024-0201'), '8.3.1');
});

test('a CVE on both sides keeps the fixed of the repo check', async () => {
  // the same, but the check names a fixed version: it stays, the lookup fills
  // nothing over it
  const sha = '0123456789abcdef0123456789abcdef01234567';
  const sw = switchableFetch();
  sw.set([
    (url) =>
      url === 'https://api.github.com/repos/php/php-src/commits/php-8.3.0' ? answer(200, sha) : null,
    (url) =>
      url === 'https://api.github.com/repos/php/php-src/git/trees/' + sha + '?recursive=1'
        ? answer(200, { tree: [treeBlob('package.json')], truncated: false })
        : null,
    (url) =>
      url === 'https://raw.githubusercontent.com/php/php-src/' + sha + '/package.json'
        ? answer(200, '{"dependencies":{"left-pad":"1.0.0"}}')
        : null,
    osvByPackage({ 'left-pad': ['GHSA-both2'] }),
    osvDetails({ 'GHSA-both2': advisory('GHSA-both2', ['CVE-2024-0201'], 'npm', 'left-pad', '2.0.0') }),
  ]);
  const { store, clock } = makeStore({ fetchOutside: sw.fetch });
  await store.start();
  const { drawing, ids } = wired([{ repo: true, owner: 'php', name: 'php-src', ref: 'php-8.3.0' }]);
  store.change(() => drawing);
  const repoId = ids[0];
  store.checkRepos([repoId]);
  await settle(clock);
  const rows = store.state.findings.filter((f) => f.system === repoId && f.cve === 'CVE-2024-0201');
  assert.equal(rows.length, 1);
  assert.equal(rows[0].pkg, 'left-pad');
  assert.equal(store.state.fixedIn.get(repoId + '\u0000' + 'CVE-2024-0201'), '2.0.0');
});

// ---------------------------------------------------------------------------
// the two states stand apart: the lookup and the repo check
// ---------------------------------------------------------------------------

test('the lookup fails while the repo check is fine, and retry asks it again', async () => {
  const sw = switchableFetch();
  sw.set([
    sbomOf('php', ['pkg:npm/left-pad@1.0.0']),
    osvByPackage({ 'left-pad': ['GHSA-r'] }),
    osvDetails({ 'GHSA-r': advisory('GHSA-r', ['CVE-2024-0301'], 'npm', 'left-pad', '2.0.0') }),
  ]);
  const api = makeApi();
  const { store, clock } = makeStore({ api, fetchOutside: sw.fetch });
  await store.start();
  const { drawing, ids } = wired([{ repo: true, owner: 'php', name: 'php-src', ref: null }]);
  store.change(() => drawing);
  const repoId = ids[0];
  api.knobs.fail.add(repoId);
  store.checkRepos([repoId]);
  await settle(clock);
  // the repo check is fine: its state and its CVE stay
  let info = store.state.systemInfo.get(repoId);
  assert.equal(info.state, 'ok');
  assert.equal(info.product.state, 'failed');
  assert.deepEqual(store.state.findings.map((f) => f.cve), ['CVE-2024-0301']);
  assert.equal(store.state.unsure.length, 0);
  // retry looks at the product again, and its findings come
  api.knobs.fail.clear();
  store.retry(repoId);
  await settle(clock);
  info = store.state.systemInfo.get(repoId);
  assert.equal(info.state, 'ok');
  assert.equal(info.product.state, 'ok');
  assert.equal(store.state.unsure.length, 4, 'the maybes of the product, none of the check');
});

test('the repo check fails while the lookup is fine: the info stays unchecked with its reason', async () => {
  // the commits ask of GitHub answers no plain sha: the check fails at once
  const sw = switchableFetch();
  sw.set([
    (url) =>
      url === 'https://api.github.com/repos/php/php-src/commits/v1' ? answer(200, 'nonsense') : null,
  ]);
  const { store, clock } = makeStore({ fetchOutside: sw.fetch });
  await store.start();
  const { drawing, ids } = wired([{ repo: true, owner: 'php', name: 'php-src', ref: 'v1' }]);
  store.change(() => drawing);
  const repoId = ids[0];
  store.checkRepos([repoId]);
  await settle(clock);
  // the repo says it could not be checked, in its own words
  const info = store.state.systemInfo.get(repoId);
  assert.equal(info.state, 'unchecked');
  assert.equal(info.reason, 'GitHub did not answer.');
  // the product was looked up all the same: its maybes stand
  assert.equal(info.product.state, 'ok');
  assert.equal(store.state.findings.length, 0);
  assert.equal(store.state.unsure.length, 4);
  assert.equal(store.state.summary.systems.unchecked, 1);
});

test('a repo removed while the lookup runs: the answer is dropped and the repo asks again when it comes back', async () => {
  const api = makeApi();
  const { store, clock } = makeStore({ api });
  await store.start();
  const { drawing, ids } = wired([{ repo: true, owner: 'php', name: 'php-src', ref: null }]);
  store.change(() => drawing);
  const repoId = ids[0];
  api.knobs.hang.add(repoId);
  await settle(clock);
  assert.equal(store.state.systemInfo.get(repoId).product.state, 'waiting');
  // the system leaves while the lookup is in flight
  store.change((d) => removeSystem(d, repoId, null));
  const resolve = api.deferred.get(repoId);
  api.deferred.delete(repoId);
  api.knobs.hang.delete(repoId);
  resolve();
  await settle(clock);
  assert.equal(store.state.drawing.systems.length, 1, 'only the internet stands');
  assert.equal(store.state.findings.length, 0);
  assert.equal(store.state.unsure.length, 0);
  assert.equal(store.state.systemInfo.has(repoId), false);
  // the answer was dropped, not kept: the repo that comes back asks again
  const back = wired([{ repo: true, owner: 'php', name: 'php-src', ref: null }]);
  store.change(() => back.drawing);
  await settle(clock);
  const lookupCalls = api.calls.filter((c) => c.systems);
  assert.equal(lookupCalls.length, 2);
  assert.equal(store.state.unsure.length, 4, 'the findings are there for the new system');
});

// ---------------------------------------------------------------------------
// two repos of one product, and one answer shared with an ordinary system
// ---------------------------------------------------------------------------

test('two repos of the same product with different tags ask their own versions', async () => {
  const api = makeApi();
  const limits = { cvss_threshold: 8.0, epss_threshold: 0.05 };
  const { store, clock } = makeStore({ api, thresholds: limits });
  await store.start();
  const { drawing, ids } = wired([
    { repo: true, owner: 'twn', name: 'app', ref: 'v3.0.14' },
    { repo: true, owner: 'twn', name: 'lib', ref: 'main' }, // a branch names no version
  ]);
  store.change(() => drawing);
  await settle(clock);
  const [tagged, branch] = ids;
  // one ask, two systems: the tag gives the version, the branch none
  const lookupCalls = api.calls.filter((c) => c.systems);
  assert.equal(lookupCalls.length, 1);
  assert.deepEqual(lookupCalls[0].systems, [
    { ref: tagged, products: ['openssl:openssl'], version: '3.0.14' },
    { ref: branch, products: ['openssl:openssl'], version: null },
  ]);
  // the thresholds went to the lookup, as they go to every one
  assert.deepEqual(lookupCalls[0].options.thresholds, limits);
  // the tagged repo: the CVE fixed above it is certain, the other a maybe
  const sureOfTagged = store.state.findings.filter((f) => f.system === tagged);
  assert.deepEqual(sureOfTagged.map((f) => f.cve), ['CVE-2024-0401']);
  assert.equal(store.state.findings.filter((f) => f.system === branch).length, 0);
  const handOfTagged = store.state.unsure.filter((f) => f.system === tagged);
  assert.deepEqual(handOfTagged.map((f) => f.cve), ['CVE-2024-0402']);
  // the branch repo: both CVEs are maybes
  const handOfBranch = store.state.unsure.filter((f) => f.system === branch);
  assert.deepEqual(handOfBranch.map((f) => f.cve).sort(), ['CVE-2024-0401', 'CVE-2024-0402']);
  // and the product info keeps each version apart
  assert.deepEqual(store.state.systemInfo.get(tagged).product, { id: 'openssl', name: 'OpenSSL', version: '3.0.14', state: 'ok' });
  assert.deepEqual(store.state.systemInfo.get(branch).product, { id: 'openssl', name: 'OpenSSL', version: null, state: 'ok' });
});

test('PHP without a version and php/php-src share one answer', async () => {
  const api = makeApi();
  const { store, clock } = makeStore({ api });
  await store.start();
  const { drawing, ids } = wired([
    { kind: 'webapp', products: ['php:php'], version: null },
    { repo: true, owner: 'php', name: 'php-src', ref: null },
  ]);
  store.change(() => drawing);
  await settle(clock);
  const [plain, repoId] = ids;
  // one ask with both systems: the same names and the same (no) version
  const lookupCalls = api.calls.filter((c) => c.systems);
  assert.equal(lookupCalls.length, 1);
  assert.equal(lookupCalls[0].systems.length, 2);
  // both stand with the four maybes, and only the repo carries a product
  assert.equal(store.state.unsure.length, 8);
  assert.equal(store.state.systemInfo.get(plain).state, 'ok');
  assert.equal(store.state.systemInfo.get(plain).product, undefined);
  assert.deepEqual(store.state.systemInfo.get(repoId).product, { id: 'php', name: 'PHP', version: null, state: 'ok' });
  // another change of the drawing needs no new ask: the answer is kept
  const renamed = {
    ...store.state.drawing,
    systems: store.state.drawing.systems.map((s) => (s.id === plain ? { ...s, name: 'Web' } : s)),
  };
  store.change(() => renamed);
  await settle(clock);
  assert.equal(api.calls.filter((c) => c.systems).length, 1);
});

// ---------------------------------------------------------------------------
// turning the product off, saving and loading, and the rows of the repo
// ---------------------------------------------------------------------------

test('"I don\'t have PHP": removing takes the findings, undo brings them back, and nothing new is stored', async () => {
  const api = makeApi();
  const storage = makeStorage();
  const { store, clock } = makeStore({ api, storage });
  await store.start();
  const { drawing, ids } = wired([{ repo: true, owner: 'php', name: 'php-src', ref: null }]);
  store.change(() => drawing);
  await settle(clock);
  const repoId = ids[0];
  assert.equal(store.state.unsure.length, 4);
  // the saved drawing holds the repo as always, and nothing of the product
  const saved = storage.mem.get(STORAGE_KEY);
  assert.equal(saved.includes('"product"'), false);
  assert.equal(saved.includes('repo_tags'), false);
  // removing the repo takes its findings away
  store.change((d) => removeSystem(d, repoId, null));
  await settle(clock);
  assert.equal(store.state.findings.length, 0);
  assert.equal(store.state.unsure.length, 0);
  assert.equal(store.state.summary.cves, 0);
  assert.equal(store.state.summary.systems.unchecked, 0);
  // undo brings the system and its findings back, and the kept answer needs
  // no new ask
  store.undo();
  await settle(clock);
  assert.equal(store.state.unsure.length, 4);
  assert.equal(api.calls.filter((c) => c.systems).length, 1);
  // a new page on the same saved drawing asks again: the answer is of this
  // browser's session, and the file holds only the repo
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
  assert.equal(api2.calls.filter((c) => c.systems).length, 1);
  assert.equal(store2.state.unsure.length, 4);
});

test('a result that carries a product does not put its CVEs into the repo', async () => {
  // the check of "Your list" may hand a result whose product field holds the
  // CVEs of the product; the store works them out itself, from a fresh answer
  // of the lookup, and the rows of the repo hold the check alone
  const rules = [
    sbomOf('php', ['pkg:npm/left-pad@1.0.0']),
    osvByPackage({ 'left-pad': ['GHSA-x'] }),
    osvDetails({ 'GHSA-x': advisory('GHSA-x', ['CVE-2024-0301'], 'npm', 'left-pad', '2.0.0') }),
  ];
  const out = await ranCheck(rules, [repoEntry('php', 'php-src', null)]);
  const carried = {
    ...out.repos[0],
    product: {
      id: 'php',
      name: 'PHP',
      version: null,
      sure: [{ cve: 'CVE-2024-0201', fixed: '8.3.1' }],
      maybe: ['CVE-2024-0204'],
    },
  };
  const { store, clock } = makeStore();
  await store.start();
  store.addChecked([carried], out.advisories);
  await settle(clock);
  const repo = store.state.drawing.systems.find((s) => s.repo);
  assert.ok(repo, 'the repo of the check is in the drawing');
  // the rows hold the CVE of the check, never the CVEs of the product
  assert.deepEqual(repo.repo.cves, [['CVE-2024-0301', 'left-pad', '1.0.0', '2.0.0']]);
  assert.equal(repo.repo.product, undefined);
  // and the product's CVEs come from the store's own lookup, as maybes
  assert.equal(store.state.findings.some((f) => f.cve === 'CVE-2024-0301'), true);
  assert.equal(store.state.findings.some((f) => f.cve === 'CVE-2024-0201'), false);
  assert.equal(store.state.unsure.some((f) => f.cve === 'CVE-2024-0201'), true);
  assert.equal(store.state.unsure.some((f) => f.cve === 'CVE-2024-0204'), true);
});

test('a repo that is no product never goes to the lookup', async () => {
  const api = makeApi();
  const { store, clock } = makeStore({ api });
  await store.start();
  const { drawing, ids } = wired([{ repo: true, owner: 'me', name: 'flask', ref: null }]);
  store.change(() => drawing);
  await settle(clock);
  const repoId = ids[0];
  assert.equal(api.calls.filter((c) => c.systems).length, 0, 'nothing is asked');
  const info = store.state.systemInfo.get(repoId);
  assert.equal(info.state, 'unchecked');
  assert.equal(info.product, null);
  assert.equal(store.state.findings.length, 0);
  assert.equal(store.state.unsure.length, 0);
});