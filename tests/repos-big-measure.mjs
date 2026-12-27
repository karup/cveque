// The 12,000 CVE measurement of task 104: the Linux kernel at v6.1 through
// the whole path of "Your list", on a hand-made set of that size, in node.
// The set is built in memory (the builders of the local tests): 12,000 CVEs
// in scores.bin, the product file of linux:linux_kernel with a row for every
// one of them, and the files beside them. The page side is the real client
// (createLocalApi) over the real worker core (createWorker), so the measure
// runs the same code the page runs: the lookup of the product, the rows of
// the project itself, and api.score, which splits its asks at the limit of
// the set. It never touches the network.
//
//   node tests/repos-big-measure.mjs
//
// It prints the time of every step and the number of asks of the score.
import { performance } from 'node:perf_hooks';
import {
  buildScores,
  buildNames,
  buildWeakness,
  buildIndex,
  memoryServer,
  sha256Hex,
  NO_EPSS,
  NO_PERCENTILE,
  NO_NAME,
} from './fixtures/local/bins.mjs';
import { createWorker, splitAnswer, toWireError } from '../site/local/worker.js';
import { createLocalApi } from '../site/local.js';
import { productAsks, withProducts } from '../site/repos/product.js';
import { mergeRepos } from '../site/repos/fix.js';

const CVE_COUNT = 12000;
const BASE = 'https://big.test/';

const NAMES = {
  scores: 'scores.0123456789abcdef.bin',
  namesBin: 'names.1111111111111111.bin',
  namesTxt: 'names.2222222222222222.txt',
  weakness: 'weakness.3333333333333333.bin',
  kev: 'kev.4444444444444444.json',
  products: 'products.5555555555555555.txt',
  environment: 'environment.6666666666666666.json',
};

// The product of the measurement, in the shape of the environment data, with
// the repos and the tag prefix the data names (task 102).
const PRODUCTS = [
  {
    id: 'linux_kernel',
    name: 'Linux Kernel',
    role: 'kernel',
    cpe: ['linux:linux_kernel'],
    repos: ['torvalds/linux'],
    repo_tags: ['v'],
  },
];

const ENVIRONMENT = {
  decision: { rows: [] },
  weakness_groups: [],
  entities: [],
  products: PRODUCTS,
  parsers: [],
  layouts: null,
  does: null,
};

function jsonBytes(value) {
  return new TextEncoder().encode(JSON.stringify(value));
}

async function bucketOf(productId) {
  const digest = await globalThis.crypto.subtle.digest('SHA-1', new TextEncoder().encode(productId));
  let hex = '';
  for (const byte of new Uint8Array(digest)) hex += byte.toString(16).padStart(2, '0');
  return hex.slice(0, 2);
}

// The CVE ids of the set, in the ascending text order scores.bin holds: one
// year, numbers from 10000 up, so every id has five digits and the order of
// the numbers is the order of the texts.
function idsOf(count) {
  const out = [];
  for (let i = 0; i < count; i += 1) out.push('CVE-2024-' + (10000 + i));
  return out;
}

// The rows of scores.bin: the first 120 on the CISA list (the KEV flag, so
// they rank and read as attacked), the next 240 severe and likely, the rest
// plain; the CVSS and the EPSS walk with the index so the ranking has
// something to order.
function scoreRowsOf(ids) {
  return ids.map((id, i) => {
    const priority = i < 120 ? 0 : i < 360 ? 1 : 4;
    return {
      year: 2024,
      number: 10000 + i,
      priority,
      cvss10: priority === 0 ? 98 : priority === 1 ? 85 : 40 + (i % 30),
      cvssVersion: 31,
      epss100000: priority === 0 ? 90000 - i : priority === 1 ? 50000 - i : 1000 + (i % 5000),
      percentile10000: 5000 + (i % 4000),
      flags: i < 120 ? 1 : 0,
    };
  });
}

// The product file: one row per CVE, without bounds, so every CVE of the
// kernel stands at v6.1 as a row of the project itself.
function kernelRowsOf(ids) {
  return ids.map((cve) => ({
    cve,
    version: '',
    version_update: '',
    start: '',
    start_incl: false,
    end: '',
    end_incl: false,
    platform: false,
  }));
}

async function makeBigSet() {
  const ids = idsOf(CVE_COUNT);
  const bucket = await bucketOf('linux:linux_kernel');
  const kernelName = 'p/' + bucket + '.9999999999999999.json';
  // the first 120 CVEs stand on the CISA list, so the ranking has attacked
  // ones, as the real sets have
  const kev = {};
  for (let i = 0; i < 120; i += 1) {
    kev[ids[i]] = { added: '2024-01-01', due: '2024-01-22', ransomware: false, name: 'Kernel flaw' };
  }
  const data = {
    [NAMES.scores]: buildScores(scoreRowsOf(ids)),
    [NAMES.namesBin]: buildNames(ids.map(() => 0)),
    [NAMES.namesTxt]: new TextEncoder().encode('linux\tkernel\n'),
    [NAMES.weakness]: buildWeakness(ids.map(() => 0)),
    [NAMES.kev]: jsonBytes(kev),
    [NAMES.products]: new TextEncoder().encode('linux:linux_kernel\t' + CVE_COUNT + '\n'),
    [NAMES.environment]: jsonBytes(ENVIRONMENT),
    [kernelName]: jsonBytes({ 'linux:linux_kernel': kernelRowsOf(ids) }),
  };
  const indexFiles = {};
  for (const [name, bytes] of Object.entries(data)) {
    indexFiles[name] = { bytes: bytes.length, sha256: await sha256Hex(bytes) };
  }
  const files = new Map();
  files.set('index.json', buildIndex(indexFiles, { counts: { cves: CVE_COUNT, epss: 0, kev: 0, products: 1, without_products: 0 } }));
  for (const [name, bytes] of Object.entries(data)) files.set(name, bytes);
  return { server: memoryServer(files), ids };
}

// The worker of the page, over the real core: the adapter speaks the wire of
// site/local.js (postMessage, message events, the parts of a big answer) and
// counts every ask, so the split of api.score can be proved.
function countingFactory(server, counts) {
  return () => {
    // the address of the set is the one of the in-memory server; the address
    // the client holds is a path of the page and means nothing here
    const core = createWorker({ fetch: server.fetch, baseUrl: BASE });
    const listeners = new Map();
    const emit = (wire) => {
      for (const fn of listeners.get('message') || []) fn({ data: wire });
    };
    return {
      postMessage(message) {
        const { id, fn, args } = message || {};
        if (typeof id !== 'number' || typeof fn !== 'string') return;
        counts[fn] = (counts[fn] || 0) + 1;
        core.dispatch(fn, args).then(
          (data) => {
            for (const wire of splitAnswer(id, data)) emit(wire);
          },
          (err) => emit({ id, ok: false, error: toWireError(err) })
        );
      },
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, []);
        listeners.get(type).push(fn);
      },
      removeEventListener(type, fn) {
        const list = listeners.get(type) || [];
        const at = list.indexOf(fn);
        if (at !== -1) list.splice(at, 1);
      },
      terminate() {
        listeners.clear();
      },
    };
  };
}

const ms = (t0, t1) => (t1 - t0).toFixed(1) + ' ms';
const kb = (n) => Math.round(n / 1024) + ' KB';

const { server, ids } = await makeBigSet();
const counts = {};
const api = createLocalApi({ baseUrl: 'data/', makeWorker: countingFactory(server, counts) });

// the load of the visit: the health and the meta, as boot() does
const tBoot0 = performance.now();
const health = await api.getHealth();
const meta = await api.getMeta();
const tBoot1 = performance.now();
console.log('set: ' + CVE_COUNT + ' CVEs, the product linux:linux_kernel with a row for every one');
console.log('boot (health + meta): ' + ms(tBoot0, tBoot1) + ', status ' + health.status + ', max_cves ' + meta.limits.max_cves);

// the check of the repo: one result of torvalds/linux@v6.1, as ask.js gives
// it (the packages of the check stand for themselves here: no finding)
const repoResult = {
  key: 'torvalds/linux@v6.1',
  owner: 'torvalds',
  name: 'linux',
  ref: 'v6.1',
  status: 'ok',
  packages: [],
  noVersion: 0,
  notes: [],
  limitUntil: null,
  findings: [],
};

// the asks of the product, as productAsks gives them from the data
const asks = productAsks([repoResult], PRODUCTS);
if (asks.length !== 1) {
  console.error('the product asks are wrong: ' + JSON.stringify(asks));
  process.exit(1);
}

// the lookup of the product, the step the page runs between the answer of
// the ask and the ranking
const tLookup0 = performance.now();
const answer = await api.lookup(asks, { facts: false, thresholds: { cvss_threshold: meta.defaults.cvss_threshold, epss_threshold: meta.defaults.epss_threshold } });
const tLookup1 = performance.now();
const entry = answer.systems[0];
console.log('lookup of the product: ' + ms(tLookup0, tLookup1) + ', affected ' + entry.affected.length + ', maybe ' + entry.maybe.length + ', results ' + answer.results.length);

// the check that carries the product, and the CVEs that join the ranking
const check = withProducts({ repos: [repoResult], advisories: new Map() }, PRODUCTS, answer);
const product = check.repos[0].product;
const ranked = [...mergeRepos(check.repos, check.advisories).keys()];
const tRows1 = performance.now();
console.log('withProducts + the rows of the project itself: ' + ms(tLookup1, tRows1) + ', product rows ' + (product.sure ? product.sure.length : 0) + ', CVEs to rank ' + ranked.length);

// the ranking: api.score splits its asks at the limit of the set
const tScore0 = performance.now();
const scored = await api.score(ranked, { cvss_threshold: meta.defaults.cvss_threshold, epss_threshold: meta.defaults.epss_threshold }, { maxPerRequest: meta.limits.max_cves });
const tScore1 = performance.now();
console.log('score of ' + ranked.length + ' CVEs: ' + ms(tScore0, tScore1) + ', rows back ' + scored.results.length + ', asks ' + (counts.score || 0) + ' (the limit is ' + meta.limits.max_cves + ', so the split is ' + Math.ceil(ranked.length / meta.limits.max_cves) + ')');
console.log('summary: ' + JSON.stringify(scored.summary));

const tEnd = performance.now();
console.log('the whole path (lookup + rows + score): ' + ms(tLookup0, tEnd));
if (scored.results.length !== ranked.length) {
  console.error('the score lost rows: ' + scored.results.length + ' of ' + ranked.length);
  process.exit(1);
}
if ((counts.score || 0) !== Math.ceil(ranked.length / meta.limits.max_cves)) {
  console.error('the score did not split its asks: ' + (counts.score || 0));
  process.exit(1);
}
console.log('the 12,000 CVEs work: the score split its asks and every CVE came back.');
