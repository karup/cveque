// Builds mock/products.json, the data behind GET /api/v1/products and
// POST /api/v1/lookup in the mock.
//
//   node mock/make-products.mjs
//
// About 15 products, named as NVD names (vendor:product), and about 60 CVEs
// with version ranges, so that changing the version of a system changes the
// answer: a CVE is affected while the version is at or after "since" and
// before "fixed". "fixed" is the version that repairs it; null means no fix
// yet. A few CVEs are marked "maybe" (a platform, update or version doubt)
// and a few are in KEV or have no score, so the page shows every state.
//
// The facts of a result are worked out from the score the way the backend
// would: automatable when the score is high, total control at 9 and up. The
// fields the backend is not sure of are named in "estimated".
import { readFileSync, writeFileSync } from 'node:fs';

// The knowledge names some products by more than one NVD name (nginx is
// f5:nginx and f5:nginx_open_source). The lookup must know all of them and
// count each product once, so every product carries its aliases and the data
// is kept under the first name only.
const environment = JSON.parse(
  readFileSync(new URL('./environment.json', import.meta.url), 'utf8')
);
const byCpe = new Map();
for (const product of environment.products) {
  for (const cpe of product.cpe || []) byCpe.set(cpe, product);
}

// One product: the NVD name, the newest version, and its CVEs. Each CVE is
// [id, since, fixed, kind]. kind sets the score and the extras:
//   kev        a known attack, severe and likely
//   high       severe, likely
//   med        middling
//   low        mild
//   blank      no score: check by hand
//   platform / update / version   a maybe, with that doubt
//   local      a flaw that needs someone already on the system
//   sqli       a web filter holds it (CWE-89)
//   unsure     the backend worked automatable and impact out itself
const PRODUCTS = [
  {
    id: 'f5:nginx', vendor: 'f5', product: 'nginx', latest: '1.27.4',
    cves: [
      ['CVE-2024-24242', null, '1.25.4', 'high'],
      ['CVE-2024-31079', null, '1.25.5', 'med'],
      ['CVE-2023-44487', null, '1.25.3', 'kev'],
      ['CVE-2022-41741', null, '1.23.2', 'med'],
      ['CVE-2021-23017', null, '1.21.0', 'high'],
      ['CVE-2019-20372', null, '1.17.7', 'local'],
    ],
  },
  {
    id: 'wordpress:wordpress', vendor: 'wordpress', product: 'wordpress', latest: '6.7.1',
    cves: [
      ['CVE-2024-2389', null, '6.4.3', 'high'],
      ['CVE-2023-39610', null, '6.3.2', 'med'],
      ['CVE-2023-2745', null, '6.2', 'sqli'],
      ['CVE-2022-21661', null, '5.8.3', 'med'],
      ['CVE-2024-2776', null, '6.4.3', 'unsure'],
    ],
  },
  {
    id: 'apache:tomcat', vendor: 'apache', product: 'tomcat', latest: '9.0.99',
    cves: [
      ['CVE-2024-21733', null, '9.0.85', 'high'],
      ['CVE-2023-45648', null, '9.0.81', 'med'],
      ['CVE-2023-41080', null, '9.0.80', 'unsure'],
      ['CVE-2020-1938', null, '9.0.31', 'kev'],
      ['CVE-2024-24549', null, '9.0.83', 'low'],
    ],
  },
  {
    id: 'php:php', vendor: 'php', product: 'php', latest: '8.1.31',
    cves: [
      ['CVE-2024-4577', null, '8.1.29', 'kev'],
      ['CVE-2023-3824', null, '8.1.22', 'high'],
      ['CVE-2023-32432', null, '8.1.20', 'med'],
      ['CVE-2024-1874', null, '8.1.29', 'platform'],
    ],
  },
  {
    id: 'oracle:mysql', vendor: 'oracle', product: 'mysql', latest: '8.0.40',
    cves: [
      ['CVE-2023-22084', null, '8.0.35', 'high'],
      ['CVE-2023-21980', null, '8.0.35', 'med'],
      ['CVE-2022-21434', null, '8.0.28', 'low'],
    ],
  },
  {
    id: 'apache:log4j', vendor: 'apache', product: 'log4j', latest: '2.24.3',
    cves: [
      ['CVE-2021-44228', null, '2.15.0', 'kev'],
      ['CVE-2021-45046', null, '2.16.0', 'kev'],
      ['CVE-2021-45105', null, '2.17.0', 'high'],
      ['CVE-2023-26464', null, '2.20.0', 'med'],
    ],
  },
  {
    id: 'postgresql:postgresql', vendor: 'postgresql', product: 'postgresql', latest: '15.12',
    cves: [
      ['CVE-2024-10979', null, '15.8', 'high'],
      ['CVE-2024-0988', null, '15.6', 'med'],
      ['CVE-2023-5869', null, '15.5', 'local'],
      ['CVE-2023-3941', null, '15.4', 'sqli'],
    ],
  },
  {
    id: 'redis:redis', vendor: 'redis', product: 'redis', latest: '7.0.15',
    cves: [
      ['CVE-2023-41056', null, '7.0.12', 'high'],
      ['CVE-2022-35977', null, '7.0.15', 'med'],
      ['CVE-2021-32626', null, '6.2.6', 'med'],
      ['CVE-2023-28858', null, '7.0.11', 'low'],
    ],
  },
  {
    id: 'gitlab:gitlab', vendor: 'gitlab', product: 'gitlab', latest: '17.8.2',
    cves: [
      ['CVE-2024-6385', null, '17.0.3', 'high'],
      ['CVE-2023-7028', null, '16.4.2', 'kev'],
      ['CVE-2023-5357', null, '16.4.1', 'med'],
      ['CVE-2024-4545', null, '16.9.1', 'platform'],
    ],
  },
  {
    id: 'atlassian:confluence_server', vendor: 'atlassian', product: 'confluence', latest: '8.5.4',
    cves: [
      ['CVE-2023-22515', null, '8.5.4', 'kev'],
      ['CVE-2022-26134', null, '7.19.4', 'kev'],
      ['CVE-2023-22501', null, '8.5.3', 'platform'],
      ['CVE-2021-26084', null, '7.13.3', 'sqli'],
    ],
  },
  {
    id: 'jenkins:jenkins', vendor: 'jenkins', product: 'jenkins', latest: '2.440',
    cves: [
      ['CVE-2024-23897', null, '2.440', 'high'],
      ['CVE-2023-27898', null, '2.403', 'med'],
      ['CVE-2022-43405', null, '2.375', 'update'],
      ['CVE-2023-25760', null, '2.388', 'low'],
    ],
  },
  {
    id: 'docker:docker', vendor: 'docker', product: 'docker', latest: '24.0.9',
    cves: [
      ['CVE-2023-28840', null, '24.0.7', 'high'],
      ['CVE-2023-28841', null, '23.0.1', 'local'],
      ['CVE-2022-36109', null, '20.10.22', 'version'],
      ['CVE-2024-29018', null, '24.0.9', 'unsure'],
    ],
  },
  {
    id: 'haproxy:haproxy', vendor: 'haproxy', product: 'haproxy', latest: '3.0.2',
    cves: [
      ['CVE-2023-40225', null, '2.8.10', 'high'],
      ['CVE-2023-25728', null, '2.6.12', 'med'],
      ['CVE-2021-34558', null, '2.2.17', 'low'],
    ],
  },
  {
    id: 'openssl:openssl', vendor: 'openssl', product: 'openssl', latest: '3.0.15',
    cves: [
      ['CVE-2023-5678', null, '3.0.13', 'med'],
      ['CVE-2022-3786', null, '3.0.7', 'high'],
      ['CVE-2014-0160', null, '1.0.1f', 'kev'],
    ],
  },
  {
    id: 'apache:http_server', vendor: 'apache', product: 'http_server', latest: '2.4.62',
    cves: [
      ['CVE-2023-31122', null, '2.4.58', 'med'],
      ['CVE-2023-25690', null, '2.4.56', 'high'],
      ['CVE-2021-40438', null, '2.4.50', 'sqli'],
    ],
  },
];

// The score, EPSS and KEV of each kind, and the facts worked out from them.
const KIND = {
  kev: { cvss: 9.8, epss: 0.9, kev: true },
  high: { cvss: 8.6, epss: 0.4, kev: null },
  med: { cvss: 6.1, epss: 0.05, kev: null },
  low: { cvss: 3.7, epss: 0.01, kev: null },
  blank: { cvss: null, epss: null, kev: null },
  local: { cvss: 7.9, epss: 0.02, kev: null, network: false },
  sqli: { cvss: 8.8, epss: 0.3, kev: null, weakness: 'CWE-89' },
  unsure: { cvss: 8.1, epss: 0.2, kev: null, estimated: ['automatable', 'impact'] },
  // the three maybe kinds carry no score of their own; they are checked
  platform: { maybe: 'platform', cvss: 6.5, epss: 0.03, kev: null },
  update: { maybe: 'update', cvss: 5.9, epss: 0.02, kev: null },
  version: { maybe: 'version', cvss: 5.2, epss: 0.02, kev: null },
};

function record(kind) {
  const base = KIND[kind];
  if (!base) throw new Error('unknown kind: ' + kind);
  const cvss = base.cvss;
  const out = { cvss, epss: base.epss, kev: base.kev ?? null };
  if (base.network === false) out.network = false;
  if (base.weakness) out.weakness = base.weakness;
  if (base.estimated) out.estimated = base.estimated;
  return out;
}

const products = [];
const data = {};
let cveCount = 0;
for (const spec of PRODUCTS) {
  const cves = [];
  for (const [cve, since, fixed, kind] of spec.cves) {
    const base = KIND[kind];
    const entry = { cve, since, fixed, ...record(kind) };
    if (base.maybe) entry.maybe = base.maybe;
    cves.push(entry);
    cveCount += 1;
  }
  // the other NVD names of this product, so the lookup knows them too
  const knowledge = byCpe.get(spec.id);
  const aliases =
    knowledge && Array.isArray(knowledge.cpe)
      ? knowledge.cpe.filter((cpe) => cpe !== spec.id)
      : [];
  products.push({ id: spec.id, vendor: spec.vendor, product: spec.product, cves: cves.length, aliases });
  data[spec.id] = { latest: spec.latest, cves };
}

const out = {
  meta: {
    built_at: '2026-12-21T08:15:10Z',
    epss_date: '2026-12-21',
    // CVEs NVD holds no product data for, as the page reports them.
    without_products: 100240,
  },
  products,
  data,
};

const target = new URL('./products.json', import.meta.url);
writeFileSync(target, JSON.stringify(out, null, 2) + '\n');
console.log(
  `${products.length} products and ${cveCount} CVEs written to mock/products.json`
);