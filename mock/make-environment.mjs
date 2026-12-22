// Builds mock/environment.json, the answer of GET /api/v1/environment:
//
//   node mock/make-environment.mjs <entities.json>
//
// The entities come from the entities file (the backend serves the same
// shape later). The decision is the deadline table of CISA's directive
// BOD 26-04, table 1: for each kind of flaw it gives the number of days to
// patch, or null for "at the next upgrade", and whether it needs triage.
// T in the table below means triage true, a blank means false.
import { readFileSync, writeFileSync } from 'node:fs';

// One row per kind of flaw: exposed, in KEV, automatable, and the impact
// (total or partial). The two numbers are the days, the two flags whether
// triage is needed. CISA BOD 26-04, table 1.
const TABLE = [
  // exposed, kev, automatable, totalDays, totalTriage, partialDays, partialTriage
  [true, true, true, 3, true, 3, false],
  [true, true, false, 3, true, 14, false],
  [true, false, true, 3, false, 14, false],
  [true, false, false, 14, false, 60, false],
  [false, true, true, 3, true, 14, false],
  [false, true, false, 14, false, 14, false],
  [false, false, true, 60, false, 60, false],
  [false, false, false, null, false, null, false],
];

function rows() {
  const out = [];
  for (const [exposed, kev, automatable, totalDays, totalTriage, partialDays, partialTriage] of TABLE) {
    out.push({ exposed, kev, automatable, impact: 'total', days: totalDays, triage: totalTriage });
    out.push({ exposed, kev, automatable, impact: 'partial', days: partialDays, triage: partialTriage });
  }
  return out;
}

const entitiesPath = process.argv[2];
if (!entitiesPath) {
  console.error('usage: node mock/make-environment.mjs <entities.json>');
  process.exit(1);
}
const entities = JSON.parse(readFileSync(entitiesPath, 'utf8'));

const environment = {
  decision: {
    source: 'https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk',
    name: 'CISA BOD 26-04, table 1',
    licence: 'Public domain (US government work)',
    rows: rows(),
  },
  weakness_groups: entities.weakness_groups,
  entities: entities.entities,
  products: entities.products,
  // Server-side compose parsers; the mock has none, the page reads compose
  // itself in site/env/files.js.
  parsers: [],
};

const out = new URL('./environment.json', import.meta.url);
writeFileSync(out, JSON.stringify(environment, null, 2) + '\n');
console.log(
  `${environment.decision.rows.length} deadline rows, ` +
    `${environment.entities.length} entities and ${environment.products.length} products written to mock/environment.json`
);