// Cuts the fixture set for the local tests out of a real export, so the test
// suite runs without the 700 MB folder. Run it with the export named:
//
//   CVEQUE_EXPORT=work\export node tests/fixtures/local/make-fixtures.mjs
//
// It writes two files beside itself, both small:
//
//   cases-priority-search.json  every priority case (2,000) and every search
//                               case (119) of cases.json, unchanged
//   environment-knowledge.json  the entities and products of the export's
//                               environment file, the knowledge the search
//                               reads
//
// The full cases.json and the full export stay in the export folder; the tests
// that read them run only when CVEQUE_EXPORT names the folder.

import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const exportDir = process.env.CVEQUE_EXPORT;
if (!exportDir) {
  console.error('CVEQUE_EXPORT must name the export folder.');
  process.exit(2);
}

function readJson(name) {
  return JSON.parse(readFileSync(path.join(exportDir, name), 'utf8'));
}

const index = readJson('index.json');
const cases = readJson('cases.json');

const cut = {
  format: cases.format,
  seed: cases.seed,
  priorities: {
    cvss_threshold: cases.priorities.cvss_threshold,
    epss_threshold: cases.priorities.epss_threshold,
    cases: cases.priorities.cases,
  },
  search: { cases: cases.search.cases },
};
const casesOut = path.join(here, 'cases-priority-search.json');
writeFileSync(casesOut, JSON.stringify(cut));

const envName = Object.keys(index.files).find((n) => n.startsWith('environment.'));
if (!envName) {
  console.error('the index names no environment file.');
  process.exit(1);
}
const env = readJson(envName);
const knowledgeOut = path.join(here, 'environment-knowledge.json');
writeFileSync(knowledgeOut, JSON.stringify({ entities: env.entities, products: env.products }));

for (const [file, data] of [
  [casesOut, cut],
  [knowledgeOut, null],
]) {
  const bytes = readFileSync(file).length;
  console.log(path.basename(file) + ': ' + bytes + ' bytes');
}
console.log(
  'priorities: ' + cut.priorities.cases.length + ' cases, search: ' + cut.search.cases.length + ' cases'
);
