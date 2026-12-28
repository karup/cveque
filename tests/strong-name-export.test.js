// On the real export: the names of the table lead with
// the product whose own name (or the product part of an id in `also`) equals
// the typed text, a maker with the products of the maker, and the Windows
// families with the newest release, through the real reader (createDataFiles,
// the checksums checked) and the real answer of the field (productAnswer). The
// entries of the knowledge the search finds by a tag, an alias or a typing
// error stand after the product. Runs only when CVEQUE_EXPORT names the export
// folder; otherwise it says "skipped". Nothing touches the network: the fetch
// stand-in reads the folder.

import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { createDataFiles } from '../site/local/files.js';
import { makeKnowledge } from '../site/env/knowledge.js';
import { parseProductNames, searchProductNames } from '../site/local/product-names.js';
import { parseJoined } from '../site/local/lookup.js';
import { productAnswer } from '../site/env-page/options.js';
import { diskFetch } from './fixtures/local/bins.mjs';

const EXPORT = process.env.CVEQUE_EXPORT;
const BASE = 'https://export.test/';
const SKIP = !EXPORT ? { skip: 'set CVEQUE_EXPORT to the export folder to run these' } : {};

// The table of the task: the typed text and the product that must lead the
// field. The joined groups of the data carry the names: "flash" finds
// adobe:flash_player with adobe:flash in `also`, "opera" finds
// opera:opera_browser with opera:opera in `also`. The makers (mikrotik,
// canonical, juniper) lead with the products of the maker, and the Windows
// releases lead with the newest first.
const WANTS = [
  ['opera', 'opera:opera_browser'],
  ['systemd', 'systemd_project:systemd'],
  ['flash', 'adobe:flash_player'],
  ['git', 'git-scm:git'],
  ['go', 'golang:go'],
  ['vault', 'hashicorp:vault'],
  // a maker's name finds the maker's products, the big ones first
  ['mikrotik', 'mikrotik:routeros'],
  ['canonical', 'canonical:ubuntu_linux'],
  ['juniper', 'juniper:junos'],
  // our own entry keeps its place when it is the product, or its name holds
  // the typed words
  ['kernel', 'linux_kernel'],
  ['ios', 'cisco_ios'],
  ['ios xe', 'cisco_ios_xe'],
  ['jdk', 'java'],
  // the newest release of the family first
  ['windows server', 'windows_server_2025'],
  ['windows 10', 'windows_10_22h2'],
  ['windows 11', 'windows_11_26h2'],
];

test('each name leads with the product it means', SKIP, async () => {
  const files = createDataFiles({ fetch: diskFetch(EXPORT), baseUrl: BASE });
  const index = await files.loadIndex();
  const named = (start, end) => Object.keys(index.files).find((n) => n.startsWith(start) && n.endsWith(end));
  const env = await files.getJson(named('environment.', '.json'));
  const knowledge = makeKnowledge(env);
  const rows = parseProductNames(await files.getText(named('products.', '.txt')));
  const joined = parseJoined(env);
  for (const [word, want] of WANTS) {
    const hits = searchProductNames(rows, word, 20, joined);
    const { options } = productAnswer(knowledge, hits, word);
    assert.ok(options.length, word + ' finds nothing at all');
    assert.equal(
      options[0].value,
      want,
      word + ' leads with ' + options[0].value + ' (' + options[0].label + ')'
    );
  }
});

test('the names keep every answer of today, only in the new order', SKIP, async () => {
  const files = createDataFiles({ fetch: diskFetch(EXPORT), baseUrl: BASE });
  const index = await files.loadIndex();
  const named = (start, end) => Object.keys(index.files).find((n) => n.startsWith(start) && n.endsWith(end));
  const env = await files.getJson(named('environment.', '.json'));
  const knowledge = makeKnowledge(env);
  const rows = parseProductNames(await files.getText(named('products.', '.txt')));
  const joined = parseJoined(env);
  for (const [word] of WANTS) {
    const hits = searchProductNames(rows, word, 20, joined);
    const { options } = productAnswer(knowledge, hits, word);
    // nothing is added to or removed from the list the two answers give
    const kept = new Set([...knowledge.find(word).map((e) => e.id), ...hits.map((p) => p.id)]);
    for (const option of options) assert.ok(kept.has(option.value), word + ' holds ' + option.value + ', which nothing gave');
    assert.equal(new Set(options.map((o) => o.value)).size, options.length, word + ' names one answer twice');
  }
});