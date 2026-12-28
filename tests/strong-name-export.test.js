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
import { productAnswer, versionOptions } from '../site/env-page/options.js';
import { versionWord, loneDigitTail } from '../site/logic.js';
import { diskFetch } from './fixtures/local/bins.mjs';

const EXPORT = process.env.CVEQUE_EXPORT;
const BASE = 'https://export.test/';
const SKIP = !EXPORT ? { skip: 'set CVEQUE_EXPORT to the export folder to run these' } : {};

// The table of the task: the typed text and the product that must lead the
// field. The joined groups of the data carry the names: "flash" finds
// adobe:flash_player with adobe:flash in `also`, "opera" finds
// opera:opera_browser with opera:opera in `also`. The makers (mikrotik,
// canonical, juniper) lead with the products of the maker, and the Windows
// releases lead with the newest first. A maker and a product typed together
// lead with the product of the maker, and our own entry takes the place of a
// hit that stands in its cpe list ("oracle mysql" gives our MySQL).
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
  // a maker and a product typed together: the product of the maker leads, and
  // our own entry takes the place of a hit that stands in its cpe list
  ['oracle virtualbox', 'oracle:vm_virtualbox'],
  ['mikrotik routeros', 'mikrotik:routeros'],
  ['fortinet fortios', 'fortinet'], // our FortiGate holds fortinet:fortios
  ['arista networks', 'arista:eos'],
  ['juniper networks', 'juniper:junos'],
  ['apache struts', 'apache:struts'],
  ['apache tomcat', 'tomcat'], // our Tomcat holds apache:tomcat
  ['red hat openshift', 'redhat:openshift'],
  // "canonical ubuntu" gives our own Ubuntu: the hit canonical:ubuntu_linux
  // stands in the cpe list of the entry, and the entry takes its place. The
  // one word "canonical" keeps the product of the lookup, as it was.
  ['canonical ubuntu', 'ubuntu'],
  ['microsoft exchange', 'exchange'], // our Exchange holds microsoft:exchange_server
  ['oracle mysql', 'mysql'], // our MySQL holds oracle:mysql
  ['linux kernel', 'linux_kernel'],
  ['docker desktop', 'docker'], // our Docker holds docker:docker_desktop
  ['trend micro apex one', 'trendmicro:apex_one'],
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

test('every product of ours leads when its own name is typed', SKIP, async () => {
  const files = createDataFiles({ fetch: diskFetch(EXPORT), baseUrl: BASE });
  const index = await files.loadIndex();
  const named = (start, end) => Object.keys(index.files).find((n) => n.startsWith(start) && n.endsWith(end));
  const env = await files.getJson(named('environment.', '.json'));
  const knowledge = makeKnowledge(env);
  const rows = parseProductNames(await files.getText(named('products.', '.txt')));
  const joined = parseJoined(env);
  const wrong = [];
  for (const product of env.products) {
    const hits = searchProductNames(rows, product.name, 20, joined);
    const first = productAnswer(knowledge, hits, product.name).options[0];
    if (!first || first.value !== product.id) wrong.push(product.name + ' leads with ' + (first && first.label));
  }
  assert.deepEqual(wrong, []);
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
    // nothing is added to or removed from the list the two answers give; an
    // entry of ours whose cpe list holds a hit may take the hit's place
    const kept = new Set([...knowledge.find(word).map((e) => e.id), ...hits.map((p) => p.id)]);
    for (const id of knowledge.kinds()) {
      const entry = knowledge.get(id);
      if ((entry.cpe || []).some((cpe) => hits.some((p) => p.id === cpe))) kept.add(id);
    }
    for (const option of options) assert.ok(kept.has(option.value), word + ' holds ' + option.value + ', which nothing gave');
    assert.equal(new Set(options.map((o) => o.value)).size, options.length, word + ' names one answer twice');
  }
});

// A name with a version, the first answer it must lead with, and the version
// that answer brings (null: the number is part of the name).
const WITH_VERSION = [
  // the same entry leads, with the version behind it
  ['canonical ubuntu 24.04', 'ubuntu', '24.04'],
  ['exchange server 2016', 'microsoft:exchange_server', '2016'],
  ['.net 8.0', 'dotnet', '8.0'],
  ['haproxy 2.6', 'haproxy', '2.6'],
  ['sql server 2019', 'microsoft:sql_server_2019', null],
  ['office 2019', 'microsoft:office_2019', null],
  ['nginx 1.25.3', 'nginx', '1.25.3'],
  ['rhel 7', 'rhel', null],
  ['drupal 7', 'drupal', null],
  ['windows 7', 'microsoft:windows_7', null],
];

test('a name with a version leads with its product', SKIP, async () => {
  const files = createDataFiles({ fetch: diskFetch(EXPORT), baseUrl: BASE });
  const index = await files.loadIndex();
  const named = (start, end) => Object.keys(index.files).find((n) => n.startsWith(start) && n.endsWith(end));
  const env = await files.getJson(named('environment.', '.json'));
  const knowledge = makeKnowledge(env);
  const rows = parseProductNames(await files.getText(named('products.', '.txt')));
  const joined = parseJoined(env);
  const ask = (text) => productAnswer(knowledge, searchProductNames(rows, text, 20, joined), text).options;
  for (const [text, want, version] of WITH_VERSION) {
    const read = versionWord(text) || { word: null, rest: loneDigitTail(text).rest };
    const [first] = versionOptions(ask(text), ask(read.rest), read);
    assert.equal(first && first.value, want, text);
    assert.equal(first.data.version ?? null, version, text);
  }
});
