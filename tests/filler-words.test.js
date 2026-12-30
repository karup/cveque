// The names people type that find nothing, on the fixture: the
// filler words at the end of a text fall away when the whole text, with the
// version and the edition the field already tries, finds nothing at all, and
// the text without them answers with the whole machinery; a version behind the
// words stays with its product. The cut after a company word ("microsoft
// project") stays, and leads with its exact product, never with the maker's
// big ones. The answers are worked out the way the add fields work them out
// (page.js, searchProducts), on the knowledge of the fixture
// (tests/fixtures/local/environment-knowledge.json) and a small list of
// products. No DOM, no fetch.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { makeKnowledge } from '../site/env/knowledge.js';
import { parseProductNames, searchProductNames } from '../site/local/product-names.js';
import { productAnswer, fieldAnswers } from '../site/env-page/options.js';

// The knowledge the page builds from the fixture of the export, with a
// complete deadline table (the fixture holds none, and makeKnowledge asks for
// one), as strong-name.test.js builds it.
const knowledgeFixture = JSON.parse(
  readFileSync(new URL('./fixtures/local/environment-knowledge.json', import.meta.url), 'utf8')
);
const deadlineTable = {
  rows: [true, false].flatMap((exposed) =>
    [true, false].flatMap((kev) =>
      [true, false].flatMap((automatable) =>
        ['total', 'partial'].map((impact) => ({ exposed, kev, automatable, impact, days: 3, triage: false }))
      )
    )
  ),
};
const knowledge = makeKnowledge({ ...knowledgeFixture, decision: deadlineTable });

// A small list of products in the shape of the real data: the Microsoft
// products with the most CVEs, the products of the texts of the task, each
// with CVEs enough to stand on its own where the real data holds them.
const rows = parseProductNames(
  [
    'microsoft:project\t30',
    'microsoft:office\t800',
    'microsoft:office_2019\t294',
    'microsoft:windows_server_2019\t7499',
    'microsoft:windows_server_2016\t7305',
    'microsoft:windows_server_2012\t5320',
    'microsoft:sql_server\t108',
    'wordpress:wordpress\t357',
    'nginx:nginx\t800',
    'nginx:nginx_plus\t53',
    'sonarsource:sonarqube\t100',
    'dlink:dir-820l_firmware\t30',
    'apache:activemq\t60',
    'android:android\t200',
    'juniper:junos\t500',
    'juniper:junos_space\t30',
    'oracle:mysql_server\t40',
    'gitlab:language_server\t1',
    'hashicorp:vault\t85',
    'sophos:firewall\t40',
    'cisco:ios\t600',
    '',
  ].join('\n')
);

// The answers of one text through the chain the fields themselves use.
const ask = (text) => productAnswer(knowledge, searchProductNames(rows, text, 20), text).options;
const answer = (text) => fieldAnswers(text, ask);

const first = (out) => out[0] || null;

test('a filler word at the end falls away when the whole text finds nothing', async () => {
  // the text without the filler word answers with the whole machinery
  const wp = first(await answer('wordpress core'));
  assert.equal(wp && wp.value, 'wordpress');
  assert.equal(wp && wp.label, 'WordPress');
  const nginx = first(await answer('nginx server'));
  assert.equal(nginx && nginx.value, 'nginx');
  const android = first(await answer('android os'));
  assert.equal(android && android.value, 'android');
  const activemq = first(await answer('apache activemq classic'));
  assert.equal(activemq && activemq.value, 'activemq');
  const sonarqube = first(await answer('sonarqube community build'));
  assert.equal(sonarqube && sonarqube.value, 'sonarsource:sonarqube');
  // the model number of a device stays a model: the part cut finds it
  const router = first(await answer('d-link dir-820 router'));
  assert.equal(router && router.value, 'dlink:dir-820l_firmware');
});

test('a version behind the filler words stays with its product', async () => {
  const wp = first(await answer('wordpress core 6.4.2'));
  assert.equal(wp && wp.value, 'wordpress');
  assert.equal(wp && wp.label, 'WordPress 6.4.2');
  assert.equal(wp && wp.data.version, '6.4.2');
  const sonarqube = first(await answer('sonarqube community build 26.12.0.136340'));
  assert.equal(sonarqube && sonarqube.value, 'sonarsource:sonarqube');
  assert.equal(sonarqube && sonarqube.data.version, '26.12.0.136340');
});

test('the cut after a company word leads with its exact product, not the maker', async () => {
  // "microsoft project" finds microsoft:project as exact, and our Microsoft
  // Office entry holds that id in its cpe list: the entry leads, and never
  // the maker's big Windows products
  const office = first(await answer('microsoft project'));
  assert.equal(office && office.value, 'ms_office');
  assert.equal(office && office.label, 'Microsoft Office');
  assert.ok(!office.value.startsWith('microsoft:windows'), 'never a Windows product');
  // a maker with no such product keeps its maker answer
  const junos = first(await answer('juniper networks'));
  assert.equal(junos && junos.value, 'juniper:junos');
});

test('a text that finds something keeps exactly its answer', async () => {
  // "mysql server" finds the product whose own name is the text: the filler
  // word never comes into it
  const got = await answer('mysql server');
  assert.ok(got.length, 'the text finds something');
  assert.deepEqual(got, ask('mysql server'));
  assert.equal(first(got).value, 'mysql');
  // the same for a text the knowledge names and the search holds
  const sql = await answer('sql server');
  assert.ok(sql.length, 'the text finds something');
  assert.deepEqual(sql, ask('sql server'));
});

test('a side product of the maker gives way to the product itself', async () => {
  // "gitlab server" finds only a side product; "gitlab" is an entry of ours
  const got = await answer('gitlab server');
  assert.deepEqual(got.slice(0, 2).map((o) => o.value), ['gitlab', 'gitlab:language_server']);
  assert.equal(got.filter((o) => o.groupLabel).length, new Set(got.map((o) => o.groupLabel).filter(Boolean)).size);
  // a general entry of ours that the whole text names keeps its place
  assert.equal(first(await answer('web server')).value, 'webserver');
});

test('edition words before the version fall away, and the version stays', async () => {
  for (const [text, value, version] of [
    ['office professional plus 2019', 'ms_office', '2019'],
    ['ubuntu server 22.04 lts', 'ubuntu', '22.04'],
    ['gitlab enterprise edition 16.5.1', 'gitlab', '16.5.1'],
  ]) {
    const got = first(await answer(text));
    assert.equal(got && got.value, value, text);
    assert.equal(got.data.version, version, text);
  }
});

test('our entry for a product stands before a general one with that word', async () => {
  assert.equal(first(await answer('vault')).value, 'hashicorp_vault');
  // a general entry with exactly this name stays first
  assert.equal(first(await answer('firewall')).value, 'firewall');
  assert.equal(first(await answer('ios')).value, 'iphone');
});

test('the filler never invents an answer where the shorter text finds nothing', async () => {
  // "foo server" falls away to "foo", and "foo" finds nothing: nothing, as
  // before. The edition words fall away the same way.
  assert.deepEqual(await answer('foo server'), []);
  assert.equal(first(await answer('gitlab enterprise')).value, 'gitlab');
  assert.deepEqual(await answer(''), []);
});

// Names copied from a command, a banner or a label. The marks the
// tool leaves fall away (cleanedName), and the text a person would have typed
// answers with the whole machinery, as the small words do.
test('the marks a command, a banner or a label leave fall away', async () => {
  // "nginx/1.18.0" is "nginx 1.18.0", with the version behind the name
  const nginx = first(await answer('nginx/1.18.0'));
  assert.equal(nginx && nginx.value, 'nginx');
  assert.equal(nginx && nginx.data.version, '1.18.0');
  // "php7.4" is "php 7.4"
  const php = first(await answer('php7.4'));
  assert.equal(php && php.value, 'php');
  assert.equal(php && php.data.version, '7.4');
  // "openssh-server" is "openssh server", and the small word falls away
  const ssh = first(await answer('openssh-server'));
  assert.equal(ssh && ssh.value, 'openssh');
  assert.equal(ssh ? ssh.data.version ?? null : null, null);
  // "python3" is "python 3": the lone digit sets no version, and the general
  // "Library" entry does not keep the answer any more
  const py = first(await answer('python3'));
  assert.equal(py && py.value, 'python');
  assert.equal(py ? py.data.version ?? null : null, null);
  // the macOS release name behind its number falls away, as the other small
  // words do
  const mac = first(await answer('macOS Ventura 13.4'));
  assert.equal(mac && mac.value, 'macos');
  assert.equal(mac && mac.data.version, '13.4');
});

// The number of an iPhone or an iPad is the model of the device and
// no version; "ios" and "ipados" keep their version.
test('the number of an iPhone or an iPad is its model, not a version', async () => {
  const iphone = first(await answer('iPhone 13'));
  assert.equal(iphone && iphone.value, 'iphone');
  assert.equal(iphone ? iphone.data.version ?? null : null, null);
  const ipad = first(await answer('iPad 9'));
  assert.equal(ipad && ipad.value, 'ipad');
  assert.equal(ipad ? ipad.data.version ?? null : null, null);
  // "ios 17.4" keeps its version
  const ios = first(await answer('ios 17.4'));
  assert.equal(ios && ios.value, 'iphone');
  assert.equal(ios && ios.data.version, '17.4');
});

// A repo address and a list with commas never reach the cleaned
// step: the repo goes to its own choice, and a list answers part by part.
test('a repo address and a list with commas never reach the cleaned step', async () => {
  assert.deepEqual(await answer('github.com/nginx/nginx'), []);
  assert.deepEqual(await answer('nginx, redis'), []);
  // "nginx 1.18.0, redis 7.2" is a list, and the cleaned step would read it
  // as "nginx 1.18.0": it never does
  assert.deepEqual(await answer('nginx 1.18.0, redis 7.2'), []);
});
