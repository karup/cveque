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
import { productAnswer, fieldAnswers, askWhich } from '../site/env-page/options.js';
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
  ['vault', 'hashicorp_vault'],
  // a maker's name finds the maker's products, the big ones first
  ['mikrotik', 'mikrotik:routeros'],
  ['canonical', 'canonical:ubuntu_linux'],
  ['juniper', 'juniper_junos'],
  // our own entry keeps its place when it is the product, or its name holds
  // the typed words
  ['kernel', 'linux_kernel'],
  // the iPhone entry is named "iPhone (iOS)" with the aliases "apple ios",
  // "ios" and "iphone os", as the library names it: "ios" leads with the
  // iPhone, and "cisco ios" with Cisco IOS
  ['ios', 'iphone'],
  ['cisco ios', 'cisco_ios'],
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

// A name with a version, an edition or a year: the first answer it must lead
// with (null: nothing found), and the version that answer brings (null: the
// number is part of the name, or nothing leads). Task 127: "office 2019" and
// "sql server 2019" used to lead with the product of the lookup and no
// version; our entry with the version leads now, and the edition words at the
// end fall away when a digit stands before them.
const WITH_VERSION = [
  // our entry with the version, when the whole text found only ids of its
  // cpe list (or the entry itself, standing there for such an id)
  ['office 2019', 'ms_office', '2019'],
  ['office 2016', 'ms_office', '2016'],
  ['sql server 2019', 'sql_server', '2019'],
  ['microsoft sql server 2019', 'sql_server', '2019'],
  ['microsoft office 2021', 'ms_office', '2021'],
  ['sql server 2019 standard', 'sql_server', '2019'],
  // the edition words at the end fall away, and the text without them answers
  ['ubuntu 22.04 lts', 'ubuntu', '22.04'],
  ['ubuntu 24.04 lts', 'ubuntu', '24.04'],
  ['ubuntu 20.04 focal', 'ubuntu', '20.04'],
  ['debian 12 bookworm', 'debian', '12'],
  ['debian 12.5 bookworm', 'debian', '12.5'],
  ['windows 11 pro', 'windows_11_26h2', null],
  ['windows server 2016 standard', 'windows_server_2016', null],
  ['windows server 2022 datacenter', 'windows_server_2022', null],
  ['windows server 2019 datacenter', 'windows_server_2019', null],
  // the same entry leads, with the version behind it
  ['canonical ubuntu 24.04', 'ubuntu', '24.04'],
  ['exchange server 2016', 'microsoft:exchange_server', '2016'],
  ['.net 8.0', 'dotnet', '8.0'],
  ['haproxy 2.6', 'haproxy', '2.6'],
  ['nginx 1.25.3', 'nginx', '1.25.3'],
  ['rhel 7', 'rhel', null],
  ['drupal 7', 'drupal', null],
  ['windows 7', 'microsoft:windows_7', null],
  // the entry named by the whole text keeps its place; the device keeps its
  // number; a lone digit sets no version and stays as it is
  ['windows server 2019', 'windows_server_2019', null],
  ['cisco secure firewall', 'cisco_secure_firewall', null],
  ['windows 11', 'windows_11_26h2', null],
  ['windows 10', 'windows_10_22h2', null],
  ['asa 5525', 'cisco:asa_5525-x_firmware', null],
  ['nexus 3064', 'cisco:nexus_3064-t_firmware', null],
  ['java 8', 'java', null],
  ['red hat enterprise linux 9', 'rhel', null],
  // the product leads when no entry of ours holds what the whole text found
  ['jdk 17', 'java', '17'],
  ['mysql 8.0', 'mysql', '8.0'],
  ['openssh 9.7p1', 'openssh', '9.7p1'],
  ['rhel 7.9', 'rhel', '7.9'],
  ['debian 12.5', 'debian', '12.5'],
  ['debian 12', 'debian', '12'],
  ['ubuntu 24.04', 'ubuntu', '24.04'],
  ['ubuntu 22.04', 'ubuntu', '22.04'],
  ['ubuntu 20.04', 'ubuntu', '20.04'],
  ['debian 11', 'debian', '11'],
  ['exchange server 2019', 'microsoft:exchange_server', '2019'],
  ['sharepoint server 2019', 'microsoft:sharepoint_server', '2019'],
  ['visual studio 2022', 'microsoft:visual_studio_2022', null],
  ['exchange 2019', 'exchange', '2019'],
  ['postgres 16', 'postgres', '16'],
  ['apache tomcat 9', 'tomcat', null],
  ['log4j 2', 'log4j', null],
  // edition words before the version, or with no version at all
  ['gitlab enterprise', 'gitlab', null],
  ['gitlab enterprise edition 16.5.1', 'gitlab', '16.5.1'],
  ['windows 10 pro 22h2', 'windows_10_22h2', null],
  ['windows server standard 2019', 'windows_server_2019', null],
  ['office professional plus 2019', 'ms_office', '2019'],
  ['ubuntu server 22.04 lts', 'ubuntu', '22.04'],
  // no version at the end: the plain answers
  ['red hat enterprise linux', 'rhel', null],
  ['windows server', 'windows_server_2025', null],
  ['oracle mysql', 'mysql', null],
  ['canonical ubuntu', 'ubuntu', null],
  ['microsoft exchange', 'exchange', null],
  ['linux kernel', 'linux_kernel', null],
  ['kernel', 'linux_kernel', null],
  ['jdk', 'java', null],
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
    const first = (await fieldAnswers(text, ask))[0] || null;
    assert.equal(first && first.value, want, text + ' leads with');
    assert.equal(first ? first.data.version ?? null : null, version, text + ' version');
  }
});

// The names people type that find nothing, and the cut after a
// company word. The typed text and the answer the field must give: the first
// option's value and the version it carries (null: none). The filler words
// fall away only when the whole text, with the version and the edition the
// field already tries, finds nothing at all; a text that finds something keeps
// exactly its answer.
const WORD_ANSWERS = [
  // the filler word at the end falls away, and the text without it answers
  // with the whole machinery
  ['wordpress core', 'wordpress', null],
  ['d-link dir-820 router', 'dlink:dir-820l_firmware', null],
  ['apache activemq classic', 'activemq', null],
  ['nginx server', 'nginx', null],
  ['android os', 'android', null],
  ['sonarqube community build', 'sonarsource:sonarqube', null],
  // a version behind the filler words stays with its product
  ['wordpress core 6.4.2', 'wordpress', '6.4.2'],
  ['sonarqube community build 26.12.0.136340', 'sonarsource:sonarqube', '26.12.0.136340'],
  // the cut after a company word stays, for the exact product: "microsoft
  // project" finds Microsoft Project, and our Office entry holds that id
  ['microsoft project', 'ms_office', null],
  // makers with no such product keep today's answers
  ['juniper networks', 'juniper:junos', null],
  ['arista networks', 'arista:eos', null],
  ['veeam software', 'veeam:veeam_backup_&_replication', null],
  ['red hat inc', 'redhat:enterprise_linux', null],
  ['php group php', 'php', null],
  ['trend micro apex one', 'trendmicro:apex_one', null],
  // texts that find something today keep exactly today's answer
  ['mysql server', 'mysql', null],
  ['sql server', 'sql_server', null],
  ['jenkins server', 'jenkins', null],
  ['cisco router', 'cisco_asa', null],
  ['docker desktop', 'docker', null],
  ['apache tomcat server', 'tomcat', null],
  ['apache tomcat server 9.0.80', 'tomcat', '9.0.80'],
  ['gitlab server', 'gitlab', null],
  ['grafana server', 'grafana', null],
  ['debian server', 'debian', null],
  ['web server', 'webserver', null],
  ['unifi os', 'unifi_os', null],
  ['cisco ios', 'cisco_ios', null],
  ['fortigate firewall', 'fortinet', null],
  ['hp printer', 'hp:easy_printer_care_software', null],
];

test('the names people type that find nothing answer with the product', SKIP, async () => {
  const files = createDataFiles({ fetch: diskFetch(EXPORT), baseUrl: BASE });
  const index = await files.loadIndex();
  const named = (start, end) => Object.keys(index.files).find((n) => n.startsWith(start) && n.endsWith(end));
  const env = await files.getJson(named('environment.', '.json'));
  const knowledge = makeKnowledge(env);
  const rows = parseProductNames(await files.getText(named('products.', '.txt')));
  const joined = parseJoined(env);
  const ask = (text) => productAnswer(knowledge, searchProductNames(rows, text, 20, joined), text).options;
  for (const [text, want, version] of WORD_ANSWERS) {
    const first = (await fieldAnswers(text, ask))[0] || null;
    assert.equal(first && first.value, want, text + ' leads with');
    assert.equal(first ? first.data.version ?? null : null, version, text + ' version');
  }
});

// Names copied from a command, a banner or a label. The typed text
// and the answer the field must give: the first option's value and the version
// it carries (null: none, and null leads with nothing). The marks the tool
// leaves fall away (cleanedName), the number of an iPhone or an iPad is its
// model and no version, and a text that already answers keeps exactly its
// answer. A repo address and a list with commas keep their answers: they never
// reach the cleaned step.
const COPIED_NAMES = [
  // the marks a command, a banner or a label leaves
  ['nginx/1.18.0', 'nginx', '1.18.0'],
  ['nginx:1.25-alpine', 'nginx', '1.25'],
  ['redis:7.2', 'redis', '7.2'],
  ['postgres:15.3', 'postgres', '15.3'],
  ['php7.4', 'php', '7.4'],
  ['python3.11', 'python', '3.11'],
  ['python3', 'python', null],
  ['struts2', 'apache:struts', null],
  ['openssh-server', 'openssh', null],
  ['mariadb-server-10.6', 'mariadb', '10.6'],
  ['log4j-core 2.14.1', 'log4j', '2.14.1'],
  ['OpenSSH 8.9p1 Ubuntu 3ubuntu0.6', 'openssh', '8.9p1'],
  ['Mozilla Firefox (x64 en-US) 115.0', 'firefox', '115.0'],
  ['7-Zip 23.01 (x64)', '7-zip:7-zip', '23.01'],
  ['PuTTY release 0.78', 'putty:putty', '0.78'],
  ['VMware ESXi 7.0 U3', 'esxi', '7.0u3'],
  ['Exchange 2016 CU23', 'exchange', '2016'],
  ['macOS Ventura 13.4', 'macos', '13.4'],
  ['Nextcloud Hub 27', 'nextcloud:nextcloud_server', '27'],
  ['Apache httpd 2.4.41 ((Ubuntu))', 'apache', '2.4.41'],
  // the number of an iPhone or an iPad is its model, not a version: the
  // product is offered without a version, and the page asks for it
  ['iPhone 13', 'iphone', null],
  ['iPhone 13 Pro', 'iphone', null],
  ['iphone 17.4', 'iphone', '17.4'],
  ['iPad 9', 'ipad', null],
  // "ios" and "ipados" keep their version
  ['ios 17.4', 'iphone', '17.4'],
  ['ipados 17.4', 'apple:ipados', '17.4'],
  // texts that answer today keep exactly today's answer
  ['ubuntu 22.04 lts', 'ubuntu', '22.04'],
  ['sql server 2019', 'sql_server', '2019'],
  ['windows server 2012 r2', 'microsoft:windows_server_2012_r2', null],
  ['log4j2', 'log4j', null],
  ['apache2', 'apache', null],
  ['7zip', '7-zip:7-zip', null],
  ['d-link dir-820 router', 'dlink:dir-820l_firmware', null],
  ['idrac9', 'dell:idrac9_firmware', null],
  ['cisco ios 15.2(5)E', 'cisco_ios', '15.2(5)E'],
  ['microsoft project', 'ms_office', null],
  ['web server', 'webserver', null],
  ['asp.net core', 'microsoft:asp.net_core', null],
  ['c++', 'mongodb:c++', null],
  // a repo address and a list with commas keep their answers
  ['github.com/nginx/nginx', null, null],
  ['nginx, redis', null, null],
];

test('the names copied from a command, a banner or a label answer with the product', SKIP, async () => {
  const files = createDataFiles({ fetch: diskFetch(EXPORT), baseUrl: BASE });
  const index = await files.loadIndex();
  const named = (start, end) => Object.keys(index.files).find((n) => n.startsWith(start) && n.endsWith(end));
  const env = await files.getJson(named('environment.', '.json'));
  const knowledge = makeKnowledge(env);
  const rows = parseProductNames(await files.getText(named('products.', '.txt')));
  const joined = parseJoined(env);
  const ask = (text) => productAnswer(knowledge, searchProductNames(rows, text, 20, joined), text).options;
  for (const [text, want, version] of COPIED_NAMES) {
    const first = (await fieldAnswers(text, ask))[0] || null;
    assert.equal(first && first.value, want, text + ' leads with');
    assert.equal(first ? first.data.version ?? null : null, version, text + ' version');
  }
});

// Task 136: Enter never adds a guess. The texts whose first answer is a guess,
// and the question the field asks for them (askWhich, on the answers of
// fieldAnswers, the chain the page itself runs). "Windows Phone" finds one
// answer only, and says "Is it this one?".
const ASKS = [
  ['Hikvision', 'Which one do you have?'],
  ['HP LaserJet', 'Which one do you have?'],
  ['Zyxel', 'Which one do you have?'],
  ['Xerox', 'Which one do you have?'],
  ['Dahua', 'Which one do you have?'],
  ['SCOM', 'Which one do you have?'],
  ['Wonderware', 'Which one do you have?'],
  ['Siemens S7-1200', 'Which one do you have?'],
  ['DrayTek', 'Which one do you have?'],
  ['MikroTik', 'Which one do you have?'],
  ['Windows Phone', 'Is it this one?'],
];

test('the names that are a guess ask which product it is', SKIP, async () => {
  const files = createDataFiles({ fetch: diskFetch(EXPORT), baseUrl: BASE });
  const index = await files.loadIndex();
  const named = (start, end) => Object.keys(index.files).find((n) => n.startsWith(start) && n.endsWith(end));
  const env = await files.getJson(named('environment.', '.json'));
  const knowledge = makeKnowledge(env);
  const rows = parseProductNames(await files.getText(named('products.', '.txt')));
  const joined = parseJoined(env);
  const ask = (text) => productAnswer(knowledge, searchProductNames(rows, text, 20, joined), text).options;
  for (const [text, want] of ASKS) {
    const out = await fieldAnswers(text, ask);
    assert.equal(askWhich(out), want, text + ' asks "' + askWhich(out) + '"');
  }
});

// The names that are added with one Enter, as today: every name of our own
// products, read from the export and not typed, and the names people type that
// name a product of ours or of the lookup. None of them may ask.
const ADDS = [
  'nodejs',
  'postg',
  'nginx 1.18.0',
  'nginx/1.18.0',
  'virtualbox',
  'veeam backup & replication',
  'mikrotik routeros',
  'hmailserver',
  'gitea 1.21',
  '7-zip 23.01',
  'office 2019',
  'windows server 2012 r2',
  'ubuntu 22.04 lts',
  'ios 17.4',
  'fortigate 60f',
  'firefox esr 115',
  'microsoft project',
  'firewall',
  'database',
  'php7.4',
  'libssl3',
];

test('every own product name and the typed names are added with one Enter', SKIP, async () => {
  const files = createDataFiles({ fetch: diskFetch(EXPORT), baseUrl: BASE });
  const index = await files.loadIndex();
  const named = (start, end) => Object.keys(index.files).find((n) => n.startsWith(start) && n.endsWith(end));
  const env = await files.getJson(named('environment.', '.json'));
  const knowledge = makeKnowledge(env);
  const rows = parseProductNames(await files.getText(named('products.', '.txt')));
  const joined = parseJoined(env);
  // the 173 names of our own products, read from the export
  for (const product of env.products) {
    const hits = searchProductNames(rows, product.name, 20, joined);
    const { options } = productAnswer(knowledge, hits, product.name);
    assert.equal(askWhich(options), null, product.name + ' asks');
  }
  // the typed names, through the chain of the field
  const ask = (text) => productAnswer(knowledge, searchProductNames(rows, text, 20, joined), text).options;
  for (const text of ADDS) {
    const out = await fieldAnswers(text, ask);
    assert.equal(askWhich(out), null, text + ' asks "' + askWhich(out) + '"');
  }
});
