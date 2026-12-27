// Task 111: a product with exactly the typed name comes before a weak match.
// The decision of the two strong matches (site/env/search.js, strongEntry and
// strongProduct) and the order of the field (site/env-page/options.js,
// productAnswer and orderOptions), on small fixtures that hold the shape of
// the real data: the entries of the knowledge as knowledge.find gives them,
// the hits of the product search as the search gives them.

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  strongEntry,
  strongProduct,
  STRONG_PRODUCT_MIN_CVES,
} from '../site/env/search.js';
import { productAnswer } from '../site/env-page/options.js';

// An entry of the knowledge, in the shape knowledge.js gives: the fields the
// search and whyOf read.
function ent(id, name, extra = {}) {
  return { id, name, role: null, product: false, cpe: [], aliases: [], tags: [], order: 0, ...extra };
}

// The answers of one text: the knowledge finds `found`, the search gives
// `hits`. The two are what the page hands productAnswer.
function answer(entries, found, hits, text) {
  const byId = new Map(entries.map((e) => [e.id, e]));
  const knowledge = {
    find: (t) => (t === text ? found : []),
    get: (id) => byId.get(id) || null,
  };
  return productAnswer(knowledge, hits, text).options;
}

// --- the decision of the knowledge side ------------------------------------

test('strongEntry: the name carries the whole text exactly, and nothing else does', () => {
  const windows = ent('windows', 'Windows');
  // the name equal, any way it is typed
  assert.equal(strongEntry(windows, 'windows'), true);
  assert.equal(strongEntry(windows, 'WINDOWS'), true);
  assert.equal(strongEntry(ent('ws2012', 'Windows Server 2012'), 'windows server 2012'), true);
  // the brackets of the name are names of their own
  assert.equal(strongEntry(ent('signin', 'Sign-in (IAM)'), 'iam'), true);
  // the beginning of the name is not enough: GitLab and GitHub Enterprise
  // begin with "git", and the product "git" stands before them
  assert.equal(strongEntry(ent('gitlab', 'GitLab'), 'git'), false);
  assert.equal(strongEntry(ent('ghe', 'GitHub Enterprise'), 'git'), false);
  // the beginning of a word is not enough: "Secrets vault" holds "vault"
  assert.equal(strongEntry(windows, 'wind'), false);
  assert.equal(strongEntry(ent('vault', 'Secrets vault'), 'vault'), false);
  // one typing error (tier 3) is not a name match: Flask answers "flsk"
  assert.equal(strongEntry(ent('flask', 'Flask'), 'flsk'), false);
  // an alias, a tag, an id and a role are not the name
  assert.equal(strongEntry(ent('repo', 'Code repository', { aliases: ['git'] }), 'git'), false);
  assert.equal(strongEntry(ent('android', 'Android', { tags: ['google'] }), 'google'), false);
  assert.equal(strongEntry(ent('ldap', 'User directory'), 'ldap'), false, 'the id is not the name');
  assert.equal(strongEntry(windows, ''), false);
  assert.equal(strongEntry(windows, '   '), false);
  assert.equal(strongEntry(windows, 'windows server'), false);
});

// --- the decision of the product side --------------------------------------

test('strongProduct: the own name equals the text and the CVEs stand at the constant', () => {
  const opera = { id: 'opera:opera', vendor: 'opera', product: 'opera', cves: 19 };
  assert.equal(strongProduct(opera, 'opera'), true);
  assert.equal(strongProduct(opera, 'OPERA'), true);
  // the version in the text: "opera 100" is no product name
  assert.equal(strongProduct(opera, 'opera 100'), false);
  // the own name must equal the text, not merely begin with it
  assert.equal(
    strongProduct({ id: 'opera:opera_browser', vendor: 'opera', product: 'opera_browser', cves: 315 }, 'opera'),
    false
  );
  // a joined group answers through the id in `also`: "flash" finds
  // adobe:flash_player through adobe:flash
  const joined = {
    id: 'adobe:flash_player',
    vendor: 'adobe',
    product: 'flash_player',
    cves: 1098,
    also: ['macromedia:flash_player', 'adobe:flash'],
  };
  assert.equal(strongProduct(joined, 'flash'), true);
  assert.equal(strongProduct(joined, 'flash player'), true, 'the own name of the id, _ read as a space');
  // `_` is read as a space, and a hyphen already is one (normalize)
  assert.equal(strongProduct({ id: 'x:y_z', vendor: 'x', product: 'y_z', cves: 10 }, 'y z'), true);
  assert.equal(strongProduct({ id: 'x:y-z', vendor: 'x', product: 'y-z', cves: 10 }, 'y z'), true);
  assert.equal(strongProduct({ id: 'x:y_z', vendor: 'x', product: 'y_z', cves: 10 }, 'yz'), false);
  // the count: 9 CVEs stay behind, 10 stand before
  assert.equal(STRONG_PRODUCT_MIN_CVES, 10);
  assert.equal(strongProduct({ id: 'a:b', vendor: 'a', product: 'b', cves: 9 }, 'b'), false);
  assert.equal(strongProduct({ id: 'a:b', vendor: 'a', product: 'b', cves: 10 }, 'b'), true);
  // no hit, no count, no text: nothing strong
  assert.equal(strongProduct(null, 'b'), false);
  assert.equal(strongProduct(opera, ''), false);
  assert.equal(strongProduct({ id: 'a:b' }, 'b'), false);
});

// --- the order of the field -------------------------------------------------

// The six rows of the task, on fixtures of the real shape: the entries the
// knowledge finds (by a tag, an alias or a typing error) and the hits of the
// search, with the joined groups of the real data.
const ROWS = [
  {
    word: 'opera',
    note: 'Linux answers by its alias "operating-system"; Opera Browser answers through the id in also',
    entries: [
      ent('linux', 'Linux', { aliases: ['os', 'operating-system'] }),
      ent('windows', 'Windows', { tags: ['operating system'] }),
    ],
    found: ['linux', 'windows'],
    hits: [
      {
        id: 'opera:opera_browser',
        vendor: 'opera',
        product: 'opera_browser',
        cves: 315,
        also: ['opera:opera', 'opera_software:opera'],
      },
      { id: 'hp:operations_agent', vendor: 'hp', product: 'operations_agent', cves: 10 },
    ],
    first: 'opera:opera_browser',
  },
  {
    word: 'systemd',
    note: 'Laptops answers by its alias "desktop-system"; Systemd holds 55 CVEs',
    entries: [ent('laptop', 'Laptops', { aliases: ['desktop', 'desktop-system'] })],
    found: ['laptop'],
    hits: [
      { id: 'systemd_project:systemd', vendor: 'systemd_project', product: 'systemd', cves: 55 },
      { id: 'linux:systemd', vendor: 'linux', product: 'systemd', cves: 1 },
    ],
    first: 'systemd_project:systemd',
  },
  {
    word: 'flash',
    note: 'Flask answers by one typing error; Flash Player answers through the id in also',
    entries: [ent('flask', 'Flask')],
    found: ['flask'],
    hits: [
      {
        id: 'adobe:flash_player',
        vendor: 'adobe',
        product: 'flash_player',
        cves: 1098,
        also: ['macromedia:flash_player', 'adobe:flash'],
      },
      { id: 'amcharts:flash', vendor: 'amcharts', product: 'flash', cves: 1 },
    ],
    first: 'adobe:flash_player',
  },
  {
    word: 'git',
    note: 'Code repository answers by its alias "git", the repo products by their tag; Git holds 62 CVEs',
    entries: [
      ent('repo', 'Code repository', { aliases: ['sourcecode-repository', 'git'] }),
      ent('bitbucket', 'Bitbucket', { tags: ['git'] }),
      ent('github_enterprise', 'GitHub Enterprise', { tags: ['git'] }),
      ent('gitlab', 'GitLab', { tags: ['git'] }),
    ],
    found: ['repo', 'bitbucket', 'github_enterprise', 'gitlab'],
    hits: [
      { id: 'git-scm:git', vendor: 'git-scm', product: 'git', cves: 62, also: ['git:git', 'git_project:git'] },
      { id: 'jenkins:git', vendor: 'jenkins', product: 'git', cves: 13 },
    ],
    first: 'git-scm:git',
  },
  {
    word: 'go',
    note: 'Android answers by its tag "google"; Go holds 224 CVEs',
    entries: [
      ent('android', 'Android', { tags: ['google'] }),
      ent('chrome', 'Chrome', { tags: ['google'] }),
    ],
    found: ['android', 'chrome'],
    hits: [
      { id: 'golang:go', vendor: 'golang', product: 'go', cves: 224 },
      { id: 'ecies:go', vendor: 'ecies', product: 'go', cves: 1 },
    ],
    first: 'golang:go',
  },
  {
    word: 'vault',
    note: 'Secrets vault answers by the word "vault" of its name; Vault holds 85 CVEs',
    entries: [ent('vault', 'Secrets vault')],
    found: ['vault'],
    hits: [
      { id: 'hashicorp:vault', vendor: 'hashicorp', product: 'vault', cves: 85 },
      { id: 'tibco:vault', vendor: 'tibco', product: 'vault', cves: 3 },
    ],
    first: 'hashicorp:vault',
  },
];

for (const row of ROWS) {
  test('the field leads with the product of its own name: ' + row.word, () => {
    const entries = row.entries;
    const found = row.found.map((id) => entries.find((e) => e.id === id));
    const out = answer(entries, found, row.hits, row.word);
    assert.equal(out[0].value, row.first, row.word + ' leads with ' + (out[0] && out[0].value));
    // nothing is added to or removed from the list
    assert.equal(out.length, entries.length + row.hits.length);
    // the entries of the knowledge stand after the strong products, in their
    // order; the other products stand after them
    const values = out.map((o) => o.value);
    for (const id of row.found) {
      assert.ok(values.includes(id), row.word + ' loses ' + id);
    }
  });
}

test('our own product keeps its place before another product of the typed name', () => {
  const linux = ent('linux_kernel', 'Linux kernel', { cpe: ['linux:linux_kernel'] });
  const insyde = { id: 'insyde:kernel', vendor: 'insyde', product: 'kernel', cves: 33 };
  assert.deepEqual(answer([linux], [linux], [insyde], 'kernel').map((o) => o.value), ['linux_kernel', 'insyde:kernel']);
  // found by its alias, and it stands for the very product that was found
  const java = ent('java', 'Java', { aliases: ['jdk'], cpe: ['oracle:jdk', 'oracle:jre'] });
  const jdk = { id: 'oracle:jdk', vendor: 'oracle', product: 'jdk', cves: 1075 };
  assert.deepEqual(answer([java], [java], [jdk], 'jdk').map((o) => o.value), ['java', 'oracle:jdk']);
  // the same alias on an entry that stands for something else does not count
  const other = ent('other', 'Other', { aliases: ['jdk'], cpe: ['other:thing'] });
  assert.deepEqual(answer([other], [other], [jdk], 'jdk').map((o) => o.value), ['oracle:jdk', 'other']);
});

test('the rows keep the order inside each group', () => {
  // opera: the strong product first, then Linux and Windows as the search
  // gave them, then the other product
  const opera = ROWS[0];
  let out = answer(opera.entries, opera.found.map((id) => opera.entries.find((e) => e.id === id)), opera.hits, opera.word);
  assert.deepEqual(out.map((o) => o.value), ['opera:opera_browser', 'linux', 'windows', 'hp:operations_agent']);
  // git: both strong products first (Jenkins holds 13 CVEs and its own name
  // is "git"), then the four entries of the knowledge as the search gave them
  const git = ROWS[3];
  out = answer(git.entries, git.found.map((id) => git.entries.find((e) => e.id === id)), git.hits, git.word);
  assert.deepEqual(out.map((o) => o.value), ['git-scm:git', 'jenkins:git', 'repo', 'bitbucket', 'github_enterprise', 'gitlab']);
  // flash: the joined hit first, then Flask, then the small product
  const flash = ROWS[2];
  out = answer(flash.entries, flash.found.map((id) => flash.entries.find((e) => e.id === id)), flash.hits, flash.word);
  assert.deepEqual(out.map((o) => o.value), ['adobe:flash_player', 'flask', 'amcharts:flash']);
});

// The names whose list stays as it is today: no strong product stands (the
// count is under the constant, the own name is not the text, or the knowledge
// already names the product), so the list is exactly the one of today.
test('vmware keeps the list of today: "VMware (Emc)" holds 2 CVEs', () => {
  const entries = [
    ent('esxi', 'ESXi', { tags: ['vmware'] }),
    ent('vmware', 'vCenter', { tags: ['vmware'] }),
    ent('vmware_cloud_foundation', 'VMware Cloud Foundation'),
  ];
  const hits = [
    { id: 'emc:vmware', vendor: 'emc', product: 'vmware', cves: 2 },
    { id: 'vmware:vmware_workstation', vendor: 'vmware', product: 'vmware_workstation', cves: 29 },
  ];
  const out = answer(entries, entries, hits, 'vmware');
  assert.deepEqual(out.map((o) => o.value), ['esxi', 'vmware', 'vmware_cloud_foundation', 'emc:vmware', 'vmware:vmware_workstation']);
  assert.equal(out[0].groupLabel, 'Common systems');
  assert.equal(out[3].groupLabel, 'More products');
});

test('ldap keeps the list of today: the product holds 2 CVEs', () => {
  const entries = [ent('ldap', 'User directory', { tags: ['active directory'] })];
  const hits = [
    { id: 'jenkins:ldap', vendor: 'jenkins', product: 'ldap', cves: 2 },
    { id: 'ldap-account-manager:ldap_account_manager', vendor: 'ldap-account-manager', product: 'ldap_account_manager', cves: 17 },
  ];
  const out = answer(entries, entries, hits, 'ldap');
  assert.deepEqual(out.map((o) => o.value), ['ldap', 'jenkins:ldap', 'ldap-account-manager:ldap_account_manager']);
  assert.equal(out[0].groupLabel, 'Common systems');
  assert.equal(out[1].groupLabel, 'More products');
});

test('node keeps the list of today: no product is called "node"', () => {
  const entries = [ent('node', 'Node.js'), ent('npm', 'npm', { aliases: ['nodejs'] })];
  const hits = [
    { id: 'nodejs:node.js', vendor: 'nodejs', product: 'node.js', cves: 5, also: ['joyent:node.js'] },
    { id: 'redhat:node_healthcheck_operator', vendor: 'redhat', product: 'node_healthcheck_operator', cves: 1 },
  ];
  const out = answer(entries, entries, hits, 'node');
  // the knowledge already names "Node.js", so the search does not offer
  // nodejs:node.js beside it; the list is the one of today
  assert.deepEqual(out.map((o) => o.value), ['node', 'npm', 'redhat:node_healthcheck_operator']);
});

test('windows keeps the first choice of today: the knowledge names the product', () => {
  // the knowledge holds an entry named "Windows", so the search does not
  // offer microsoft:windows beside it; the other product stands as today
  const entries = [ent('windows', 'Windows'), ent('windows_server_2012', 'Windows Server 2012')];
  const hits = [
    { id: 'microsoft:windows', vendor: 'microsoft', product: 'windows', cves: 80 },
    { id: 'emby:windows_media', vendor: 'emby', product: 'windows_media', cves: 3 },
  ];
  const out = answer(entries, entries, hits, 'windows');
  assert.deepEqual(out.map((o) => o.value), ['windows', 'windows_server_2012', 'emby:windows_media']);
  assert.equal(out[0].groupLabel, 'Common systems');
  assert.equal(out[2].groupLabel, 'More products');
});

test('docker keeps the list of today: the engine holds 6 CVEs', () => {
  const entries = [ent('docker', 'Docker'), ent('container', 'Containers', { tags: ['docker'] })];
  const hits = [{ id: 'docker:engine', vendor: 'docker', product: 'engine', cves: 6 }];
  const out = answer(entries, entries, hits, 'docker');
  assert.deepEqual(out.map((o) => o.value), ['docker', 'container', 'docker:engine']);
  assert.equal(out[0].groupLabel, 'Common systems');
  assert.equal(out[2].groupLabel, 'More products');
});

test('firefox keeps the first choice of today', () => {
  const entries = [ent('firefox', 'Firefox')];
  const hits = [
    { id: 'mozilla:firefox', vendor: 'mozilla', product: 'firefox', cves: 3464 },
    { id: 'mozilla:firefox_esr', vendor: 'mozilla', product: 'firefox_esr', cves: 487 },
  ];
  const out = answer(entries, entries, hits, 'firefox');
  assert.deepEqual(out.map((o) => o.value), ['firefox', 'mozilla:firefox_esr']);
  assert.equal(out[0].groupLabel, 'Common systems');
  assert.equal(out[1].groupLabel, 'More products');
});

// The shapes the order must also hold when our own entry carries the text.
test('the entry whose name is the text stands first, the strong product after it', () => {
  const entries = [ent('windows', 'Windows'), ent('ws2012', 'Windows Server 2012')];
  // a joined group whose own product part is not a name of the knowledge
  const hits = [
    { id: 'ms:windows_x', vendor: 'ms', product: 'windows_x', cves: 80, also: ['ms:windows'] },
    { id: 'other:windows_tool', vendor: 'other', product: 'windows_tool', cves: 5 },
  ];
  const out = answer(entries, entries, hits, 'windows');
  assert.deepEqual(out.map((o) => o.value), ['windows', 'ms:windows_x', 'ws2012', 'other:windows_tool']);
  // the weak entry of ours carries "Common systems", the other product "More
  // products", and the two exact names stand above the heads, without one
  assert.equal(out[0].groupLabel, '');
  assert.equal(out[1].groupLabel, '');
  assert.equal(out[2].groupLabel, 'Common systems');
  assert.equal(out[3].groupLabel, 'More products');
});

test('a text with a version follows the same rule with the version cut off', () => {
  const entries = [ent('linux', 'Linux', { aliases: ['os', 'operating-system'] })];
  const hits = [
    {
      id: 'opera:opera_browser',
      vendor: 'opera',
      product: 'opera_browser',
      cves: 315,
      also: ['opera:opera'],
    },
  ];
  // "opera 100" finds no product of its own and no entry: the field sees the
  // whole text first, and it answers nothing
  const byId = new Map(entries.map((e) => [e.id, e]));
  const knowledge = {
    find: (t) => (t === 'opera' ? entries : []),
    get: (id) => byId.get(id) || null,
  };
  const whole = productAnswer(knowledge, [], 'opera 100');
  assert.deepEqual(whole.options, []);
  // the page then asks the text without the version, and the rule holds
  const cut = productAnswer(knowledge, hits, 'opera');
  assert.equal(cut.options[0].value, 'opera:opera_browser');
  assert.equal(cut.options[0].label, 'Opera Browser');
  assert.equal(cut.options[0].data.version, undefined, 'the version stays with the page, not with the order');
});

test('a text with no exact product keeps the list of today', () => {
  const entries = [ent('linux', 'Linux', { aliases: ['os', 'operating-system'] })];
  const hits = [{ id: 'hp:operations_agent', vendor: 'hp', product: 'operations_agent', cves: 50 }];
  const out = answer(entries, entries, hits, 'opera');
  assert.deepEqual(out.map((o) => o.value), ['linux', 'hp:operations_agent']);
  assert.equal(out[0].groupLabel, 'Common systems');
  assert.equal(out[1].groupLabel, 'More products');
});

test('the count stands at the constant: 9 CVEs stay behind, 10 stand before', () => {
  const entries = [ent('vault', 'Secrets vault')];
  const hit = (cves) => [{ id: 'x:vault', vendor: 'x', product: 'vault', cves }];
  const nine = answer(entries, entries, hit(STRONG_PRODUCT_MIN_CVES - 1), 'vault');
  assert.deepEqual(nine.map((o) => o.value), ['vault', 'x:vault'], '9 CVEs: the list of today');
  const ten = answer(entries, entries, hit(STRONG_PRODUCT_MIN_CVES), 'vault');
  assert.deepEqual(ten.map((o) => o.value), ['x:vault', 'vault'], '10 CVEs: the product stands before');
});

// --- the heads of the box ---------------------------------------------------

// The blocks of the list as combobox.js draws them: a group head stands on
// the first option whose groupLabel changed, and it covers the options after
// it until the next head. An option without a head stands under the head that
// came before it, or under none at the top of the list.
function blocksOf(options) {
  const blocks = [];
  let last = null;
  for (const option of options) {
    const group = option.groupLabel || null;
    if (group && group !== last) blocks.push({ head: group, under: [] });
    if (!blocks.length) blocks.push({ head: null, under: [] });
    blocks[blocks.length - 1].under.push(option);
    last = group;
  }
  return blocks;
}

test('the heads of the box: no label twice, and nothing of ours under "More products"', () => {
  const cases = [
    ...ROWS.map((row) => ({
      entries: row.entries,
      found: row.found.map((id) => row.entries.find((e) => e.id === id)),
      hits: row.hits,
      text: row.word,
    })),
    {
      entries: [ent('windows', 'Windows'), ent('ws2012', 'Windows Server 2012')],
      found: null,
      hits: [
        { id: 'ms:windows_x', vendor: 'ms', product: 'windows_x', cves: 80, also: ['ms:windows'] },
        { id: 'other:windows_tool', vendor: 'other', product: 'windows_tool', cves: 5 },
      ],
      text: 'windows',
    },
    {
      entries: [ent('firefox', 'Firefox')],
      found: null,
      hits: [
        { id: 'moz:firefox_x', vendor: 'moz', product: 'firefox_x', cves: 4030, also: ['moz:firefox'] },
      ],
      text: 'firefox',
    },
    {
      entries: [ent('linux', 'Linux', { aliases: ['os', 'operating-system'] })],
      found: null,
      hits: [{ id: 'hp:operations_agent', vendor: 'hp', product: 'operations_agent', cves: 50 }],
      text: 'opera',
    },
    {
      entries: [ent('vault', 'Secrets vault')],
      found: null,
      hits: [{ id: 'x:vault', vendor: 'x', product: 'vault', cves: STRONG_PRODUCT_MIN_CVES }],
      text: 'vault',
    },
  ];
  for (const c of cases) {
    const entries = c.entries;
    const found = c.found || entries;
    const out = answer(entries, found, c.hits, c.text);
    // nothing is added to or removed from the list
    assert.equal(out.length, entries.length + c.hits.length, c.text + ' changes the length');
    const blocks = blocksOf(out);
    const seen = new Set();
    for (const block of blocks) {
      if (block.head) {
        assert.ok(!seen.has(block.head), c.text + ': the head stands twice: ' + block.head);
        seen.add(block.head);
      }
      if (block.head === 'More products') {
        // an option of ours is a knowledge option: its data carries the kind
        // of the entry, never "box", which is the mark of a product option
        for (const option of block.under) {
          assert.equal(option.data.kind, 'box', c.text + ': an entry of ours stands under "More products": ' + option.value);
        }
      }
    }
  }
});