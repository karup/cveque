// Task 136: Enter never adds a guess. The `sure` decision of productAnswer
// (site/env-page/options.js), the question of askWhich, the sentence of a
// list whose parts are guesses (askSentence) and the parts of a typed list
// (partsAnswers), on small fixtures that hold the shape of the real data.

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  productAnswer,
  fieldAnswers,
  askWhich,
  askSentence,
  partsAnswers,
  isFreeOption,
  freeOption,
} from '../site/env-page/options.js';

// An entry of the knowledge, in the shape knowledge.js gives.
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
    kinds: () => [...byId.keys()],
  };
  return productAnswer(knowledge, hits, text).options;
}

// --- the `sure` decision of an entry of ours --------------------------------

test('sure: strong, named and exact entries are sure', () => {
  // strong: the name equals the text
  const windows = ent('windows', 'Windows', { cpe: ['microsoft:windows'] });
  assert.equal(answer([windows], [windows], [], 'windows')[0].sure, true);
  // named: the id is a name people type, and the entry holds products
  const rhel = ent('rhel', 'Red Hat Enterprise Linux', { product: true, cpe: ['redhat:enterprise_linux'] });
  assert.equal(answer([rhel], [rhel], [], 'rhel')[0].named, true);
  assert.equal(answer([rhel], [rhel], [], 'rhel')[0].sure, true);
  // exact: the entry stands for a strong product of the text
  const java = ent('java', 'Java', { aliases: ['jdk'], cpe: ['oracle:jdk'] });
  const jdk = { id: 'oracle:jdk', vendor: 'oracle', product: 'jdk', cves: 1075 };
  const out = answer([java], [java], [jdk], 'jdk');
  assert.equal(out[0].value, 'java');
  assert.equal(out[0].exact, true);
  assert.equal(out[0].sure, true);
});

test('sure: the name, an alias, the id or the text in brackets equals or begins with the text', () => {
  // the beginning of the name, for "postg"
  const postgres = ent('postgres', 'PostgreSQL', { cpe: ['postgresql:postgresql'] });
  assert.equal(answer([postgres], [postgres], [], 'postg')[0].sure, true);
  // an alias that equals the text
  const iphone = ent('iphone', 'iPhone (iOS)', { aliases: ['apple ios', 'ios'], cpe: ['apple:iphone_os'] });
  assert.equal(answer([iphone], [iphone], [], 'ios')[0].sure, true);
  // the text in the brackets is a name of its own
  const signin = ent('signin', 'Sign-in (IAM)');
  assert.equal(answer([signin], [signin], [], 'iam')[0].sure, true);
  // an id that equals the text, on an entry the knowledge found by the id
  const ldap = ent('ldap', 'User directory', { tags: ['directory'] });
  assert.equal(answer([ldap], [ldap], [], 'ldap')[0].sure, true);
});

test('sure: an entry found only by a tag, a role or a typing error is not sure', () => {
  // found by a tag: "google" finds Android, whose name carries no "google"
  const android = ent('android', 'Android', { tags: ['google'] });
  assert.equal(answer([android], [android], [], 'google')[0].sure, false);
  // found by a role: "vault" finds a general store entry whose own name and id
  // carry no "vault"
  const vault = ent('secret_store', 'Secrets vault', { role: 'secrets' });
  assert.equal(answer([vault], [vault], [], 'vault')[0].sure, false);
  // one typing error: "flsk" finds Flask
  const flask = ent('flask', 'Flask');
  assert.equal(answer([flask], [flask], [], 'flsk')[0].sure, false);
});

// --- the `sure` decision of a product of the lookup -------------------------

test('sure: a product is sure by its own name, without the least number of CVEs', () => {
  const small = { id: 'a:b', vendor: 'a', product: 'b', cves: 5 };
  const big = { id: 'opera:opera', vendor: 'opera', product: 'opera', cves: 19 };
  // strong needs the count; sure does not: the own name equals the text
  assert.equal(answer([], [], [small], 'b')[0].strong, false);
  assert.equal(answer([], [], [small], 'b')[0].sure, true);
  assert.equal(answer([], [], [big], 'opera')[0].sure, true);
  // a joined group answers through the id in `also`
  const joined = {
    id: 'adobe:flash_player',
    vendor: 'adobe',
    product: 'flash_player',
    cves: 1098,
    also: ['macromedia:flash_player', 'adobe:flash'],
  };
  assert.equal(answer([], [], [joined], 'flash')[0].sure, true);
});

test('sure: the maker and product rule, exact yes, maker and part no', () => {
  // exact by the rule, with few CVEs: sure
  const struts = { id: 'apache:struts', vendor: 'apache', product: 'struts', cves: 5 };
  assert.equal(answer([], [], [struts], 'apache struts')[0].sure, true);
  // a maker alone is not sure: "juniper networks" finds the products of juniper
  const junos = { id: 'juniper:junos', vendor: 'juniper', product: 'junos', cves: 932 };
  assert.equal(answer([], [], [junos], 'juniper networks')[0].sure, false);
  // a part of the name is not sure: "oracle virtualbox" finds vm_virtualbox
  const vbox = { id: 'oracle:vm_virtualbox', vendor: 'oracle', product: 'vm_virtualbox', cves: 504 };
  assert.equal(answer([], [], [vbox], 'oracle virtualbox')[0].sure, false);
});

test('sure: an entry that stands for a strong product stays sure, and the product too', () => {
  // "jdk": our Java entry holds oracle:jdk, so the product loses its strong
  // mark and the entry takes the place; both stay sure (the entry by its
  // alias and exactness, the product by its own name), and the entry leads
  const java = ent('java', 'Java', { aliases: ['jdk'], cpe: ['oracle:jdk'] });
  const jdk = { id: 'oracle:jdk', vendor: 'oracle', product: 'jdk', cves: 1075 };
  const out = answer([java], [java], [jdk], 'jdk');
  assert.deepEqual(out.map((o) => o.value), ['java', 'oracle:jdk']);
  assert.equal(out[1].strong, false, 'the product of the entry is no longer strong');
  assert.equal(out[0].sure, true);
  assert.equal(out[1].sure, true);
});

// --- the question of Enter ---------------------------------------------------

const guess = (value, label) => ({ value, label, sure: false, data: { kind: 'box', name: label, products: [value] } });
const named = (value, label) => ({ value, label, sure: true, data: { kind: 'box', name: label, products: [value] } });
const stack = { value: 'stack:web', label: 'The web', data: { kind: 'stack', stack: 'web' } };
const repo = { value: '__repo__a/b', label: 'Add repo a/b', data: { kind: 'repo', repo: {} } };

test('askWhich: null when Enter may add the first answer', () => {
  assert.equal(askWhich([]), null);
  assert.equal(askWhich(null), null);
  // a sure first answer, and an option without `sure` at all (the callers
  // that do not work out `sure` keep today's way)
  assert.equal(askWhich([named('nginx', 'nginx')]), null);
  assert.equal(askWhich([{ value: 'x', label: 'X', data: { kind: 'x' } }]), null);
  // the free way in, a common stack and a repo line are never a guess
  assert.equal(askWhich([freeOption('zz', new Set()), guess('a:b', 'B')]), null);
  assert.ok(isFreeOption(freeOption('zz', new Set())));
  assert.equal(askWhich([stack, guess('a:b', 'B')]), null);
  assert.equal(askWhich([repo, guess('a:b', 'B')]), null);
});

test('askWhich: the question counts the answers that are not free, not a stack, not a repo', () => {
  assert.equal(askWhich([guess('a:b', 'B'), guess('c:d', 'D')]), 'Which one do you have?');
  // the free way in and a stack beside them do not count
  assert.equal(askWhich([guess('a:b', 'B'), stack, freeOption('zz', new Set())]), 'Is it this one?');
  assert.equal(askWhich([guess('a:b', 'B')]), 'Is it this one?');
  assert.equal(
    askWhich([guess('a:b', 'B'), named('nginx', 'nginx'), guess('c:d', 'D'), freeOption('zz', new Set())]),
    'Which one do you have?'
  );
});

// --- the sentence of a list ---------------------------------------------------

test('askSentence: the words as the person typed them', () => {
  assert.equal(askSentence([]), '');
  assert.equal(askSentence(['hikvision']), 'Which hikvision do you have? Add it by its model.');
  assert.equal(
    askSentence(['hikvision', 'zyxel']),
    'Which hikvision and zyxel do you have? Add them by their model.'
  );
  assert.equal(
    askSentence(['hikvision', 'zyxel', 'xerox']),
    'Which hikvision, zyxel and xerox do you have? Add them by their model.'
  );
});

// --- the parts of a typed list -------------------------------------------------

test('partsAnswers: every part ends up in exactly one of added, not found, unclear', async () => {
  const nginx = named('nginx', 'nginx');
  const dlink = guess('dlink:dir-820l_firmware', 'Dir-820l Firmware');
  const answers = {
    nginx: [nginx],
    hikvision: [guess('hik:cam', 'Cam')],
  };
  const out = await partsAnswers(['nginx', 'hikvision', 'zyxel', 'foo'], async (p) => {
    if (p === 'foo') throw new Error('the search failed');
    return answers[p] || [];
  });
  assert.deepEqual(out.added, [nginx], 'the sure part takes its first answer');
  assert.deepEqual(out.unclear, ['hikvision'], 'the guess is named, not added');
  assert.deepEqual(out.misses, ['zyxel', 'foo'], 'the parts without a hit, also the failed one');
});

// --- the chain of the field keeps `sure` --------------------------------------

// The knowledge of one entry, found only for the texts given, with no product
// hits: the chain of fieldAnswers works on what it finds.
function askOf(foundBy) {
  const byId = new Map(Object.values(foundBy).flat().map((e) => [e.id, e]));
  const knowledge = {
    find: (t) => foundBy[t] || [],
    get: (id) => byId.get(id) || null,
    kinds: () => [...byId.keys()],
  };
  return async (t) => productAnswer(knowledge, [], t).options;
}

test('the chain keeps sure: the version rides on the option that is sure', async () => {
  const nginx = ent('nginx', 'nginx', { product: true, cpe: ['f5:nginx'] });
  const out = await fieldAnswers('nginx 1.18.0', askOf({ nginx: [nginx] }));
  assert.equal(out[0].value, 'nginx');
  assert.equal(out[0].data.version, '1.18.0');
  assert.equal(out[0].sure, true, 'the entry with the version stays sure');
});

test('the chain keeps sure: the small words fall away, the sure lead stays', async () => {
  const nginx = ent('nginx', 'nginx', { product: true, cpe: ['f5:nginx'] });
  const out = await fieldAnswers('nginx server', askOf({ nginx: [nginx] }));
  assert.equal(out[0].value, 'nginx');
  assert.equal(out[0].sure, true);
});

test('the chain keeps sure: a guess stays a guess through the chain', async () => {
  // "acme" finds two products of the maker and nothing of ours: the first is
  // a guess, and the chain of the field does not change that
  const cam = { id: 'acme:cam_pro', vendor: 'acme', product: 'cam_pro', cves: 500 };
  const lite = { id: 'acme:cam_lite', vendor: 'acme', product: 'cam_lite', cves: 300 };
  const byId = new Map([['acme:cam_pro', cam], ['acme:cam_lite', lite]]);
  const knowledge = { find: () => [], get: () => null, kinds: () => [] };
  const ask = async (t) => productAnswer(knowledge, [cam, lite], t).options;
  const out = await fieldAnswers('acme', ask);
  assert.equal(out[0].sure, false);
  assert.equal(askWhich(out), 'Which one do you have?');
});