// What the page knows about entities, from the environment answer of
// getEnvironment. No DOM, no fetch, no rules: this file only
// looks knowledge up. The priority rules live in brain.js.
import { search } from './search.js';
//
// Unknown kinds never throw: get() gives null and role() gives the kind
// back, so a drawing with an unknown kind still judges.

// Entity value to the system value 0 to 3 the brain uses.
const VALUE_INDEX = { low: 0, medium: 1, high: 2, 'very high': 3 };

// A kind the page does not know is judged as an ordinary system.
const UNKNOWN_IMPACT = 1;

// The plain name of a kind, for sentences: the name the knowledge gives it,
// or the kind itself when it names none. The detail of env-page reads it too.
export function kindName(knowledge, kind) {
  const entry = knowledge && knowledge.get(kind);
  return entry && entry.name ? entry.name : kind;
}

// The traits of the entities file, in the order the page uses them.
const TRAITS = [
  ['in_front', 'inFront'],
  ['passes_traffic', 'passesTraffic'],
  ['part_of_host', 'partOfHost'],
  ['answers_web', 'answersWeb'],
  ['admin_only', 'adminOnly'],
  ['holds_data', 'holdsData'],
  ['patched_by_provider', 'patchedByProvider'],
];

/**
 * Build the knowledge of one environment answer. environment is the whole
 * JSON: decision (the deadline table of CISA BOD 26-04), weakness_groups,
 * entities and products.
 */
export function makeKnowledge(environment) {
  const env = environment || {};
  const kinds = new Map();
  for (const entity of env.entities || []) {
    kinds.set(entity.id, makeRole(entity));
  }
  for (const product of env.products || []) {
    kinds.set(product.id, makeProduct(product, kinds));
  }
  // Weakness groups by id, so a stop can carry the CWE numbers itself.
  const groups = new Map(
    Object.entries(env.weakness_groups || {}).map(([id, group]) => [
      id,
      group.cwe || [],
    ])
  );
  for (const entry of kinds.values()) {
    if (entry.stops && entry.stops.weakness) {
      entry.stops.cwes = groups.get(entry.stops.weakness) || [];
    }
  }
  // The deadline rows by their four answers, so judge never recomputes the
  // table. Each row carries the days and whether triage is needed.
  const rows = new Map();
  for (const row of (env.decision || {}).rows || []) {
    const answers = [row.exposed, row.kev, row.automatable, row.impact].join('|');
    rows.set(answers, { days: row.days, triage: row.triage });
  }
  // A missing row would make a flaw look less urgent than it is, so an
  // incomplete table is refused here instead of guessed around later.
  for (const answers of allAnswers()) {
    const row = rows.get(answers);
    if (!row || !(row.days === null || row.days > 0)) {
      throw new Error('The deadline table is not complete');
    }
  }

  function role(kind) {
    const entry = kinds.get(kind);
    return entry && entry.role ? entry.role : kind;
  }

  function get(kind) {
    return kinds.get(kind) || null;
  }

  function list() {
    return [...kinds.keys()];
  }

  // Find by name, id, alias or tag, the way the library search does, so the
  // cases in mock/search_cases.json are the test of it.
  function find(text) {
    return search([...kinds.values()], text);
  }

  // The deadline for one combination of the four answers: exposed (can
  // untrusted people reach it over the internet), kev (attackers are using
  // it), automatable, and impact (total or partial control). Gives
  // {days, triage}; days null means "at the next upgrade". A missing row
  // gives "at the next upgrade" too, the safe reading of an unknown flaw.
  function deadline({ exposed, kev, automatable, impact }) {
    const found = rows.get([exposed, kev, automatable, impact].join('|'));
    // The table is complete (checked when it is read), so only an answer the
    // table does not know gets here. Never call that "at the next upgrade".
    if (found === undefined) throw new Error('That is no question of the deadline table');
    return found;
  }

  /**
   * Which product an image name is, and which Linux distribution the image
   * mentions. The product is the last part of the name alone, without
   * registry, owner, tag and digest: "gitlab/gitlab-runner:v16.5" is another
   * program with versions of its own, and called GitLab it would look clean.
   * The distribution is looked for in the whole string, so a tag like
   * "1.25-alpine" is found. A product with an empty image list ("image": [])
   * never matches, like the prototype. Gives {product, distribution,
   * distributionVersion}: the version the distribution carries in the image
   * when the tag has one ("alpine3.19" gives 3.19), else null.
   */
  function kindOfImage(image) {
    const text = String(image ?? '').toLowerCase();
    const name = text.trim().replace(/[\s#@].*$/, '').replace(/:[^/]*$/, '').split('/').pop();
    const distribution = matchProduct(kinds, text, 'linux');
    return {
      product: productOfName(kinds, name),
      distribution,
      distributionVersion: distribution ? versionAfter(kinds, text, distribution) : null,
    };
  }

  return { role, get, kinds: list, find, deadline, kindOfImage };
}

// The 16 combinations of answers a deadline table has to know.
function allAnswers() {
  const yesNo = [true, false];
  return yesNo.flatMap((exposed) =>
    yesNo.flatMap((kev) =>
      yesNo.flatMap((automatable) =>
        ['total', 'partial'].map((impact) => [exposed, kev, automatable, impact].join('|'))
      )
    )
  );
}

function makeRole(entity) {
  return {
    id: entity.id,
    name: entity.name,
    group: entity.group,
    role: null, // a role is its own role
    impact: VALUE_INDEX[entity.value] ?? UNKNOWN_IMPACT,
    aliases: entity.aliases || [],
    products: entity.products || [],
    goesWith: entity.goes_with || [],
    does: entity.does || '',
    stops: makeStops(entity.stops),
    // the versions the library knows of this kind, with an example of one
    versions: entity.versions || null,
    ...traitFlags(entity.traits),
    product: false,
    images: null,
    icon: entity.icon || null,
    tags: entity.tags || [],
    order: entity.order ?? 0,
  };
}

function makeProduct(product, kinds) {
  const parent = kinds.get(product.role);
  const own = traitFlags(product.traits);
  // A product inherits the traits of its role and adds its own; TRAITS is
  // the one list of them, as in makeRole.
  const flags = {};
  for (const [, name] of TRAITS) {
    flags[name] = (parent ? parent[name] : false) || own[name];
  }
  const out = {
    id: product.id,
    name: product.name,
    role: product.role,
    group: parent ? parent.group : undefined,
    // A product takes the value and the stops of the role it belongs to.
    impact: parent ? parent.impact : UNKNOWN_IMPACT,
    aliases: product.aliases || [],
    products: [],
    goesWith: product.goes_with || (parent ? parent.goesWith : []),
    does: parent ? parent.does : '',
    stops: parent ? parent.stops : null,
    ...flags,
    product: true,
    // The image names to look for: the list in the file, or the id itself.
    // An empty list stays empty: this product never runs as a container.
    images: product.image === undefined ? [product.id] : product.image,
    cpe: product.cpe || [],
    // the versions the library knows of this product, with an example of one
    versions: product.versions || null,
    icon: product.icon || null,
    tags: product.tags || [],
    order: product.order ?? 0,
  };
  return out;
}

// The seven trait flags of one entity, from TRAITS, the one list of them.
function traitFlags(list) {
  const out = {};
  for (const [json, name] of TRAITS) out[name] = has(list, json);
  return out;
}

function makeStops(stops) {
  if (!stops) return null;
  // cwes is filled in by makeKnowledge from the weakness group.
  const out = { why: stops.why || '' };
  if ('target_answers_web' in stops) out.web = stops.target_answers_web;
  if (stops.weakness) out.weakness = stops.weakness;
  if (stops.account_needed) out.account = stops.account_needed;
  return out;
}

function has(list, name) {
  return (list || []).includes(name);
}

// What may stand after the name of a product when it is still that product,
// with the version numbers of that product: "gitlab-ce", "mysql-server".
// Anything else ("postgres-exporter", "redis-commander") is another program.
const SAME_PROGRAM = new Set(
  ('server ce ee oss community enterprise unprivileged galera cluster sentinel repmgr replica primary ' +
    'alpine slim fpm classic software core').split(' ')
);

// The product an image name is: one of its image names, a number after it
// ("nexus3") or parts that keep it the same program.
function productOfName(kinds, name) {
  for (const entry of kinds.values()) {
    if (!entry.product) continue;
    for (const word of entry.images) {
      if (!name.startsWith(word)) continue;
      const rest = name.slice(word.length).replace(/^\d+(?=$|-)/, '');
      if (rest === '') return entry.id;
      if (rest[0] === '-' && rest.slice(1).split('-').every((part) => SAME_PROGRAM.has(part))) return entry.id;
    }
  }
  return null;
}

// The first product whose image names stand in the text, or the one whose
// role is wanted when roleOf is given. Products come in the order of the
// entities file, like the prototype's knowledge.
function matchProduct(kinds, text, roleOf) {
  for (const entry of kinds.values()) {
    if (!entry.product) continue;
    if (roleOf && entry.role !== roleOf) continue;
    if (entry.images.some((word) => standsAlone(text, word))) return entry.id;
  }
  return null;
}

// An image name must stand alone: it may not grow out of a longer word.
// The boundary is any character that is not a lower case letter, as in the
// prototype, so "nginx" is found in "nginx:1.25" but not inside "xnginxin".
function standsAlone(text, word) {
  let at = text.indexOf(word);
  while (at >= 0) {
    const before = at > 0 ? text[at - 1] : '';
    const after = text[at + word.length] || '';
    if (!/[a-z]/.test(before) && !/[a-z]/.test(after)) return true;
    at = text.indexOf(word, at + 1);
  }
  return false;
}

// The version a distribution carries in the image, when the tag has one:
// "alpine3.19" gives 3.19, "bookworm" gives nothing. The word must stand
// alone, as in standsAlone.
function versionAfter(kinds, text, productId) {
  const entry = kinds.get(productId);
  if (!entry) return null;
  for (const word of entry.images) {
    let at = text.indexOf(word);
    while (at >= 0) {
      const before = at > 0 ? text[at - 1] : '';
      const after = text[at + word.length] || '';
      if (!/[a-z]/.test(before) && !/[a-z]/.test(after)) {
        const match = /^(\d+(?:\.\d+)*)/.exec(text.slice(at + word.length));
        if (match) return match[1];
      }
      at = text.indexOf(word, at + 1);
    }
  }
  return null;
}