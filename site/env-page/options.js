// The options of the "Add a system" fields, as pure functions: the dock of
// the drawing and the comboboxes of the lists and the first page build their
// chips and rows from the same helpers, so a word gives the same answers in
// every field and no field holds a second table of its own. No DOM, no fetch.

import { whyOf, strongEntry, strongProduct, ownName, normalize, STRONG_PRODUCT_MIN_CVES } from '../env/search.js';
import { hitMatch, wordsOf } from '../local/product-names.js';
import { fmtInt, versionWord, loneDigitTail, editionCut, fillerCut, splitProducts, cleanedName, modelDevice } from '../logic.js';
import { prettyName, idName, joinedNamesText } from './names.js';
import { readRepoLines } from '../repos/address.js';
import { refText } from '../repos/results.js';

/**
 * The options of one text from the knowledge, in the order knowledge.find
 * gives them: the built-in things and the products the knowledge knows, each
 * {value, label, detail, groupLabel, data}. The first carries the group head
 * "Common systems", the rest none. `detail` says why an entry was found when
 * it is not the name, and "not looked up" for a product the library has no
 * NVD name for. `labels` holds the lower-cased names of what was found, so a
 * caller can tell whether the text is a name we already know.
 */
export function knowledgeOptions(knowledge, text) {
  const out = [];
  const seen = new Set();
  const labels = new Set();
  if (knowledge) {
    let firstOurs = true;
    for (const entry of knowledge.find(text)) {
      if (seen.has(entry.id)) continue;
      seen.add(entry.id);
      labels.add(String(entry.name).toLowerCase());
      const role = entry.role ? knowledge.get(entry.role) : null;
      // why it was found when it is not the name
      let detail = whyOf(entry, text) || '';
      if (detail === entry.role && role) detail = role.name;
      // a product without a CPE cannot be looked up, and the box says so
      if (entry.product && !(entry.cpe && entry.cpe.length)) {
        detail = 'not looked up';
      } else if (entry.product && role && !detail) {
        detail = role.name;
      }
      out.push({
        value: entry.id,
        label: entry.name,
        detail,
        groupLabel: firstOurs ? 'Common systems' : '',
        data: { kind: entry.id, name: entry.name, products: null },
      });
      firstOurs = false;
    }
  }
  return { options: out, labels };
}

/**
 * The answers of one text of an add field, pure: the knowledge's
 * own options (knowledgeOptions, in the order knowledge.find gives them),
 * then the products of the lookup (the hits of the product search, in the
 * order the search gives them), in the order of the field (orderOptions).
 * Every option carries `strong`, the decision of strongEntry or strongProduct.
 * Every product option carries `holds`: the id of the first entry of ours
 * whose cpe list holds the product, or null when no entry holds it - the mark
 * versionOptions and editionOptions read to tell which entry a product of
 * the lookup stands in the cpe list of. When an entry of ours stands for the
 * strong product itself ("jdk" is Java, "ios" is iPhone (iOS)), the entry is the
 * strong one: it brings the good name, the role and every product id. For a
 * text of two or more words, a hit the maker-and-product rule found (exact or
 * part) that stands in the cpe list of one of our entries gives that entry
 * its place, as strong, also when the knowledge search did not find it
 * ("oracle mysql" gives our MySQL); once only per entry. A one-word text
 * keeps the order of today. Pure: no DOM, no fetch.
 */
export function productAnswer(knowledge, hits, text) {
  const { options: ours, labels } = knowledgeOptions(knowledge, text);
  const seen = new Set(ours.map((option) => option.value));
  const holders = holdersOf(knowledge);
  const products = [];
  const sources = []; // the hit each product option was made from
  for (const p of hits || []) {
    // the knowledge already names this product: its own entry is better
    if (seen.has(p.id) || labels.has(String(p.product).toLowerCase())) continue;
    seen.add(p.id);
    const n = typeof p.cves === 'number' ? fmtInt(p.cves) : null;
    products.push({
      value: p.id,
      // the name as people write it, the vendor in brackets when the
      // product does not carry it, and the number of CVEs at the right:
      // "Tomcat Native (Apache)  8 CVEs"
      label: idName(p.vendor, p.product),
      detail: n ? n + (n === '1' ? ' CVE' : ' CVEs') : null,
      // the other names of a joined group, as a quiet note under the
      // name; empty when the hit stands for one name only
      also: joinedNamesText(p),
      groupLabel: '',
      strong: strongProduct(p, text),
      // the entry of ours whose cpe list holds this product, when one does
      holds: holders.get(p.id) ?? null,
      // the system on the drawing gets the readable name too, and keeps
      // the id of the hit as its product, never the other names
      data: { kind: 'box', name: prettyName(p.product), products: [p.id] },
      cves: typeof p.cves === 'number' ? p.cves : 0,
    });
    sources.push(p);
  }
  // The maker and product of the text: a hit the rule found (exact or part)
  // that stands in the cpe list of one of our entries gives that entry its
  // place, as strong, also when the knowledge search did not find it. Once
  // only per entry, and only for texts of two or more words; a one-word text
  // keeps the order of today.
  const asked = normalize(text);
  if (knowledge && asked.split(' ').filter(Boolean).length >= 2) {
    const taken = new Set();
    const added = [];
    let write = 0;
    for (let i = 0; i < products.length; i++) {
      const verdict = hitMatch(sources[i], text);
      const entry =
        verdict === 'exact' || verdict === 'part'
          ? entryHolding(knowledge, products[i].value)
          : null;
      if (entry && !taken.has(entry.id)) {
        taken.add(entry.id);
        const known = ours.find((option) => option.value === entry.id);
        if (known) known.strong = true;
        else {
          added.push({
            value: entry.id,
            label: entry.name,
            detail: '',
            groupLabel: '',
            strong: true,
            data: { kind: entry.id, name: entry.name, products: null },
          });
        }
        continue; // the entry takes the hit's place
      }
      products[write] = products[i];
      sources[write] = sources[i];
      write += 1;
    }
    products.length = write;
    sources.length = write;
    // the entries stand first, in the order the hits came, but never before
    // the entry whose own name the text is: "Cisco Secure Firewall" is that
    // product, not its management center
    if (added.length) {
      const own = ours.filter((option) => isNamed(knowledge.get(option.value), option, asked));
      const others = ours.filter((option) => !own.includes(option));
      ours.splice(0, ours.length, ...own, ...added, ...others);
    }
  }
  for (const option of ours) {
    const entry = (knowledge && knowledge.get(option.value)) || {};
    option.named = isNamed(entry, option, asked);
    const same = products.filter((p) => p.strong && (entry.cpe || []).includes(p.value));
    option.strong =
      !!option.strong ||
      strongEntry({ name: option.label, aliases: entry.aliases, cpe: entry.cpe }, text) ||
      same.length > 0;
    option.exact = same.length > 0;
    for (const p of same) p.strong = false;
  }
  // `sure`: is the first answer what the text names? askWhich reads it, and a
  // guess (an explicit false) is never added by Enter alone. An entry of ours
  // is sure when it is strong, named or exact, or when its name, an alias, its
  // id or the text in its brackets equals the text or begins with it ("postg"
  // finds PostgreSQL). An entry found only by a tag, a role or a typing error
  // fails that test and stays a guess. A product of the lookup is sure when it
  // is strong (an entry of ours that stands for it takes that mark, and the
  // entry is sure beside it), when its own product name, or one id of its
  // joined group in `also`, equals the text (as strongProduct compares them,
  // but without the least number of CVEs), or when the maker and product rule
  // calls it exact. A maker alone and a part are not sure. Pure.
  for (const option of ours) {
    const entry = (knowledge && knowledge.get(option.value)) || {};
    option.sure =
      !!option.strong ||
      !!option.named ||
      !!option.exact ||
      namesOf(entry, option).some((name) => {
        const x = normalize(name);
        return !!asked && (x === asked || x.startsWith(asked));
      });
  }
  for (let i = 0; i < products.length; i++) {
    const source = sources[i];
    products[i].sure =
      !!products[i].strong ||
      hitMatch(source, text) === 'exact' ||
      (!!asked &&
        [source && source.id, ...((source && source.also) || [])].some((name) => ownName(name) === asked));
  }
  return { options: orderOptions(ours, products), labels };
}

// The names of one entry of ours: its name, its id, its aliases and the text
// in its brackets, which are names of their own ("iPhone (iOS)" answers
// "ios"). The option's label and value stand in for an entry the knowledge
// does not give.
function namesOf(entry, option) {
  const e = entry || {};
  const brackets = String(e.name || '').match(/\(([^)]+)\)/g) || [];
  return [
    option.label,
    option.value,
    e.id,
    ...(e.aliases || []),
    ...brackets.map((g) => g.replace(/[()]/g, '')),
  ];
}

// Is the text the name, the id ("rhel") or another name of a product we look
// up? `asked` is the text already normalised.
function isNamed(entry, option, asked) {
  const e = entry || {};
  return (
    (e.cpe || []).length > 0 &&
    [option.label, option.value, ...(e.aliases || [])].some((name) => normalize(name) === asked)
  );
}

// The first entry of the knowledge whose cpe list holds the product id, or
// null; the kinds come in the order of the entities file.
function entryHolding(knowledge, id) {
  for (const kind of knowledge.kinds()) {
    const entry = knowledge.get(kind);
    if (entry && Array.isArray(entry.cpe) && entry.cpe.includes(id)) return entry;
  }
  return null;
}

// The first entry of the knowledge whose cpe list holds each product id, by
// id: the map the `holds` mark of a product option is read from, with the
// same order as entryHolding. One pass over the kinds, so a field answer
// costs one walk of the data and not one per hit. Without a knowledge, or
// without its kinds (a test stand-in), the map stays empty.
function holdersOf(knowledge) {
  const out = new Map();
  if (!knowledge || !knowledge.kinds) return out;
  for (const kind of knowledge.kinds()) {
    const entry = knowledge.get(kind);
    for (const cpe of (entry && entry.cpe) || []) {
      if (!out.has(cpe)) out.set(cpe, kind);
    }
  }
  return out;
}

// An option of ours: a knowledge option, whose data carries the kind of the
// entry. A product of the lookup carries the kind "box", and so does the
// free way in; the stacks and the repo lines come later, outside these two.
function isOurs(option) {
  const kind = option && option.data && option.data.kind;
  return !!kind && kind !== 'box';
}

/**
 * The order of the two groups of an add field, with the group heads of the
 * box: the knowledge's options and the products of the lookup, each in the
 * order it came. A strong product stands before our weak entries and after
 * our strong ones (productAnswer decides); with no strong product the
 * knowledge stands first, the entry that holds the product of exactly this
 * name (`exact`) before the weak ones, then the products. The heads follow
 * the combobox, which draws a head on the first option of a group and lets it
 * cover the options after it until the next head: no head stands twice, and
 * no entry of ours stands under "More products". Pure.
 */
export function orderOptions(ours, products) {
  const strip = (option) => ({ ...option, groupLabel: '' });
  const ourList = ours.map(strip);
  const productList = products.map(strip);
  const strong = productList.filter((option) => option.strong);
  const rest = productList.filter((option) => !option.strong);
  if (!strong.length) {
    // the entry that holds the product of exactly this name comes before our
    // weak ones: "vault" is HashiCorp Vault, not the general secrets vault
    const weakAt = ourList.findIndex((option) => !option.strong);
    const exactAt = ourList.findIndex((option) => option.exact);
    if (weakAt >= 0 && exactAt > weakAt) ourList.splice(weakAt, 0, ...ourList.splice(exactAt, 1));
    if (ourList.length) ourList[0].groupLabel = 'Common systems';
    if (productList.length) productList[0].groupLabel = 'More products';
    return [...ourList, ...productList];
  }
  const named = [];
  const weak = [];
  for (const option of ourList) {
    (option.strong ? named : weak).push(option);
  }
  if (weak.length) {
    // our weak matches carry "Common systems" and the other products "More
    // products"; the exact names stand above the heads, without one, so no
    // entry of ours stands under "More products" and no head stands twice
    weak[0].groupLabel = 'Common systems';
    if (rest.length) rest[0].groupLabel = 'More products';
    return [...named, ...strong, ...weak, ...rest];
  }
  if (named.length) named[0].groupLabel = 'Common systems';
  if (strong.length) strong[0].groupLabel = 'More products';
  return [...named, ...strong, ...rest];
}

// How many answers of the text without its version stand before the answers of
// the whole text.
const CUT_OPTIONS = 3;

/**
 * The answers of a text with a version at its end: `whole` are the answers of
 * the whole text, `cut` those of the text without the version, and `read` is
 * what versionWord or loneDigitTail made of the text. With no answer for the whole text the
 * others stand, each with the version behind its name. A single digit is no
 * version (`word` is null then): "drupal 7" offers Drupal without a version,
 * and the page asks for it; what a lone digit does today stays, and the rule
 * of the entry below works only with a version.
 *
 * When the cut text leads with an entry of ours that is strong or named, and
 * every answer of the whole text that holds its list stands in the cpe list
 * of that same entry - the entry itself, standing there for one of the ids,
 * or a product of the list - the entry with the version stands first, then
 * the rest of the whole list without doubles ("sql server 2019" gives our
 * SQL Server with the version 2019, "office 2019" our Microsoft Office).
 * Two things keep the whole list: an entry of ours whose own name, id or
 * alias IS the whole text ("windows server 2019", "windows 11", "cisco
 * secure firewall"), and a strong product of the whole text that does NOT
 * belong to the entry, and a device, whose number is its model and no
 * version ("asa 5525", "nexus 3064").
 *
 * With no answer that holds the list, the first answers of the cut text stand
 * before the others when they lead with the product the text names, and the
 * whole text names nothing strong, nothing with enough CVEs of its own and no
 * device ("ubuntu 22.04"). In every other case the whole text keeps its
 * list. Pure.
 */
export function versionOptions(whole, cut, read) {
  const withVersion = !read.word
    ? cut
    : cut.map((option) => ({
        ...option,
        label: option.label + ' ' + read.word,
        data: { ...option.data, version: read.word },
      }));
  if (!whole.length) return withVersion;
  const enough = (option) => option.cves >= STRONG_PRODUCT_MIN_CVES;
  const device = (option) => /_firmware$/.test(option.value);
  const holds = (option) => option.strong || enough(option) || device(option);
  if (read.word && whole.some(holds) && !whole.some((option) => isOurs(option) && option.named)) {
    // The entry of ours the cut text leads with: an entry of ours of the cut
    // that is strong or named, and that holds every answer of the whole text
    // that holds its list. Then the entry with the version stands first, and
    // the rest of the whole list without doubles; the entry carries no group
    // head, so no head stands twice.
    const entry = cut.find(
      (option) =>
        isOurs(option) &&
        (option.strong || option.named) &&
        whole.filter(holds).every((o) => o.value === option.value || o.holds === option.value)
    );
    if (entry) {
      const rest = whole.filter((option) => option.value !== entry.value && option.holds !== entry.value);
      return [
        { ...entry, label: entry.label + ' ' + read.word, data: { ...entry.data, version: read.word }, groupLabel: '' },
        ...rest,
      ];
    }
  }
  if (whole.some(holds)) return whole;
  const first = cut[0];
  const leads =
    first &&
    (first.strong || first.named || (enough(first) && !device(first) && holdsWords(first, read.rest)));
  if (!leads) return whole;
  const own = new Set(whole.map((option) => option.value));
  const near = withVersion.filter((option) => !own.has(option.value)).slice(0, CUT_OPTIONS);
  // the first ones carry no group head, so no head stands twice
  return [...near.map((option) => ({ ...option, groupLabel: '' })), ...whole];
}

/**
 * The answers of a text whose end carries edition words ("ubuntu 22.04 lts"):
 * `whole` are the answers of the whole text, `cut` those of the text without
 * the words, which editionCut made. The cut answers stand first, then those
 * of the whole text without doubles - unless the whole text finds an entry of
 * ours by its own name, or a strong product that is not one of an entry's
 * ids: then the whole text keeps its list. Pure.
 */
export function editionOptions(whole, cut) {
  if (!cut.length) return whole;
  const keeps = whole.some(
    (option) => (isOurs(option) && option.named) || (!isOurs(option) && option.strong && option.holds == null)
  );
  if (keeps) return whole;
  const own = new Set(cut.map((option) => option.value));
  return [...cut, ...whole.filter((option) => !own.has(option.value))];
}

// Does this option keep the list it stands in: a product with exactly the
// typed name, or an entry of ours by its own name?
function keepsList(option) {
  return !!option.strong || (isOurs(option) && !!option.named);
}

/**
 * The answers of a text with small words in it ("nginx server", "ubuntu server
 * 22.04 lts"): `whole` are the answers of the whole text, `cut` those of the
 * text without them, which plainText made. A whole text that finds nothing
 * gives way. So does one that finds only side products of the maker, when the
 * cut text leads with the product itself: "jenkins server" is Jenkins, not its
 * plug-in for Bitbucket. Then the first strong answers of the cut text stand
 * before the others. A whole text that finds an entry of ours by its own name
 * keeps its list ("sql server", "mysql server", "web server"); one that finds
 * it by a tag does not ("python3" finds our general "Library"). Pure.
 */
export function fillerOptions(whole, cut) {
  if (!whole.length) return cut;
  if (whole.some(keepsList)) return whole;
  const lead = cut.filter((option) => option.strong || option.named).slice(0, CUT_OPTIONS);
  if (!lead.length) return whole;
  const own = new Set(lead.map((option) => option.value));
  // the first ones carry no group head, so no head stands twice
  return [
    ...lead.map((option) => ({ ...option, groupLabel: '' })),
    ...whole.filter((option) => !own.has(option.value)),
  ];
}

// The text without the small words behind the name, the version kept at its
// end: "ubuntu server 22.04 lts" is "ubuntu 22.04", "windows 10 pro 22h2" is
// "windows 10 22h2", "wordpress core 6.4.2" is "wordpress 6.4.2". null when
// no small word stands there.
function plainText(text) {
  const given = editionCut(text)?.rest ?? text;
  const tail = versionWord(given) || loneDigitTail(given);
  const cut = fillerCut(tail ? tail.rest : given);
  if (!cut) return null;
  return tail ? cut.rest + ' ' + tail.word : cut.rest;
}

// A repo address goes to its own choice (repoAddOption), never to the cleaned
// step.
const REPO_ADDRESS_RE = /github\.com[:/]/;

/**
 * The answers of one typed text, the one chain behind every add field. `ask`
 * gives the options of a text (productAnswer), at once or as a promise. The
 * whole text, the text without the version at its end (versionOptions), the
 * edition words at its end (editionOptions), the small words behind the name
 * (fillerOptions) and the text as a person would have typed it (cleanedName)
 * each have their say.
 */
export async function fieldAnswers(text, ask) {
  const withVersion = async (t) => {
    const whole = await ask(t);
    const version = versionWord(t);
    const tail = version || loneDigitTail(t);
    if (!tail) return whole;
    // a lone digit ("log4j 2") is no version: the page asks for it, and so it
    // does for the number of a phone ("iPhone 13", modelDevice)
    const read = version && !modelDevice(t) ? version : { word: null, rest: tail.rest };
    return versionOptions(whole, await ask(read.rest), read);
  };
  // the version at the end and the small words behind the name: the two cuts
  // a typed text goes through, as the chain itself gives them
  const answersOf = async (t) => {
    const out = await withVersion(t);
    const plain = plainText(t);
    return plain ? fillerOptions(out, await withVersion(plain)) : out;
  };
  const edition = editionCut(text);
  let out = edition
    ? editionOptions(await ask(text), await withVersion(edition.rest))
    : await withVersion(text);
  const plain = plainText(text);
  if (plain) out = fillerOptions(out, await withVersion(plain));
  // the last step: the text without the marks a command, a banner or a label
  // leaves ("php7.4", "openssh-server"). A list with commas answers part by
  // part, and a repo address goes to its own choice.
  const cleaned = splitProducts(text) || REPO_ADDRESS_RE.test(text) ? null : cleanedName(text);
  if (!cleaned || out.some(keepsList)) return out;
  return fillerOptions(out, await answersOf(cleaned));
}

// Does the name of one option, its maker included, hold every word of a text
// as a whole word: "Ubuntu Linux (Canonical)" holds "canonical ubuntu", and
// "Marketing (Oracle)" does not hold "market".
function holdsWords(option, text) {
  const words = new Set(wordsOf(option.label));
  return wordsOf(text).every((word) => words.has(word));
}

/**
 * The option of one common stack: the name of the stack, and under
 * it the systems it holds as a quiet note, the names from the environment
 * data (never typed twice). The group head "Common stacks" stands on the
 * first, and the data carries the stack's id, so the pick adds the whole
 * stack in one step.
 */
export function stackOptions(stack) {
  return {
    value: 'stack:' + stack.id,
    label: stack.name,
    also: (stack.holds || []).join(', '),
    detail: '',
    groupLabel: 'Common stacks',
    data: { kind: 'stack', stack: stack.id },
  };
}

/**
 * The last option of an add field: "Add '…' without a product", a way in for
 * a word nobody has. null when the text is empty or is a name the knowledge
 * knows, so the chip never stands beside its own name.
 */
export function freeOption(text, knownNames) {
  const needle = String(text).trim();
  if (!needle || knownNames.has(needle.toLowerCase())) return null;
  return {
    value: '__add__' + needle,
    label: 'Add “' + needle + '” without a product',
    detail: '',
    groupLabel: '',
    data: { kind: 'box', name: needle, products: null },
  };
}

// The mark of the free option: its value carries the prefix.
export function isFreeOption(option) {
  return String((option && option.value) || '').indexOf('__add__') === 0;
}

// The kind of an option's data: "stack" for a common stack, "repo" for a repo
// line, the knowledge's kind or "box" for the rest.
function kindOf(option) {
  return (option && option.data && option.data.kind) || null;
}

/**
 * The question of an Enter on the first answer, or null when Enter may add it.
 * The first option is free ("Add '…' without a product"), a common stack, a
 * repo line, or not a guess (`sure !== false`: only an explicit false is a
 * guess, so the options of other callers keep today's way): null. Else the
 * question counts the answers that are not free, not a stack and not a repo:
 * two or more say "Which one do you have?", exactly one "Is it this one?".
 * Pure.
 */
export function askWhich(options) {
  const list = options || [];
  const first = list[0];
  if (!first) return null;
  if (isFreeOption(first) || kindOf(first) === 'stack' || kindOf(first) === 'repo') return null;
  if (first.sure !== false) return null;
  let counted = 0;
  for (const option of list) {
    if (isFreeOption(option)) continue;
    const kind = kindOf(option);
    if (kind === 'stack' || kind === 'repo') continue;
    counted += 1;
  }
  return counted >= 2 ? 'Which one do you have?' : 'Is it this one?';
}

/**
 * The question of a typed list whose parts are guesses, the words as the
 * person typed them: "Which hikvision do you have? Add it by its model." for
 * one part, "Which hikvision and zyxel do you have? Add them by their model."
 * for two. Pure.
 */
export function askSentence(words) {
  const list = (words || []).filter(Boolean);
  if (!list.length) return '';
  const names =
    list.length === 1 ? list[0] : list.slice(0, -1).join(', ') + ' and ' + list[list.length - 1];
  return list.length === 1
    ? 'Which ' + names + ' do you have? Add it by its model.'
    : 'Which ' + names + ' do you have? Add them by their model.';
}

/**
 * The parts of a typed list ("nginx, hikvision"), each asked on its own: the
 * parts whose first answer is no guess go to `added` (the first answer of the
 * part), the parts that find nothing at all to `misses`, and the parts that
 * are a guess to `unclear`, as the person typed them. Every part ends up in
 * exactly one of the three; none is dropped in silence. Pure.
 */
export async function partsAnswers(parts, ask) {
  const added = [];
  const misses = [];
  const unclear = [];
  for (const part of parts || []) {
    let found = [];
    try {
      found = (await ask(part)) || [];
    } catch {
      found = [];
    }
    if (!found.length) {
      misses.push(part);
      continue;
    }
    if (askWhich(found)) {
      unclear.push(part);
      continue;
    }
    added.push(found[0]);
  }
  return { added, misses, unclear };
}

/**
 * The one choice of an add field when its text is a single GitHub repo line:
 * "Add repo pallets/flask, tag 2.2.0", which adds the repo and opens the list
 * of the top bar. null when the text is not exactly one repo line, so the
 * field keeps its other answers for it. Pure.
 */
export function repoAddOption(text) {
  const read = readRepoLines(text);
  if (read.repos.length !== 1 || read.rest.trim() !== '') return null;
  const repo = read.repos[0];
  return {
    value: '__repo__' + repo.key,
    label: 'Add repo ' + repo.owner + '/' + repo.name + ', ' + refText(repo),
    detail: '',
    groupLabel: '',
    data: { kind: 'repo', repo: { owner: repo.owner, name: repo.name, ref: repo.ref } },
  };
}

/**
 * At most max options, the free one ("Add '…' without a product") kept last:
 * the cut falls on the middle, never on the way to add a word without a
 * product.
 */
export function capOptions(options, max = 40) {
  if (!Array.isArray(options) || options.length <= max) return options;
  const last = options[options.length - 1];
  return isFreeOption(last)
    ? [...options.slice(0, max - 1), last]
    : options.slice(0, max);
}

// How many a search found, said aloud once the answer is there.
export function foundText(count) {
  return count + ' found';
}

/**
 * The source of an add: the option's data {kind, name, products}, as the
 * dock's chips carry it, or a bare kind, as the suggestions and the helps
 * know it. One door for every caller, so there is one way to add a system:
 * the name comes from the data or from the knowledge, the products from the
 * data or from the kind's cpe list.
 */
export function sourceOf(source) {
  if (typeof source === 'string') return { kind: source };
  return source || {};
}

/**
 * The source a chip adds: the option's data, the name of the data or the
 * label of the option, the products of the data or null, and the version the
 * option brings or null.
 */
export function chipSource(option) {
  const data = (option && option.data) || {};
  return {
    kind: data.kind || 'box',
    name: data.name || (option && option.label),
    products: data.products || null,
    version: data.version || null,
  };
}
