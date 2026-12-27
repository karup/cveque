// The environment page. It owns the store, the two views (the empty
// environment and the work view with systems), the banner and the states,
// the headline from the numbers, the effect of the last change, the counters
// that filter, and the footer lines. The columns and the empty panel live in
// their own files; this file wires them to the store and re-renders.
//
// app.js only switches between the #environment and #list views; everything
// here belongs to #environment.

import { createStore, BROKEN_KEY } from '../env/store.js';
import { knowledgeOptions, freeOption, stackOptions, chipSource, repoAddOption } from './options.js';
import { prettyName, joinedNamesText, idName, systemProduct } from './names.js';
import { stacksFor } from '../env/stacks.js';
import { INTERNET, addSystem, withInternet, connect, changeKind, setProducts, rename, removeSystem, restoreSystem, putInFront } from '../env/graph.js';
import { removeStored } from '../keys.js';
import { OFFLINE_LINE } from '../words.js';
import { versionWord, loneDigitTail } from '../logic.js';
import { normalizeVersion, versionFormFit } from '../local/versions.js';
import {
  checkLine,
  handLine,
  couldLine,
  whichHeadline,
  numbersHeadline,
  effectParts,
  effectTail,
  uncheckedGroupsOf,
  unnamedSentence,
  unknownSentence,
  failedSentence,
} from './sentences.js';
import { addedForText } from '../latest/model.js';
import { captureFocus, restoreFocus, makeAnnouncer, el, glyph, fmtInt, fmtDate, plural, toast } from './dom.js';
import { hiddenSentence } from '../env/not-mine.js';
import { createNotMineLine } from '../env/not-mine-line.js';
import { createEmpty } from './empty.js';
import { createSystems } from './systems.js';
import { createFixes } from './fixes.js';
import { createFiles } from './files.js';
import { createMap } from './map.js';
import { createRepoView } from './repo.js';
import { openOwnCve } from './about.js';
import { couldBeYours, awaited } from './could.js';

// The counters, in their order, with the sign of each. The
// priority leads; P1+ always shows, the rest only when there is something.
// "not rated yet" stands after P4 and before "check by hand": no colour of a
// priority and no dashed circle of the hand (they are different things), so
// it wears the hollow sign of the ink.
const COUNTERS = [
  { key: 'p1plus', label: 'P1+', glyph: 'p1x', always: true },
  { key: 'p1', label: 'P1', glyph: 'p1' },
  { key: 'p2', label: 'P2', glyph: 'p2' },
  { key: 'p3', label: 'P3', glyph: 'p3' },
  { key: 'p4', label: 'P4', glyph: 'p4' },
  { key: 'unscored', label: 'not rated yet', glyph: 'hand' },
  { key: 'hand', label: 'check by hand', glyph: 'none' },
];

export function startEnvPage({ api, onState, save, fillWorld, panel, openWorld, notMine = null, goToList = null, openRepoList = null } = {}) {
  const $ = (id) => document.getElementById(id);
  const say = makeAnnouncer($('env-status')).say;

  // what the last change was: {text, kind, systemId}. kind is "add" for the
  // systems that were added and "undo" for the undos, so the line under the
  // headline can say what the action did.
  let lastChange = null;
  let pendingFocusVersion = false;
  let pendingFocusSystem = null;
  let filter = null; // 'p1plus' | 'p1' | 'p2' | 'p3' | 'p4' | 'unscored' | 'hand' | null
  let noteBanner = null; // {text} after a file or the example was loaded
  let mapsBuilt = false;
  let blank = false; // the empty drawing was asked for: only the internet in it
  let world = null; // the CVEs to fix first in the world this week
  let worldAsked = false;
  let worldFailed = false; // one of the two lists of the world could not be loaded
  let year = null; // the CVEs to fix first of the year, for boxes without a product
  let yearAsked = false;
  let could = couldBeYours(null, null); // which of them could be about the drawing
  const iconOf = new Map(); // kind -> the entity's icon path, as delivered
  const lineIcons = new Map(); // kind -> a line icon, a product's role as fallback
  const nvdKind = new Map(); // NVD name -> the knowledge kind that carries it

  const store = createStore({
    api,
    storage: window.localStorage,
    onChange: () => {
      // the progress of a repo check moves its own line, not the whole page
      if (ctx.repo.onlyProgress(store.state)) return;
      render();
      if (onState) onState(store.state);
    },
  });

  const ctx = {
    store,
    api,
    say,
    render: () => render(),
    knowledge: () => store.state.knowledge,
    iconOf,
    lineIcons,
    nvdKind,
    notMine,
    setDrawing,
    // CVE IDs go to the list page, ranked: the one function of app.js, handed
    // in so both views walk the same way
    goToListWithCves: goToList,
    isPhone: () => window.matchMedia('(max-width: 700px)').matches,
    visible: () => document.body.getAttribute('data-view') === 'environment',
    currentFilter: () => filter,
    searchProducts,
    addFromOption,
    addMany,
    showNote,
    loadExample: () => files.loadExample(),
    openFile: () => files.openFile(),
    startAgain: () => files.startAgain(),
    startBlank,
    leaveBlank: () => {
      blank = false;
    },
    fillWorld: fillWorld || null,
    world: () => world,
    could: () => could,
    couldHidden: () => couldHidden,
    takeOffForDrawing,
    // a CVE opens in the one panel of the page: one of the reader's systems,
    // or one of the world that could be about a system
    openCve: (row, actions) =>
      openOwnCve(panel, store.state, row, { lineIcons, actions, hideOwn: notMine ? hideOwnSystem : null }),
    openWorldCve: (t, system) =>
      openWorld(
        t,
        system
          ? {
              note: 'could be yours',
              actions: t.product ? [{ text: 'Set as my ' + system.name, main: true, run: () => setProduct(system, { id: t.product, name: t.name }) }] : [],
            }
          : {}
      ),
    setProduct,
  };

  // The line under the world list of the empty page: the short form,
  // because the line there stands beside the count of the list.
  const worldLine = notMine ? createNotMineLine({ notMine, short: true, heading: '#env-world-title' }) : null;
  if (worldLine) {
    const rows = $('env-world-rows');
    if (rows) rows.before(worldLine.node);
  }

  // --- the list -------------------------------------------------------------

  // The rows the list hides are not "could be yours": every view asks the one
  // list, and the marks of the drawing follow the rows that stand. The counts
  // of what the list took out of these rows stand for the line of the group.
  let couldHidden = { hidden: 0, attacked: 0 };
  function filterCould(out) {
    if (!notMine) return out;
    const split = notMine.split(out.rows);
    couldHidden = { hidden: split.hidden.length, attacked: split.attackedHidden };
    if (!split.hidden.length) return out;
    const keep = new Set(split.shown.map((row) => row.cve));
    const bySystem = new Map();
    for (const [id, rows] of out.bySystem) {
      const kept = rows.filter((row) => keep.has(row.cve));
      if (kept.length) bySystem.set(id, kept);
    }
    return {
      bySystem,
      rows: split.shown,
      attacked: split.shown.filter((row) => row.priority === 'P1+').length,
    };
  }

  // The products that just arrived in the drawing take their entry off the
  // list: "I run this", the search, a stack, a layout, a file. One place for
  // every way a system joins, and the rule stays in site/env/not-mine.js.
  function takeOffForDrawing(drawing) {
    if (!notMine || !drawing) return;
    for (const system of drawing.systems || []) {
      if (system.kind === INTERNET) continue;
      const product = systemProduct(system, store.state);
      if (product) notMine.takeOff(product);
    }
  }

  function takeOffOption(option) {
    if (!notMine) return;
    const data = (option && option.data) || {};
    // a common stack takes its own products off in addStack
    if (data.kind === 'stack') return;
    const product = systemProduct(
      { kind: data.kind || 'box', products: data.products || null, name: data.name },
      store.state
    );
    if (product) notMine.takeOff(product);
  }

  // "I don't have PHP" on a CVE of one's own system: the system
  // leaves the drawing, as its own remove does and with its links rejoined the
  // same way, and its product goes on the list. The undo brings the system
  // back with its links and version: while nothing has touched the drawing
  // since, the store's own undo; after a change in between, the system goes
  // back into the present drawing with restoreSystem, and the later changes
  // stay.
  function hideOwnSystem(system, product) {
    const st = store.state;
    const rows =
      st.findings.filter((r) => r.system === system.id).length +
      (st.unsure || []).filter((r) => r.system === system.id).length;
    const attacked =
      st.findings.filter((r) => r.system === system.id && r.priority === 'P1+').length +
      (st.unsure || []).filter((r) => r.system === system.id && r.priority === 'P1+').length;
    const before = st.drawing;
    const removed = before.systems.find((s) => s.id === system.id) || null;
    setDrawing((drawing) => removeSystem(drawing, system.id, st.knowledge), system.name + ' removed');
    const after = st.drawing;
    notMine.add(product);
    toast(hiddenSentence(product.name, rows, attacked), {
      text: 'Undo',
      run: () => {
        notMine.remove(product);
        if (store.state.drawing === after) {
          store.undo();
        } else if (removed) {
          store.change((drawing) => restoreSystem(drawing, removed, before), '');
        }
      },
    });
  }

  const empty = createEmpty(ctx);
  const systems = createSystems(ctx);
  const fixes = createFixes(ctx);
  const files = createFiles(ctx);
  const map = createMap(ctx);
  // the repo systems: the branch sign, the card and the lists, the check line
  ctx.repo = createRepoView(ctx);
  ctx.repo.mount();

  // A small hook for the perf harness: only when the page is opened with
  // ?debug, so an ordinary page keeps the store private.
  if (new URLSearchParams(window.location.search).has('debug')) {
    window.__cpv = { store, ctx, map, graph: { addSystem, connect, putInFront } };
  }

  // --- the shared pieces the views call ----------------------------------

  // The search behind every "add a system" field, in four groups: "Common
  // systems" (our own knowledge) first, then "More products" (the rest, with
  // their number of CVEs), then "Common stacks" (the common stacks,
  // when opts.stacks is given), then "Add '…' without a product". An
  // option found by an alias or a tag says so, and a product the library
  // cannot look up says "not looked up". The last group, and the group heads,
  // are for the environment's add fields (opts.addFree); the first page's
  // product search gets the plain list, so a word that finds nothing still
  // says so. The first group and the last chip come from the same helpers the
  // dock uses (env-page/options.js), so every field answers the same.
  async function searchProducts(text, opts = {}) {
    // A field somebody clicked before the data came waits for it, so the
    // common stacks still open.
    if (!store.state.knowledge && store.state.loading) await store.start();
    let { options: out, labels } = await productOptions(text);
    // the version in one text: "linux kernel 6.12.100" is no product
    // name. When the whole text finds nothing and its last word is a version,
    // the text without it finds the product, and every hit carries the version
    // behind its name. The whole text always comes first, so "Windows 11" and
    // "Office 2019" never reach here.
    if (!out.length) {
      const word = versionWord(text);
      if (word) {
        const found = await productOptions(word.rest);
        out = found.options.map((option) => ({
          ...option,
          label: option.label + ' ' + word.word,
          data: { ...option.data, version: word.word },
        }));
      } else {
        // the lone digit at the end: "log4j 2" finds nothing, for a
        // lone digit is no version and no part of a product name. The hits of
        // the text without it are offered, with no version set, so the sentence
        // asks for the version as for any system without one. "Windows 11" and
        // "Office 2019" find their whole text and never reach here.
        const tail = loneDigitTail(text);
        if (tail) {
          const found = await productOptions(tail.rest);
          out = found.options;
        }
      }
    }
    // the common stacks: the whole list on an empty field, the
    // stacks the text matches while typing, after the exact products and the
    // other groups, and before the "without a product" way in
    if (opts.stacks) {
      for (const stack of stacksFor(store.state.knowledge, text)) out.push(stackOptions(stack));
    }
    if (opts.addFree) {
      // a repo line is one choice: the repo joins and the list of the top bar
      // opens; the other answers of the field stand aside for it
      const repo = repoAddOption(text);
      if (repo) {
        out.length = 0;
        out.push(repo);
        return out;
      }
      // the last group: add the text as a system without a product, unless the
      // text is a name we already know. Only for the environment's add fields.
      const last = freeOption(text, labels);
      if (last) out.push(last);
    }
    return out;
  }

  // The product and knowledge hits of one text, the first two groups of the
  // field: the knowledge's own entries, then the NVD products, each named the
  // way the search names a product known by its id.
  async function productOptions(text) {
    const knowledge = store.state.knowledge;
    const { options: out, labels } = knowledgeOptions(knowledge, text);
    const seen = new Set(out.map((option) => option.value));
    if (String(text).length >= 2) {
      try {
        const answer = await api.getProducts(text);
        let firstNvd = true;
        for (const p of (answer && answer.products) || []) {
          // the knowledge already names this product: its own entry is better
          if (seen.has(p.id) || labels.has(String(p.product).toLowerCase())) continue;
          seen.add(p.id);
          const n = typeof p.cves === 'number' ? fmtInt(p.cves) : null;
          out.push({
            value: p.id,
            // the name as people write it, the vendor in brackets when the
            // product does not carry it, and the number of CVEs at the right:
            // "Tomcat Native (Apache)  8 CVEs"
            label: idName(p.vendor, p.product),
            detail: n ? n + (n === '1' ? ' CVE' : ' CVEs') : null,
            // the other names of a joined group, as a quiet note under the
            // name; empty when the hit stands for one name only
            also: joinedNamesText(p),
            groupLabel: firstNvd ? 'More products' : '',
            // the system on the drawing gets the readable name too, and keeps
            // the id of the hit as its product, never the other names
            data: { kind: 'box', name: prettyName(p.product), products: [p.id] },
          });
          firstNvd = false;
        }
      } catch {
        // the NVD search may fail; the knowledge results stand on their own
      }
    }
    return { options: out, labels };
  }

  // The version a field's option brings: the text as the version
  // field takes it, through the same check the version field's value goes
  // through in the lookup: the library's own reading of it, and the version
  // form of the product when the product has one. A version the form refuses
  // is left empty, and the sentence says so.
  function versionFor(data) {
    const raw = data && data.version;
    if (!raw) return { version: null, refused: null };
    const given = normalizeVersion(raw);
    const knowledge = store.state.knowledge;
    const forms = [];
    const own = data.kind && data.kind !== 'box' && knowledge ? knowledge.get(data.kind) : null;
    if (own && own.versions) forms.push(own.versions);
    for (const id of (data && data.products) || []) {
      const kind = nvdKind.get(id);
      const entry = kind && knowledge ? knowledge.get(kind) : null;
      if (entry && entry.versions) forms.push(entry.versions);
    }
    if (given !== null) {
      for (const form of forms) {
        if (!versionFormFit(given, form).ok) return { version: null, refused: raw };
      }
    }
    return { version: raw, refused: null };
  }

  // Add one system from a combobox option, on the internet, and open the work
  // view with the cursor in its version field. opts.firstPage marks the adds
  // that come from the first page, whose sentence says "added to your
  // systems.". A version the option brings goes through the same
  // check the version field's value goes through; one the data refuses is
  // left empty, and the sentence says so.
  function addFromOption(option, opts = {}) {
    const data = (option && option.data) || {};
    // a common stack: the whole stack in one step, with one Undo
    if (data.kind === 'stack') {
      addStack(data.stack);
      return;
    }
    // a repo line: the repo joins the drawing, as every repo of the list
    // joins, and the list of the top bar opens on it. "repo" is also the kind
    // of a code repository on the drawing (GitLab), which holds no repo line
    if (data.kind === 'repo' && data.repo) {
      addRepoFromOption(data.repo);
      return;
    }
    if (!data.kind) return;
    takeOffOption(option);
    const name = data.name || option.label;
    const { version, refused } = versionFor(data);
    // the id the system will get: the internet first when it is not there yet
    let seq = store.state.drawing.seq;
    if (!store.state.drawing.systems.some((s) => s.kind === INTERNET)) seq += 1;
    const addedId = 't' + (seq + 1);
    let text = name + (opts.firstPage ? ' added to your systems' : ' added');
    // no suggestion equals the text: the page says what was made of it
    // ("Added WordPress for "wordpres"."), and the Undo stands beside it
    if (opts.typed) text = addedForText(name, opts.typed);
    if (refused) text += ', but its version ' + refused + ' does not look like the ones in the data';
    setDrawing(
      (drawing) => {
        let next = withInternet(drawing);
        const netId = next.systems.find((s) => s.kind === INTERNET).id;
        const added = addSystem(next, data.kind, {
          name: data.name || option.label,
          products: data.products || null,
          version,
        });
        next = added;
        const id = next.systems[next.systems.length - 1].id;
        const linked = connect(next, netId, id);
        return linked.drawing || next;
      },
      text,
      { focusVersion: true, kind: 'add', systemId: addedId }
    );
  }

  // The repo of an add field's choice: it joins on the internet, as every repo
  // of the list joins, and the list of the top bar opens on it. Nobody is
  // asked. The saved drawing is open first, else the repo would join an empty
  // drawing that the saved drawing then replaces.
  async function addRepoFromOption(repo) {
    if (!store.state.ready) await store.start();
    const before = store.state.drawing;
    store.addRepos([repo]);
    say(repo.name + (store.state.drawing === before ? ' was not added: it is there already, or the list is full.' : ' added.'));
    if (openRepoList) openRepoList();
  }

  // The repos the list of the top bar added: the store has already changed,
  // and the words of the change are the page's, so the line under the headline
  // says what joined. A repo that is a product without a version waits for its
  // tag, as every add without a version waits for its version.
  function noteReposAdded(systems) {
    const list = (Array.isArray(systems) ? systems : []).filter((s) => s && s.repo);
    if (!list.length) return;
    lastChange = {
      text: list.length === 1 ? list[0].name + ' added' : fmtInt(list.length) + ' repos added',
      kind: 'add',
      systemId: list.length === 1 ? list[0].id : null,
      guide: false,
    };
    // a note belongs to the change it came with: this change is a new one
    noteBanner = null;
    pendingFocusVersion = false;
    pendingFocusSystem = null;
    render();
  }

  // Add a common stack, in one step with one Undo: the internet
  // first when it is not there, then the systems of the stack the data knows,
  // in the order of the table, and the links through connect(), so a link the
  // rules of the drawing refuse is left out and nothing breaks. Products
  // already in the drawing (by kind) are not added twice, and nothing is
  // asked. The sentence says what was added and what to do next, and the
  // cursor goes to the version of the first system of the stack.
  function addStack(stackId) {
    const stack = stacksFor(store.state.knowledge, '').find((s) => s.id === stackId);
    if (!stack || !stack.systems.length) return;
    const total = stack.systems.length;
    // the products the stack brings take their entry off the list
    for (const sys of stack.systems) {
      const product = systemProduct({ kind: sys.id, products: null, name: sys.name }, store.state);
      if (product && notMine) notMine.takeOff(product);
    }
    // the id the first system of the stack has or will get, for the cursor
    let seq = store.state.drawing.seq;
    if (!store.state.drawing.systems.some((s) => s.kind === INTERNET)) seq += 1;
    const haveFirst = store.state.drawing.systems.find((s) => s.kind === stack.systems[0].id);
    const firstId = haveFirst ? haveFirst.id : 't' + (seq + 1);
    setDrawing(
      (drawing) => {
        let next = withInternet(drawing);
        const map = new Map([[INTERNET, next.systems.find((s) => s.kind === INTERNET).id]]);
        for (const sys of stack.systems) {
          const have = next.systems.find((s) => s.kind === sys.id);
          if (have) {
            map.set(sys.id, have.id);
            continue;
          }
          next = addSystem(next, sys.id, { name: sys.name });
          map.set(sys.id, next.systems[next.systems.length - 1].id);
        }
        for (const [from, to] of stack.links) {
          const a = map.get(from);
          const b = map.get(to);
          if (!a || !b || a === b) continue;
          const linked = connect(next, a, b);
          if (linked.drawing) next = linked.drawing;
        }
        return next;
      },
      stack.name + ' added, ' + plural(total, 'system'),
      { focusVersion: true, kind: 'add', systemId: firstId, guide: true }
    );
  }

  // Add several systems in one step, with one Undo: the adds of addFromOption
  // for every option at once, each on the internet. The sentence names what
  // was added, and the parts without a hit ("Not found: foo, bar.")
  // when there are any. The versions the options bring go through the same
  // check as the single add, and the parts whose version the data
  // refuses are named in the sentence. The cursor goes to the version of the
  // last one.
  function addMany(options, misses) {
    const adds = (options || []).map((option) => {
      const add = chipSource(option);
      const checked = versionFor(add);
      add.version = checked.version;
      return { add, refused: checked.refused };
    });
    if (!adds.length) return;
    let text = adds.map(({ add }) => add.name).join(', ') + ' added';
    const missing = (misses || []).filter(Boolean);
    if (missing.length) text += '. Not found: ' + missing.join(', ') + '.';
    const refused = adds.filter(({ refused }) => refused).map(({ add }) => add.name);
    if (refused.length) text += '. Not a version the data knows: ' + refused.join(', ') + '.';
    // the products of the list take their entry off the list
    for (const { add } of adds) {
      const product = systemProduct(
        { kind: add.kind || 'box', products: add.products || null, name: add.name },
        store.state
      );
      if (product && notMine) notMine.takeOff(product);
    }
    // the id the last system will get, as addFromOption works it out
    let seq = store.state.drawing.seq;
    if (!store.state.drawing.systems.some((s) => s.kind === INTERNET)) seq += 1;
    const lastId = 't' + (seq + adds.length);
    setDrawing(
      (drawing) => {
        let next = withInternet(drawing);
        const netId = next.systems.find((s) => s.kind === INTERNET).id;
        for (const { add } of adds) {
          next = addSystem(next, add.kind || 'box', {
            name: add.name,
            products: add.products || null,
            version: add.version,
          });
          const id = next.systems[next.systems.length - 1].id;
          const linked = connect(next, netId, id);
          if (linked.drawing) next = linked.drawing;
        }
        return next;
      },
      text,
      { focusVersion: true, kind: 'add', systemId: lastId }
    );
  }

  // The drawing with nothing but the internet in it, for a person who wants to
  // draw from nothing. It is no system, so a reload asks "What do you run?"
  // again.
  function startBlank() {
    blank = true;
    setDrawing((drawing) => withInternet(drawing), '');
    const field = document.querySelector('[data-focus-key="dock-q"]');
    if (field && field.offsetParent) field.focus({ preventScroll: true });
  }

  // The world's CVEs, asked once and only while there are no systems: the
  // empty page and the empty drawing show them.
  function askWorld() {
    if (worldAsked || !api.getOverview) return;
    worldAsked = true;
    api
      .getOverview('week')
      .then((answer) => {
        world = answer;
        worldFailed = false;
        render();
      })
      .catch(() => {
        worldAsked = false;
        worldFailed = true;
        renderBanner(store.state);
      });
  }

  // The year's CVEs, asked once and only when a system has no product yet:
  // they stand with it as "could be yours" (could.js).
  function askYear() {
    if (yearAsked || !api.getOverview) return;
    yearAsked = true;
    api
      .getOverview('year')
      .then((answer) => {
        year = answer;
        worldFailed = false;
        render();
        if (onState) onState(store.state); // the compare draws them too
      })
      .catch(() => {
        yearAsked = false;
        worldFailed = true; // never an empty "could be yours" without a word
        renderBanner(store.state);
      });
  }

  // Say which product a system is, chosen from the CVEs that could be about
  // it. A name nobody changed ("Firewall") becomes the product's; the cursor
  // goes to the version, the next thing to know.
  function setProduct(system, product) {
    const knowledge = store.state.knowledge;
    const known = nvdKind.get(product.id) || null;
    const entry = knowledge && knowledge.get(system.kind);
    const plain = !!entry && entry.name === system.name;
    setDrawing(
      (drawing) => {
        // a box the knowledge knows keeps its kind, so its rules stay (a
        // firewall is still in front); its product is set beside it
        let next = known ? changeKind(drawing, system.id, known) : drawing;
        next = setProducts(next, system.id, known ? null : [product.id]);
        return plain ? rename(next, system.id, product.name) : next;
      },
      system.name + ' runs ' + product.name,
      { focusVersion: true, kind: 'add', systemId: system.id }
    );
    // naming the product is saying "I run this": the entry goes
    if (notMine) notMine.takeOff({ product: product.id, name: product.name });
  }

  // Change the drawing through the store, remember what the change was for
  // the effect line, and optionally put the cursor in the version field of
  // the system it names.
  function setDrawing(fn, text, options = {}) {
    lastChange =
      text || options.kind
        ? {
            text: text || '',
            kind: options.kind || null,
            systemId: options.systemId || null,
            // a change that brings a starting drawing (a stack): the
            // effect line says what to do next instead of what moved
            guide: !!options.guide,
          }
        : null;
    pendingFocusVersion = !!options.focusVersion;
    pendingFocusSystem = options.systemId || null;
    // a note belongs to the change it came with: a new change clears the old
    // one, so "Started again. Undo" never stands beside a later change.
    // The note of this change is set after the change, by the caller.
    noteBanner = null;
    store.change(fn);
  }

  function showNote(note) {
    noteBanner = note ? (typeof note === 'string' ? { text: note } : note) : null;
  }

  // --- the maps built once the environment is loaded ----------------------

  function buildMaps(st) {
    const env = st.environment;
    if (!env) return;
    for (const entry of [...(env.entities || []), ...(env.products || [])]) {
      if (entry.icon) iconOf.set(entry.id, entry.icon);
    }
    for (const product of env.products || []) {
      for (const cpe of product.cpe || []) nvdKind.set(cpe, product.id);
    }
    // a line icon per kind: the kind's own, else its role's, so a product
    // without a logo still shows a role icon
    if (st.knowledge) {
      for (const kind of st.knowledge.kinds()) {
        const own = iconOf.get(kind);
        if (own) {
          lineIcons.set(kind, own);
          continue;
        }
        const entry = st.knowledge.get(kind);
        const role = entry && entry.role ? iconOf.get(entry.role) : null;
        if (role) lineIcons.set(kind, role);
      }
    }
    mapsBuilt = true;
  }

  // --- the render ---------------------------------------------------------

  function render() {
    const st = store.state;
    if (st.environment && !mapsBuilt) buildMaps(st);
    captureFocus();
    renderBanner(st);
    renderNote();
    const has = st.drawing.systems.some((s) => s.kind !== INTERNET);
    if (has) blank = false;
    else if (st.ready && document.body.dataset.view === 'environment') askWorld();
    if (has && awaited(st).length) askYear();
    could = filterCould(couldBeYours(st, year));
    const work = has || (blank && st.drawing.systems.length > 0);
    $('env-empty').hidden = work;
    $('env-work').hidden = !work;
    if (work) renderWork(st);
    else empty.render(st);
    if (worldLine) {
      const split = world && notMine ? notMine.split(world.first || []) : null;
      worldLine.render(split ? { hidden: split.hidden.length, attacked: split.attackedHidden } : { hidden: 0, attacked: 0 });
    }
    restoreFocus();
    // the focus of a change goes after the restore, so it is not put back on
    // the field that asked for the change: in the drawing the card of the
    // added system opens with the cursor in its Version field, in the lists
    // the row's field takes it
    if (pendingFocusVersion) {
      const id = pendingFocusSystem;
      pendingFocusVersion = false;
      pendingFocusSystem = null;
      const cardOpen = !document.getElementById('env-map').hidden;
      let target = null;
      if (id && cardOpen) {
        ctx.select(id);
        target = document.querySelector('[data-focus-key="card-ver-' + id + '"]');
      }
      if (!target && id) target = document.querySelector('[data-focus-key="ver-' + id + '"]');
      if (!target) target = document.querySelector('#run-list .sys-ver input');
      if (target) target.focus({ preventScroll: true });
    }
  }

  function renderWork(st) {
    renderHeadline(st);
    renderEffect(st);
    renderCounters(st);
    systems.render(st);
    fixes.render(st, filter);
    map.refresh(st);
    renderFoot(st);
  }

  // The banner is for errors only: the data files could not load, and a
  // broken saved drawing. Loading, notes and the like are quiet lines, not
  // banners. With systems saved, the line says they are safe in this browser
  // and the button offers to try again.
  let retryRepos = false; // the button of the banner checks the repos again
  function renderBanner(st) {
    const banner = $('env-banner');
    const text = $('env-banner-text');
    const retry = $('env-banner-retry');
    const dismiss = $('env-banner-dismiss');
    const hasSystems = !!(st.drawing && st.drawing.systems.some((s) => s.kind !== INTERNET));
    let msg = null;
    let canRetry = false;
    let canDismiss = false;
    if (st.error) {
      msg =
        st.error.code === 'no_data'
          ? 'No data loaded yet. The first download is still running.'
          : hasSystems
            ? OFFLINE_LINE
            : st.error.message;
      canRetry = true;
    } else if (worldFailed) {
      msg = 'The list of the world’s CVEs could not be loaded.';
      canRetry = true;
    } else if (st.repoFailed) {
      // the reason of a repo check that failed, with "Check again"
      msg = st.repoFailed;
      canRetry = true;
    } else if (st.broken) {
      msg = 'Your saved systems could not be read, so they were kept aside and the page starts empty.';
      canDismiss = true;
    }
    retry.hidden = !canRetry;
    retryRepos = msg !== null && msg === st.repoFailed;
    if (retryRepos) retry.textContent = 'Check again';
    else retry.textContent = canRetry && hasSystems && !(st.error && st.error.code === 'no_data') ? 'Try again' : 'Retry';
    dismiss.hidden = !canDismiss;
    if (!msg) {
      banner.hidden = true;
      return;
    }
    banner.hidden = false;
    text.textContent = msg;
  }

  // A quiet line for the notes of a file that was loaded, or for "started
  // again", with an Undo when the note can be undone. It sits under the
  // headline in whichever view is shown.
  function renderNote() {
    for (const id of ['env-note', 'env-empty-note']) {
      const note = $(id);
      if (!note) continue;
      note.replaceChildren();
      if (!noteBanner || !noteBanner.text) {
        note.hidden = true;
        continue;
      }
      note.hidden = false;
      note.append(document.createTextNode(noteBanner.text));
      if (noteBanner.undo && store.state.canUndo) {
        const undo = el('button', 'link', 'Undo');
        undo.type = 'button';
        // one key per note, so the focus restore finds the one on screen
        undo.dataset.focusKey = 'note-undo-' + (id === 'env-note' ? 'work' : 'empty');
        undo.addEventListener('click', () => {
          noteBanner = null;
          lastChange = { text: 'Undone', kind: 'undo', systemId: null };
          store.undo();
        });
        note.append(' ', undo);
      }
    }
  }

  // The headline, as a person would say it, in the two tones of every view:
  // the directive in red when there is one, the rest quiet. The "Fix ..." and
  // the "Check ..." answers both carry the red, so the urgent word never
  // hides in the quiet one.
  // The sentence the headline holds, so the line below never says it again.
  let headlineNow = '';
  function setHeadline(text) {
    headlineNow = text;
    const title = $('env-title');
    title.replaceChildren();
    if (text.startsWith('Fix ') || text.startsWith('Check ')) {
      const comma = text.indexOf(',');
      const lead = comma > 0 ? text.slice(0, comma) : text;
      const tail = comma > 0 ? text.slice(comma) : '';
      title.append(el('span', 'h-answer', lead));
      if (tail) title.append(el('span', 'h-quiet', tail));
      return;
    }
    title.append(el('span', 'h-quiet', text));
  }

  function renderHeadline(st) {
    const real = st.drawing.systems.filter((s) => s.kind !== INTERNET);
    const anyVersion = real.some((s) => s.version);
    // without a connection nothing is being checked: the systems are here and
    // the data is not, and that is the truth of the headline
    if (st.error && st.error.code !== 'no_data') {
      setHeadline('Your systems are here, the data is not.');
      return;
    }
    if (!real.length) {
      setHeadline('Add what you run.');
      return;
    }
    if (!lookedUp(st).length && could.rows.length) {
      setHeadline(whichHeadline(could.rows.length));
      return;
    }
    // the numbers of a checked repo lead the version question: its CVEs are
    // already judged, so the headline tells them, not the missing version
    const sum = st.summary || {};
    // the systems nobody could check, in the three groups of sentences.js:
    // they speak where "Nothing to fix yet." would stand
    const groups = uncheckedGroupsOf(st.drawing, st.systemInfo, st.knowledge);
    if ((sum.p1plus || 0) + (sum.p1 || 0) > 0) {
      setHeadline(numbersHeadline(st.summary, groups));
      return;
    }
    if (!anyVersion && lookedUp(st).length) {
      // every CVE is a maybe until a version is there: the question names them
      const maybe = new Set([...could.rows, ...(st.unsure || [])].map((r) => r.cve)).size;
      setHeadline(maybe ? whichHeadline(maybe) : 'Which versions do you run?');
      return;
    }
    // the numbers tell the headline (sentences.js, pure for the tests): the
    // certain P1+ or P1 first, then the P1+ or P1 to check by hand, then the
    // quiet rest, and the reassurance only when nothing is unchecked
    setHeadline(numbersHeadline(st.summary, groups));
  }

  // The systems a version helps: one without a product in the data (a cloud
  // service, a plain firewall) is never looked up, so nobody asks for its version.
  // A repo system has no version field of its own: it has its tag, and its CVEs
  // come from the check, so it is not looked up and never asked a version.
  function lookedUp(st) {
    return st.drawing.systems.filter((s) => {
      if (s.kind === INTERNET || s.repo) return false;
      const info = st.systemInfo && st.systemInfo.get(s.id);
      return !info || info.state !== 'no_product';
    });
  }

  // The line below the headline: how many CVEs there are and how many are due
  // within 3 days by CISA's rule, then the effect of the last change with Undo.
  function renderEffect(st) {
    const line = $('env-effect');
    const text = $('env-effect-text');
    const undo = $('env-undo');
    const sum = st.summary || { cves: 0, days3: 0, unsure: 0 };
    const missingVersion = lookedUp(st).some((s) => !s.version);
    const real = st.drawing.systems.some((s) => s.kind !== INTERNET);
    // an empty drawing has no zero to report: it says how to begin
    const maybe = could.rows.length;
    let sentence = real
      ? !lookedUp(st).length && maybe
        ? couldLine(maybe, could.attacked, true)
        : checkLine(sum, missingVersion)
      : 'Drag a system in, or type its name.';
    // When no system at all was checked, the zero would read as good news
    // beside the systems nobody could check: it is left out.
    const checked = (sum.systems && sum.systems.ok) || 0;
    if (!checked && sentence === '0 CVEs in your systems.') sentence = '';
    if (sum.days3) sentence += ' ' + fmtInt(sum.days3) + (sum.days3 === 1 ? ' is' : ' are') + ' due within 3 days by CISA’s rule.';
    // the attacked ones that need a check by hand are never silent
    sentence += handLine(sum);
    // The systems nobody could check: the sentences of all the groups that
    // are not empty stand in the line, also beside real findings. A sentence
    // that is the headline already is not said again, and the could line
    // ("... name the product of the boxes marked "?".", and its alone form
    // that asks to name the product) says the same as "unnamed", so while it
    // stands "unnamed" is not added.
    const groups = uncheckedGroupsOf(st.drawing, st.systemInfo, st.knowledge);
    const couldSaid = real && maybe > 0;
    const said = [
      groups.unnamed && !couldSaid ? unnamedSentence(groups.unnamed) : '',
      unknownSentence(groups.unknown),
      failedSentence(groups.failed),
    ];
    for (const part of said) {
      if (!part || part === headlineNow) continue;
      sentence += sentence ? ' ' + part : part;
    }
    if (real && maybe && lookedUp(st).length) sentence += couldLine(maybe, could.attacked, false);
    const eff = st.lastEffect;
    const showEffect = !!eff && !!lastChange;
    if (showEffect) {
      // what the last change did, the parts in sentences.js (pure for the
      // tests); a CVE that moved to "check by hand" is told as what it is
      const parts = effectParts(eff);
      // an added system without a version: once the lookup names CVEs for it,
      // the line says they await the version; a repo awaits its tag
      let addClause = 0;
      let addRepo = false;
      let addWaiting = false;
      if (lastChange.kind === 'add' && lastChange.systemId) {
        const sys = st.drawing.systems.find((s) => s.id === lastChange.systemId);
        if (sys && !sys.version) {
          addClause =
            st.findings.filter((r) => r.system === sys.id).length +
            (st.unsure || []).filter((r) => r.system === sys.id).length;
          addRepo = !!sys.repo;
          // a product repo whose lookup has not answered yet: nothing has
          // moved, and its CVEs are on the way
          const info = st.systemInfo && st.systemInfo.get(sys.id);
          const product = info && info.product;
          addWaiting = !!(addRepo && product && product.state === 'waiting' && !addClause);
        }
      }
      sentence += effectTail(lastChange.text, parts, {
        kind: lastChange.kind,
        allNew: !!eff.new && eff.new === sum.cves && parts.length === 1,
        addClause,
        repository: addRepo,
        nothingYet: (!lookedUp(st).length && maybe > 0) || addWaiting,
        guide: !!lastChange.guide,
      });
    }
    line.hidden = false;
    text.textContent = sentence;
    undo.hidden = !showEffect || !st.canUndo;
  }

  // The counters as buttons that filter, each with its own sign. The "check
  // by hand" chip carries the attacked ones behind a P1+ sign when there are
  // any, with a name for the screen reader; the other chips stay certain
  // ones only. "not rated yet" shows only when there are CVEs the
  // data has not rated, and pressed it lists exactly those.
  function renderCounters(st) {
    const wrap = $('env-counters');
    const sum = st.summary || { p1plus: 0, p1: 0, p2: 0, p3: 0, p4: 0, unscored: 0, unsure: 0 };
    const hand = sum.hand || { p1plus: 0, p1: 0, rest: 0, systems: 0 };
    const countFor = {
      p1plus: sum.p1plus,
      p1: sum.p1,
      p2: sum.p2,
      p3: sum.p3,
      p4: sum.p4,
      unscored: sum.unscored,
      hand: sum.unsure,
    };
    const real = st.drawing.systems.some((s) => s.kind !== INTERNET);
    const buttons = COUNTERS.filter((counter) => (counter.always && real && lookedUp(st).length > 0) || countFor[counter.key] > 0).map((counter) => {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'counter';
      button.dataset.focusKey = 'filter-' + counter.key;
      button.setAttribute('aria-pressed', String(filter === counter.key));
      button.append(glyph(counter.glyph));
      const n = document.createElement('span');
      n.className = 'counter-n';
      n.textContent = fmtInt(countFor[counter.key] || 0);
      const label = document.createElement('span');
      label.className = 'counter-label';
      label.textContent = counter.label;
      button.append(n, label);
      if (counter.key === 'hand' && hand.p1plus > 0) {
        // the attacked ones to check, behind the P1+ sign
        button.append(glyph('p1x'));
        const attacked = document.createElement('span');
        attacked.className = 'counter-n';
        attacked.textContent = fmtInt(hand.p1plus);
        button.append(attacked);
        button.setAttribute(
          'aria-label',
          fmtInt(countFor.hand || 0) + ' to check by hand, ' + fmtInt(hand.p1plus) + ' of them attacked'
        );
      }
      button.addEventListener('click', () => {
        filter = filter === counter.key ? null : counter.key;
        ctx.render();
      });
      return button;
    });
    wrap.replaceChildren(...buttons);
    fitCounters();
  }

  // A counter whose label does not fit its column takes the whole row: on a
  // phone the counters stand in columns, and a long label such
  // as "not rated yet" or "check by hand" beside a big number would be cut.
  // No label is cut: the one that does not fit spans the row instead. The
  // measure is the label's own box, cut when its content is wider than the box
  // it got, so it holds at every width and with numbers of any length. Every
  // counter is measured in its own column: one that still had the whole row
  // from the last time would fit, lose the row and be cut.
  function fitCounters() {
    const wrap = $('env-counters');
    // hidden (another view, or no work yet): there is no layout to measure
    if (!wrap || wrap.offsetParent === null) return;
    const buttons = [...wrap.querySelectorAll('.counter')];
    for (const button of buttons) button.classList.remove('counter-wide');
    const cut = buttons.map((button) => {
      const label = button.querySelector('.counter-label');
      return !!label && label.scrollWidth > label.clientWidth + 1;
    });
    buttons.forEach((button, i) => button.classList.toggle('counter-wide', cut[i]));
  }

  // The two footer lines.
  function renderFoot(st) {
    const count = $('env-foot-count');
    const without = st.summary ? st.summary.without_products : 0;
    if (without > 0) {
      count.hidden = false;
      count.textContent =
        fmtInt(without) +
        ' CVE' +
        (without === 1 ? ' has' : 's have') +
        ' no product data in NVD. A lookup cannot find them.';
    } else {
      count.hidden = true;
    }
    const date = $('env-foot-date');
    const built = st.meta && st.meta.built_at;
    if (built) {
      date.hidden = false;
      date.textContent = 'Data from ' + fmtDate(built) + '.';
    } else {
      date.hidden = true;
    }
  }

  // --- the buttons outside the columns ------------------------------------

  $('env-banner-retry').addEventListener('click', () => {
    noteBanner = null;
    worldFailed = false;
    // a failed repo check is asked again by its own button, not by a load
    if (retryRepos) ctx.repo.checkAgain(store.state);
    else store.start();
    render();
  });
  $('env-banner-dismiss').addEventListener('click', () => {
    noteBanner = null;
    // a broken drawing is kept aside; clear the report so the banner goes away
    if (store.state.broken) {
      removeStored(window.localStorage, BROKEN_KEY);
      store.state.broken = null;
    }
    render();
  });
  $('env-undo').addEventListener('click', () => {
    // an undo is a change of its own: the note of the last change goes
    noteBanner = null;
    lastChange = { text: 'Undone', kind: 'undo', systemId: null };
    store.undo();
  });
  // the file actions, both as the quiet buttons and in the phone File menu.
  // "Save" is the environment's own save: the drawing as a saved environment
  // file; the Export menu's "Save view" is the view file.
  for (const button of document.querySelectorAll('[data-env-action]')) {
    const action = button.dataset.envAction;
    button.addEventListener('click', () => {
      if (action === 'open') files.openFile();
      else if (action === 'save') {
        if (save) save();
      } else if (action === 'again') files.startAgain();
    });
  }

  // the phone label of the counters and fields follows the window
  window
    .matchMedia('(max-width: 700px)')
    .addEventListener('change', () => ctx.render());

  // the counters re-fit when the window changes within the phone range, so a
  // resize or a rotation never leaves a label cut
  let fitRaf = 0;
  window.addEventListener('resize', () => {
    if (fitRaf) return;
    fitRaf = requestAnimationFrame(() => {
      fitRaf = 0;
      fitCounters();
    });
  });

  map.init();
  store.start();
  render();

  return { store, ctx, render, noteReposAdded };
}