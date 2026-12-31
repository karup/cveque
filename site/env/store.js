// The store of the environment page. No DOM in here: it holds the drawing,
// the answers of the lookup, the judged findings and the undo history, and
// it tells the page when something changed. The page reads the state and
// calls the actions; nothing else touches the API for this view.
//
// createStore({api, storage, onChange, delay = 300}) gives one object with
// the state and the actions. api is the client of site/local.js (injectable
// for tests), storage reads and writes the saved drawing, onChange is called
// after every change, and delay is how long a change waits before the lookup
// goes out, so a few quick changes make one lookup.
//
// A system that carries a GitHub repo gets its CVE ids from the check of the
// repo and sends them to api.score, so every CVE carries the priority, the
// facts and the EPSS of the data of the day. When the repo is a product the
// data names (the "repos" of an entry of "products" in the environment), the
// product's own CVEs go to api.lookup too, with the names of the product and
// the version its tag holds; this lookup stands apart from the state of the
// repo check, and neither overwrites the other. Only the checkRepos action
// asks GitHub and OSV (through site/repos/ask.js), with the fetch given to
// createStore as fetchOutside; adding, starting, opening a file, undo and a
// changed ref ask nobody. The thresholds, when given, go to both the lookup
// and the score.

import {
  INTERNET,
  emptyDrawing,
  emptyRepo,
  addRepoSystem,
  withInternet,
  connect,
  setRepoCheck,
  MAX_REPO_CVES,
  MAX_HARMFUL,
} from './graph.js';
import { fromFile, toFile } from './files.js';
import { makeKnowledge } from './knowledge.js';
import { judge, inOrder, dayRank, prioRank, sameDrop } from './brain.js';
import { readStored, writeStored } from '../keys.js';
import { LOAD_FAILED_LINE } from '../local/errors.js';
import { cvesOf, bestStep } from '../repos/fix.js';
import { malwareOf, notCheckedText } from '../repos/results.js';
import { repoKey } from '../repos/address.js';
import { productOfRepo, versionOfTag } from '../repos/product.js';
import { checkRepos as askRepos } from '../repos/ask.js';

// The key of the saved drawing, and the key a broken one is kept under.
export const STORAGE_KEY = 'cveque-environment';
export const BROKEN_KEY = 'cveque-environment-broken';
// At most this many steps for undo, and this many systems in one request.
const MAX_STEPS = 50;
const MAX_PER_REQUEST = 100;

// The key an answer is kept under: the product names and the version.
function answerKey(products, version) {
  return products.join('|') + '\u0000' + (version ?? '');
}

/**
 * What a change did, from the state before and after: how many findings can
 * wait longer (later), how many got more urgent (sooner), how many are gone,
 * how many are new and how many moved from the sure findings to "check by
 * hand" (toHand). The words count CVEs once, as the line and the counters do:
 * a CVE on two systems stands once, by its most urgent row. A CVE
 * that left the sure findings for "check by hand" is not gone: it still
 * stands, and the line says "need a check by hand now" - while it
 * stands certain anywhere, it stays certain.
 */
export function effect(before, after) {
  const was = byCve((before && before.findings) || []);
  const now = byCve((after && after.findings) || []);
  const nowHand = byCve((after && after.unsure) || []);
  // A CVE new to the sure findings is one CVE, wherever it stands; the one it
  // stood beside in "check by hand" is not a second one.
  let fresh = 0;
  for (const key of now.keys()) if (!was.has(key)) fresh += 1;
  let gone = 0;
  let toHand = 0;
  for (const key of was.keys()) {
    if (now.has(key)) continue;
    if (nowHand.has(key)) toHand += 1;
    else gone += 1;
  }
  let lowered = 0;
  let raised = 0;
  let later = 0;
  let sooner = 0;
  const drops = new Map();
  for (const [key, row] of was) {
    const next = now.get(key);
    if (!next) continue;
    const pr = prioRank(next.priority) - prioRank(row.priority);
    if (pr > 0) {
      lowered += 1;
      const k = row.priority + '>' + next.priority;
      drops.set(k, (drops.get(k) || 0) + 1);
    } else if (pr < 0) raised += 1;
    const beforeRank = dayRank(row.days);
    const afterRank = dayRank(next.days);
    if (afterRank > beforeRank) later += 1;
    else if (afterRank < beforeRank) sooner += 1;
  }
  // the drop they all make, so the sentence can say "from P1 to P2"
  const { lowFrom, lowTo } = sameDrop(drops);
  return {
    later,
    sooner,
    gone,
    new: fresh,
    toHand,
    lowered,
    raised,
    lowFrom,
    lowTo,
  };
}

// The rows of a list by CVE: one row per CVE, the most urgent of them (the
// priority leads, then the shorter deadline). Every number a person sees
// counts a CVE once, by this row; the lists keep one row per system.
function byCve(findings) {
  const map = new Map();
  for (const row of findings || []) {
    const own = map.get(row.cve);
    if (
      !own ||
      prioRank(row.priority) < prioRank(own.priority) ||
      (prioRank(row.priority) === prioRank(own.priority) && dayRank(row.days) < dayRank(own.days))
    ) {
      map.set(row.cve, row);
    }
  }
  return map;
}

// A finding with everything unknown, the way a "facts: null" answer or a
// maybe entry without a result is judged: the front end fills nothing but
// the names of what is unknown.
function unknownFinding(system, cve, result) {
  return {
    system,
    cve,
    kev: false,
    sighted: null,
    automatable: null,
    impact: null,
    estimated: ['kev', 'automatable', 'impact', 'network', 'weakness'],
    network: null,
    weakness: null,
    account: null,
    // the public exploit: unknown here, and never in estimated
    exploit: null,
    epss: result && result.epss ? result.epss.score : null,
  };
}

// The finding of one CVE, from the result the lookup gave: for the affected
// ones and for the ones to check by hand alike. Without facts it stays the
// unknown finding.
function findingOf(system, cve, result) {
  const facts = result && result.facts;
  if (!facts) return unknownFinding(system, cve, result);
  return {
    system,
    cve,
    kev: facts.kev,
    sighted: null,
    automatable: facts.automatable,
    impact: facts.impact,
    estimated: facts.estimated || [],
    network: facts.network,
    weakness: facts.weakness,
    account: null,
    // carried through to the row: true or null, and estimated never
    // names it; the label is the only thing that reads it
    exploit: facts.exploit === true ? true : null,
    epss: result.epss ? result.epss.score : null,
    priority: result.priority || null,
  };
}

/**
 * Build the store. See the comment at the top of the file.
 */
export function createStore({
  api,
  storage,
  onChange,
  delay = 300,
  thresholds = null,
  fetchOutside = null,
  setTimeout: setTimer = (fn, ms) => globalThis.setTimeout(fn, ms),
  clearTimeout: clearTimer = (id) => globalThis.clearTimeout(id),
} = {}) {
  const state = {
    ready: false, // the environment is loaded
    loading: false, // start() is running
    error: null, // {message} when the data files could not be loaded
    broken: null, // the text of a saved drawing that could not be read
    knowledge: null,
    environment: null,
    drawing: emptyDrawing(),
    notes: [], // the notes of the last file or example that was loaded
    summary: null,
    findings: [], // the judged sure findings, in order
    unsure: [], // the judged maybe findings, in the same order, sure: false, with why and the real priority
    rawFindings: [], // the same findings before judging, with the facts
    systemInfo: new Map(), // system id -> what the page shows for it
    byCve: new Map(), // cve -> the score result of the lookup
    fixedIn: new Map(), // system+cve -> the version that repairs it
    repairedBy: new Map(), // system+cve -> {update, near}, as the library says
    meta: null, // the lookup meta: built_at, epss_date, without_products
    lastEffect: null, // what the last change did
    repoCheck: null, // {ids, step, done, total} while a repo check runs, else null
    repoFailed: null, // the reason of a repo check that failed, else null
    canUndo: false,
    canRedo: false,
  };

  const answerCache = new Map(); // key -> the answer of one system
  const systemState = new Map(); // system id -> waiting, ok, no_product, …
  const history = [];
  const future = [];
  let changeSnapshot = null; // the state before the last change, for the effect
  let lookupTimer = null;
  let lookupRunning = false;
  let lookupAgain = false;
  let withoutProducts = null;
  let repoRun = null; // the running repo check: {controller, ids}
  const repoNext = new Set(); // the system ids to check when it has ended
  let scoreFailed = false; // the last api.score of the repo CVEs gave no answer

  function emit() {
    state.canUndo = history.length > 0;
    state.canRedo = future.length > 0;
    if (onChange) onChange(state);
  }

  // The NVD product names of a system: the ones it carries, else the cpe
  // list of its kind from the knowledge.
  function resolveProducts(system) {
    if (Array.isArray(system.products)) return system.products;
    const entry = state.knowledge ? state.knowledge.get(system.kind) : null;
    return (entry && entry.cpe) || [];
  }

  // The entries of "products" of the environment data: they may name the
  // repos that are a product ("repos" and "repo_tags"). Older data has no
  // such fields, and a repo is then no product.
  function dataProducts() {
    return state.environment && Array.isArray(state.environment.products) ? state.environment.products : [];
  }

  // The product a repo system is, worked out from the owner and the name
  // against the data of the day every time; nothing of it is stored. Null
  // when the repo is no product.
  function repoProductOf(system) {
    if (!system || !system.repo) return null;
    return productOfRepo(dataProducts(), system.repo.owner, system.repo.name);
  }

  // What a lookup of this system asks: the product names and the version, or
  // null when the system never goes to the lookup: the internet, a system
  // without products, a repo that is no product, or a product the data gives
  // no names for. A repo system that is a product asks with the names of the
  // product and the version its tag holds.
  function askOf(system) {
    if (!system || system.kind === INTERNET) return null;
    if (system.repo) {
      const product = repoProductOf(system);
      if (!product) return null;
      const names = Array.isArray(product.cpe) ? product.cpe : [];
      if (!names.length) return null;
      return { names, version: versionOfTag(system.repo.ref, product.repo_tags) };
    }
    const products = resolveProducts(system);
    if (!products.length) return null;
    return { names: products, version: system.version };
  }

  // Open the saved drawing. What was saved under the old cpv- key is still
  // read. A broken one is kept under the broken key and reported, not
  // deleted; the page starts empty.
  function openSaved() {
    const raw = readStored(storage, STORAGE_KEY);
    if (!raw) {
      state.drawing = emptyDrawing();
      state.notes = [];
      return;
    }
    try {
      // the knowledge is passed when it is loaded, so a saved drawing with an
      // unknown kind opens with a note
      const loaded = fromFile(raw, state.knowledge);
      state.drawing = loaded.drawing;
      state.notes = loaded.notes;
      state.broken = null;
    } catch {
      writeStored(storage, BROKEN_KEY, raw);
      writeStored(storage, STORAGE_KEY, '');
      state.drawing = emptyDrawing();
      state.broken = raw;
      state.notes = [];
    }
  }

  function save() {
    writeStored(storage, STORAGE_KEY, toFile(state.drawing));
  }

  function snapshot() {
    return { summary: state.summary, findings: state.findings, unsure: state.unsure };
  }

  // Judge what is known and rebuild the summary and the per-system info.
  function recompute() {
    const info = new Map();
    if (!state.knowledge) {
      // Before the environment is loaded there is nothing to judge with.
      state.systemInfo = info;
      state.fixedIn = new Map();
      state.repairedBy = new Map();
      state.findings = [];
      state.unsure = [];
      state.rawFindings = [];
      state.summary = summarize(info, [], [], 0);
      return info;
    }
    const sure = [];
    const maybe = [];
    const fixedIn = new Map();
    const repairedBy = new Map();
    let notAffected = 0;
    for (const system of state.drawing.systems) {
      if (system.kind === INTERNET) continue;
      if (system.repo) {
        // A repo system: its CVEs come from the check of the repo and go to
        // api.score, never to the lookup; when the repo is a product, the
        // product's own CVEs join from the answer of the lookup, as for any
        // system. The findings wait until every id has its result, as the
        // lookup systems wait for their answer.
        info.set(system.id, repoInfoOf(system));
        addRepoFindings(system, sure, fixedIn);
        notAffected += addProductFindings(system, sure, maybe, fixedIn, repairedBy);
        continue;
      }
      const products = resolveProducts(system);
      if (!products.length) {
        systemState.set(system.id, 'no_product');
        info.set(system.id, { state: 'no_product', products: [], version: system.version });
        continue;
      }
      const key = answerKey(products, system.version);
      const entry = answerCache.get(key);
      if (!entry) {
        const held = systemState.get(system.id);
        const st = held === 'failed' || held === 'too_many' ? held : 'waiting';
        info.set(system.id, { state: st, products, version: system.version });
        continue;
      }
      const st = entry.unknown_products && entry.unknown_products.length ? 'unknown_product' : 'ok';
      systemState.set(system.id, st);
      notAffected += entry.not_affected || 0;
      info.set(system.id, {
        state: st,
        products,
        version: system.version,
        update: entry.update,
        near: entry.near || null,
        // when the version does not look like the ones in the data, the
        // library says so and nothing can be judged for this system
        version_form: entry.version_form || null,
        version_example: entry.version_example || null,
        version_where: entry.version_where || null,
        not_affected: entry.not_affected || 0,
        unknown_products: entry.unknown_products || [],
      });
      for (const row of entry.affected || []) {
        const result = state.byCve.get(row.cve);
        fixedIn.set(system.id + '\u0000' + row.cve, row.fixed_in);
        sure.push(findingOf(system.id, row.cve, result));
        // the library says which version repairs this CVE; the page never
        // works it out from fixed_in or last_affected
        if (row.repaired_by) {
          repairedBy.set(system.id + '\u0000' + row.cve, {
            update: !!row.repaired_by.update,
            near: !!row.repaired_by.near,
          });
        }
      }
      for (const m of entry.maybe || []) {
        // A maybe keeps the result of the lookup, as the affected ones do:
        // its priority, its facts and its EPSS are real, and only the
        // certainty is missing. A result that is not there stays unknown.
        const finding = findingOf(system.id, m.cve, state.byCve.get(m.cve));
        // the flag for whatWouldHelp: a CVE to check by hand is no promise
        // a guard can make, so its counts leave it out
        finding.hand = true;
        maybe.push({ finding, why: m.why });
      }
    }
    state.fixedIn = fixedIn;
    state.repairedBy = repairedBy;
    state.findings = inOrder(judge(state.drawing, sure, state.knowledge));
    const judgedMaybe = judge(
      state.drawing,
      maybe.map((m) => m.finding),
      state.knowledge
    );
    // The ones to check by hand come in the same order as the findings,
    // most urgent first, each keeping its doubt.
    state.unsure = inOrder(
      judgedMaybe.map((row, i) => ({ ...row, sure: false, why: maybe[i].why }))
    );
    // the findings before judging, so the page can ask whatWouldHelp and
    // influence about the facts (weakness, automatable, impact) the judged
    // rows no longer carry
    state.rawFindings = sure.concat(maybe.map((m) => m.finding));
    state.systemInfo = info;
    state.summary = summarize(info, state.findings, state.unsure, notAffected);
    if (changeSnapshot) state.lastEffect = effect(changeSnapshot, snapshot());
    return info;
  }

  function summarize(info, findings, unsure, notAffected) {
    // Every number a person sees counts a CVE once: the certain ones
    // by their most urgent row, and the ones to check by hand only when no
    // system holds them as certain - a CVE certain in one system and to check
    // in another counts as certain only. The lists keep one row per system.
    const sureByCve = byCve(findings);
    // the ones to check by hand, by their most urgent row, and only the CVEs
    // the sure rows do not already hold
    const handByCve = byCve(unsure.filter((row) => !sureByCve.has(row.cve)));
    // The ones to check by hand, by priority, and how many systems carry a
    // P1+ or P1 to check.
    const hand = { p1plus: 0, p1: 0, rest: 0, systems: 0 };
    const handUrgent = new Set();
    for (const row of unsure) {
      // the rows of a CVE that stands certain anywhere are not the hand's
      if (sureByCve.has(row.cve)) continue;
      if (row.priority === 'P1+') handUrgent.add(row.system);
      else if (row.priority === 'P1') handUrgent.add(row.system);
    }
    for (const row of handByCve.values()) {
      if (row.priority === 'P1+') hand.p1plus += 1;
      else if (row.priority === 'P1') hand.p1 += 1;
      else hand.rest += 1;
    }
    hand.systems = handUrgent.size;
    const out = {
      days3: 0,
      days14: 0,
      days60: 0,
      daysNull: 0,
      triage: 0,
      // the number of the "check by hand" counter: the CVEs to check once,
      // never the rows of the list beside them
      unsure: handByCve.size,
      hand,
      estimated: 0,
      not_affected: notAffected,
      without_products: withoutProducts === null ? 0 : withoutProducts,
      systems: {
        waiting: 0,
        ok: 0,
        no_product: 0,
        unknown_product: 0,
        too_many: 0,
        failed: 0,
        // the states of a repo system: the check runs, or the repo was never
        // checked or the check failed
        checking: 0,
        unchecked: 0,
      },
      // The count of the line and of the counters: a CVE on two systems stands
      // once here, as the counters count it, so the number in the line and the
      // sum of the counters are the same. The triage and estimated
      // counts stand beside them and are not numbers a person reads; they
      // count the rows as they always did.
      cves: sureByCve.size,
      p1plus: 0,
      p1: 0,
      p2: 0,
      p3: 0,
      p4: 0,
      unscored: 0,
    };
    for (const entry of info.values()) {
      if (out.systems[entry.state] !== undefined) out.systems[entry.state] += 1;
    }
    for (const row of findings) {
      if (row.triage) out.triage += 1;
      if (row.estimated && row.estimated.length) out.estimated += 1;
    }
    for (const row of sureByCve.values()) {
      if (row.days === 3) out.days3 += 1;
      else if (row.days === 14) out.days14 += 1;
      else if (row.days === 60) out.days60 += 1;
      else if (row.days === null) out.daysNull += 1;
      const slot = { 'P1+': 'p1plus', P1: 'p1', P2: 'p2', P3: 'p3', P4: 'p4' }[row.priority];
      if (slot) out[slot] += 1;
      else out.unscored += 1;
    }
    return out;
  }

  // --- the repo systems --------------------------------------------------

  // The repo object of one check result, built with the rules of
  // site/repos (cvesOf, bestStep, malwareOf), so no second set of rules
  // stands here. The texts are ask.js's own; the limits of a file are for
  // files from anyone else (files.js). The step is chosen with the priorities
  // of the CVEs (priorityOf), as the results of "Your list" choose it, so
  // both name the same first update; it keeps {name, version, to, clears}.
  function repoFromResult(result, advisories, priorityOf) {
    // The CVEs of the product are worked out by the store itself, from a
    // fresh answer of the lookup, so a result that carries one is read
    // without it: the rows of the repo hold the check, never the product.
    const plain =
      result && result.product !== undefined ? Object.assign({}, result, { product: undefined }) : result;
    const per = cvesOf(plain, advisories);
    const rows = [];
    for (const [cve, list] of per) {
      for (const row of list) {
        rows.push([
          cve,
          row.own ? '' : String(row.name),
          row.version == null ? null : String(row.version),
          row.fixed == null ? null : String(row.fixed),
        ]);
      }
    }
    const cves = rows.length > MAX_REPO_CVES ? rows.slice(0, MAX_REPO_CVES) : rows;
    const step = bestStep(result, advisories, priorityOf);
    const harmful = malwareOf(result, advisories);
    const repo = {
      ...emptyRepo(
        String(result.owner),
        String(result.name),
        result.ref == null ? null : String(result.ref)
      ),
      checked: new Date().toISOString(),
      status: result.status,
      notes: Array.isArray(result.notes) ? result.notes.map((n) => String(n)) : [],
      limitUntil: result.limitUntil == null ? null : String(result.limitUntil),
      packages: Array.isArray(result.packages) ? result.packages.length : 0,
      noVersion: Number.isInteger(result.noVersion) ? result.noVersion : 0,
      without: per.withoutCve.length,
      harmful: harmful.length > MAX_HARMFUL ? harmful.slice(0, MAX_HARMFUL) : harmful,
      step: step
        ? { name: step.name, version: step.version, to: step.to, clears: step.clears }
        : null,
      cves,
      more: rows.length - cves.length,
    };
    // GitHub's own list (the SBOM, read without a tag) gave the packages: the
    // mark stays in the drawing, and only as the text 'github'
    if (result.source === 'github') repo.source = 'github';
    return repo;
  }

  // True when every CVE id of the repo has its result in the store.
  function repoReady(system) {
    for (const row of system.repo.cves || []) {
      if (!state.byCve.has(row[0])) return false;
    }
    return true;
  }

  // A repo stands for checked when its check was read, or holds flaws of any
  // kind, as isChecked in site/repos/results.js reads it.
  function repoWasChecked(repo) {
    return (
      repo.status === 'ok' ||
      repo.status === 'partial' ||
      repo.cves.length > 0 ||
      repo.without > 0 ||
      repo.harmful.length > 0
    );
  }

  // The priority the data gives a CVE, for the choice of the first update.
  function priorityOfCve(cve) {
    const result = state.byCve.get(cve);
    return result ? result.priority : null;
  }

  // The systemInfo entry of a repo system: ok, waiting (the score is
  // running), failed (the score gave no answer), checking (the check is
  // running) or unchecked (never checked or the check failed), with the
  // reason of the unchecked in its words. It keeps every field it has and
  // gains the product the repo is, or null.
  function repoInfoOf(system) {
    const repo = system.repo;
    let name;
    let reason = null;
    if (repoRun && repoRun.ids.has(system.id)) {
      name = 'checking';
    } else if (!repoWasChecked(repo)) {
      name = 'unchecked';
      reason = repo.status === null ? 'It has not been checked yet' : notCheckedText(repo);
    } else if (!repoReady(system)) {
      name = scoreFailed ? 'failed' : 'waiting';
    } else {
      name = 'ok';
    }
    return {
      state: name,
      repo: true,
      reason,
      status: repo.status,
      noVersion: repo.noVersion,
      without: repo.without,
      harmful: repo.harmful.length,
      more: repo.more,
      notes: Array.isArray(repo.notes) ? repo.notes.slice() : [],
      product: productInfoOf(system),
    };
  }

  // The product of a repo system: null when the repo is no product, else
  // {id, name, version, state}. The state is the lookup of the product's own,
  // and it stands apart from the state of the repo check: waiting until its
  // answer is in the cache, ok when it is, failed or too_many when the lookup
  // said so. A product the data gives no names for cannot be asked, so it
  // stands as failed and never as checked.
  function productInfoOf(system) {
    const product = repoProductOf(system);
    if (!product) return null;
    const version = versionOfTag(system.repo.ref, product.repo_tags);
    const info = { id: product.id, name: product.name, version };
    const names = Array.isArray(product.cpe) ? product.cpe : [];
    if (!names.length) return { ...info, state: 'failed' };
    if (answerCache.has(answerKey(names, version))) return { ...info, state: 'ok' };
    const held = systemState.get(system.id);
    const state = held === 'failed' || held === 'too_many' ? held : 'waiting';
    return { ...info, state };
  }

  // The findings of one repo system: one finding per CVE, the first package
  // by name and how many more packages hold it; a CVE the data does not know
  // stays "Unscored" and is never dropped. The fixed version of that first
  // package rides in fixedIn, so the lists show it.
  function addRepoFindings(system, sure, fixedIn) {
    if (!repoReady(system)) return;
    const rows = new Map(); // cve -> its rows
    for (const row of system.repo.cves || []) {
      let list = rows.get(row[0]);
      if (!list) {
        list = [];
        rows.set(row[0], list);
      }
      list.push(row);
    }
    for (const [cve, list] of rows) {
      const sorted = [...list].sort((a, b) => (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
      const first = sorted[0];
      const finding = findingOf(system.id, cve, state.byCve.get(cve));
      finding.pkg = first[1];
      finding.also = sorted.length - 1;
      sure.push(finding);
      fixedIn.set(system.id + '\u0000' + cve, first[3] === undefined ? null : first[3]);
    }
  }

  // The findings of the product a repo is, from the answer of the lookup in
  // the cache: its certain CVEs join sure and its maybes join maybe, as for
  // any system, with the project itself as the package (pkg "", also 0), and
  // fixedIn and repairedBy filled as for any system. One CVE stands once per
  // system: a CVE the repo check holds is not added again, and its row takes
  // the fixed of the lookup when its own is none. A certain finding wins over
  // a maybe of the same CVE, whichever side it is from. notAffected counts as
  // for any system. Gives the not_affected count of the answer, 0 without one.
  function addProductFindings(system, sure, maybe, fixedIn, repairedBy) {
    const ask = askOf(system);
    if (!ask) return 0;
    const entry = answerCache.get(answerKey(ask.names, ask.version));
    if (!entry) return 0;
    const notAffected = entry.not_affected || 0;
    // the CVEs the repo check holds: they stand once, from the check
    const held = new Set();
    for (const row of system.repo.cves || []) held.add(row[0]);
    // the CVEs this answer holds as certain, for the maybes below
    const certain = new Set();
    for (const row of entry.affected || []) {
      const cve = row.cve;
      const at = system.id + '\u0000' + cve;
      if (held.has(cve)) {
        // no second row, but its fixed is filled from the lookup
        if (fixedIn.get(at) === undefined || fixedIn.get(at) === null) {
          if (row.fixed_in !== undefined && row.fixed_in !== null) fixedIn.set(at, row.fixed_in);
        }
        continue;
      }
      const finding = findingOf(system.id, cve, state.byCve.get(cve));
      finding.pkg = '';
      finding.also = 0;
      sure.push(finding);
      fixedIn.set(at, row.fixed_in === undefined ? null : row.fixed_in);
      certain.add(cve);
      // the library says which version repairs this CVE, as for any system
      if (row.repaired_by) {
        repairedBy.set(at, {
          update: !!row.repaired_by.update,
          near: !!row.repaired_by.near,
        });
      }
    }
    for (const m of entry.maybe || []) {
      // a certain finding wins over a maybe of the same CVE: the rows of the
      // repo check and the affected ones of this answer
      if (held.has(m.cve) || certain.has(m.cve)) continue;
      const finding = findingOf(system.id, m.cve, state.byCve.get(m.cve));
      finding.pkg = '';
      finding.also = 0;
      // the flag for whatWouldHelp: a CVE to check by hand is no promise
      finding.hand = true;
      maybe.push({ finding, why: m.why });
    }
    return notAffected;
  }

  // The CVE ids of the repo systems that have no result yet.
  function repoIdsNeeded() {
    const ids = [];
    const seen = new Set();
    for (const system of state.drawing.systems) {
      if (!system.repo) continue;
      for (const row of system.repo.cves || []) {
        const cve = row[0];
        if (seen.has(cve) || state.byCve.has(cve)) continue;
        seen.add(cve);
        ids.push(cve);
      }
    }
    return ids;
  }

  // The ids go to api.score, one call; a CVE the data does not know comes
  // back "Unscored" and is kept. After a failed call the systems stand as
  // "failed", as after a failed lookup, and the next run asks again.
  async function runRepoScores() {
    await scoreIds(repoIdsNeeded());
  }

  async function scoreIds(ids) {
    if (!ids.length) {
      scoreFailed = false;
      return;
    }
    try {
      const answer = await api.score(ids, thresholds);
      for (const result of (answer && answer.results) || []) {
        if (result && typeof result.cve === 'string') state.byCve.set(result.cve, result);
      }
      scoreFailed = false;
    } catch {
      scoreFailed = true;
    }
  }

  // New repos stand on the internet, as every system that is added does: a
  // system nothing reaches would get lower priorities than "Your list" gives.
  function onInternet(drawing, ids) {
    if (!ids.length) return drawing;
    let next = withInternet(drawing);
    const net = next.systems.find((s) => s.kind === INTERNET).id;
    for (const id of ids) next = connect(next, net, id).drawing || next;
    return next;
  }

  // Put the answer of a check into the kept drawings too: an undo of another
  // change must not take a repo back to "not checked yet". Only where the
  // same system asks for the same ref.
  function keepCheckInHistory(id, key, check) {
    for (const drawings of [history, future]) {
      for (let i = 0; i < drawings.length; i += 1) {
        const system = drawings[i].systems.find((s) => s.id === id);
        if (!system || !system.repo) continue;
        if (repoKey(system.repo.owner, system.repo.name, system.repo.ref) !== key) continue;
        drawings[i] = setRepoCheck(drawings[i], id, check);
      }
    }
  }

  // --- the lookup -----------------------------------------------------

  function scheduleLookup(ms = delay) {
    clearTimer(lookupTimer);
    lookupTimer = setTimer(() => {
      lookupTimer = null;
      runLookups();
    }, ms);
  }

  async function runLookups() {
    if (lookupRunning) {
      lookupAgain = true;
      return;
    }
    lookupRunning = true;
    try {
      do {
        lookupAgain = false;
        await runOnce();
      } while (lookupAgain);
    } finally {
      lookupRunning = false;
    }
  }

  async function runOnce() {
    const needed = [];
    for (const system of state.drawing.systems) {
      // the internet, the systems without products and the repos that are no
      // product never go to the lookup; a repo that is a product asks with
      // the names and the tag version of the product
      const ask = askOf(system);
      if (!ask) continue;
      const key = answerKey(ask.names, ask.version);
      if (answerCache.has(key)) continue;
      needed.push({ ref: system.id, products: ask.names, version: ask.version, key });
    }
    if (needed.length) {
      for (const n of needed) {
        const held = systemState.get(n.ref);
        if (held !== 'failed' && held !== 'too_many') systemState.set(n.ref, 'waiting');
      }
      recompute();
      emit();
      for (let i = 0; i < needed.length; i += MAX_PER_REQUEST) {
        // eslint-disable-next-line no-await-in-loop
        await lookupChunk(needed.slice(i, i + MAX_PER_REQUEST));
      }
    }
    // the CVE ids of the repo systems go to api.score, after the lookup
    await runRepoScores();
    recompute();
    emit();
  }

  function lookupOptions() {
    return { facts: true, thresholds };
  }

  async function lookupChunk(chunk) {
    const body = chunk.map((n) => ({ ref: n.ref, products: n.products, version: n.version }));
    try {
      // eslint-disable-next-line no-await-in-loop
      const answer = await api.lookup(body, lookupOptions());
      applyAnswer(answer, chunk);
    } catch (err) {
      // one system the lookup refuses must not take the others with it
      const refused = err && (err.code === 'too_many_results' || err.code === 'validation');
      if (refused) {
        // Ask each system of this request alone, and mark the ones that fail.
        for (const n of chunk) {
          try {
            // eslint-disable-next-line no-await-in-loop
            const one = await api.lookup(
              [{ ref: n.ref, products: n.products, version: n.version }],
              lookupOptions()
            );
            applyAnswer(one, [n]);
          } catch (alone) {
            systemState.set(
              n.ref,
              alone && alone.code === 'too_many_results' ? 'too_many' : 'failed'
            );
          }
        }
      } else {
        for (const n of chunk) systemState.set(n.ref, 'failed');
      }
    }
  }

  function applyAnswer(answer, chunk) {
    if (answer && answer.meta) {
      if (answer.meta.without_products != null) withoutProducts = answer.meta.without_products;
      state.meta = {
        built_at: answer.meta.built_at ?? (state.meta && state.meta.built_at) ?? null,
        epss_date: answer.meta.epss_date ?? (state.meta && state.meta.epss_date) ?? null,
        without_products: withoutProducts,
      };
    }
    for (const result of (answer && answer.results) || []) state.byCve.set(result.cve, result);
    const byRef = new Map(((answer && answer.systems) || []).map((s) => [s.ref, s]));
    for (const n of chunk) {
      const entry = byRef.get(n.ref);
      if (!entry) {
        systemState.set(n.ref, 'failed');
        continue;
      }
      // A late answer for something that has changed since is dropped.
      const system = state.drawing.systems.find((s) => s.id === n.ref);
      if (!system) continue;
      const ask = askOf(system);
      if (!ask || answerKey(ask.names, ask.version) !== n.key) continue;
      answerCache.set(n.key, entry);
      systemState.set(
        n.ref,
        entry.unknown_products && entry.unknown_products.length ? 'unknown_product' : 'ok'
      );
    }
  }

  // --- the actions ----------------------------------------------------

  let starting = null; // the promise of the start() that runs, or the last one

  const store = {
    state,

    /**
     * Load the environment once and open the saved drawing. While it loads,
     * another call gives the same promise, so a search can wait for the data.
     */
    start() {
      if (!state.loading) starting = store.load();
      return starting;
    },

    /** The work of start(); nobody else calls it. */
    async load() {
      state.loading = true;
      state.error = null;
      emit();
      let environment;
      try {
        environment = await api.getEnvironment();
        state.environment = environment;
        state.does = environment.does || null;
        state.knowledge = makeKnowledge(environment);
        state.ready = true;
      } catch (err) {
        state.loading = false;
        // the saved drawing needs no server: its names, tiles and connections
        // stay on screen, and the banner tells that the data is not connected
        openSaved();
        state.error = {
          message: err && err.message ? err.message : LOAD_FAILED_LINE,
          code: err && err.code ? err.code : null,
        };
        recompute();
        emit();
        return;
      }
      openSaved();
      state.loading = false;
      recompute();
      scheduleLookup();
      emit();
    },

    /**
     * Change the drawing. fn gives a new drawing; the change is saved, kept
     * for undo, judged at once with what is known, and looked up after the
     * delay for the systems that have no answer yet.
     */
    change(fn) {
      const before = snapshot();
      let next;
      try {
        next = fn(state.drawing);
      } catch {
        return;
      }
      if (!next || next === state.drawing) return;
      history.push(state.drawing);
      if (history.length > MAX_STEPS) history.shift();
      future.length = 0;
      state.drawing = next;
      changeSnapshot = before;
      save();
      recompute();
      scheduleLookup();
      emit();
    },

    undo() {
      if (!history.length) return;
      const before = snapshot();
      future.push(state.drawing);
      state.drawing = history.pop();
      changeSnapshot = before;
      save();
      recompute();
      scheduleLookup();
      emit();
    },

    redo() {
      if (!future.length) return;
      const before = snapshot();
      history.push(state.drawing);
      state.drawing = future.pop();
      changeSnapshot = before;
      save();
      recompute();
      scheduleLookup();
      emit();
    },

    /** Look again at the systems whose lookup failed; one by id, or all. */
    retry(id) {
      scoreFailed = false; // the CVEs of the repos are asked again too
      for (const [sysId, st] of systemState) {
        if (st === 'failed' && (id === undefined || sysId === id)) systemState.set(sysId, 'waiting');
      }
      scheduleLookup(0);
      emit();
    },

    /**
     * Add repo systems from addresses {owner, name, ref}: they stand as
     * "not checked yet"; the caller asks with checkRepos. Beyond the limit of repo systems
     * or with the same repo and ref twice, the one is left out. One step of
     * undo for all of them.
     */
    addRepos(repos) {
      const list = Array.isArray(repos) ? repos : [];
      if (!list.length) return;
      store.change((drawing) => {
        let next = drawing;
        const ids = [];
        for (const repo of list) {
          if (!repo || typeof repo !== 'object') continue;
          const added = addRepoSystem(next, {
            owner: repo.owner,
            name: repo.name,
            ref: repo.ref === undefined ? null : repo.ref,
          });
          if (!added) continue;
          next = added;
          ids.push(next.systems[next.systems.length - 1].id);
        }
        return onInternet(next, ids);
      });
    },

    /**
     * Check the repos of some systems, one call for all of them, through
     * site/repos/ask.js with the fetch given to createStore (fetchOutside,
     * default globalThis.fetch). While one runs, state.repoCheck is
     * {ids, step, done, total}; repos asked for meanwhile come right after
     * it, unless it is stopped; a failed check keeps the old CVEs and says
     * state.repoFailed. The answer is no step of its own in the undo
     * history: it belongs to the repo it was asked for.
     */
    checkRepos(ids) {
      const wanted = new Set(
        (Array.isArray(ids) ? ids : []).filter((id) => typeof id === 'string')
      );
      if (repoRun) {
        // one check at a time: what it does not ask itself waits for its end
        for (const id of wanted) if (!repoRun.ids.has(id)) repoNext.add(id);
        return;
      }
      const list = [];
      for (const system of state.drawing.systems) {
        if (!system.repo || !wanted.has(system.id)) continue;
        const repo = system.repo;
        list.push({
          id: system.id,
          owner: repo.owner,
          name: repo.name,
          ref: repo.ref,
          key: repoKey(repo.owner, repo.name, repo.ref),
        });
      }
      if (!list.length) return;
      const controller = new AbortController();
      repoRun = { controller, ids: new Set(list.map((item) => item.id)) };
      state.repoCheck = { ids: [...repoRun.ids], step: 'github', done: 0, total: list.length };
      state.repoFailed = null;
      // the states change at once: the checked systems say "being checked"
      // while the run goes, so the page can draw it
      recompute();
      emit();
      runCheck(list, controller);
    },

    /** Stop the running check; the answers of it are dropped. */
    stopCheck() {
      repoNext.clear();
      if (repoRun) repoRun.controller.abort();
    },

    /**
     * Put the results of a check that already ran into the drawing, without
     * asking anybody: the results screen uses it. Repos that are there
     * already are renewed; the others become repo systems, within the limit.
     * One step of undo for all of them. priorityOf gives the priority of a
     * CVE as the results screen shows it, so the first update is the same.
     */
    addChecked(results, advisories, priorityOf = priorityOfCve) {
      const list = Array.isArray(results) ? results : [];
      if (!list.length) return;
      const adv = advisories instanceof Map ? advisories : new Map();
      store.change((drawing) => {
        let next = drawing;
        const ids = [];
        for (const result of list) {
          if (!result || typeof result !== 'object') continue;
          if (typeof result.owner !== 'string' || typeof result.name !== 'string') continue;
          const ref = result.ref == null ? null : String(result.ref);
          const key = repoKey(result.owner, result.name, ref);
          const at = next.systems.findIndex(
            (s) => s.repo && repoKey(s.repo.owner, s.repo.name, s.repo.ref) === key
          );
          if (at !== -1) {
            // there already: renewed; no answer keeps the old result
            const old = next.systems[at];
            if (gaveNoAnswer(result) && repoWasChecked(old.repo)) continue;
            const updated = setRepoCheck(next, old.id, repoFromResult(result, adv, priorityOf));
            if (updated !== next) next = updated;
            continue;
          }
          const added = addRepoSystem(next, { owner: result.owner, name: result.name, ref });
          if (!added) continue; // the limit or a twin: left out
          const id = added.systems[added.systems.length - 1].id;
          next = setRepoCheck(added, id, repoFromResult(result, adv, priorityOf));
          ids.push(id);
        }
        return onInternet(next, ids);
      });
    },
  };

  // GitHub or OSV did not answer, or the hourly limit was reached: nothing is
  // known about the repo now, so an older result is worth more.
  function gaveNoAnswer(result) {
    return (
      (result.status === 'failed' || result.status === 'limit') &&
      !(Array.isArray(result.findings) && result.findings.length)
    );
  }

  // The work of checkRepos: one ask for all the repos, then the answers into
  // the drawing. An answer of a system that has gone or has changed its ref
  // since is dropped; a failed answer keeps a good result and says why.
  async function runCheck(list, controller) {
    const fetchFn =
      typeof fetchOutside === 'function'
        ? fetchOutside
        : (url, init) => globalThis.fetch(url, init);
    let out = null;
    try {
      out = await askRepos(
        list.map((item) => ({ owner: item.owner, name: item.name, ref: item.ref, key: item.key })),
        {
          fetch: fetchFn,
          signal: controller.signal,
          onProgress: (p) => {
            if (!repoRun) return;
            state.repoCheck = {
              ids: state.repoCheck.ids,
              step: p && p.step ? p.step : null,
              done: (p && p.done) || 0,
              total: (p && p.total) || 0,
            };
            emit();
          },
        }
      );
    } catch (err) {
      repoRun = null;
      state.repoCheck = null;
      // a stop is no failure; anything else is told
      if (!err || err.name !== 'AbortError') {
        state.repoFailed = err && err.message ? err.message : 'The check failed.';
      }
      // the states come back to what they were, so "being checked" does not stick
      recompute();
      emit();
      askNext();
      return;
    }
    const results = (out && out.repos) || [];
    const advisories = (out && out.advisories) || new Map();
    // the priorities first: the first update of a repo is chosen with them
    const ids = new Set();
    for (const result of results) {
      if (!result) continue;
      for (const cve of cvesOf(result, advisories).keys()) if (!state.byCve.has(cve)) ids.add(cve);
    }
    await scoreIds([...ids]);
    // stopped meanwhile: the answers are dropped, as before the score
    if (controller.signal.aborted) {
      repoRun = null;
      state.repoCheck = null;
      recompute();
      emit();
      return;
    }
    const failed = [];
    let drawing = state.drawing;
    for (let i = 0; i < list.length; i += 1) {
      const asked = list[i];
      const result = results[i];
      if (!result) continue;
      const silent = gaveNoAnswer(result);
      const check = silent ? null : repoFromResult(result, advisories, priorityOfCve);
      if (check) keepCheckInHistory(asked.id, asked.key, check);
      const system = drawing.systems.find((s) => s.id === asked.id);
      // a system removed meanwhile: its answer is dropped
      if (!system || !system.repo) continue;
      // a changed ref meanwhile: the answer is for the old ref, dropped
      if (repoKey(system.repo.owner, system.repo.name, system.repo.ref) !== asked.key) continue;
      if (silent) {
        failed.push(result);
        // no answer never replaces a good result by nothing
        if (repoWasChecked(system.repo)) continue;
      }
      const updated = setRepoCheck(
        drawing,
        asked.id,
        check || repoFromResult(result, advisories, priorityOfCve)
      );
      if (updated !== drawing) drawing = updated;
    }
    repoRun = null;
    state.repoCheck = null;
    if (failed.length) {
      const note = failed[0].notes;
      state.repoFailed =
        Array.isArray(note) && note.length ? String(note[0]) : notCheckedText(failed[0]);
    }
    // the answer is no step of its own in the undo history
    if (drawing !== state.drawing) {
      state.drawing = drawing;
      save();
    }
    recompute();
    scheduleLookup(); // the new CVE ids go to api.score
    emit();
    askNext();
  }

  // The repos that were asked for while a check ran; stopCheck empties it.
  function askNext() {
    if (repoRun || !repoNext.size) return;
    const ids = [...repoNext];
    repoNext.clear();
    store.checkRepos(ids);
  }

  return store;
}