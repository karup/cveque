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

import { INTERNET, emptyDrawing } from './graph.js';
import { fromFile, toFile } from './files.js';
import { makeKnowledge } from './knowledge.js';
import { judge, inOrder } from './brain.js';
import { readStored, writeStored } from '../keys.js';
import { LOAD_FAILED_LINE } from '../local/errors.js';

// The key of the saved drawing, and the key a broken one is kept under.
export const STORAGE_KEY = 'cveque-environment';
export const BROKEN_KEY = 'cveque-environment-broken';
// At most this many steps for undo, and this many systems in one request.
const MAX_STEPS = 50;
const MAX_PER_REQUEST = 100;

// A deadline as a number to compare: null ("at the next upgrade") is the
// longest of all.
function dayRank(days) {
  return days === null || days === undefined ? Infinity : days;
}

// The key an answer is kept under: the product names and the version.
function answerKey(products, version) {
  return products.join('|') + '\u0000' + (version ?? '');
}

/**
 * What a change did, from the state before and after: how many findings can
 * wait longer (later), how many got more urgent (sooner), how many are gone,
 * how many are new and how many moved from the sure findings to "check by
 * hand" (toHand). The words count CVEs once, as the line and the counters do
 * (task 73): a CVE on two systems stands once, by its most urgent row. A CVE
 * that left the sure findings for "check by hand" is not gone: it still
 * stands, and the line says "need a check by hand now" (task 60) - while it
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
  // the most common drop, so the sentence can say "from P1 to P2"
  let lowFrom = null;
  let lowTo = null;
  let best = 0;
  for (const [k, n] of drops) {
    if (n > best) {
      best = n;
      const pair = k.split('>');
      lowFrom = pair[0];
      lowTo = pair[1];
    }
  }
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

// The priority as a number to compare, most urgent first.
function prioRank(value) {
  const rank = { 'P1+': 0, P1: 1, P2: 2, P3: 3, P4: 4 }[value];
  return rank === undefined ? 5 : rank;
}

// The rows of a list by CVE: one row per CVE, the most urgent of them (the
// priority leads, then the shorter deadline). Every number a person sees
// counts a CVE once (task 73), by this row; the lists keep one row per system.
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
// the names of what is unknown, as the task asks.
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
    // the public exploit of task 69: unknown here, and never in estimated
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
    // carried through to the row (task 69): true or null, and estimated never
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
  thresholds,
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
      // unknown kind opens with a note (task 62)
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
    // Every number a person sees counts a CVE once (task 73): the certain ones
    // by their most urgent row, and the ones to check by hand only when no
    // system holds them as certain - a CVE certain in one system and to check
    // in another counts as certain only. The lists keep one row per system.
    const sureByCve = byCve(findings);
    const handByCve = new Map();
    for (const row of unsure) {
      if (sureByCve.has(row.cve)) continue;
      const own = handByCve.get(row.cve);
      if (
        !own ||
        prioRank(row.priority) < prioRank(own.priority) ||
        (prioRank(row.priority) === prioRank(own.priority) && dayRank(row.days) < dayRank(own.days))
      ) {
        handByCve.set(row.cve, row);
      }
    }
    // The ones to check by hand, by priority, and how many systems carry a
    // P1+ or P1 to check (task 60).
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
      // never the rows of the list beside them (task 73)
      unsure: handByCve.size,
      hand,
      estimated: 0,
      not_affected: notAffected,
      without_products: withoutProducts === null ? 0 : withoutProducts,
      systems: { waiting: 0, ok: 0, no_product: 0, unknown_product: 0, too_many: 0, failed: 0 },
      // The count of the line and of the counters: a CVE on two systems stands
      // once here, as the counters count it, so the number in the line and the
      // sum of the counters are the same (task 73). The triage and estimated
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
      if (system.kind === INTERNET) continue;
      const products = resolveProducts(system);
      if (!products.length) continue; // no_product: the page asks, no lookup
      const key = answerKey(products, system.version);
      if (answerCache.has(key)) continue;
      needed.push({ ref: system.id, products, version: system.version, key });
    }
    if (!needed.length) {
      recompute();
      emit();
      return;
    }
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
    recompute();
    emit();
  }

  function lookupOptions() {
    return { facts: true, thresholds: thresholds ? thresholds() : undefined };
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
      if (answerKey(resolveProducts(system), system.version) !== n.key) continue;
      answerCache.set(n.key, entry);
      systemState.set(
        n.ref,
        entry.unknown_products && entry.unknown_products.length ? 'unknown_product' : 'ok'
      );
    }
  }

  // --- the actions ----------------------------------------------------

  const store = {
    state,

    /** Load the environment once and open the saved drawing. */
    async start() {
      if (state.loading) return;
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
      for (const [sysId, st] of systemState) {
        if (st === 'failed' && (id === undefined || sysId === id)) systemState.set(sysId, 'waiting');
      }
      scheduleLookup(0);
      emit();
    },

    summary() {
      return state.summary;
    },

    effect(before, after) {
      return effect(before, after);
    },
  };

  return store;
}