// The brain. No weights: for every finding it works out whether attackers
// are using it, whether untrusted people can reach the system over the
// internet, whether the attack can be automated and how much control the
// flaw gives, and looks those answers up in the deadline table of CISA's
// directive BOD 26-04. Pure: it reads the drawing and changes nothing.
//
// A finding: {system, cve, kev, sighted, automatable, impact, estimated,
// network, weakness, account, exploit, epss}, and for the findings of a repo
// system beside it pkg and also. Null is unknown: automatable counts as no
// and impact as total (what CISA does), and the name goes into the result's
// estimated. EPSS never changes a deadline. The account plays no part in the
// rules: whoever has to sign in first cannot be reached without it, whatever
// the flaw needs. The exploit plays no part either: it is carried through to
// the row and the label is the only thing that reads it; estimated never
// names it. pkg and also are carried through to the row and never used.

import {
  INTERNET,
  addSystem,
  connect,
  dependents,
  hostOf,
  inside,
  putInFront,
  removeSystem,
} from './graph.js';
import { leadsP2, capFirst } from '../logic.js';

// A kind the page does not know is judged as an ordinary system.
const UNKNOWN_IMPACT = 1;

// The priorities, most urgent first, as a rank. P1+ is the attacked list,
// then severity and likelihood from the lookup. Unscored is last.
const PRIORITY_RANK = { 'P1+': 0, P1: 1, P2: 2, P3: 3, P4: 4, Unscored: 5 };

// The priority as a number to compare, most urgent first. The store reads it
// too (store.js imports it from here).
export function prioRank(value) {
  const rank = PRIORITY_RANK[value];
  return rank === undefined ? 5 : rank;
}

// A priority word the table may not know counts as unscored.
function normPriority(value) {
  return PRIORITY_RANK[value] === undefined ? 'Unscored' : value;
}

// The environment can only answer "how likely": a system nobody reaches from
// outside counts as not likely, which lowers a severe-but-attacked-or-likely
// flaw one step. P1+ never changes (attackers already use it), and a priority
// never goes up here.
function loweredPriority(base, exposed) {
  if (exposed) return base;
  if (base === 'P1') return 'P2';
  if (base === 'P3') return 'P4';
  return base;
}

/**
 * Judge every finding against the drawing. Gives one result per finding, in
 * the same order: {system, cve, days, triage, exposed, attacked, estimated,
 * held, value, epss, reasons}. days null means "at the next upgrade". A
 * finding on a system the drawing does not hold still gets a result:
 * nothing reaches it, so it is not exposed.
 */
export function judge(drawing, findings, knowledge) {
  const ways = allWays(drawing, knowledge);
  const info = infoOf(drawing, knowledge);
  const systems = new Map(drawing.systems.map((s) => [s.id, s]));
  // Exposure belongs to the system, not to the flaw: worked out once.
  const exposure = exposureOf(systems, ways, knowledge);
  return (findings || []).map((finding) =>
    judgeOne(systems, ways, info, exposure, finding, knowledge)
  );
}

/**
 * Whether the internet reaches each system, judged once for the whole
 * drawing: a Map of system id to {exposed, code, via, text}, the first
 * "exposure_" reason of the judge. Empty without knowledge or without
 * systems. Pure.
 */
export function reachOf(drawing, knowledge) {
  const reach = new Map();
  if (!knowledge) return reach;
  const real = drawing.systems.filter((s) => s.kind !== INTERNET);
  if (!real.length) return reach;
  const rows = judge(drawing, real.map((s) => ({ system: s.id })), knowledge);
  rows.forEach((row, i) => {
    const reason = row.reasons.find((r) => r.code.startsWith('exposure_'));
    reach.set(real[i].id, {
      exposed: row.exposed,
      code: reason ? reason.code : null,
      via: reason ? reason.via || null : null,
      text: reason ? reason.text : '',
    });
  });
  return reach;
}

/**
 * The influence of one system: judge every other finding with and without
 * it. Nobody sets this number, it follows from the drawing. Gives {later,
 * sooner, moved}: findings whose deadline got longer or shorter because of
 * this system, and those with the same deadline but another held or value.
 */
export function influence(drawing, id, findings, knowledge) {
  const without = removeSystem(drawing, id, knowledge);
  const rest = (findings || []).filter((finding) => finding.system !== id);
  const withIt = judge(drawing, rest, knowledge);
  const withoutIt = judge(without, rest, knowledge);
  let later = 0;
  let sooner = 0;
  let moved = 0;
  let lowered = 0;
  let raised = 0;
  withIt.forEach((row, i) => {
    const other = withoutIt[i];
    const pr = prioRank(row.priority) - prioRank(other.priority);
    if (pr > 0) lowered += 1;
    else if (pr < 0) raised += 1;
    const withRank = dayRank(row.days);
    const withoutRank = dayRank(other.days);
    if (withRank > withoutRank) later += 1;
    else if (withRank < withoutRank) sooner += 1;
    else if (row.held !== other.held || row.value !== other.value) moved += 1;
  });
  return { later, sooner, moved, lowered, raised };
}

/**
 * What would help this system: try the guards that fit the data and count
 * how many findings drop a priority (lowered), could wait longer (later) or
 * only change held or value (moved) with each. Only for a system that has a
 * P1+ or P1, or a finding of 14 days or less, and is not a guard, not a part
 * and not the internet. Gives up to two {kind, later, moved, lowered}, the
 * most help first. One that changes nothing is left out.
 *
 * The counts are of the certain findings only: a CVE to check by hand is no
 * promise a guard can make, so the hand rows (flagged hand) are left out.
 */
export function whatWouldHelp(drawing, id, findings, knowledge) {
  const system = drawing.systems.find((s) => s.id === id);
  if (!system) return [];
  const flags = knowledge.get(system.kind) || {};
  if (flags.inFront || system.kind === INTERNET) return [];
  if (hostOf(drawing, id, knowledge) !== id) return [];
  const list = (findings || []).filter((f) => !f.hand);
  const now = judge(drawing, list, knowledge);
  // The guards are worth trying when the system carries a P1+ or P1, or a
  // finding of 14 days or less.
  const urgent = now.some(
    (row) =>
      row.system === id &&
      (row.base === 'P1+' || row.base === 'P1' || (row.days !== null && row.days <= 14))
  );
  if (!urgent) return [];
  const kinds = helpKinds(system, flags, knowledge);
  const out = [];
  for (const kind of kinds) {
    const added = addSystem(drawing, kind);
    const guardId = added.systems[added.systems.length - 1].id;
    // A guard stands in front of the system; a backup goes behind it, so
    // the system uses the backup.
    const withIt =
      kind === 'backup'
        ? connect(added, id, guardId).drawing
        : putInFront(added, guardId, [id]);
    const after = judge(withIt, list, knowledge);
    let later = 0;
    let moved = 0;
    let lowered = 0;
    const drops = new Map(); // "from>to" -> how many, so the text can say the real change
    after.forEach((row, i) => {
      const pr = prioRank(row.priority) - prioRank(now[i].priority);
      if (pr > 0) {
        lowered += 1;
        const k = now[i].priority + '>' + row.priority;
        drops.set(k, (drops.get(k) || 0) + 1);
      }
      const withRank = dayRank(row.days);
      const nowRank = dayRank(now[i].days);
      if (withRank > nowRank) later += 1;
      else if (
        withRank === nowRank &&
        (row.held !== now[i].held || row.value !== now[i].value)
      ) {
        moved += 1;
      }
    });
    if (!later && !moved && !lowered) continue;
    const { lowFrom, lowTo } = mostCommonDrop(drops);
    out.push({ kind, later, moved, lowered, lowFrom, lowTo });
  }
  return out
    .sort((a, b) => b.lowered - a.lowered || b.later - a.later || b.moved - a.moved)
    .slice(0, 2);
}

// The most common priority drop of a "from>to" -> count map, so a sentence
// can say "from P1 to P2": {lowFrom, lowTo}, both null when nothing dropped.
// The store's effect reads it too (store.js imports it from here).
export function mostCommonDrop(drops) {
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
  return { lowFrom, lowTo };
}

// The guards to try, taken from the data, not a fixed list: every role (not
// a product) with in_front and stops. Those with a weakness fit every system;
// the others only fit what staff use. Plus the role backup for what holds
// data. As the review asks.
function helpKinds(system, flags, knowledge) {
  const staffUse = inside(system, knowledge);
  const kinds = [];
  for (const id of knowledge.kinds()) {
    const entry = knowledge.get(id);
    if (entry.product || !entry.inFront || !entry.stops) continue;
    if (entry.stops.weakness || staffUse) kinds.push(id);
  }
  if (flags.holdsData) kinds.push('backup');
  return kinds;
}

// A deadline as a number to compare: null ("at the next upgrade") is the
// longest of all, so it sorts after every fixed number of days. The store
// reads it too (store.js imports it from here).
export function dayRank(days) {
  return days === null || days === undefined ? Infinity : days;
}

/**
 * Order the results inside the list. The priority leads (P1+, P1, P2, P3, P4,
 * Unscored); inside one priority the deadline and the rest of the order follow,
 * as before: a shorter deadline first (null last), then triage first, attacked
 * first, inside P2 the leading ones first, not held before held,
 * higher value, higher EPSS (null last), then the CVE id by year and number,
 * then the system id. Gives a new sorted list; the input is not changed.
 */
export function inOrder(results) {
  return [...(results || [])].sort(compareResults);
}

function compareResults(a, b) {
  // The priority leads, most urgent first.
  const pr = prioRank(a.priority) - prioRank(b.priority);
  if (pr !== 0) return pr < 0 ? -1 : 1;
  // A shorter deadline first, null last.
  const dayA = dayRank(a.days);
  const dayB = dayRank(b.days);
  if (dayA !== dayB) return dayA < dayB ? -1 : 1;
  // Triage first.
  if (!!a.triage !== !!b.triage) return a.triage ? -1 : 1;
  // Attacked first.
  if (!!a.attacked !== !!b.attacked) return a.attacked ? -1 : 1;
  // Inside P2 the leading ones come first: the deadline of the
  // person's own systems was weighed above and stays the stronger word.
  if (a.priority === 'P2' && b.priority === 'P2') {
    const lead = (b.leads ? 1 : 0) - (a.leads ? 1 : 0);
    if (lead) return lead;
  }
  // Not held before held.
  if (!!a.held !== !!b.held) return a.held ? 1 : -1;
  // Higher value first.
  if (a.value !== b.value) return b.value - a.value;
  // Higher EPSS first, null last.
  const epss = cmpEpss(a.epss, b.epss);
  if (epss !== 0) return epss;
  // Then the CVE id by year and number.
  const cve = cmpCve(a.cve, b.cve);
  if (cve !== 0) return cve;
  // Then the system id.
  if (a.system !== b.system) return a.system < b.system ? -1 : 1;
  return 0;
}

function cmpEpss(a, b) {
  const x = a === null || a === undefined ? -Infinity : a;
  const y = b === null || b === undefined ? -Infinity : b;
  if (x === y) return 0; // both null, or the same number
  return y - x; // higher first, null last
}

// "CVE-2024-1234" as {year, num}; a missing or malformed id sorts last.
function cmpCve(a, b) {
  const pa = cveParts(a);
  const pb = cveParts(b);
  if (pa.year !== pb.year) return pa.year < pb.year ? -1 : 1;
  if (pa.num !== pb.num) return pa.num < pb.num ? -1 : 1;
  return 0;
}

function cveParts(cve) {
  const match = /^CVE-(\d{4})-(\d+)$/i.exec(String(cve ?? ''));
  return match
    ? { year: Number(match[1]), num: Number(match[2]) }
    : { year: Infinity, num: Infinity };
}

function judgeOne(systems, ways, info, exposure, finding, knowledge) {
  const system = systems.get(finding.system) || null;
  const facts = factsOf(finding);
  const exp = exposure.get(finding.system) || {
    exposed: false,
    reason: {
      code: 'exposure_unreachable',
      text: 'there is no way in from the internet',
    },
  };
  const own = info.get(finding.system) || { crit: UNKNOWN_IMPACT, up: 0, saved: false };
  const held = heldOf(system, ways.get(finding.system), facts, exp, knowledge);
  // The system's value: one up with 3 or more dependents, one down with a
  // backup, kept between 0 and 3. The impact of the flaw is not mixed in.
  const value = clamp(
    own.crit + (own.up >= 3 ? 1 : 0) - (own.saved ? 1 : 0),
    0,
    3
  );
  const { days, triage } = knowledge.deadline({
    exposed: exp.exposed,
    kev: facts.attacked,
    automatable: facts.automatable,
    impact: facts.impact,
  });
  // The priority the lookup gave, and what it is here: a system nobody
  // reaches from outside counts as not likely, which lowers it one step.
  const base = normPriority(finding.priority);
  const priority = loweredPriority(base, exp.exposed);
  return {
    system: finding.system,
    cve: finding.cve === undefined ? null : finding.cve,
    base,
    priority,
    // the order inside P2: the two CISA answers of the row, at the
    // priority that stands here; carried through to the row and its label,
    // and it changes no deadline and no priority
    leads: leadsP2({ priority, facts }),
    days,
    triage,
    exposed: exp.exposed,
    attacked: facts.attacked,
    estimated: facts.estimated,
    held: held.held,
    value,
    // carried through, never used: true or null, and estimated
    // never names it
    exploit: finding.exploit === true ? true : null,
    // carried through for the repo rows: the package of the flaw ("" for a
    // flaw of the project itself) and how many more packages hold it; null
    // and 0 for every other finding
    pkg: finding.pkg === undefined ? null : finding.pkg,
    also: finding.also === undefined || finding.also === null ? 0 : finding.also,
    epss: finding.epss === undefined ? null : finding.epss,
    reasons: reasonsOf(finding, facts, exp, held, own, base, priority),
  };
}

// The answers of the table, with the unknown ones filled the way CISA does:
// automatable no, impact total. The names of what was filled go into
// estimated, next to what the lookup already worked out. sighted counts
// like kev. EPSS and account play no part here.
function factsOf(finding) {
  const estimated = [...(finding.estimated || [])];
  let automatable = finding.automatable;
  if (automatable == null) {
    automatable = false;
    if (!estimated.includes('automatable')) estimated.push('automatable');
  } else {
    automatable = !!automatable;
  }
  let impact = finding.impact;
  // A word the table does not know counts as unknown, so as total.
  if (impact !== 'partial' && impact !== 'total') {
    impact = 'total';
    if (!estimated.includes('impact')) estimated.push('impact');
  }
  return {
    attacked: !!finding.kev || finding.sighted === true,
    automatable,
    impact,
    network: finding.network == null ? true : !!finding.network,
    cwe: cweOf(finding),
    estimated,
  };
}

// The exposure of every system, worked out once: true when at least one way
// from the internet reaches it without passing another system first (via)
// and without a guard that closes it. A part is exposed when a system it
// runs in is, because the way remembers that system as its host.
function exposureOf(systems, ways, knowledge) {
  const out = new Map();
  for (const [id, system] of systems) {
    out.set(id, exposureReason(system, ways.get(id), knowledge));
  }
  return out;
}

function exposureReason(system, way, knowledge) {
  if (!way || way.size === 0) {
    return {
      exposed: false,
      reason: {
        code: 'exposure_unreachable',
        text: 'there is no way in from the internet',
      },
    };
  }
  let firstClosed = null; // the first closed way, so the reason is the same
  for (const w of way.values()) {
    const target = w.host || system;
    const closer = closingGuard(w, target, knowledge);
    if (!w.via && !closer) {
      // An open way: the system is exposed. When it passes a guard that
      // does not close it, that guard lets this traffic through; name it,
      // as the review asks. A web filter is a filter, not a let-through, so
      // it is not named here. Otherwise say how the internet reaches it:
      // directly for the first hop, else through the last system before it
      // on this (shortest) open way, named in "via".
      const guard = openGuard(w, knowledge);
      if (guard) {
        return {
          exposed: true,
          reason: {
            code: 'exposure_open',
            text: 'the ' + lowerFirst(guard.name) + ' lets this traffic through',
            via: null,
          },
        };
      }
      const prev = w.prev;
      if (!prev || prev.kind === INTERNET) {
        return {
          exposed: true,
          reason: {
            code: 'exposure_open',
            text: 'the internet reaches it directly',
            via: null,
          },
        };
      }
      return {
        exposed: true,
        reason: {
          code: 'exposure_open',
          text: 'reachable from the internet through ' + nameOf(prev),
          via: prev.id,
        },
      };
    }
    if (!firstClosed) firstClosed = { way: w, closer };
  }
  // Not exposed: the first closed way's reason, always the same one.
  const text = firstClosed.closer
    ? firstClosed.closer.why || 'a guard stands in the way'
    : `attackers have to get through ${nameOf(firstClosed.way.via)} first`;
  return { exposed: false, reason: { code: 'exposure_controlled', text, via: null } };
}

// The first guard on the way that closes it for this target, or null. A
// guard closes a way when its stops has no weakness and its
// target_answers_web, if there, fits the target. account_needed plays no
// part. A stops with a weakness (a web filter) never closes a way.
function closingGuard(w, target, knowledge) {
  for (const role of w.met) {
    const entry = knowledge.get(role);
    const rule = entry && entry.stops;
    if (!rule) continue;
    if (closesRule(rule, target, knowledge)) return rule;
  }
  return null;
}

function closesRule(rule, target, knowledge) {
  if (rule.weakness) return false; // a web filter never closes a way
  if ('web' in rule && rule.web !== webOf(target, knowledge)) return false;
  return true;
}

// The first guard on an open way that is not a web filter: it stands on the
// way but does not close it, so it lets this traffic through.
function openGuard(w, knowledge) {
  for (const role of w.met) {
    const entry = knowledge.get(role);
    const rule = entry && entry.stops;
    if (!rule || rule.weakness) continue;
    return entry;
  }
  return null;
}

// The held of one flaw: true when it needs someone who is already on the
// system (network false), or when every open way into an exposed system
// passes a filter that matches the weakness of this CVE. network null and
// weakness null never make it true.
function heldOf(system, way, facts, exp, knowledge) {
  if (facts.network === false) {
    return {
      held: true,
      reason: {
        code: 'held_local',
        text: 'only works for someone who is already on the system',
      },
    };
  }
  if (!exp.exposed || !way) return { held: false, reason: null };
  let anyOpen = false;
  let holding = null;
  for (const w of way.values()) {
    if (w.via) continue; // attackers have to get through it first: not open
    const target = w.host || system;
    if (closingGuard(w, target, knowledge)) continue; // a closed way, not open
    anyOpen = true;
    const filter = matchingFilter(w, target, facts.cwe, knowledge);
    if (!filter) return { held: false, reason: null }; // an open way with no filter
    if (!holding) holding = filter;
  }
  if (!anyOpen) return { held: false, reason: null };
  return {
    held: true,
    reason: {
      code: 'held_filter',
      text: holding.why || 'a web filter holds this attack',
    },
  };
}

// The first filter on the way that holds this flaw on this target: it has a
// weakness, its cwes include the flaw's, and its target_answers_web, if
// there, fits the target. A flaw with no weakness is never held by a
// filter.
function matchingFilter(w, target, cwe, knowledge) {
  if (cwe === null) return null;
  for (const role of w.met) {
    const entry = knowledge.get(role);
    const rule = entry && entry.stops;
    if (!rule || !rule.weakness) continue;
    if (!(rule.cwes || []).includes(cwe)) continue;
    if ('web' in rule && rule.web !== webOf(target, knowledge)) continue;
    return rule;
  }
  return null;
}

// Does this target answer web? A part answers like the system it runs in,
// and the way already remembers that system as its host.
function webOf(target, knowledge) {
  const flags = knowledge.get(target.kind) || {};
  return !!(flags.answersWeb || flags.passesTraffic);
}

// "CWE-89" as the number 89, null for anything else.
function cweOf(finding) {
  const match = /^CWE-(\d+)$/i.exec(String(finding.weakness ?? ''));
  return match ? Number(match[1]) : null;
}

// Everything the brain knows about one system for the judging: how bad it
// is on its own, how many systems depend on it, whether it is backed up.
function infoOf(drawing, knowledge) {
  const byId = new Map(drawing.systems.map((s) => [s.id, s]));
  // Who uses whom, built once, so a part can walk up to its host in one go.
  const users = new Map(drawing.systems.map((s) => [s.id, []]));
  for (const s of drawing.systems) {
    for (const u of s.uses) {
      const list = users.get(u);
      if (list) list.push(s);
    }
  }
  const own = (system) => (knowledge.get(system.kind) || {}).impact ?? UNKNOWN_IMPACT;
  // A part takes the value of the system it finally runs in, any number of
  // levels up, and the highest when it has several users. Memoised, so every
  // system is worked out once.
  const crit = new Map();
  const computing = new Set();
  const valueOf = (system) => {
    if (crit.has(system.id)) return crit.get(system.id);
    const flags = knowledge.get(system.kind) || {};
    const usersHere = users.get(system.id) || [];
    if (!flags.partOfHost || !usersHere.length) {
      crit.set(system.id, own(system));
      return own(system);
    }
    if (computing.has(system.id)) return own(system); // a loop stops here
    computing.add(system.id);
    const value = Math.max(...usersHere.map((u) => valueOf(u)));
    computing.delete(system.id);
    crit.set(system.id, value);
    return value;
  };
  const out = new Map();
  for (const system of drawing.systems) {
    const flags = knowledge.get(system.kind) || {};
    // Backed up: one of the things it uses is a backup.
    const saved =
      !!flags.holdsData &&
      system.uses.some((usedId) => {
        const used = byId.get(usedId);
        return !!used && knowledge.role(used.kind) === 'backup';
      });
    // One function counts the dependents everywhere.
    const up = dependents(drawing, system.id, knowledge).length;
    out.set(system.id, { crit: valueOf(system), up, saved });
  }
  return out;
}

// All ways in from the internet. A way remembers what stands on it (the
// guards whose role it passed) and the system an attacker has to take over
// first, as in the prototype.
function allWays(drawing, knowledge) {
  const systems = new Map(drawing.systems.map((s) => [s.id, s]));
  const seen = new Map(drawing.systems.map((s) => [s.id, new Map()]));
  const queue = [];
  const go = (system, way) => {
    // The same guards, the same blocker, the same host: the way is known.
    const key =
      [...way.met].sort().join() + (way.via ? '+' : '') + (way.host ? way.host.id : '');
    const known = seen.get(system.id);
    if (known.has(key)) return;
    known.set(key, way);
    queue.push([system, way]);
  };
  for (const system of drawing.systems) {
    if (system.kind === INTERNET) go(system, { met: [], via: null, host: null });
  }
  while (queue.length) {
    const [system, way] = queue.shift();
    const flags = knowledge.get(system.kind) || {};
    const role = knowledge.role(system.kind);
    for (const usedId of system.uses) {
      const next = systems.get(usedId);
      if (!next) continue;
      const nextFlags = knowledge.get(next.kind) || {};
      const out = {
        met: flags.stops && !way.met.includes(role) ? [...way.met, role] : way.met,
        via: way.via,
        // A part answers like the system it runs in: the way remembers that
        // system as its host.
        host: nextFlags.partOfHost ? way.host || system : null,
        // the system this way comes from, so an open way can say through
        // whom the internet reaches its target
        prev: system,
      };
      // A system that hands nothing on and is no part blocks the way: what
      // stands behind it has to be taken over first.
      if (
        system.kind !== INTERNET &&
        !flags.passesTraffic &&
        !flags.partOfHost &&
        !nextFlags.partOfHost
      ) {
        out.via = way.via || system;
      }
      go(next, out);
    }
  }
  return seen;
}

// The reasons, in their order: the lowered priority first
// when it changed, then attacked, exposed or why not, automatable, impact,
// held, dependents, backup, estimated. Short plain words.
function reasonsOf(finding, facts, exp, held, own, base, priority) {
  const out = [];
  if (priority !== base) {
    out.push({
      code: 'lowered',
      // short: "was P1. Nobody gets there without signing in."
      text: 'was ' + base + '. ' + capFirst(exp.reason.text),
    });
  }
  if (finding.kev) {
    out.push({ code: 'attacked_kev', text: 'Attackers use it (CISA)' });
  } else if (finding.sighted === true) {
    out.push({ code: 'attacked_sighted', text: 'Attackers use it' });
  } else {
    out.push({ code: 'attacked_none', text: 'No known attacks' });
  }
  out.push(exp.reason);
  out.push(
    facts.automatable
      ? { code: 'automation_yes', text: 'the attack can be automated' }
      : { code: 'automation_no', text: 'the attack takes manual work' }
  );
  out.push(
    facts.impact === 'partial'
      ? { code: 'impact_partial', text: 'gives partial control' }
      : { code: 'impact_total', text: 'gives full control' }
  );
  if (held.reason) out.push(held.reason);
  if (own.up >= 3) out.push({ code: 'dependents', text: `${own.up} systems depend on it` });
  if (own.saved) out.push({ code: 'backup', text: 'the data is backed up' });
  if (facts.estimated.length) {
    out.push({
      code: 'estimated',
      text: `worked out instead of known: ${facts.estimated.join(', ')}`,
    });
  }
  return out;
}

// "Firewall" as "firewall", to fit a sentence that starts with "the".
function lowerFirst(name) {
  return name.charAt(0).toLowerCase() + name.slice(1);
}

function nameOf(system) {
  return system ? system.name : 'the system in between';
}

function clamp(value, low, high) {
  return Math.min(high, Math.max(low, value));
}