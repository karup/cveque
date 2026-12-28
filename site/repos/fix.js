// The sorting of the answers: pure functions, no DOM, no fetch. An advisory is
// the entry ask.js reads from OSV: { id, cves, malware, summary, affected },
// where affected holds the OSV entries with their package, ranges and versions.
// Versions are compared with compareVersions only; a version it cannot order
// gives null, never a guess.

import { compareVersions } from '../local/versions.js';

// The ecosystem the way this file reads it: the part before a ":" for a Maven
// name, so "Maven" and "Maven:group" are the one ecosystem.
function ecoOf(ecosystem) {
  if (typeof ecosystem !== 'string') return null;
  const colon = ecosystem.indexOf(':');
  return colon === -1 ? ecosystem : ecosystem.slice(0, colon);
}

// The name the way an advisory holds it: PyPI in PEP 503 form.
function nameOf(ecosystem, name) {
  if (typeof name !== 'string') return null;
  if (ecoOf(ecosystem) === 'PyPI') return name.toLowerCase().replace(/[-_.]+/g, '-');
  return name;
}

// The key of one package entry: its ecosystem, name and version.
function pkgKey(pkg) {
  return pkg.ecosystem + '\u0000' + pkg.name + '\u0000' + (pkg.version === null ? '' : pkg.version);
}

// The stretches of a range, in the order of the events: every "introduced"
// opens a stretch, a "fixed" or "last_affected" closes it, and a stretch left
// open has no end. An event of another kind is left out.
function stretchesOf(range) {
  const out = [];
  let introduced = null; // null: the stretch starts at the beginning
  const events = Array.isArray(range.events) ? range.events : [];
  for (let i = 0; i < events.length; i++) {
    const event = events[i];
    if (!event || typeof event !== 'object') continue;
    if (typeof event.introduced === 'string') {
      introduced = event.introduced;
      continue;
    }
    if (typeof event.fixed === 'string') {
      out.push({ introduced, end: event.fixed, endType: 'fixed' });
      introduced = null;
      continue;
    }
    if (typeof event.last_affected === 'string') {
      out.push({ introduced, end: event.last_affected, endType: 'last_affected' });
      introduced = null;
    }
  }
  if (introduced !== null) out.push({ introduced, end: null, endType: null });
  return out;
}

// One stretch against a version: 'in' when the version stands in it, 'out'
// when it clearly does not, 'unsure' when a bound cannot be ordered.
function stretchState(version, stretch) {
  if (stretch.introduced !== null) {
    const before = compareVersions(version, stretch.introduced);
    if (before === null) return 'unsure';
    if (before < 0) return 'out';
  }
  if (stretch.endType === 'fixed') {
    const past = compareVersions(version, stretch.end);
    if (past === null) return 'unsure';
    return past < 0 ? 'in' : 'out';
  }
  if (stretch.endType === 'last_affected') {
    const past = compareVersions(version, stretch.end);
    if (past === null) return 'unsure';
    return past <= 0 ? 'in' : 'out';
  }
  return 'in'; // the stretch has no end
}

// The affected entries of one package: the same ecosystem (the part before a
// ":") and the same name (PyPI in PEP 503 form).
function matchingBlocks(advisory, ecosystem, name) {
  const out = [];
  const affected = advisory && Array.isArray(advisory.affected) ? advisory.affected : [];
  for (let i = 0; i < affected.length; i++) {
    const block = affected[i];
    if (!block || typeof block !== 'object') continue;
    const blockPkg = block.package;
    if (!blockPkg || typeof blockPkg !== 'object') continue;
    if (ecoOf(blockPkg.ecosystem) !== ecosystem) continue;
    if (nameOf(blockPkg.ecosystem, blockPkg.name) !== name) continue;
    out.push(block);
  }
  return out;
}

// The version text, the entries of the package, their SEMVER and ECOSYSTEM
// stretches in order, and their fixed ends; null for no package or no version.
function setupOf(advisory, pkg, versionText) {
  if (!advisory || !pkg || typeof pkg !== 'object') return null;
  const ecosystem = ecoOf(pkg.ecosystem);
  const name = nameOf(pkg.ecosystem, pkg.name);
  const version = typeof versionText === 'string' ? versionText.trim() : '';
  if (ecosystem === null || name === null || version === '') return null;
  const blocks = matchingBlocks(advisory, ecosystem, name);
  const stretches = [];
  const fixeds = [];
  for (let i = 0; i < blocks.length; i++) {
    const ranges = blocks[i].ranges;
    if (!Array.isArray(ranges)) continue;
    for (let j = 0; j < ranges.length; j++) {
      const range = ranges[j];
      if (!range || (range.type !== 'SEMVER' && range.type !== 'ECOSYSTEM') || !Array.isArray(range.events)) continue;
      const found = stretchesOf(range);
      for (let k = 0; k < found.length; k++) {
        stretches.push(found[k]);
        if (found[k].endType === 'fixed') fixeds.push(found[k].end);
      }
    }
  }
  return { version, blocks, stretches, fixeds };
}

/**
 * fixedFor(advisory, { ecosystem, name, version }) gives the version that
 * repairs this flaw in the same line: the stretch "introduced <= version <
 * fixed" that holds the version gives its fixed; a stretch that ends with
 * last_affected or not at all gives null. When no stretch holds the version
 * (it stands in the versions list), the smallest fixed above it, else null.
 */
export function fixedFor(advisory, pkg) {
  const setup = setupOf(advisory, pkg, pkg && pkg.version);
  if (!setup) return null;
  // the first stretch that holds the version decides
  for (let i = 0; i < setup.stretches.length; i++) {
    const stretch = setup.stretches[i];
    const state = stretchState(setup.version, stretch);
    if (state === 'unsure') return null; // cannot order: no guess
    if (state === 'out') continue; // the version is not in this stretch
    return stretch.endType === 'fixed' ? stretch.end : null;
  }
  // no stretch holds the version: the smallest fixed above it, else null
  let best = null;
  for (let i = 0; i < setup.fixeds.length; i++) {
    if (compareVersions(setup.fixeds[i], setup.version) !== 1) continue; // not above
    if (best === null || compareVersions(setup.fixeds[i], best) === -1) best = setup.fixeds[i];
  }
  return best;
}

/**
 * affects(advisory, pkg, otherVersion) says whether the flaw still applies to
 * otherVersion: any stretch that holds it, the versions list naming it, or a
 * bound the version cannot be ordered against. An advisory without an entry
 * for this package may still apply too: this cannot say the flaw is gone, so
 * it answers true rather than a wrong reassurance.
 */
export function affects(advisory, pkg, otherVersion) {
  const setup = setupOf(advisory, pkg, otherVersion);
  if (!setup) return false;
  if (setup.blocks.length === 0) return true; // no entry for this package
  let unsure = false;
  for (let i = 0; i < setup.blocks.length; i++) {
    const versions = setup.blocks[i].versions;
    if (!Array.isArray(versions)) continue;
    for (let j = 0; j < versions.length; j++) {
      if (typeof versions[j] !== 'string') continue;
      const same = compareVersions(versions[j], setup.version);
      if (same === 0) return true;
      if (same === null) unsure = true; // cannot order: the list may still hold it
    }
  }
  for (let i = 0; i < setup.stretches.length; i++) {
    const state = stretchState(setup.version, setup.stretches[i]);
    if (state === 'in') return true;
    if (state === 'unsure') return true; // may still apply, never a guess of "gone"
  }
  return unsure;
}

/**
 * harmfulSure(advisory, pkg) says whether the advisory of a harmful name
 * really holds this exact version of this package: a versions list that names
 * it, or a range with an end (fixed or last_affected) that holds it. A range
 * without an end (a yarn alias: "introduced 0", no end) answers for every
 * version and is never sure. It uses the range code of this file, never a
 * second one. Pure.
 */
export function harmfulSure(advisory, pkg) {
  const setup = setupOf(advisory, pkg, pkg && pkg.version);
  if (!setup) return false;
  // the versions list naming exactly this version
  for (let i = 0; i < setup.blocks.length; i++) {
    const versions = setup.blocks[i].versions;
    if (!Array.isArray(versions)) continue;
    for (let j = 0; j < versions.length; j++) {
      if (typeof versions[j] !== 'string') continue;
      if (compareVersions(versions[j], setup.version) === 0) return true;
    }
  }
  // a range with an end that holds it; a stretch without an end proves nothing
  for (let i = 0; i < setup.stretches.length; i++) {
    const stretch = setup.stretches[i];
    if (stretch.endType === null) continue;
    if (stretchState(setup.version, stretch) === 'in') return true;
  }
  return false;
}

/**
 * cvesOf(result, advisories) gives the CVEs of one repo result: a Map from the
 * CVE to its rows [{ ecosystem, name, version, fixed, own }], each package
 * once per CVE, the fixed the higher one when two advisories differ. The Map
 * carries withoutCve: [{ id, name, version, malware }] for the advisories
 * without a CVE. An id that is not in advisories says nothing and is left out.
 * When the result carries a product (withProducts in site/repos/product.js),
 * its certain CVEs stand as rows of the project itself, the shape of an own
 * flaw, each CVE once; a CVE the findings already hold stands as it is, and a
 * product that failed says nothing.
 */
export function cvesOf(result, advisories) {
  const out = new Map();
  const withoutCve = [];
  const seen = new Set();
  const findings = result && Array.isArray(result.findings) ? result.findings : [];
  for (let i = 0; i < findings.length; i++) {
    const finding = findings[i];
    if (!finding || typeof finding !== 'object') continue;
    const advisory = advisories && typeof advisories.get === 'function' ? advisories.get(finding.advisory) : null;
    if (!advisory || typeof advisory !== 'object') continue;
    const fixed = fixedFor(advisory, finding);
    const cves = Array.isArray(advisory.cves) ? advisory.cves : [];
    if (cves.length === 0) {
      const key = finding.advisory + '\u0000' + finding.name + '\u0000' + finding.version;
      if (!seen.has(key)) {
        seen.add(key);
        withoutCve.push({ id: finding.advisory, name: finding.name, version: finding.version, malware: advisory.malware === true });
      }
      continue;
    }
    for (let c = 0; c < cves.length; c++) {
      let rows = out.get(cves[c]);
      if (!rows) {
        rows = new Map();
        out.set(cves[c], rows);
      }
      const key = pkgKey(finding);
      const existing = rows.get(key);
      // each package once per CVE; the fixed is the higher one
      if (existing) {
        if (fixed !== null && (existing.fixed === null || compareVersions(fixed, existing.fixed) === 1)) existing.fixed = fixed;
        continue;
      }
      rows.set(key, { ecosystem: finding.ecosystem, name: finding.name, version: finding.version, fixed, own: finding.own === true });
    }
  }
  // the product the repo is: its certain CVEs stand as rows of the project
  // itself, the shape of an own flaw, each CVE once
  const product = result && result.product;
  if (product && product.failed !== true && Array.isArray(product.sure)) {
    for (const entry of product.sure) {
      if (!entry || typeof entry !== 'object' || typeof entry.cve !== 'string') continue;
      if (out.has(entry.cve)) continue; // the CVE already stands: once
      const name = String(result.owner) + '/' + String(result.name);
      const version = result.ref === undefined || result.ref === null ? null : String(result.ref);
      const rows = new Map();
      rows.set(pkgKey({ ecosystem: null, name, version }), {
        ecosystem: null,
        name,
        version,
        fixed: entry.fixed === undefined || entry.fixed === null ? null : String(entry.fixed),
        own: true,
      });
      out.set(entry.cve, rows);
    }
  }
  // the rows as a list, and withoutCve carried on the Map
  for (const [cve, rows] of out) out.set(cve, Array.from(rows.values()));
  out.withoutCve = withoutCve;
  return out;
}

// The better of two steps: most P1+ first, then P1, then all, then the name.
function beats(a, b) {
  if (a.counts['P1+'] !== b.counts['P1+']) return a.counts['P1+'] > b.counts['P1+'];
  if (a.counts.P1 !== b.counts.P1) return a.counts.P1 > b.counts.P1;
  if (a.clears !== b.clears) return a.clears > b.clears;
  return a.name < b.name;
}

/**
 * bestStep(result, advisories, priorityOf) gives the one update that helps
 * most: { name, version, to, clears, counts: { 'P1+': n, P1: n } }, or null.
 * to is the highest fixed of that package's CVEs; clears counts only the CVEs
 * that affects(..., to) says are gone in all their advisories. Own flaws are
 * left out; a package without any fixed is no step.
 */
export function bestStep(result, advisories, priorityOf) {
  const findings = result && Array.isArray(result.findings) ? result.findings : [];
  const packages = new Map(); // package key -> { name, version, ecosystem, to, cves }
  for (let i = 0; i < findings.length; i++) {
    const finding = findings[i];
    if (!finding || typeof finding !== 'object') continue;
    if (finding.own === true) continue; // own flaws are left out
    const advisory = advisories && typeof advisories.get === 'function' ? advisories.get(finding.advisory) : null;
    if (!advisory || typeof advisory !== 'object') continue;
    const cves = Array.isArray(advisory.cves) ? advisory.cves : [];
    if (cves.length === 0) continue; // an advisory without a CVE is no step
    const key = pkgKey(finding);
    let entry = packages.get(key);
    if (!entry) {
      entry = { name: finding.name, version: finding.version, ecosystem: finding.ecosystem, to: null, cves: new Map() };
      packages.set(key, entry);
    }
    for (let c = 0; c < cves.length; c++) {
      let list = entry.cves.get(cves[c]);
      if (!list) {
        list = [];
        entry.cves.set(cves[c], list);
      }
      if (list.indexOf(advisory) === -1) list.push(advisory);
      const fixed = fixedFor(advisory, finding);
      if (fixed !== null && (entry.to === null || compareVersions(fixed, entry.to) === 1)) entry.to = fixed;
    }
  }

  let best = null;
  for (const entry of packages.values()) {
    const to = entry.to;
    if (to === null) continue; // no fix to go to
    let p1plus = 0;
    let p1 = 0;
    let clears = 0;
    for (const [cve, list] of entry.cves) {
      // gone only when every advisory of the CVE says gone at to
      let gone = true;
      for (let j = 0; j < list.length; j++) {
        if (affects(list[j], { ecosystem: entry.ecosystem, name: entry.name, version: entry.version }, to)) {
          gone = false;
          break;
        }
      }
      if (!gone) continue;
      clears++;
      const priority = typeof priorityOf === 'function' ? priorityOf(cve) : null;
      if (priority === 'P1+') p1plus++;
      else if (priority === 'P1') p1++;
    }
    const candidate = { name: entry.name, version: entry.version, to, clears, counts: { 'P1+': p1plus, P1: p1 } };
    if (best === null || beats(candidate, best)) best = candidate;
  }
  return best;
}

/**
 * mergeRepos(results, advisories) gives Map<cve, [{ name, version, fixed, own,
 * repos: [key, ...] }]> over all repo results: the same package of several
 * repos stands once, with every repo key beside it.
 */
export function mergeRepos(results, advisories) {
  const out = new Map();
  const list = Array.isArray(results) ? results : [];
  for (let i = 0; i < list.length; i++) {
    const result = list[i];
    const perRepo = cvesOf(result, advisories);
    for (const [cve, rows] of perRepo) {
      let inner = out.get(cve);
      if (!inner) {
        inner = new Map();
        out.set(cve, inner);
      }
      for (let r = 0; r < rows.length; r++) {
        const row = rows[r];
        const key = pkgKey(row);
        const existing = inner.get(key);
        if (!existing) {
          inner.set(key, { name: row.name, version: row.version, fixed: row.fixed, own: row.own, repos: [result.key] });
          continue;
        }
        if (existing.repos.indexOf(result.key) === -1) existing.repos.push(result.key);
        if (row.fixed !== null && (existing.fixed === null || compareVersions(row.fixed, existing.fixed) === 1)) existing.fixed = row.fixed;
        existing.own = existing.own || row.own;
      }
    }
  }
  for (const [cve, inner] of out) out.set(cve, Array.from(inner.values()));
  return out;
}