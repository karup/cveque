// What a view knows about a CVE, handed to the panel (site/cve-panel.js): one
// function for a CVE of the world (a row of the overview) and one for a CVE of
// the reader's own systems (a finding). Every list, picture and card opens a
// CVE through one of the two, so it says the same everywhere.

import { el, iconNode } from './dom.js';
import { pct, rowModel } from '../latest/model.js';
import { partLine, focusNextAfter } from '../cve-panel.js';
import { systemProduct } from './names.js';
import { hideText } from '../env/not-mine.js';
import { canSentence } from '../env/does.js';
import { branchIcon, displayName as repoName, panelRepoText } from './repo.js';
import { refText } from '../repos/results.js';

const DUE = { 3: 'within 3 days', 14: 'within 14 days', 60: 'within two months' };

// What each doubt of a maybe finding says, in words. The "update" doubt is
// about the exact update or patch level the CVE names, which the version you
// run may or may not carry: "A later update may fix it" was wrong for someone
// who runs the old one.
export const WHY_WORDS = {
  platform: 'Applies only together with other software',
  update: 'Depends on the exact update or patch level',
  version: 'Depends on your exact version',
};

// What each estimated fact means, for the line that explains it.
const ESTIMATED_WORDS = {
  kev: 'whether attackers use it',
  automatable: 'whether the attack can be automated (assumed no)',
  impact: 'how much control it gives (assumed full)',
  network: 'whether it works over the network',
  weakness: 'the type of weakness',
};

/**
 * The sentence "Why here": attacked or not, the chance and the severity.
 * What is not known is said, never guessed.
 */
export function whyText(facts) {
  const chance = facts.epss == null ? 'Chance of attack not known' : pct(facts.epss) + ' chance of attack in the next 30 days';
  const severity = facts.cvss == null ? 'severity not rated yet' : 'severity ' + facts.cvss + ' of 10';
  return (
    (facts.attacked ? 'Attackers use it' : 'No known attacks') +
    '. ' + chance.charAt(0).toUpperCase() + chance.slice(1) + ', ' + severity + '.'
  );
}

/**
 * Open a CVE of the world. `t` is a row of the overview; opts: {icon} its
 * node, {note} words beside the priority, {actions} the buttons.
 */
export function openWorldCve(panel, t, opts = {}) {
  const model = rowModel(t, null, null);
  const parts = [partLine('Why here', model.whyText), partLine('The way in', model.wayText + '.')];
  if (model.isLib) {
    parts.push(
      partLine(
        'Where it sits',
        'inside an application. It is a ' + model.kindText + '.' +
          (model.packagesText ? ' It is published as ' + model.packagesText + '.' : '') +
          ' The CVE cannot say which of your applications use it, so we count it as reachable as the application itself until you tell us.'
      )
    );
  }
  panel.open(t.cve, {
    priority: t.priority,
    note: opts.note,
    name: model.name,
    icon: opts.icon,
    can: model.doText,
    what: model.descText,
    parts,
    actions: opts.actions,
  });
}

/**
 * Open a CVE of the reader's own systems. `row` is a finding of the store,
 * certain or to check by hand; opts: {lineIcons}, {actions}, {hideOwn} the
 * action: "I don't have PHP" takes the system off the drawing and
 * puts its product on the list, when the page gives the function.
 */
export function openOwnCve(panel, state, row, opts = {}) {
  const result = state.byCve.get(row.cve) || {};
  const system = state.drawing.systems.find((s) => s.id === row.system);
  const hand = row.sure === false;
  const fixed = state.fixedIn.get(row.system + '\u0000' + row.cve);
  const parts = [
    partLine(
      'Why here',
      whyText({
        attacked: !!row.attacked,
        epss: result.epss ? result.epss.score : row.epss,
        cvss: result.cvss ? result.cvss.score : null,
      })
    ),
  ];
  if (hand) {
    parts.push(partLine('Check by hand', (WHY_WORDS[row.why] || row.why || 'The data cannot say whether your version has it') + '.'));
  }
  // a repo's CVE names its package, its fixed version and its repo, as the
  // lists and the exports do
  if (system && system.repo && row.pkg !== undefined) {
    parts.push(partLine('In your repos', panelRepoText(state, system, row)));
  }
  parts.push(partLine('What to do', fixed
        ? 'update, it is fixed in ' + fixed + '.'
        : system && !system.version && !system.repo
          ? 'give the version of ' + system.name + ', then we can say whether you have it and which update repairs it.'
          : 'no fixed version is known yet.'));
  // CISA's deadline, with the reasons that drive it
  const reasons = row.reasons || [];
  const due = el('div');
  due.append(partLine('CISA’s deadline', (DUE[row.days] || 'at the next upgrade') + (reasons.length ? ', because:' : '.')));
  if (reasons.length) {
    const list = el('ul');
    for (const r of reasons) list.append(el('li', null, r.text));
    due.append(list);
  }
  parts.push(due);
  if (row.triage) parts.push(el('p', null, 'Look for signs of compromise first, and save evidence.'));
  if (row.estimated && row.estimated.length) {
    parts.push(partLine('Worked out instead of known', row.estimated.map((e) => ESTIMATED_WORDS[e] || e).join(', ') + '.'));
  }
  // "I don't have PHP": the system leaves the drawing and its
  // product goes on the list. The focus is read before the drawing changes and
  // the lists redraw, so it lands on the next row of the list.
  const actions = (opts.actions || []).slice();
  const product = systemProduct(system, state);
  if (product && typeof opts.hideOwn === 'function') {
    actions.push({
      text: hideText(product.name),
      run: (from) => {
        const refocus = focusNextAfter(from);
        opts.hideOwn(system, product);
        refocus();
      },
    });
  }
  panel.open(row.cve, {
    priority: row.priority,
    note: hand ? 'check by hand' : row.base && row.base !== row.priority ? 'was ' + row.base : '',
    // a repo is named as the page names it, with its ref; the others as today
    name: system
      ? system.repo
        ? repoName(state, system) + ' · ' + refText(system.repo)
        : system.name + (system.version ? ' ' + system.version : '')
      : row.system,
    icon: system
      ? system.repo
        ? branchIcon()
        : iconNode(system.kind, system.name, opts.lineIcons)
      : null,
    can: canSentence(result.facts, state.does),
    parts,
    actions,
  });
}
