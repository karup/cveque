// The part of a system's detail that the list and the card share, so the two
// cannot drift apart: the plain name of a kind, the reach in words, the
// version field, the connections as chips with a remove, what would help with
// its counts (priority first), and the remove. The list keeps its own facts
// and influence; the card adds its own head and its CVEs.

import { el, plural } from './dom.js';
import { INTERNET, connect, disconnect, putInFront, addSystem, removeSystem, setVersion, changeKind, setProducts } from '../env/graph.js';
import { kindName } from '../env/knowledge.js';
import { createCombobox } from './combobox.js';
import { askWhich } from './options.js';
import { whatWouldHelp } from '../env/brain.js';

// The plain name of a kind, for sentences: the one of env/knowledge.js, kept
// here for the list and the card that take their helpers from this file.
export { kindName };

// How the system is reached, in words; empty when the knowledge is not there.
export function reachText(reach, byId) {
  if (!reach) return '';
  if (!reach.exposed) return 'not reachable from outside';
  if (reach.via) {
    const sys = byId.get(reach.via);
    return 'through ' + (sys ? sys.name : reach.via);
  }
  return 'reachable from the internet';
}

// A product the knowledge knows but the library cannot look up, because the
// knowledge gives it no NVD name (no CPE). The page says so, instead of
// asking which product it is.
export function notLookedUp(knowledge, system) {
  if (!knowledge || system.products !== null) return false;
  const entry = knowledge.get(system.kind);
  return !!(entry && entry.product && !(entry.cpe && entry.cpe.length));
}

// The one text for a product the CVE records say too little about (no NVD
// name, by notLookedUp): the row of "What you run", its NVD product fact and
// the card of the drawing, so the three stand in one wording and never ask
// which product it is.
export const NOT_LOOKED_UP_TEXT =
  "Cannot be checked: the CVE records say too little about this product. Its maker's own notices are the place to look.";

// The version field: the same input the list row carries, shared with the
// card. The change goes through the store, so each edit can be undone. The
// card asks for the visible label "Version" (opts.label); the list row keeps
// its bare field, the column header names it.
export function versionField(ctx, st, system, opts = {}) {
  const ver = el('input');
  ver.type = 'text';
  // No inputMode hint: a version can be a build number a person types ("Build
  // 11305", "version 1.2"), so the field takes any text, not digits alone, and
  // the drawing keeps it as typed.
  const info = st.systemInfo && st.systemInfo.get(system.id);
  const entry = st.knowledge && st.knowledge.get(system.kind);
  // The example fits the product: the lookup's version_example, or the
  // product's versions.example; none of them means no example at all.
  const example =
    (info && info.version_example) ||
    (entry && entry.versions && entry.versions.example) ||
    null;
  ver.placeholder = example ? 'e.g. ' + example : '';
  ver.value = system.version || '';
  // the card's field carries its own key, so the focus restore finds the one
  // that is on screen and not the row's hidden one
  ver.dataset.focusKey = (opts.key || '') + 'ver-' + system.id;
  ver.setAttribute('aria-label', 'Version of ' + system.name);
  ver.addEventListener('change', () => {
    const value = ver.value.trim();
    const current = st.drawing.systems.find((s) => s.id === system.id);
    if (current && (current.version || '') === value) return; // nothing changed
    ctx.setDrawing(
      (drawing) => setVersion(drawing, system.id, value || null),
      value ? system.name + ' ' + value : system.name + ' version cleared'
    );
  });
  ver.addEventListener('keydown', (event) => {
    if (event.key === 'Enter') {
      event.preventDefault();
      ver.blur();
    }
  });
  const label = el('label', 'sys-ver');
  if (opts.label) label.append(el('span', 'sys-ver-name', 'Version'));
  label.append(ver);
  return label;
}

// The field that asks which product a system is: the knowledge first, then the
// NVD products. Choosing one looks it up and puts the cursor on the version.
export function productField(ctx, system, opts = {}) {
  const combo = el('div', 'combo');
  const input = el('input');
  input.type = 'text';
  input.placeholder = opts.placeholder || 'Which product is this?';
  input.setAttribute('role', 'combobox');
  input.setAttribute('aria-label', 'Which product is ' + system.name + '?');
  input.setAttribute('aria-expanded', 'false');
  input.setAttribute('aria-autocomplete', 'list');
  input.autocomplete = 'off';
  input.dataset.focusKey = (opts.key || '') + 'askfield-' + system.id;
  const box = el('ul');
  box.setAttribute('role', 'listbox');
  box.hidden = true;
  box.id = (opts.key || '') + 'asklist-' + system.id;
  input.setAttribute('aria-controls', box.id);
  combo.append(input, box);
  createCombobox({
    input,
    listbox: box,
    search: (text) => ctx.searchProducts(text),
    minChars: 1,
    // Enter asks which product it is when the first answer is a guess
    ask: askWhich,
    announce: ctx.say,
    pick: (option) => {
      const data = option.data || {};
      if (!data.kind) return;
      if (data.kind === 'box' && data.products) {
        ctx.setProduct(system, { id: data.products[0], name: data.name || option.label });
        return;
      }
      ctx.setDrawing(
        (drawing) => setProducts(changeKind(drawing, system.id, data.kind), system.id, null),
        system.name + ' runs ' + option.label,
        { focusVersion: true, systemId: system.id }
      );
    },
  });
  return combo;
}

// Uses and Used by, as chips with a remove; the select to add one sits with
// "Uses", because that is the direction a new connection goes.
export function chipGroup(ctx, st, system, label, ids, canAdd) {
  const group = el('div', 'chip-group');
  group.append(el('span', 'chip-label', label));
  const byId = new Map(st.drawing.systems.map((s) => [s.id, s]));
  for (const id of ids) {
    const other = byId.get(id);
    if (!other) continue;
    const chip = el('span', 'chip');
    chip.append(el('span', null, other.name));
    const remove = el('button', 'chip-x', '×');
    remove.type = 'button';
    remove.dataset.focusKey = 'disc-' + system.id + '-' + id;
    remove.setAttribute('aria-label', 'Remove the connection between ' + system.name + ' and ' + other.name);
    remove.addEventListener('click', () => {
      // a "Uses" chip removes system -> other; a "Used by" chip removes other -> system
      const from = label === 'Uses' ? system.id : id;
      const to = label === 'Uses' ? id : system.id;
      ctx.setDrawing((drawing) => disconnect(drawing, from, to), 'connection removed');
    });
    chip.append(remove);
    group.append(chip);
  }
  if (!canAdd) return group;
  // a select to add one connection
  const select = el('select', 'chip-add');
  select.dataset.focusKey = 'addconn-' + system.id;
  select.setAttribute('aria-label', 'Add a connection for ' + system.name);
  const empty = el('option', null, 'Add…');
  empty.value = '';
  select.append(empty);
  for (const other of st.drawing.systems) {
    if (other.id === system.id || other.kind === INTERNET) continue;
    if (ids.includes(other.id)) continue;
    const option = el('option', null, other.name);
    option.value = other.id;
    select.append(option);
  }
  select.addEventListener('change', () => {
    const target = select.value;
    if (!target) return;
    let reason = null;
    ctx.setDrawing((drawing) => {
      const linked = connect(drawing, system.id, target);
      reason = linked.reason;
      return linked.drawing;
    }, 'connection added');
    if (reason) ctx.say(reason);
  });
  group.append(select);
  return group;
}

// What would help, with the counts, the priority change first: "Sign-in (IAM)
// in front: 6 CVEs move from P1 to P2", from the real change. "can wait
// longer" stands only when no priority changes. onAdd(offer) does the change,
// so the list and the card can add in their own way. Returns null when
// nothing would help.
export function helpNode(ctx, st, knowledge, system, onAdd) {
  if (!knowledge) return null;
  const offers = whatWouldHelp(st.drawing, system.id, st.rawFindings, knowledge);
  if (!offers || !offers.length) return null;
  const wrap = el('div', 'sys-help');
  wrap.append(el('span', 'sys-help-label', 'What would help'));
  for (const offer of offers) {
    const name = kindName(knowledge, offer.kind);
    const where = offer.kind === 'backup' ? 'behind' : 'in front';
    let text;
    // the verb follows the number, as in the effect line
    if (offer.lowered) {
      text =
        name +
        ' ' +
        where +
        ': ' +
        plural(offer.lowered, 'CVE') +
        (offer.lowered === 1 ? ' moves' : ' move') +
        (offer.lowFrom && offer.lowTo
          ? ' from ' + offer.lowFrom + ' to ' + offer.lowTo
          : ' down a priority');
      if (offer.later) text += ', ' + plural(offer.later, 'CVE') + ' can wait longer';
    } else if (offer.later) {
      text = name + ' ' + where + ': ' + plural(offer.later, 'CVE') + ' can wait longer';
    } else {
      text = name + ' ' + where + ': ' + plural(offer.moved, 'CVE') + (offer.moved === 1 ? ' changes' : ' change') + ' order';
    }
    const button = el('button', 'btn', text);
    button.type = 'button';
    button.dataset.focusKey = 'help-' + system.id + '-' + offer.kind;
    button.addEventListener('click', () => onAdd(offer, name));
    wrap.append(button);
  }
  return wrap;
}

// The change a "what would help" button makes in the list: it adds the guard
// with its name, in front, or the backup behind.
export function addGuard(ctx, offer, name, system) {
  ctx.setDrawing((drawing) => {
    const added = addSystem(drawing, offer.kind, { name });
    const guardId = added.systems[added.systems.length - 1].id;
    if (offer.kind === 'backup') {
      const linked = connect(added, system.id, guardId);
      return linked.drawing || added;
    }
    return putInFront(added, guardId, [system.id]);
  }, name + ' added');
}

// The remove at the end of the detail. Quiet: a plain button, the undo lives
// in the note. opts.class adds a class, opts.onRemoved runs after the store
// change (the list shuts the row, the card closes).
export function removeButton(ctx, st, knowledge, system, opts = {}) {
  const remove = el('button', 'btn ' + (opts.class || ''), 'Remove');
  remove.type = 'button';
  remove.dataset.focusKey = 'rm2-' + system.id;
  remove.addEventListener('click', () => {
    ctx.setDrawing(
      (drawing) => removeSystem(drawing, system.id, knowledge),
      system.name + ' removed'
    );
    if (opts.onRemoved) opts.onRemoved(system.id);
    else if (ctx.afterRemove) ctx.afterRemove(system.id);
    focusAfterRemove();
  });
  return remove;
}

// After a remove the row or the card is gone, and the focus must not fall to
// the page. The Undo of the change is the next step, so it takes the focus;
// with no Undo the add field, or the dock's Find field.
function focusAfterRemove() {
  const undo = document.getElementById('env-undo');
  if (undo && !undo.hidden) {
    undo.focus();
    return;
  }
  const add = document.querySelector('[data-focus-key="add-q"]');
  if (add && add.offsetParent) {
    add.focus();
    return;
  }
  const dock = document.querySelector('[data-focus-key="dock-q"]');
  if (dock && dock.offsetParent) dock.focus();
}