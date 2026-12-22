// "What you run": the systems as one line each from 700 px, in fixed columns
// so every row lines up. The line carries the icon, the name with its
// reachability small under it, the counts as signs with numbers, the version
// field and a chevron; the whole left part opens the row. On phones the row is
// two lines. The Remove lives in the details, not in the row.
//
// The open rows are kept between renders, so an answer arriving does not shut
// what the reader has open. Focus keys let the page put the focus back.

import { el, svgEl, iconNode, sign, plural } from './dom.js';
import { createCombobox } from './combobox.js';
import {
  INTERNET,
  addSystem,
  connect,
  disconnect,
  changeKind,
  rename,
  setVersion,
  setProducts,
  removeSystem,
  putInFront,
  usersOf,
} from '../env/graph.js';
import { judge, whatWouldHelp, influence } from '../env/brain.js';

// What the state of a system says, in words.
const STATE_WORDS = {
  waiting: 'Checking…',
  no_product: 'Which product is this?',
  unknown_product: 'NVD does not know this product',
  too_many: 'Too many CVEs at once',
  failed: 'The lookup failed',
};

// The plain name of a kind, for sentences.
function kindName(knowledge, kind) {
  const entry = knowledge && knowledge.get(kind);
  return entry && entry.name ? entry.name : kind;
}

function chevron() {
  const svg = svgEl('svg', {
    viewBox: '0 0 16 16',
    fill: 'none',
    stroke: 'currentColor',
    'stroke-width': 2,
    'aria-hidden': 'true',
  });
  svg.append(svgEl('path', { d: 'm3 6 5 5 5-5' }));
  return svg;
}

export function createSystems(ctx) {
  const $ = (id) => document.getElementById(id);
  const list = $('run-list');
  const open = new Set(); // system ids whose details are open
  let askFocus = null; // system id whose product question takes the focus

  // --- the add-a-system field --------------------------------------------

  const addCombo = createCombobox({
    input: $('add-q'),
    listbox: $('add-listbox'),
    search: (text) => ctx.searchProducts(text),
    pick: (option) => {
      ctx.addFromOption(option);
      $('add-q').value = '';
      addCombo.close();
    },
    minChars: 1,
  });

  // --- the rows -----------------------------------------------------------

  function countsOf(st, id) {
    const out = { p1plus: 0, p1: 0, p2: 0, p3: 0, p4: 0, unscored: 0, unsure: 0, total: 0 };
    for (const row of st.findings) {
      if (row.system !== id) continue;
      const slot = { 'P1+': 'p1plus', P1: 'p1', P2: 'p2', P3: 'p3', P4: 'p4' }[row.priority];
      if (slot) out[slot] += 1;
      else out.unscored += 1;
      out.total += 1;
    }
    for (const row of st.unsure) if (row.system === id) out.unsure += 1;
    return out;
  }

  // The signs of one system's counts, by priority, and the words a screen
  // reader gets. Five priority signs fit on one line.
  function countsNode(counts) {
    const box = el('div', 'sys-counts');
    const words = [];
    const add = (kind, n, word) => {
      if (!n) return;
      box.append(sign(kind, n));
      words.push(n + ' ' + word);
    };
    add('p1x', counts.p1plus, 'P1+');
    add('p1', counts.p1, 'P1');
    add('p2', counts.p2, 'P2');
    add('p3', counts.p3, 'P3');
    add('p4', counts.p4, 'P4');
    add('none', counts.unsure, 'to check by hand');
    box.setAttribute('aria-label', words.length ? words.join(', ') : 'no CVEs yet');
    // the box stays in the layout even when empty, so the column it sits in
    // keeps its place and every row lines up
    return box;
  }

  function dayRankOf(days) {
    return days === null || days === undefined ? Infinity : days;
  }

  function render(st) {
    const knowledge = st.knowledge;
    const byId = new Map(st.drawing.systems.map((s) => [s.id, s]));
    const real = st.drawing.systems.filter((s) => s.kind !== INTERNET);
    // the systems in the order of their first CVE in inOrder (st.findings is
    // already sorted that way), so the most urgent system leads; systems
    // without findings keep their name order at the end
    const firstIndex = new Map();
    let seq = 0;
    for (const row of st.findings) {
      if (!firstIndex.has(row.system)) firstIndex.set(row.system, seq++);
    }
    real.sort((a, b) => {
      const ra = firstIndex.has(a.id) ? firstIndex.get(a.id) : Infinity;
      const rb = firstIndex.has(b.id) ? firstIndex.get(b.id) : Infinity;
      if (ra !== rb) return ra - rb;
      return a.name.localeCompare(b.name);
    });

    // whether the internet reaches each system, judged once for all of them
    const reach = new Map();
    if (knowledge && real.length) {
      const rows = judge(st.drawing, real.map((s) => ({ system: s.id })), knowledge);
      rows.forEach((row, i) => {
        const reason = row.reasons.find((r) => r.code.startsWith('exposure_'));
        reach.set(real[i].id, {
          exposed: row.exposed,
          code: reason ? reason.code : null,
          via: reason ? reason.via || null : null,
          text: reason ? reason.text : '',
        });
      });
    }

    const items = real.map((system) => row(st, knowledge, byId, system, reach));
    list.replaceChildren(...items);
    if (askFocus) {
      const target = list.querySelector('[data-focus-key="ask-' + askFocus + '"]');
      askFocus = null;
      if (target) target.focus({ preventScroll: true });
    }
  }

  // The short reachability under the name, and the longer one in the details.
  function reachLabel(r, byId) {
    if (!r) return '';
    if (!r.exposed) return 'not reachable from outside';
    if (r.via) {
      const sys = byId.get(r.via);
      return 'through ' + (sys ? sys.name : r.via);
    }
    return 'reachable from the internet';
  }

  function row(st, knowledge, byId, system, reach) {
    const item = el('li', 'sys');
    item.dataset.id = system.id;
    const info = st.systemInfo.get(system.id) || { state: 'waiting', products: [] };
    const counts = countsOf(st, system.id);
    const r = reach.get(system.id);

    const rowLine = el('div', 'sys-row');

    // the openable left part: icon, name and reachability
    const isOpen = open.has(system.id);
    const openBtn = el('button', 'sys-open');
    openBtn.type = 'button';
    openBtn.setAttribute('aria-expanded', String(isOpen));
    openBtn.setAttribute('aria-controls', 'det-' + system.id);
    openBtn.dataset.focusKey = 'open-' + system.id;
    openBtn.append(iconNode(system.kind, system.name, ctx.lineIcons));
    const nameWrap = el('span', 'sys-name-wrap');
    nameWrap.append(el('span', 'sys-name', system.name));
    nameWrap.append(el('span', 'sys-reach', reachLabel(r, byId)));
    openBtn.append(nameWrap);
    openBtn.addEventListener('click', () => {
      if (open.has(system.id)) open.delete(system.id);
      else open.add(system.id);
      ctx.render();
    });
    rowLine.append(openBtn);

    // the counts as signs with numbers
    rowLine.append(countsNode(counts));

    // the version field
    const ver = el('input');
    ver.type = 'text';
    ver.inputMode = 'decimal';
    ver.placeholder = 'e.g. 1.25.3';
    ver.value = system.version || '';
    ver.dataset.focusKey = 'ver-' + system.id;
    ver.setAttribute('aria-label', 'Version of ' + system.name);
    ver.addEventListener('change', () => commitVersion(st, system, ver));
    ver.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') {
        event.preventDefault();
        ver.blur();
      }
    });
    const verLabel = el('label', 'sys-ver');
    verLabel.append(ver);
    rowLine.append(verLabel);

    // the chevron, an indicator of the open state
    const chev = el('span', 'sys-chev');
    chev.append(chevron());
    rowLine.append(chev);

    item.append(rowLine);

    // the state in words, under the row
    const state = el('p', 'sys-state');
    fillState(st, knowledge, system, info, counts, state);
    if (state.childNodes.length) item.append(state);

    // the details, when open
    if (isOpen) item.append(detail(st, knowledge, system, info, reach, byId));
    return item;
  }

  function commitVersion(st, system, ver) {
    const value = ver.value.trim();
    const current = st.drawing.systems.find((s) => s.id === system.id);
    if (current && (current.version || '') === value) return; // nothing changed
    ctx.setDrawing(
      (drawing) => setVersion(drawing, system.id, value || null),
      value ? system.name + ' ' + value : system.name + ' version cleared'
    );
  }

  function fillState(st, knowledge, system, info, counts, node) {
    const state = info.state;
    if (state === 'ok') {
      if (!system.version) {
        const n = counts.total + counts.unsure;
        node.textContent = n
          ? 'Add the version: ' + plural(n, 'CVE') + ' depend' + (n === 1 ? 's' : '') + ' on it'
          : 'Add the version';
        return;
      }
      if (!counts.total && !counts.unsure) {
        node.textContent = info.not_affected
          ? plural(info.not_affected, 'CVE') + ' do not affect this version'
          : 'No CVEs found for this version';
        return;
      }
      return; // the signs in the row say it
    }
    if (state === 'no_product' || state === 'unknown_product') {
      // the question: opens the details and puts the cursor in the field
      const ask = el('button', 'link', STATE_WORDS[state]);
      ask.type = 'button';
      ask.dataset.focusKey = 'ask-' + system.id;
      ask.addEventListener('click', () => {
        open.add(system.id);
        askFocus = system.id;
        ctx.render();
      });
      node.append(ask);
      if (state === 'unknown_product' && info.unknown_products && info.unknown_products.length) {
        node.append(document.createTextNode(' (' + info.unknown_products.join(', ') + ')'));
      }
      return;
    }
    node.textContent = STATE_WORDS[state] || '';
    if (state === 'too_many' || state === 'failed') {
      const retry = el('button', 'link', 'Retry');
      retry.type = 'button';
      retry.dataset.focusKey = 'retry-' + system.id;
      retry.addEventListener('click', () => ctx.store.retry(system.id));
      node.append(' ', retry);
    }
  }

  // --- the details ---------------------------------------------------------

  function detail(st, knowledge, system, info, reach, byId) {
    const box = el('div', 'sys-detail');
    box.id = 'det-' + system.id;

    // Uses and Used by, as chips with a remove; the select to add one sits
    // with "Uses", because that is the direction a new connection goes
    box.append(chipGroup(st, system, 'Uses', system.uses, true));
    const users = usersOf(st.drawing, system.id);
    box.append(chipGroup(st, system, 'Used by', users.map((s) => s.id), false));

    // kind, name, NVD product, reachability
    const facts = el('dl', 'sys-facts');
    facts.append(kindFact(st, knowledge, system));
    facts.append(nameFact(st, knowledge, system));
    facts.append(productFact(st, knowledge, system, info));
    const reachRow = el('div');
    reachRow.append(el('dt', null, 'Reachable from the internet'));
    const reachDd = el('dd');
    const r = reach.get(system.id);
    if (r) {
      reachDd.textContent = r.exposed
        ? 'Yes, ' + (r.via && byId.get(r.via) ? 'through ' + byId.get(r.via).name : 'the internet reaches it directly')
        : 'No, ' + r.text;
    } else {
      reachDd.textContent = 'Unknown until the knowledge is loaded';
    }
    reachRow.append(reachDd);
    facts.append(reachRow);
    box.append(facts);

    // what would help, and the influence, for an open system only. Both ask
    // the brain about the raw findings (with the facts), not the judged ones.
    if (knowledge) {
      const offers = whatWouldHelp(st.drawing, system.id, st.rawFindings, knowledge);
      if (offers.length) {
        const help = el('div', 'sys-help');
        help.append(el('span', 'sys-help-label', 'What would help'));
        for (const offer of offers) help.append(helpButton(st, knowledge, system, offer));
        box.append(help);
      }
      const inf = influence(st.drawing, system.id, st.rawFindings, knowledge);
      const parts = [];
      if (inf.lowered) parts.push(plural(inf.lowered, 'CVE') + ' drop a priority');
      if (inf.raised) parts.push(plural(inf.raised, 'CVE') + ' rise a priority');
      if (inf.later) parts.push(plural(inf.later, 'CVE') + ' can wait longer');
      if (inf.sooner) parts.push(plural(inf.sooner, 'CVE') + ' are more urgent');
      if (inf.moved) parts.push(plural(inf.moved, 'CVE') + ' change order');
      if (parts.length) {
        box.append(
          el('p', 'sys-influence', 'Because of ' + system.name + ', ' + parts.join(', ') + '.')
        );
      }
    }

    const remove = el('button', 'btn sys-remove-big', 'Remove');
    remove.type = 'button';
    remove.dataset.focusKey = 'rm2-' + system.id;
    remove.addEventListener('click', () => {
      ctx.setDrawing(
        (drawing) => removeSystem(drawing, system.id, knowledge),
        system.name + ' removed'
      );
      open.delete(system.id);
    });
    box.append(remove);
    return box;
  }

  function chipGroup(st, system, label, ids, canAdd) {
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

  function kindFact(st, knowledge, system) {
    const row = el('div');
    row.append(el('dt', null, 'Kind'));
    const dd = el('dd');
    const select = el('select');
    select.dataset.focusKey = 'kind-' + system.id;
    select.setAttribute('aria-label', 'Kind of ' + system.name);
    if (knowledge) {
      const kinds = knowledge
        .kinds()
        .map((id) => ({ id, name: kindName(knowledge, id) }))
        .sort((a, b) => a.name.localeCompare(b.name));
      for (const kind of kinds) {
        const option = el('option', null, kind.name);
        option.value = kind.id;
        if (kind.id === system.kind) option.selected = true;
        select.append(option);
      }
    }
    select.addEventListener('change', () => {
      const kind = select.value;
      ctx.setDrawing(
        (drawing) => {
          let next = changeKind(drawing, system.id, kind);
          const entry = knowledge && knowledge.get(kind);
          // a known product brings its own NVD names with it
          if (entry && entry.cpe && entry.cpe.length) next = setProducts(next, system.id, null);
          return next;
        },
        system.name + ' is now ' + kindName(knowledge, kind)
      );
    });
    dd.append(select);
    row.append(dd);
    return row;
  }

  function nameFact(st, knowledge, system) {
    const row = el('div');
    row.append(el('dt', null, 'Name'));
    const dd = el('dd');
    const input = el('input', 'sys-name-input');
    input.type = 'text';
    input.value = system.name;
    input.dataset.focusKey = 'name-' + system.id;
    input.setAttribute('aria-label', 'Name of this system');
    input.addEventListener('change', () => {
      const value = input.value.trim();
      if (!value || value === system.name) return;
      ctx.setDrawing((drawing) => rename(drawing, system.id, value), 'name changed');
    });
    dd.append(input);
    row.append(dd);
    return row;
  }

  function productFact(st, knowledge, system, info) {
    const row = el('div');
    row.append(el('dt', null, 'NVD product'));
    const dd = el('dd');
    const asks = info.state === 'no_product' || info.state === 'unknown_product';
    if (!asks && info.products && info.products.length) {
      dd.textContent = info.products.join(', ');
    } else if (asks) {
      // the question field: the knowledge first, then the NVD products
      const combo = el('div', 'combo');
      const input = el('input');
      input.type = 'text';
      input.placeholder = 'Which product is this?';
      input.setAttribute('role', 'combobox');
      input.setAttribute('aria-expanded', 'false');
      input.setAttribute('aria-autocomplete', 'list');
      input.autocomplete = 'off';
      input.dataset.focusKey = 'askfield-' + system.id;
      const box = el('ul');
      box.setAttribute('role', 'listbox');
      box.hidden = true;
      box.id = 'asklist-' + system.id;
      input.setAttribute('aria-controls', box.id);
      combo.append(input, box);
      dd.append(combo);
      createCombobox({
        input,
        listbox: box,
        search: (text) => ctx.searchProducts(text),
        minChars: 1,
        pick: (option) => {
          const data = option.data || {};
          if (!data.kind) return;
          ctx.setDrawing(
            (drawing) => {
              let next = changeKind(drawing, system.id, data.kind === 'box' ? 'box' : data.kind);
              next = setProducts(next, system.id, data.kind === 'box' ? data.products || null : null);
              return next;
            },
            system.name + ' runs ' + option.label,
            { focusVersion: true }
          );
        },
      });
    } else {
      dd.textContent = 'None known';
    }
    row.append(dd);
    return row;
  }

  function helpButton(st, knowledge, system, offer) {
    const name = kindName(knowledge, offer.kind);
    const where = offer.kind === 'backup' ? 'behind' : 'in front';
    const bits = [];
    if (offer.lowered) bits.push(plural(offer.lowered, 'CVE') + ' drop a priority');
    if (offer.later) bits.push(plural(offer.later, 'CVE') + ' can wait longer');
    if (offer.moved) bits.push(offer.moved + ' ' + (offer.moved === 1 ? 'CVE moves' : 'CVEs move') + ' down the list');
    const button = el('button', 'btn', name + ' ' + where + ': ' + bits.join(', '));
    button.type = 'button';
    button.dataset.focusKey = 'help-' + system.id + '-' + offer.kind;
    button.addEventListener('click', () => {
      ctx.setDrawing(
        (drawing) => {
          const added = addSystem(drawing, offer.kind, { name });
          const guardId = added.systems[added.systems.length - 1].id;
          if (offer.kind === 'backup') {
            const linked = connect(added, system.id, guardId);
            return linked.drawing || added;
          }
          return putInFront(added, guardId, [system.id]);
        },
        name + ' added'
      );
    });
    return button;
  }

  return { render, addCombo };
}