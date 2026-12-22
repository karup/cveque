// The environment page. It owns the store, the two views (the empty
// environment and the work view with systems), the banner and the states,
// the headline from the numbers, the effect of the last change, the counters
// that filter, and the footer lines. The columns and the empty panel live in
// their own files; this file wires them to the store and re-renders.
//
// app.js only switches between the #environment and #list views; everything
// here belongs to #environment.

import { createStore, BROKEN_KEY } from '../env/store.js';
import { whyOf } from '../env/search.js';
import { INTERNET, addSystem, connect } from '../env/graph.js';
import { removeStored } from '../keys.js';
import { OFFLINE_LINE } from '../queue/model.js';
import { checkLine, effectTail } from './sentences.js';
import { captureFocus, restoreFocus, makeAnnouncer, el, glyph, fmtInt, fmtDate, plural } from './dom.js';
import { createEmpty } from './empty.js';
import { createSystems } from './systems.js';
import { createFixes } from './fixes.js';
import { createFiles } from './files.js';
import { createMap } from './map.js';

// The counters, in the order the task lists them, with the sign of each. The
// priority leads; P1+ always shows, the rest only when there is something.
const COUNTERS = [
  { key: 'p1plus', label: 'P1+', glyph: 'p1x', always: true },
  { key: 'p1', label: 'P1', glyph: 'p1' },
  { key: 'p2', label: 'P2', glyph: 'p2' },
  { key: 'p3', label: 'P3', glyph: 'p3' },
  { key: 'p4', label: 'P4', glyph: 'p4' },
  { key: 'hand', label: 'check by hand', glyph: 'none' },
];

// Words a plain capital letter gets wrong, as their makers write them.
const NAME_WORDS = new Map(
  (
    'API ASP BIOS CMS CRM DB2 DNS ERP F5 FTP GNU HP HTTP HTTPS IBM IDE iOS IP iPadOS IPsec jQuery JSON JWT LDAP ' +
    'macOS MariaDB MongoDB MySQL .NET NAS nginx NTP OpenSSH OpenSSL OS PAN-OS PDF PHP phpMyAdmin PostgreSQL QNAP ' +
    'SAML SAP SDK SMTP SQL SQLite SSH SSL TLS UEFI UI URL USB VMware VPN WordPress XML YAML'
  )
    .split(' ')
    .map((w) => [w.toLowerCase(), w])
);

export function startEnvPage({ api, onState, saveView } = {}) {
  const $ = (id) => document.getElementById(id);
  const say = makeAnnouncer($('env-status')).say;

  // what the last change was: {text, kind, systemId}. kind is "add" for the
  // systems that were added and "undo" for the undos, so the line under the
  // headline can say what the action did.
  let lastChange = null;
  let pendingFocusVersion = false;
  let pendingFocusSystem = null;
  let filter = null; // 'p1plus' | 'p1' | 'p2' | 'p3' | 'p4' | 'hand' | null
  let noteBanner = null; // {text} after a file or the example was loaded
  let mapsBuilt = false;
  const iconOf = new Map(); // kind -> the entity's icon path, as delivered
  const lineIcons = new Map(); // kind -> a line icon, a product's role as fallback
  const nvdKind = new Map(); // NVD name -> the knowledge kind that carries it

  const store = createStore({
    api,
    storage: window.localStorage,
    onChange: () => {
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
    setDrawing,
    goToListWithCves,
    isPhone: () => window.matchMedia('(max-width: 700px)').matches,
    visible: () => document.body.getAttribute('data-view') === 'environment',
    currentFilter: () => filter,
    searchProducts,
    addFromOption,
    showNote,
    loadExample: () => files.loadExample(),
    openFile: () => files.openFile(),
    startAgain: () => files.startAgain(),
  };

  const empty = createEmpty(ctx);
  const systems = createSystems(ctx);
  const fixes = createFixes(ctx);
  const files = createFiles(ctx);
  const map = createMap(ctx);

  // A small hook for the perf harness: only when the page is opened with
  // ?debug, so an ordinary page keeps the store private.
  if (new URLSearchParams(window.location.search).has('debug')) {
    window.__cpv = { store, ctx, map, graph: { addSystem, connect } };
  }

  // --- the shared pieces the views call ----------------------------------

  // The name as people write it: the slugs of the data ("tomcat_native",
  // "apache") with their underscores as spaces and each word capitalised, so
  // a suggestion reads "Tomcat Native (Apache)" and never like a file name.
  function prettyName(text) {
    return String(text ?? '')
      .split(/[\s_]+/)
      .filter(Boolean)
      .map((w) => NAME_WORDS.get(w.toLowerCase()) || w.charAt(0).toUpperCase() + w.slice(1))
      .join(' ');
  }

  // The search behind every "add a system" field, in three groups: "Common
  // systems" (our own knowledge) first, then "More products" (the rest, with
  // their number of CVEs), then "Add '…' without a product". An option found
  // by an alias or a tag says so, and a product the library cannot look up
  // says "not looked up". The last group, and the group heads, are for the
  // environment's add fields (opts.addFree); the first page's product search
  // gets the plain list, so a word that finds nothing still says so.
  async function searchProducts(text, opts = {}) {
    const knowledge = store.state.knowledge;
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
            // the name as people write it, the vendor in brackets, and the
            // number of CVEs at the right: "Tomcat Native (Apache)  8 CVEs"
            label: prettyName(p.product) + (p.vendor ? ' (' + prettyName(p.vendor) + ')' : ''),
            detail: n ? n + (n === '1' ? ' CVE' : ' CVEs') : null,
            groupLabel: firstNvd ? 'More products' : '',
            data: { kind: 'box', name: p.product, products: [p.id] },
          });
          firstNvd = false;
        }
      } catch {
        // the NVD search may fail; the knowledge results stand on their own
      }
    }
    // the last group: add the text as a system without a product, unless the
    // text is a name we already know. Only for the environment's add fields.
    const needle = String(text).trim();
    if (opts.addFree && needle && !labels.has(needle.toLowerCase())) {
      out.push({
        value: '__add__' + needle,
        label: 'Add “' + needle + '” without a product',
        detail: '',
        groupLabel: '',
        data: { kind: 'box', name: needle, products: null },
      });
    }
    return out;
  }

  // Add one system from a combobox option, on the internet, and open the work
  // view with the cursor in its version field. opts.firstPage marks the adds
  // that come from the first page, whose sentence says "added to your
  // systems.".
  function addFromOption(option, opts = {}) {
    const data = (option && option.data) || {};
    if (!data.kind) return;
    const name = data.name || option.label;
    // the id the system will get: the internet first when it is not there yet
    let seq = store.state.drawing.seq;
    if (!store.state.drawing.systems.some((s) => s.kind === INTERNET)) seq += 1;
    const addedId = 't' + (seq + 1);
    setDrawing(
      (drawing) => {
        let next = drawing;
        if (!next.systems.some((s) => s.kind === INTERNET)) {
          next = addSystem(next, INTERNET, { name: 'Internet' });
        }
        const netId = next.systems.find((s) => s.kind === INTERNET).id;
        const added = addSystem(next, data.kind, {
          name: data.name || option.label,
          products: data.products || null,
        });
        next = added;
        const id = next.systems[next.systems.length - 1].id;
        const linked = connect(next, netId, id);
        return linked.drawing || next;
      },
      name + (opts.firstPage ? ' added to your systems.' : ' added'),
      { focusVersion: true, kind: 'add', systemId: addedId }
    );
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
          }
        : null;
    pendingFocusVersion = !!options.focusVersion;
    pendingFocusSystem = options.systemId || null;
    store.change(fn);
  }

  // CVE IDs go to the list page, ranked.
  function goToListWithCves(text) {
    const textarea = $('cve-text');
    if (!textarea) return;
    textarea.value = text;
    window.location.hash = '#list';
    window.setTimeout(() => {
      const rank = $('rank-btn');
      if (rank) rank.click();
    }, 0);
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
    $('env-empty').hidden = has;
    $('env-work').hidden = !has;
    if (has) renderWork(st);
    else empty.render(st);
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

  // The banner is for errors only: the API down, and a broken saved drawing.
  // Loading, notes and the like are quiet lines, not banners. With systems
  // saved, the line says they are safe in this browser and the button offers
  // to try again.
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
    } else if (st.broken) {
      msg = 'Your saved systems could not be read, so they were kept aside and the page starts empty.';
      canDismiss = true;
    }
    retry.hidden = !canRetry;
    retry.textContent = canRetry && hasSystems && st.error.code !== 'no_data' ? 'Try again' : 'Retry';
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
  // the directive in red when there is one, the rest quiet.
  function setHeadline(text) {
    const title = $('env-title');
    title.replaceChildren();
    if (text.startsWith('Fix ')) {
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
    if (!anyVersion && lookedUp(st).length) {
      setHeadline('Which versions do you run?');
      return;
    }
    const sum = st.summary || {
      p1plus: 0, p1: 0, p2: 0, p3: 0, p4: 0, unscored: 0, days3: 0,
    };
    const { p1plus, p1, p2, p3, p4, unscored } = sum;
    if (p1plus > 0) {
      let line = 'Fix ' + fmtInt(p1plus) + ' first';
      if (p1) line += ', then ' + fmtInt(p1) + ' more';
      setHeadline(line);
      return;
    }
    if (p1 > 0) {
      setHeadline('Fix ' + fmtInt(p1) + ' first');
      return;
    }
    const total = p2 + p3 + p4 + unscored;
    if (!total) {
      if (sum.systems && sum.systems.waiting) setHeadline('Checking your systems…');
      else if (sum.not_affected) setHeadline('Not affected by the CVEs we know.');
      else setHeadline('Nothing to fix yet.');
      return;
    }
    const parts = [];
    if (p2) parts.push(fmtInt(p2) + ' severe ones have no known attacks');
    if (p3) parts.push(fmtInt(p3) + ' likely ones are less severe');
    if (p4) parts.push(fmtInt(p4) + ' are below your limits');
    if (unscored) parts.push(fmtInt(unscored) + ' are not rated yet');
    setHeadline('Nothing urgent. ' + parts.join(', ') + '.');
  }

  // The systems a version helps: one without a product in the data (a cloud
  // service, a plain firewall) is never looked up, so nobody asks for its version.
  function lookedUp(st) {
    return st.drawing.systems.filter((s) => {
      if (s.kind === INTERNET) return false;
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
    let sentence = checkLine(sum, missingVersion);
    if (sum.days3) sentence += ' ' + fmtInt(sum.days3) + ' are due within 3 days by CISA’s rule.';
    const eff = st.lastEffect;
    const showEffect = !!eff && !!lastChange;
    if (showEffect) {
      const parts = [];
      if (eff.lowered) {
        parts.push(
          eff.lowFrom && eff.lowTo
            ? plural(eff.lowered, 'CVE') + ' drop from ' + eff.lowFrom + ' to ' + eff.lowTo
            : plural(eff.lowered, 'CVE') + ' drop a priority'
        );
      }
      if (eff.raised) parts.push(plural(eff.raised, 'CVE') + ' rise a priority');
      if (eff.later) parts.push(plural(eff.later, 'CVE') + ' can wait longer');
      if (eff.sooner) parts.push(plural(eff.sooner, 'CVE') + ' are more urgent');
      if (eff.gone) parts.push(plural(eff.gone, 'CVE') + ' are gone');
      if (eff.new) parts.push(plural(eff.new, 'CVE') + ' are new');
      // an added system without a version: once the lookup names CVEs for it,
      // the line says they await the version
      let addClause = 0;
      if (lastChange.kind === 'add' && lastChange.systemId) {
        const sys = st.drawing.systems.find((s) => s.id === lastChange.systemId);
        if (sys && !sys.version) {
          addClause =
            st.findings.filter((r) => r.system === sys.id).length +
            (st.unsure || []).filter((r) => r.system === sys.id).length;
        }
      }
      sentence += effectTail(lastChange.text, parts, { kind: lastChange.kind, addClause });
    }
    line.hidden = false;
    text.textContent = sentence;
    undo.hidden = !showEffect || !st.canUndo;
  }

  // The counters as buttons that filter, each with its own sign.
  function renderCounters(st) {
    const wrap = $('env-counters');
    const sum = st.summary || { p1plus: 0, p1: 0, p2: 0, p3: 0, p4: 0, unscored: 0, unsure: 0 };
    const countFor = {
      p1plus: sum.p1plus,
      p1: sum.p1,
      p2: sum.p2,
      p3: sum.p3,
      p4: sum.p4,
      hand: sum.unsure,
    };
    const buttons = COUNTERS.filter((counter) => counter.always || countFor[counter.key] > 0).map((counter) => {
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
      button.addEventListener('click', () => {
        filter = filter === counter.key ? null : counter.key;
        ctx.render();
      });
      return button;
    });
    wrap.replaceChildren(...buttons);
  }

  // The two footer lines.
  function renderFoot(st) {
    const count = $('env-foot-count');
    const without = st.summary ? st.summary.without_products : 0;
    if (without > 0) {
      count.hidden = false;
      count.textContent =
        fmtInt(without) + ' CVEs have no product data in NVD. A lookup cannot find them.';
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
    store.start();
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
    lastChange = { text: 'Undone', kind: 'undo', systemId: null };
    store.undo();
  });
  // the file actions, both as the quiet buttons and in the phone File menu.
  // "Save" is the Export menu's "Save view": the same action and warning.
  for (const button of document.querySelectorAll('[data-env-action]')) {
    const action = button.dataset.envAction;
    button.addEventListener('click', () => {
      if (action === 'open') files.openFile();
      else if (action === 'save') {
        if (saveView) saveView();
      } else if (action === 'again') files.startAgain();
    });
  }

  // the phone label of the counters and fields follows the window
  window
    .matchMedia('(max-width: 700px)')
    .addEventListener('change', () => ctx.render());

  map.init();
  store.start();
  render();

  return { store, ctx, render };
}