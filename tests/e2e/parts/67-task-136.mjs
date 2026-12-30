// Part 67: task 136, Enter never adds a guess. "dlink" in the mock set is the
// maker of twenty products and the first answer is a guess: the first Enter
// adds nothing and the field asks "Which one do you have?", in the four fields
// (the empty page, the lists, the dock of the drawing, the first page) at
// 1440 and the empty page at 360. The second Enter (or a press on "Show mine",
// or Enter on the dock's chip) adds the row that stands marked; an arrow key is
// a choice and adds at once; new letters take the question away; a sure name
// ("nginx") is added with one Enter; a list with one unclear part adds the sure
// one and names the unclear one. The mock set is the packed one; no check
// touches the network.
// estimate: 200 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

// Type a word into an "Add a system" field and wait for its list to answer it,
// as a person does (part 64). The field and its listbox are named.
const typeWord = (pg, id, listId, word) =>
  pg.ev(
    `(() => { const i = document.getElementById('${id}'); i.focus(); i.value = ${JSON.stringify(
      word
    )}; i.dispatchEvent(new Event('input', { bubbles: true })); })()`
  ).then(async () => {
    for (let i = 0; i < 40; i++) {
      const open = await pg.ev(
        `(() => { const box = document.getElementById('${listId}'); return !box.hidden && box.querySelectorAll('[role=option]').length > 0; })()`
      );
      if (open) return true;
      await pg.ev(
        `(() => { const i = document.getElementById('${id}'); i.focus(); i.dispatchEvent(new Event('input', { bubbles: true })); })()`
      );
      await sleep(300);
    }
    return false;
  });

// How many systems of the drawing carry a product id, and how many are of a
// kind, as the saved drawing holds them.
const countProduct = (id) =>
  `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment') || '{"systems":[]}'); return d.systems.filter((s) => (s.products || []).includes(${JSON.stringify(
    id
  )})).length; })()`;
const countKind = (kind) =>
  `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment') || '{"systems":[]}'); return d.systems.filter((s) => s.kind === ${JSON.stringify(
    kind
  )}).length; })()`;

export default async function ({ open, check, servers }) {
  const base = servers.main;

  // --- the empty page, the lists and the dock of the drawing, at 1440 ------
  {
    const pg = await open(base + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(pg, `!document.getElementById('env-empty').hidden`, 15000);

      // the empty page: the first Enter adds nothing and asks
      const answered = await typeWord(pg, 'empty-q', 'empty-listbox', 'dlink');
      check('the empty page answers "dlink"', answered === true);
      const before = await pg.ev(countProduct('dlink:dns-320_firmware'));
      await pg.key('Enter');
      await sleep(400);
      const asked = await pg.ev(
        `(() => {
          const box = document.getElementById('empty-listbox');
          const input = document.getElementById('empty-q');
          const line = box.querySelector('.combo-ask');
          const marked = box.querySelector('[role=option][aria-selected=true]');
          return {
            open: !box.hidden,
            line: line ? { text: line.textContent, role: line.getAttribute('role'), first: box.firstElementChild === line } : null,
            marked: marked ? marked.dataset.index : null,
            active: input.getAttribute('aria-activedescendant'),
            focus: document.activeElement === input,
            value: input.value,
            said: document.getElementById('env-status').textContent,
          };
        })()`
      );
      check(
        'the first Enter on a guess adds nothing: the list stays open with the question above the rows',
        asked.open &&
          asked.line &&
          asked.line.text === 'Which one do you have?' &&
          asked.line.role === 'presentation' &&
          asked.line.first,
        JSON.stringify(asked.line)
      );
      check(
        'the first row stays marked, the focus stays in the field and the text stays',
        asked.marked === '0' && asked.active === 'empty-listbox-opt-0' && asked.focus && asked.value === 'dlink',
        JSON.stringify(asked)
      );
      check(
        'the question is said aloud in the live region the page has',
        asked.said === 'Which one do you have?',
        asked.said
      );
      const still = await pg.ev(`(() => !document.getElementById('env-empty').hidden)`);
      const after = await pg.ev(countProduct('dlink:dns-320_firmware'));
      check('nothing was added', still && after === before, after + ' of ' + before);

      // new letters take the question away, and the new text is asked again
      await pg.ev(
        `(() => { const i = document.getElementById('empty-q'); i.value = 'dlink '; i.dispatchEvent(new Event('input', { bubbles: true })); })()`
      );
      const gone = await waitFor(pg, `!document.querySelector('#empty-listbox .combo-ask')`, 8000);
      check('new letters take the question away', gone);
      await pg.key('Enter');
      const again = await waitFor(pg, `!!document.querySelector('#empty-listbox .combo-ask')`, 8000);
      check('the new text is asked again', again);

      // the next Enter adds the marked row
      await pg.key('Enter');
      const joined = await waitFor(pg, `!document.getElementById('env-work').hidden`, 9000);
      const added = await waitFor(pg, countProduct('dlink:dns-320_firmware') + ' > ' + before, 9000);
      const closed = await pg.ev(`(() => document.getElementById('empty-listbox').hidden)`);
      check('the Enter after the question adds the row that stands marked', joined && added && closed);

      // --- the lists field: an arrow key is a choice -------------------------
      await pg.ev(
        `(() => { const b = [...document.querySelectorAll('button')].find((n) => n.textContent.trim() === 'Lists' && n.offsetParent); if (b) b.click(); })()`
      );
      await waitFor(pg, `!!document.getElementById('add-q').offsetParent`, 8000);
      const answered2 = await typeWord(pg, 'add-q', 'add-listbox', 'dlink');
      check('the lists field answers "dlink"', answered2 === true);
      // the first Enter on a guess adds nothing and shows the question, and
      // the next Enter adds the marked row
      const c0 = await pg.ev(countProduct('dlink:dns-320_firmware'));
      await pg.key('Enter');
      const asked2 = await waitFor(
        pg,
        `(() => { const line = document.querySelector('#add-listbox .combo-ask'); return !!line && line.textContent === 'Which one do you have?'; })()`,
        8000
      );
      const untouched2 = await pg.ev(countProduct('dlink:dns-320_firmware'));
      check(
        'the first Enter in the lists field on a guess adds nothing and shows the question',
        asked2 && untouched2 === c0,
        c0 + ' ' + untouched2
      );
      await pg.key('Enter');
      const added0 = await waitFor(pg, countProduct('dlink:dns-320_firmware') + ' > ' + c0, 9000);
      check('the second Enter in the lists field adds the marked row', added0);
      // an arrow key is a choice: Enter adds the marked row at once
      const answered3 = await typeWord(pg, 'add-q', 'add-listbox', 'dlink');
      check('the lists field answers "dlink" again', answered3 === true);
      const c1 = await pg.ev(countProduct('dlink:dns-320_firmware'));
      await pg.key('ArrowUp');
      await pg.key('Enter');
      const quick = await waitFor(pg, countProduct('dlink:dns-320_firmware') + ' > ' + c1, 9000);
      const noAsk = await pg.ev(`(() => !document.querySelector('#add-listbox .combo-ask'))()`);
      check(
        'an arrow key is a choice: Enter adds the marked row at once, without a question',
        quick && noAsk,
        String(c1)
      );

      // a sure name is added with one Enter
      const answered4 = await typeWord(pg, 'add-q', 'add-listbox', 'nginx');
      check('the lists field answers "nginx"', answered4 === true);
      const c2 = await pg.ev(countKind('nginx'));
      await pg.key('Enter');
      const one = await waitFor(pg, countKind('nginx') + ' > ' + c2, 9000);
      const noAsk2 = await pg.ev(`(() => !document.querySelector('#add-listbox .combo-ask'))()`);
      check('a sure name is added with one Enter, and no question stands', one && noAsk2);

      // --- the dock of the drawing: the question in its status line ---------
      await pg.ev(
        `(() => { const b = [...document.querySelectorAll('button')].find((n) => n.textContent.trim() === 'Drawing' && n.offsetParent); if (b) b.click(); })()`
      );
      await waitFor(pg, `!!document.querySelector('.dock-q') && !!document.querySelector('.dock-q').offsetParent`, 8000);
      await pg.ev(
        `(() => { const i = document.querySelector('.dock-q'); i.focus(); i.value = 'dlink'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`
      );
      const settled = await waitFor(
        pg,
        `/^\\d+ found$/.test(document.querySelector('.map-dock [role=status]').textContent)`,
        15000
      );
      check('the dock search answers', settled);
      const c3 = await pg.ev(countProduct('dlink:dns-320_firmware'));
      await pg.key('Enter');
      await sleep(400);
      const dockAsk = await pg.ev(
        `(() => {
          const chips = [...document.querySelectorAll('.dock-chip')];
          return {
            found: document.querySelector('.map-dock [role=status]').textContent,
            focus: chips.length > 0 && document.activeElement === chips[0],
            seen: document.querySelector('.map-dock [role=status]').getBoundingClientRect().width > 60,
          };
        })()`
      );
      check(
        'the dock adds nothing on a guess: the question is seen beside the field and the focus goes to the first chip',
        dockAsk.found === 'Which one do you have?' && dockAsk.focus && dockAsk.seen,
        JSON.stringify(dockAsk)
      );
      await pg.key('Enter');
      const docked = await waitFor(pg, countProduct('dlink:dns-320_firmware') + ' > ' + c3, 9000);
      check('Enter on the chip adds it', docked);

      // a name pasted into the empty page, with Enter before any list came
      await pg.ev(`localStorage.removeItem('cveque-environment')`);
      const pasted = await open(base + '/?theme=light#environment', { w: 1440, h: 900 });
      try {
        await waitFor(pasted, `!!document.getElementById('empty-q') && !!document.getElementById('empty-q').offsetParent`, 15000);
        const before = await pasted.ev(countKind('nginx'));
        await pasted.ev(
          `(() => { const i = document.getElementById('empty-q'); i.focus(); i.value = 'nginx'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`
        );
        await pasted.key('Enter');
        check(
          'a pasted name and Enter at once add the system',
          await waitFor(pasted, countKind('nginx') + ' > ' + before, 15000)
        );
      } finally {
        pasted.close();
      }
    } finally {
      pg.close();
    }
  }

  // --- the first page, at 1440 ----------------------------------------------
  {
    const lp = await open(base + '/?theme=light', { w: 1440, h: 1000 });
    try {
      await waitFor(lp, `document.querySelectorAll('#latest-rows .lt-row').length > 0`, 15000);
      await lp.ev(
        `(() => { const q = document.getElementById('latest-q'); q.focus(); q.value = 'dlink'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`
      );
      const open = await waitFor(
        lp,
        `!document.getElementById('latest-listbox').hidden && document.querySelectorAll('#latest-listbox [role=option]').length > 0`,
        8000
      );
      check('the first page answers "dlink"', open);
      await lp.key('Enter');
      const asked = await waitFor(
        lp,
        `(document.querySelector('#latest-listbox .combo-ask') || {}).textContent === 'Which one do you have?'`,
        8000
      );
      const state = await lp.ev(
        `(() => {
          const box = document.getElementById('latest-listbox');
          const input = document.getElementById('latest-q');
          const marked = box.querySelector('[role=option][aria-selected=true]');
          return {
            open: !box.hidden,
            marked: marked ? marked.dataset.index : null,
            active: input.getAttribute('aria-activedescendant'),
            value: input.value,
            // seen, not only there: the topmost thing at its place is the question
            seen: (() => {
              const line = box.querySelector('.combo-ask');
              const r = line.getBoundingClientRect();
              const top = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
              return line.contains(top);
            })(),
          };
        })()`
      );
      check(
        'the first Enter adds nothing: the list stays open with the first row marked and the question seen above it',
        asked &&
          state.open &&
          state.marked === '0' &&
          state.active === 'latest-opt-0' &&
          state.value === 'dlink' &&
          state.seen,
        JSON.stringify(state)
      );
      check('the question is said aloud', await waitFor(lp, `document.getElementById('status').textContent === 'Which one do you have?'`, 8000));
      await lp.key('Enter');
      const joined = await waitFor(lp, `document.body.dataset.view === 'environment'`, 9000);
      const added = await waitFor(lp, countProduct('dlink:dns-320_firmware') + ' > 0', 9000);
      check('the next Enter takes the marked row', joined && added);

      // a list with one unclear part: the sure one joins, the unclear one is
      // named in the sentence, and the guess is not added
      await lp.ev(`window.location.hash = '#latest'`);
      await waitFor(
        lp,
        `document.body.dataset.view === 'latest' && document.querySelectorAll('#latest-rows .lt-row').length > 0`,
        8000
      );
      await lp.ev(
        `(() => { const q = document.getElementById('latest-q'); q.focus(); q.value = 'nginx, dlink'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`
      );
      await sleep(600);
      await lp.key('Enter');
      const many = await waitFor(lp, `document.body.dataset.view === 'environment'`, 9000);
      const line = await lp.ev(`document.getElementById('env-effect-text').textContent`);
      check(
        'a list with one unclear part names it in the sentence',
        many && /nginx added/.test(line) && line.includes('Which dlink do you have? Add it by its model.'),
        line
      );
      const dlinks = await lp.ev(countProduct('dlink:dns-320_firmware'));
      check('the unclear part was not added a second time', dlinks === 1, String(dlinks));
    } finally {
      lp.close();
    }
  }

  // --- the empty page at 360 --------------------------------------------------
  {
    const ph = await open(base + '/?theme=light#environment', { w: 360, h: 800 });
    try {
      await waitFor(ph, `!document.getElementById('env-empty').hidden`, 15000);
      const answered = await typeWord(ph, 'empty-q', 'empty-listbox', 'dlink');
      check('the phone answers "dlink"', answered === true);
      await ph.key('Enter');
      const shown = await waitFor(ph, `!!document.querySelector('#empty-listbox .combo-ask')`, 8000);
      const box = await ph.ev(
        `(() => {
          const line = document.querySelector('#empty-listbox .combo-ask');
          if (!line) return null;
          const row = document.querySelector('#empty-listbox [role=option]');
          const r = line.getBoundingClientRect();
          return {
            text: line.textContent,
            position: getComputedStyle(line).position,
            fontSize: getComputedStyle(line).fontSize,
            rowFontSize: row ? getComputedStyle(row).fontSize : null,
            right: r.right,
            vw: window.innerWidth,
          };
        })()`
      );
      check(
        'the question stands at 360 px, in the size of the rows and clear of them',
        shown &&
          !!box &&
          box.text === 'Which one do you have?' &&
          box.position === 'static' &&
          box.fontSize === box.rowFontSize &&
          box.right <= box.vw + 1,
        JSON.stringify(box)
      );
      await ph.key('Enter');
      const added = await waitFor(ph, countProduct('dlink:dns-320_firmware') + ' > 0', 9000);
      check('the second Enter adds the marked row on the phone', added);
    } finally {
      ph.close();
    }
  }
}