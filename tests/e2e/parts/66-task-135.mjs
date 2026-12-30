// Part 66: a model number is not a version. "FortiGate 60F" typed in the field
// of the empty environment: 60F is the model of the box, and the newest FortiOS
// in the records is 7.x, so 60 is "newer than every repair". The lookup must not
// say that nothing applies: it answers the version it does not know, and the
// page says so in its one wording - the row "This version does not look like the
// ones in the data.", the tile "version not understood" - and never a clean look
// and never "Example: null". The mock set is the packed one; no check touches
// the network.
// estimate: 90 seconds (the runner runs the longest parts first)

import { sleep, waitFor } from '../helpers.mjs';

// Type a word into the "Add a system" field of the empty page and wait for its
// list to answer it, as a person does (part 64).
const typeWord = (pg, word) =>
  pg.ev(
    `(() => { const i = document.getElementById('empty-q'); i.focus(); i.value = ${JSON.stringify(
      word
    )}; i.dispatchEvent(new Event('input', { bubbles: true })); })()`
  ).then(async () => {
    for (let i = 0; i < 40; i++) {
      const open = await pg.ev(
        `(() => { const box = document.getElementById('empty-listbox'); return !box.hidden && box.querySelectorAll('[role=option]').length > 0; })()`
      );
      if (open) return true;
      await pg.ev(
        `(() => { const i = document.getElementById('empty-q'); i.focus(); i.dispatchEvent(new Event('input', { bubbles: true })); })()`
      );
      await sleep(300);
    }
    return false;
  });

export default async function ({ open, check, servers }) {
  const pg = await open(servers.main + '/?theme=light&debug#environment', { w: 1440, h: 1000 });
  try {
    await waitFor(pg, `!document.getElementById('env-empty').hidden`, 15000);
    const answered = await typeWord(pg, 'FortiGate 60F');
    check('the empty page answers "FortiGate 60F"', answered === true);
    const first = await pg.ev(`document.querySelector('#empty-listbox [role=option]').textContent`);
    check(
      'FortiGate leads the list, its model number 60F read as the version',
      /FortiGate/.test(String(first)),
      String(first).slice(0, 60)
    );
    await pg.key('Enter');
    const joined = await waitFor(pg, `!document.getElementById('env-work').hidden`, 9000);
    const added = await waitFor(
      pg,
      `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); return d.systems.some((s) => s.kind === 'fortinet' && s.version === '60F'); })()`,
      9000
    );
    const sys = await pg.ev(
      `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); const s = d.systems.find((x) => x.kind === 'fortinet'); return s ? { id: s.id, name: s.name, version: s.version } : null; })()`
    );
    check(
      'Enter adds FortiGate with the version 60F',
      joined && added && !!sys && sys.version === '60F',
      JSON.stringify(sys)
    );
    const id = sys && sys.id;

    // the lookup of this system answers
    const settled = await waitFor(
      pg,
      `(() => { const st = window.__cpv.store.state; const info = st.systemInfo.get(${JSON.stringify(
        id
      )}); return !!info && !['waiting', 'checking'].includes(info.state); })()`,
      30000
    );
    check('the lookup of FortiGate 60F answers', settled);
    const info = await pg.ev(
      `(() => { const st = window.__cpv.store.state; const i = st.systemInfo.get(${JSON.stringify(
        id
      )}); return i ? { state: i.state, version_form: i.version_form ?? null, version_example: i.version_example ?? null } : null; })()`
    );
    check(
      'the lookup answers the version it does not know: version_form unknown, no example',
      !!info && info.version_form === 'unknown' && info.version_example === null,
      JSON.stringify(info)
    );

    // the row says it in the one wording, and never "Example: null" nor a clean look
    const rowState = await pg.ev(
      `(() => { const r = document.querySelector('#run-list .sys[data-id="${id}"] .sys-state'); return r ? r.textContent : null; })()`
    );
    check(
      'the row says the version does not look like the ones in the data',
      !!rowState &&
        /does not look like the ones in the data/.test(rowState) &&
        !/Example: null/.test(rowState) &&
        !/No known CVE/.test(rowState),
      String(rowState)
    );

    // the tile is never a clean look, and says the version is not understood
    const tile = await pg.ev(
      `(() => { const t = document.querySelector('#map-area .tile[data-id="${id}"]'); return t ? { label: t.getAttribute('aria-label'), ok: t.classList.contains('ok') } : null; })()`
    );
    check(
      'the tile says the version is not understood and carries no clean tick',
      !!tile && /version not understood/.test(String(tile.label)) && tile.ok === false,
      JSON.stringify(tile)
    );

    // the headline never gives the wrong all-clear
    const headline = await pg.ev(`document.getElementById('env-title').textContent`);
    check(
      'the headline never says the systems are not affected',
      !/Not affected by the CVEs we know/.test(String(headline)),
      String(headline).slice(0, 80)
    );

    // nowhere on the page: "Example: null", nor a clean "No known CVE" for it
    const pageText = await pg.ev(`document.getElementById('env-work').textContent`);
    check(
      'no place shows "Example: null" nor a clean "No known CVE"',
      !/Example: null/.test(String(pageText)) && !/No known CVE/.test(String(pageText))
    );
  } finally {
    pg.close();
  }
}
