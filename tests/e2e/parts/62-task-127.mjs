// Part 62: task 127, a year, an edition or "LTS" behind a product name.
// "exchange 2019" finds the product of the year by its whole text; the mock
// set is extended in a folder of its own (as part 55 does) with the row of
// that product and the id in the cpe list of our Exchange entry, as the real
// data holds the ids of the years, so the field must offer our entry with the
// year behind its name and the add must carry the version. Every door types a
// text of the task and presses Enter: the empty page, the "Add a system"
// field, the bar under the drawing, several products at once and the first
// page. "gitlab enterprise" stays untouched: the edition word falls away only
// when the word that then stands last holds a digit. The data is the extended
// mock set, and no check touches the network.
// estimate: 90 seconds (the runner runs the longest parts first)

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { spawn } from 'node:child_process';
import { REPO, getFreePort, sleep, waitFor } from '../helpers.mjs';

// The row the part adds to the product list: the product of the year, with
// CVEs enough to stand on its own.
const YEAR_ROW = 'microsoft:exchange_2019\t300';
// The id the part adds to the cpe list of our Exchange entry.
const YEAR_ID = 'microsoft:exchange_2019';

// The mock set in a folder, with the product of the year added: the product
// list carries its row, and our Exchange entry holds its id in its cpe list.
// Both files are renamed by their new sha256 and the index names them, because
// the reader checks both before it uses a file of the set.
function makeYearSet(dir) {
  const packed = JSON.parse(zlib.gunzipSync(fs.readFileSync(path.join(REPO, 'mock', 'data.json.gz'))).toString('utf8'));
  const index = JSON.parse(Buffer.from(packed.files['index.json'], 'base64').toString('utf8'));
  // one file of the set, under its new name: the index carries the bytes and
  // the sha256 of the new name, and the old one is gone. The name keeps the
  // shape the reader looks for: prefix, one hash of 16 hex characters, the
  // extension ("products." + hash + ".txt").
  const replace = (name, bytes) => {
    const sha = crypto.createHash('sha256').update(bytes).digest('hex');
    const dot = name.lastIndexOf('.');
    const first = name.indexOf('.');
    const newName = name.slice(0, first) + '.' + sha.slice(0, 16) + name.slice(dot);
    delete index.files[name];
    index.files[newName] = { bytes: bytes.length, sha256: sha };
    return { name: newName, bytes };
  };
  for (const [name, b64] of Object.entries(packed.files)) {
    if (name === 'index.json') continue;
    let bytes = Buffer.from(b64, 'base64');
    let file = { name, bytes };
    if (/^products\.[0-9a-f]+\.txt$/.test(name)) {
      let text = bytes.toString('utf8');
      if (!text.endsWith('\n')) text += '\n';
      text += YEAR_ROW + '\n';
      file = replace(name, Buffer.from(text, 'utf8'));
    } else if (/^environment\.[0-9a-f]+\.json$/.test(name)) {
      const env = JSON.parse(bytes.toString('utf8'));
      const exchange = (env.products || []).find((p) => p.id === 'exchange');
      if (!exchange) throw new Error('the mock set holds no Exchange entry');
      exchange.cpe = [...(exchange.cpe || []), YEAR_ID];
      file = replace(name, Buffer.from(JSON.stringify(env), 'utf8'));
    }
    const full = path.join(dir, ...file.name.split('/'));
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, file.bytes);
  }
  fs.writeFileSync(path.join(dir, 'index.json'), JSON.stringify(index));
}

async function startServer(dir, port) {
  const child = spawn(process.execPath, [path.join(REPO, 'dev.mjs'), '--port=' + port], {
    env: { ...process.env, CVEQUE_EXPORT: dir },
    stdio: 'ignore',
  });
  for (let i = 0; i < 60; i++) {
    try {
      await fetch('http://127.0.0.1:' + port + '/data/index.json');
      return child;
    } catch {
      await sleep(120);
    }
  }
  child.kill();
  throw new Error('dev server did not start on port ' + port);
}

export default async function ({ open, check }) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cpv-62-'));
  const port = await getFreePort();
  let server = null;
  try {
    makeYearSet(dir);
    server = await startServer(dir, port);
    const base = 'http://127.0.0.1:' + port;

    // --- the helpers of the part -------------------------------------------

    // Type a text into a field and wait for its list to answer it, as a
    // person does. The list opens only for the field the answer is asked
    // from, and the add of the check before puts the focus in its version
    // field: the field is focused and asked again until the list stands.
    const typeWord = (pg, field, word) =>
      pg.ev(
        `(() => { const i = document.getElementById(${JSON.stringify(field)}); i.focus(); i.value = ${JSON.stringify(
          word
        )}; i.dispatchEvent(new Event('input', { bubbles: true })); })()`
      ).then(async () => {
        const boxId = field.replace('-q', '-listbox');
        for (let i = 0; i < 40; i++) {
          const open = await pg.ev(
            `(() => { const box = document.getElementById(${JSON.stringify(boxId)}); return !box.hidden && box.querySelectorAll('[role=option]').length > 0; })()`
          );
          if (open) return true;
          await pg.ev(
            `(() => { const i = document.getElementById(${JSON.stringify(field)}); i.focus(); i.dispatchEvent(new Event('input', { bubbles: true })); })()`
          );
          await sleep(300);
        }
        return false;
      });

    // The versions of the Exchange systems the stored drawing holds.
    const exchangeVersions = (pg) =>
      pg.ev(
        `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); return d.systems.filter((s) => s.kind === 'exchange').map((s) => s.version); })()`
      );

    // --- the empty page and the "Add a system" field, one page -------------
    {
      const pg = await open(base + '/?theme=light#environment', { w: 1440, h: 1000 });
      try {
        await waitFor(pg, `!document.getElementById('env-empty').hidden`, 15000);
        // "exchange 2019": the whole text finds the product of the year, and
        // it stands in the cpe list of our Exchange entry: the entry with the
        // year stands first, and Enter adds it with the version.
        const answered = await typeWord(pg, 'empty-q', 'exchange 2019');
        check('the empty page answers "exchange 2019"', answered === true);
        const first = await pg.ev(`document.querySelector('#empty-listbox [role=option]').textContent`);
        check('our Exchange entry leads with the year behind its name', /^Exchange 2019/.test(first), first.slice(0, 60));
        await pg.key('Enter');
        const joined = await waitFor(pg, `!document.getElementById('env-work').hidden`, 9000);
        const withYear = await waitFor(
          pg,
          `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); return d.systems.some((s) => s.kind === 'exchange' && s.version === '2019'); })()`,
          9000
        );
        const sys = await pg.ev(
          `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); const s = d.systems.find((x) => x.kind === 'exchange'); return s ? { name: s.name, version: s.version } : null; })()`
        );
        check(
          'Enter on the empty page adds our Exchange with the version 2019',
          joined && withYear && !!sys && sys.name === 'Exchange' && sys.version === '2019',
          JSON.stringify(sys)
        );
        // the add opened the card and the drawing form: on a wide window the
        // columns stand aside for the picture, and the "Add a system" field
        // lives in them; the Lists switch brings them back, as a person does
        await pg.ev(`document.getElementById('form-lists').click()`);
        await waitFor(pg, `document.getElementById('env-cols').hidden === false`, 9000);
        // the "Add a system" field of the work view: the edition word falls
        // away, and the same entry with the year stands first
        const answered2 = await typeWord(pg, 'add-q', 'exchange 2019 standard');
        check('the "Add a system" field answers "exchange 2019 standard"', answered2 === true);
        const first2 = await pg.ev(`document.querySelector('#add-listbox [role=option]').textContent`);
        check('the edition word falls away and the entry with the year leads', /^Exchange 2019/.test(first2), first2.slice(0, 60));
        await pg.key('Enter');
        const two = await waitFor(
          pg,
          `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); return d.systems.filter((s) => s.kind === 'exchange').length === 2; })()`,
          9000
        );
        const versions = await exchangeVersions(pg);
        check(
          'the second add carries the version too, through the edition',
          two && versions.length === 2 && versions.every((v) => v === '2019'),
          JSON.stringify(versions)
        );
        // the bar under the drawing lives with the picture: the drawing form
        // brings it back, and the field takes the same text
        await pg.ev(`document.getElementById('form-drawing').click()`);
        await waitFor(pg, `!document.getElementById('env-map').hidden`, 9000);
        await pg.ev(
          `(() => { const i = document.querySelector('.dock-q'); i.focus(); i.value = 'exchange 2019'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`
        );
        const chip = await waitFor(
          pg,
          `(() => { const chips = [...document.querySelectorAll('.dock-chip')].filter((c) => c.offsetParent); return chips.length > 0 && chips[0].querySelector('.dock-name').textContent === 'Exchange 2019'; })()`,
          9000
        );
        check('the bar under the drawing offers "Exchange 2019"', chip);
        await pg.key('Enter');
        const three = await waitFor(
          pg,
          `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); return d.systems.filter((s) => s.kind === 'exchange' && s.version === '2019').length === 3; })()`,
          9000
        );
        const versions3 = await exchangeVersions(pg);
        check(
          'Enter in the bar adds the third Exchange with the version',
          three && versions3.length === 3 && versions3.every((v) => v === '2019'),
          JSON.stringify(versions3)
        );
      } finally {
        pg.close();
      }
    }

    // --- several products at once, on the first page ------------------------
    {
      const pg = await open(base + '/?theme=light#latest', { w: 1360, h: 1000 });
      try {
        await waitFor(pg, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
        await pg.ev(
          `(() => { const q = document.getElementById('latest-q'); q.focus(); q.value = 'exchange 2019, ubuntu 22.04 lts'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`
        );
        await pg.key('Enter');
        const joined = await waitFor(
          pg,
          `document.body.dataset.view === 'environment' && !document.getElementById('env-work').hidden`,
          9000
        );
        const both = await waitFor(
          pg,
          `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); const pick = (k) => { const s = d.systems.find((x) => x.kind === k); return s ? s.version : null; }; return pick('exchange') === '2019' && pick('ubuntu') === '22.04'; })()`,
          9000
        );
        const sys = await pg.ev(
          `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); const pick = (k) => { const s = d.systems.find((x) => x.kind === k); return s ? { name: s.name, version: s.version } : null; }; return { exchange: pick('exchange'), ubuntu: pick('ubuntu') }; })()`
        );
        check(
          'the list of products adds both with their versions, the edition word off',
          joined && both,
          JSON.stringify(sys)
        );
      } finally {
        pg.close();
      }
    }

    // --- the first page, one text -------------------------------------------
    {
      const pg = await open(base + '/?theme=light#latest', { w: 1360, h: 1000 });
      try {
        await waitFor(pg, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
        await pg.ev(
          `(() => { const q = document.getElementById('latest-q'); q.focus(); q.value = 'exchange 2019'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`
        );
        const offered = await waitFor(
          pg,
          `(() => { const box = document.getElementById('latest-listbox'); return !box.hidden && [...box.querySelectorAll('[role=option]')].some((o) => o.textContent.indexOf('Exchange 2019') === 0); })()`,
          8000
        );
        check('the first page offers the entry with the year', offered);
        await pg.key('Enter');
        const joined = await waitFor(
          pg,
          `document.body.dataset.view === 'environment' && !document.getElementById('env-work').hidden`,
          9000
        );
        const withYear = await waitFor(
          pg,
          `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); return d.systems.some((s) => s.kind === 'exchange' && s.version === '2019'); })()`,
          9000
        );
        const effect = await pg.ev(`document.getElementById('env-effect-text').textContent`);
        check(
          'the first page adds it with the version, in one step',
          joined && withYear && /Exchange added to your systems/.test(effect),
          effect
        );
      } finally {
        pg.close();
      }
    }

    // --- an edition word with no digit before it falls away too ------------
    {
      const pg = await open(base + '/?theme=light#latest', { w: 1360, h: 1000 });
      try {
        await waitFor(pg, `document.querySelectorAll('#latest-rows .lt-row').length > 0`);
        await pg.ev(
          `(() => { const q = document.getElementById('latest-q'); q.focus(); q.value = 'gitlab enterprise'; q.dispatchEvent(new Event('input', { bubbles: true })); })()`
        );
        const found = await waitFor(
          pg,
          `/^GitLab/.test((document.querySelector('#latest-listbox [role=option]') || { textContent: '' }).textContent.trim())`,
          8000
        );
        check(
          '"gitlab enterprise" leads with GitLab',
          found,
          await pg.ev(`document.getElementById('latest-note').textContent`)
        );
      } finally {
        pg.close();
      }
    }
  } finally {
    if (server) server.kill();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
