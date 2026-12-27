// Part 55: task 111, a product with exactly the typed name comes before a
// weak match. In "Add a system" the first suggestion is what Enter takes:
// "go" must lead with the product Go (Golang), not with the tag match Android,
// and "opera" with the product Opera, not with the Linux whose alias begins
// with "opera". The mock set already holds the product of "go" (golang:go,
// 171 CVEs); the set for "opera" is extended with the real row of the product
// list (opera:opera, 19 CVEs) in a folder of its own, as part 47 does for the
// week overview. Both checks type the name, press Enter and read which system
// stands in the drawing; the heads of the box stay right: no label twice and
// nothing of ours under "More products". No check touches the network.
// estimate: 60 seconds

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { spawn } from 'node:child_process';
import { REPO, getFreePort, sleep, waitFor } from '../helpers.mjs';

// The row the part adds to the product list of the mock set: the real row of
// the real products.txt, opera:opera with its 19 CVEs.
const OPERA_ROW = 'opera:opera\t19';

// The mock set in a folder, with one row added to the product list: the file
// is renamed by its new sha256 and the index names it, because the reader
// checks both before it uses a file of the set.
function makeOperaSet(dir) {
  const packed = JSON.parse(zlib.gunzipSync(fs.readFileSync(path.join(REPO, 'mock', 'data.json.gz'))).toString('utf8'));
  const index = JSON.parse(Buffer.from(packed.files['index.json'], 'base64').toString('utf8'));
  const oldName = Object.keys(index.files).find((n) => /^products\.[0-9a-f]+\.txt$/.test(n));
  if (!oldName) throw new Error('the mock set holds no product list');
  let text = Buffer.from(packed.files[oldName], 'base64').toString('utf8');
  if (!text.endsWith('\n')) text += '\n';
  text += OPERA_ROW + '\n';
  const bytes = Buffer.from(text, 'utf8');
  const sha = crypto.createHash('sha256').update(bytes).digest('hex');
  const newName = 'products.' + sha.slice(0, 16) + '.txt';
  delete index.files[oldName];
  index.files[newName] = { bytes: bytes.length, sha256: sha };
  for (const [name, b64] of Object.entries(packed.files)) {
    if (name === 'index.json' || name === oldName) continue;
    const full = path.join(dir, ...name.split('/'));
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, Buffer.from(b64, 'base64'));
  }
  fs.writeFileSync(path.join(dir, newName), bytes);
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

export default async function ({ open, check, servers }) {
  // --- the helpers of the part ---------------------------------------------

  // Type a name in the add field of the empty drawing and wait for the list
  // to answer it, as a person does.
  const typeWord = (pg, word) =>
    pg.ev(
      `(() => { const i = document.getElementById('empty-q'); i.focus(); i.value = ${JSON.stringify(word)}; i.dispatchEvent(new Event('input', { bubbles: true })); })()`
    ).then(() =>
      waitFor(
        pg,
        `(() => { const box = document.getElementById('empty-listbox'); return !box.hidden && box.querySelectorAll('[role=option]').length > 0; })()`,
        15000
      )
    );

  // The first option of the box and its group heads, as the box draws them.
  const readBox = (pg) =>
    pg.ev(`(() => {
      const box = document.getElementById('empty-listbox');
      const o = box.querySelector('[role=option]');
      return {
        first: o ? o.textContent : '',
        heads: [...box.querySelectorAll('.combo-group')].map((h) => h.textContent),
      };
    })()`);

  // --- "go": the mock set holds the product (golang:go, 171 CVEs) ----------
  {
    const pg = await open(servers.main + '/?theme=light#environment', { w: 1440, h: 1000 });
    try {
      await waitFor(pg, `!document.getElementById('env-empty').hidden`, 15000);
      const answered = await typeWord(pg, 'go');
      check('the field answers "go"', answered === true);
      const box = await readBox(pg);
      check(
        'the product whose own name is "go" leads the field',
        /^Go \(Golang\)/.test(box.first),
        box.first.slice(0, 60)
      );
      check(
        'the box keeps its two heads, once each, over the products and the tag matches',
        box.heads.join(',') === 'Common systems,More products',
        JSON.stringify(box.heads)
      );
      // Enter takes the first suggestion, and the drawing holds the product
      await pg.key('Enter');
      const joined = await waitFor(pg, `!document.getElementById('env-work').hidden`, 9000);
      const names = await pg.ev(`[...document.querySelectorAll('#run-list .sys-name')].map((n) => n.textContent)`);
      check(
        'Enter puts Go in the drawing, not the tag match',
        joined && names.includes('Go') && !names.includes('Android'),
        JSON.stringify(names)
      );
    } finally {
      pg.close();
    }
  }

  // --- "opera": the set is extended with the real row of the product -------
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cpv-55-'));
    const port = await getFreePort();
    let server = null;
    try {
      makeOperaSet(dir);
      server = await startServer(dir, port);
      const pg = await open('http://127.0.0.1:' + port + '/?theme=light#environment', { w: 1440, h: 1000 });
      try {
        await waitFor(pg, `!document.getElementById('env-empty').hidden`, 15000);
        const answered = await typeWord(pg, 'opera');
        check('the field answers "opera"', answered === true);
        const box = await readBox(pg);
        check(
          'the product whose own name is "opera" leads the field',
          /^Opera/.test(box.first) && !/^Linux/.test(box.first),
          box.first.slice(0, 60)
        );
        check(
          'the box keeps its two heads, once each, over the products and the alias matches',
          box.heads.join(',') === 'Common systems,More products',
          JSON.stringify(box.heads)
        );
        // Enter takes the first suggestion, and the drawing holds the product
        await pg.key('Enter');
        const joined = await waitFor(pg, `!document.getElementById('env-work').hidden`, 9000);
        const names = await pg.ev(`[...document.querySelectorAll('#run-list .sys-name')].map((n) => n.textContent)`);
        check(
          'Enter puts Opera in the drawing, not the alias match',
          joined && names.includes('Opera') && !names.includes('Linux'),
          JSON.stringify(names)
        );
      } finally {
        pg.close();
      }
    } finally {
      if (server) server.kill();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
}