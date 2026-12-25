// Part 29: task 61: a file without IDs, a package list, and the note that belongs to the last change only.
// estimate: 18 seconds (the runner runs the longest parts first)

import { writeFileSync, mkdtempSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { waitFor } from '../helpers.mjs';

export default async function ({ open, check, servers, ports }) {
  // 61-2: a file without IDs does not leave the old headline standing next
  // to the new message: the message stands, the old result is cleared, and
  // the page shows where the message is.
  const t61dir = mkdtempSync(path.join(os.tmpdir(), 'e2e-61-'));

  {
    const plainFile = path.join(t61dir, 'notes.txt');
    writeFileSync(plainFile, 'just some text, no CVE ids here\n');
    const n2 = await open(servers.main + '/?theme=light#list', { w: 1360, h: 1000 });
    try {
      await waitFor(n2, `!document.getElementById('start-screen').hidden`);
      await n2.ev(`document.querySelector('#sample-btn').click()`);
      await waitFor(n2, `!document.querySelector('#results-screen').hidden && document.querySelectorAll('#table-body tr.row').length > 0`);
      const before2 = await n2.ev(`document.querySelector('#headline').textContent`);
      check('the sample ranks before the plain file', before2.includes('of the 9 CVEs'), before2);
      await n2.file('#file-input', plainFile);
      check(
        'the message of the file without IDs stands',
        await waitFor(n2, `document.getElementById('file-note').textContent.includes('No CVE IDs found in notes.txt.')`),
        await n2.ev(`document.getElementById('file-note').textContent`)
      );
      const after2 = await n2.ev(`({
        headline: document.querySelector('#headline').textContent,
        rows: document.querySelectorAll('#table-body tr.row').length,
        resultsHidden: document.getElementById('results-screen').hidden,
        startShown: !document.getElementById('start-screen').hidden,
        note: document.getElementById('file-note').textContent,
      })`);
      check('the old headline and the old table are gone', after2.headline === '' && after2.rows === 0, JSON.stringify(after2));
      check('the page shows the start screen where the message is', after2.resultsHidden === true && after2.startShown === true, JSON.stringify(after2));
    } finally {
      n2.close();
    }
  }

  {
    const reqFile = path.join(t61dir, 'requirements.txt');
    writeFileSync(reqFile, 'flask==2.0.1\nrequests==2.28.1\n');
    const cdxFile = path.join(t61dir, 'sbom.json');
    writeFileSync(
      cdxFile,
      JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.5', version: 1, components: [] })
    );
    const pkgNotes = path.join(t61dir, 'plain-notes.txt');
    writeFileSync(pkgNotes, 'a plain note, no ids and no packages\n');
    const pkgNote = 'CVEQue cannot read package lists yet. A CVE list from your scanner works.';
    const n3 = await open(servers.main + '/?theme=light#environment', { w: 1360, h: 1000 });
    try {
      await waitFor(n3, `!document.getElementById('env-empty').hidden`);
      const envNote = `document.getElementById('env-empty-note').textContent`;
      await n3.file('#env-file-input', reqFile);
      check(
        'a requirements file gets the package-list answer',
        await waitFor(n3, `${envNote}.includes(${JSON.stringify(pkgNote)})`),
        await n3.ev(envNote)
      );
      await n3.file('#env-file-input', pkgNotes);
      check(
        'a plain file still says what it is not',
        await waitFor(n3, `${envNote}.includes('plain-notes.txt is not a saved view or a list of CVEs.')`),
        await n3.ev(envNote)
      );
      await n3.file('#env-file-input', cdxFile);
      check(
        'a CycloneDX file, told by its marks, gets the same answer',
        await waitFor(n3, `${envNote}.includes(${JSON.stringify(pkgNote)})`),
        await n3.ev(envNote)
      );
    } finally {
      n3.close();
    }
    const n3b = await open(servers.main + '/?theme=light#list', { w: 1360, h: 1000 });
    try {
      await waitFor(n3b, `!document.getElementById('start-screen').hidden`);
      await n3b.file('#file-input', reqFile);
      check(
        'the list page answers a package list the same way',
        await waitFor(n3b, `document.getElementById('file-note').textContent.includes(${JSON.stringify(pkgNote)})`),
        await n3b.ev(`document.getElementById('file-note').textContent`)
      );
    } finally {
      n3b.close();
    }
  }

  {
    const savedFile = path.join(t61dir, 'saved.json');
    writeFileSync(
      savedFile,
      JSON.stringify({
        format: 'cveque-environment',
        version: 1,
        systems: [
          { id: 't1', kind: 'internet', name: 'Internet', version: null, products: null, uses: ['t2'] },
          { id: 't2', kind: 'box', name: 'Saved system', version: '1.0', products: null, uses: [] },
        ],
      })
    );
    const n7 = await open(servers.main + '/?theme=light#environment', { w: 1360, h: 1000 });
    try {
      await waitFor(n7, `!document.getElementById('env-empty').hidden`);
      await n7.ev(`document.getElementById('empty-example').click()`);
      await waitFor(n7, `document.querySelectorAll('#run-list .sys').length > 0`);
      await n7.ev(`document.querySelector('.env-head-acts [data-env-action="again"]').click()`);
      await waitFor(n7, `document.getElementById('env-start-again').open === true`);
      await n7.ev(`document.getElementById('env-again-yes').click()`);
      check(
        'the start-again note stands with its Undo',
        await waitFor(n7, `(() => {
          const note = document.getElementById('env-empty-note');
          return !note.hidden && note.textContent.includes('Started again.') && !!note.querySelector('button');
        })()`),
        await n7.ev(`document.getElementById('env-empty-note').textContent`)
      );
      await n7.file('#env-file-input', savedFile);
      check(
        'the old note does not stay after a saved file is opened',
        await waitFor(n7, `(() => {
          const work = document.getElementById('env-note');
          const empty = document.getElementById('env-empty-note');
          return (work.hidden || !work.textContent.includes('Started again.')) &&
            (empty.hidden || !empty.textContent.includes('Started again.'));
        })()`)
      );
      const saved = await n7.ev(`({
        names: [...document.querySelectorAll('#run-list .sys-name')].map((x) => x.textContent),
        effect: document.getElementById('env-effect-text').textContent,
      })`);
      check('the saved file is the drawing now', saved.names.includes('Saved system'), JSON.stringify(saved));
    } finally {
      n7.close();
    }
  }
}
