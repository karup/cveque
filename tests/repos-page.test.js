// The repo start screen's two pure pieces: the button text and which CVEs go
// to the ranking. No DOM, no network.
import test from 'node:test';
import assert from 'node:assert/strict';
import { checkLabel, rankCves, unreadLines } from '../site/repos/page.js';

test('the button counts the repos, and the CVEs beside them', () => {
  assert.equal(checkLabel(1, 0), 'Check 1 repo');
  assert.equal(checkLabel(4, 0), 'Check 4 repos');
  assert.equal(checkLabel(1, 1), 'Check 1 repo and rank 1 CVE');
  assert.equal(checkLabel(4, 3), 'Check 4 repos and rank 3 CVEs');
});

// One repo result with a finding, and the advisory that carries the CVE.
function repoCheck() {
  return {
    repos: [
      {
        key: 'a/alpha',
        owner: 'a',
        name: 'alpha',
        ref: null,
        status: 'ok',
        noVersion: 0,
        notes: [],
        packages: [],
        findings: [
          { ecosystem: 'npm', name: 'one', version: '1.0.0', files: [], own: false, advisory: 'GHSA-x' },
        ],
      },
    ],
    advisories: new Map([
      [
        'GHSA-x',
        {
          id: 'GHSA-x',
          cves: ['CVE-2021-44228'],
          malware: false,
          summary: null,
          affected: [{ package: { ecosystem: 'npm', name: 'one' }, ranges: [] }],
        },
      ],
    ]),
  };
}

test('the ranking takes the repo CVEs and the box ids, each once', () => {
  const ids = rankCves(repoCheck(), 'CVE-2024-3094\nCVE-2021-44228\nowner/name');
  assert.deepEqual(ids, ['CVE-2021-44228', 'CVE-2024-3094']);
});

test('the lines that are no repo and hold no CVE id are named', () => {
  assert.deepEqual(unreadLines('CVE-2024-3094\ngitlab.com/x/y\n\ncve 2024 1'), ['gitlab.com/x/y']);
});

test('a CVE number in the name of a repo is no typed CVE', () => {
  assert.deepEqual(rankCves(null, 'someone/CVE-2021-44228\nhttps://github.com/x/CVE-2020-1472-poc\nCVE-2024-3094'), ['CVE-2024-3094']);
});

test('without a repo check the ranking is just the box ids', () => {
  assert.deepEqual(rankCves(null, 'CVE-2024-3094'), ['CVE-2024-3094']);
  assert.deepEqual(rankCves(null, 'no ids here'), []);
});
