// The repo start screen's two pure pieces: the button text and which CVEs go
// to the ranking. No DOM, no network.
import test from 'node:test';
import assert from 'node:assert/strict';
import { checkLabel, rankCves, repoReason, unreadLines } from '../site/repos/page.js';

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

test('only a repo read in full has no reason, every other state names one', () => {
  const none = new Map();
  const base = { owner: 'a', name: 'b', ref: null, status: 'ok', noVersion: 0, notes: [], limitUntil: null, findings: [] };
  const reason = (change, advisories = none) => repoReason({ ...base, ...change }, advisories);
  assert.equal(reason({}), null);
  for (const status of ['partial', 'not-found', 'no-ref', 'no-packages', 'limit', 'too-many', 'failed']) {
    assert.match(reason({ status }), /^a\/b: .+\.$/, status);
  }
  assert.match(reason({ status: 'no-ref', ref: 'v9' }), /^a\/b@v9: this tag/);
  assert.match(reason({ status: 'limit', limitUntil: '2026-12-26T10:00:00Z' }), /until .*\d\d/);
  assert.equal(reason({ noVersion: 2 }), 'a/b: 2 packages have no version and could not be checked.');
  assert.equal(reason({ status: 'partial', notes: ['One file was not read.'] }), 'a/b: One file was not read.');
});

test('an advisory without a CVE keeps a repo from looking clean', () => {
  const check = repoCheck();
  check.advisories.get('GHSA-x').cves = [];
  assert.equal(repoReason(check.repos[0], check.advisories), 'a/alpha: 1 advisory without a CVE.');
});

test('the lines that are no repo and hold no CVE id are named', () => {
  assert.deepEqual(unreadLines('CVE-2024-3094\ngitlab.com/x/y\n\ncve 2024 1'), ['gitlab.com/x/y']);
});

test('without a repo check the ranking is just the box ids', () => {
  assert.deepEqual(rankCves(null, 'CVE-2024-3094'), ['CVE-2024-3094']);
  assert.deepEqual(rankCves(null, 'no ids here'), []);
});
