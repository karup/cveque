// The repo start screen's two pure pieces: the button text and which CVEs go
// to the ranking. No DOM, no network.
import test from 'node:test';
import assert from 'node:assert/strict';
import { checkLabel, rankCves, unreadLines, unreadText, uncheckedWords, notRepoText } from '../site/repos/page.js';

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

test('the box names an account in the sentence of the "+ Git repos" list', () => {
  // an account is no repo line, but it is no mistake either: the box says what
  // the list says, and offers one of its repos
  assert.equal(unreadText(['https://github.com/php']), 'php is an account, not one repo. Add one of its repos: php/name.');
  assert.equal(unreadText(['github.com/php']), 'php is an account, not one repo. Add one of its repos: php/name.');
  assert.equal(
    unreadText(['github.com/orgs/php/repositories']),
    'php is an account, not one repo. Add one of its repos: php/name.'
  );
  // the first bad line decides, as today
  assert.equal(
    unreadText(['not a repo', 'https://github.com/php']),
    '2 lines are no GitHub repo or CVE ID, the first: not a repo'
  );
  // a bare word and a long line keep today's sentence
  assert.equal(unreadText(['php']), 'Not a GitHub repo or a CVE ID: php');
  const long = 'x'.repeat(100);
  assert.equal(unreadText([long]), 'Not a GitHub repo or a CVE ID: ' + 'x'.repeat(80) + '…');
  assert.equal(unreadText(['a', 'b']), '2 lines are no GitHub repo or CVE ID, the first: a');
  assert.equal(unreadText([]), '');
  assert.equal(unreadText(null), '');
  // the one sentence of the list stands in page.js, and list.js reads it
  assert.equal(notRepoText(['https://github.com/php']), 'php is an account, not one repo. Add one of its repos: php/name.');
});

test('a repo without a package list was checked, so its row never says "Not checked"', () => {
  const words = uncheckedWords({ status: 'no-packages' });
  assert.equal(words.state, 'No package list found, so nothing could be checked.');
  assert.equal(words.quiet, null, 'the quiet line would say the same sentence twice');
  // every other unchecked state keeps its two words
  const failed = uncheckedWords({ status: 'failed' });
  assert.equal(failed.state, 'Not checked');
  assert.equal(failed.quiet, 'GitHub did not answer.');
  const never = uncheckedWords({});
  assert.equal(never.state, 'Not checked');
  assert.equal(never.quiet, 'GitHub did not answer.', 'no status reads as a failed ask, as today');
});

test('a CVE number in the name of a repo is no typed CVE', () => {
  assert.deepEqual(rankCves(null, 'someone/CVE-2021-44228\nhttps://github.com/x/CVE-2020-1472-poc\nCVE-2024-3094'), ['CVE-2024-3094']);
});

test('without a repo check the ranking is just the box ids', () => {
  assert.deepEqual(rankCves(null, 'CVE-2024-3094'), ['CVE-2024-3094']);
  assert.deepEqual(rankCves(null, 'no ids here'), []);
});
