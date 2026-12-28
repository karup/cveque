// The repo start screen's two pure pieces: the button text and which CVEs go
// to the ranking. No DOM, no network.
import test from 'node:test';
import assert from 'node:assert/strict';
import { checkLabel, rankCves, unreadLines, unreadText, uncheckedWords, notRepoText, noIdsNote } from '../site/repos/page.js';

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

test('a box of plain lines is named, the first three and "and N more" (6 cases)', () => {
  const advice = '. Type CVE IDs or repos as owner/name.';
  // one line: the line itself, an account or any other word
  assert.equal(noIdsNote('phoenixframework'), 'Not recognised: phoenixframework' + advice);
  // two and three lines: all of them
  assert.equal(noIdsNote('phoenix\nrails'), 'Not recognised: phoenix, rails' + advice);
  assert.equal(noIdsNote('phoenix\nrails\nsinatra'), 'Not recognised: phoenix, rails, sinatra' + advice);
  // four and five lines: the first three and "and N more"
  assert.equal(
    noIdsNote('phoenix\nrails\nsinatra\nsidekiq'),
    'Not recognised: phoenix, rails, sinatra and 1 more' + advice
  );
  assert.equal(
    noIdsNote('one\ntwo\nthree\nfour\nfive'),
    'Not recognised: one, two, three and 2 more' + advice
  );
  // six lines are a pasted report or a long text: the quiet sentence of today
  assert.equal(noIdsNote('one\ntwo\nthree\nfour\nfive\nsix'), null);
});

test('the note of a mixed list names only the lines that are no CVE and no repo', () => {
  const advice = '. Type CVE IDs or repos as owner/name.';
  // empty lines do not count, and a line with a CVE id, a broken id or a repo
  // is not named
  assert.equal(noIdsNote('\n\nphoenixframework\n\n'), 'Not recognised: phoenixframework' + advice);
  assert.equal(noIdsNote('phoenixframework\na/alpha'), 'Not recognised: phoenixframework' + advice);
  assert.equal(noIdsNote('phoenixframework\nCVE-2021-44228'), 'Not recognised: phoenixframework' + advice);
  assert.equal(noIdsNote('phoenixframework\nCVE-21-1234'), 'Not recognised: phoenixframework' + advice);
  // five plain lines beside one id: the five are still named, three and "and 2 more"
  assert.equal(
    noIdsNote('one\ntwo\nthree\nfour\nfive\nCVE-2021-44228'),
    'Not recognised: one, two, three and 2 more' + advice
  );
  // a box that holds only a repo line, or nothing at all: no note of its own
  assert.equal(noIdsNote('a/alpha'), null);
  assert.equal(noIdsNote(''), null);
  assert.equal(noIdsNote(null), null);
  // a long line is cut, a line of signs alone is not named
  assert.equal(noIdsNote('  ' + 'x'.repeat(41)), 'Not recognised: ' + 'x'.repeat(40) + '...' + advice);
  assert.equal(noIdsNote('---\n.'), null);
  assert.equal(noIdsNote('---\nphoenixframework'), 'Not recognised: phoenixframework' + advice);
});

test('a CVE number in the name of a repo is no typed CVE', () => {
  assert.deepEqual(rankCves(null, 'someone/CVE-2021-44228\nhttps://github.com/x/CVE-2020-1472-poc\nCVE-2024-3094'), ['CVE-2024-3094']);
});

test('without a repo check the ranking is just the box ids', () => {
  assert.deepEqual(rankCves(null, 'CVE-2024-3094'), ['CVE-2024-3094']);
  assert.deepEqual(rankCves(null, 'no ids here'), []);
});
