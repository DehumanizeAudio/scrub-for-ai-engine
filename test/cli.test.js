// Run with: node test/cli.test.js
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const CLI = path.join(__dirname, '..', 'cli.js');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'scrub-cli-'));
const map = path.join(dir, 'map.json');
const run = (args, input) => spawnSync(process.execPath, [CLI].concat(args), { input, encoding: 'utf8' });

let passed = 0, failed = 0;
function t(name, fn) {
  try { fn(); passed++; console.log('ok   ' + name); }
  catch (e) { failed++; console.log('FAIL ' + name + '\n     ' + e.message); }
}

t('scrub replaces values and reports on stderr', () => {
  const r = run(['scrub'], 'Mail sara@example.com, pay NL91 ABNA 0417 1643 00.\n');
  assert.strictEqual(r.status, 0);
  assert.strictEqual(r.stdout, 'Mail [EMAIL_1], pay [IBAN_1].\n');
  assert.ok(/1 IBAN/.test(r.stderr) && /1 email/.test(r.stderr));
});

t('scrub with a map, then restore gives the original back', () => {
  const original = 'token=abc123def456ghi789 for sara@example.com\n';
  const s = run(['scrub', '--map', map], original);
  assert.strictEqual(s.status, 0);
  assert.ok(!s.stdout.includes('sara@example.com') && !s.stdout.includes('abc123def456ghi789'));
  const back = run(['restore', '--map', map], 'Answer about ' + s.stdout);
  assert.strictEqual(back.status, 0);
  assert.strictEqual(back.stdout, 'Answer about ' + original);
});

t('a second file continues the same map', () => {
  const s = run(['scrub', '--map', map], 'again sara@example.com and new@example.org');
  assert.strictEqual(s.stdout, 'again [EMAIL_1] and [EMAIL_2]');
});

t('the map file is private to the user', () => {
  if (process.platform === 'win32') return;
  assert.strictEqual(fs.statSync(map).mode & 0o077, 0);
});

t('restore without a map is refused', () => {
  assert.strictEqual(run(['restore'], 'x').status, 2);
  assert.strictEqual(run(['restore', '--map', path.join(dir, 'nope.json')], 'x').status, 1);
});

t('unknown placeholders are left alone and reported', () => {
  const r = run(['restore', '--map', map], 'see [EMAIL_1] and [EMAIL_9]');
  assert.strictEqual(r.stdout, 'see sara@example.com and [EMAIL_9]');
  assert.ok(/\[EMAIL_9\]/.test(r.stderr));
});

t('input that is too long is refused instead of cut off', () => {
  const r = run(['scrub'], 'a'.repeat(300001));
  assert.strictEqual(r.status, 1);
  assert.strictEqual(r.stdout, '');
});

fs.rmSync(dir, { recursive: true, force: true });
console.log('\n' + passed + ' passed, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
