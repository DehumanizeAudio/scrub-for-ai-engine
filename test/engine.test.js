// Run with: node tests/engine.test.js
const assert = require('assert');
const SFA = require('../sfa-engine.js');

let passed = 0, failed = 0;
function t(name, fn) {
  try { fn(); passed++; console.log('ok   ' + name); }
  catch (e) { failed++; console.log('FAIL ' + name + '\n     ' + e.message); }
}
const run = (s, o) => SFA.scrub(s, o);
const has = (r, type) => (r.counts[type] || 0) > 0;
// Key shaped examples are assembled at run time, so scanners do not mistake them for real secrets.
const AWS_EXAMPLE = 'AKIA' + 'IOSFODNN7EXAMPLE';
const PEM = (edge) => '-----' + edge + ' RSA ' + 'PRIVATE KEY-----';

t('email', () => { const r = run('Mail jan.de-vries+x@example.co.uk now'); assert.strictEqual(r.text, 'Mail [EMAIL_1] now'); });
t('same value gets same placeholder, case insensitive for email', () => {
  const r = run('a@b.nl and A@B.NL and c@d.nl');
  assert.strictEqual(r.text, '[EMAIL_1] and [EMAIL_1] and [EMAIL_2]');
});
t('iban valid, spaced', () => { assert.strictEqual(run('Pay NL91 ABNA 0417 1643 00 today').text, 'Pay [IBAN_1] today'); });
t('iban unspaced', () => { assert.strictEqual(run('NL91ABNA0417164300').text, '[IBAN_1]'); });
t('iban followed by uppercase word is trimmed', () => { assert.strictEqual(run('NL91 ABNA 0417 1643 00 THIS').text, '[IBAN_1] THIS'); });
t('invalid iban is not labelled IBAN', () => { assert.ok(!has(run('NL12 ABNA 0417 1643 00'), 'IBAN')); });
t('card luhn ok', () => { assert.strictEqual(run('card 4111 1111 1111 1111 exp').text, 'card [CARD_1] exp'); });
t('card luhn bad left alone', () => { assert.ok(!has(run('4111 1111 1111 1112'), 'CARD')); });
t('bsn only with context and 11 check', () => {
  assert.strictEqual(run('BSN: 111222333').text, 'BSN: [BSN_1]');
  assert.ok(!has(run('order 111222333'), 'BSN'));
  assert.ok(!has(run('BSN 123456789'), 'BSN'));
});
t('dutch phone', () => {
  assert.strictEqual(run('Bel 06-12345678 graag').text, 'Bel [PHONE_1] graag');
  assert.strictEqual(run('Bel +31 6 12345678 graag').text, 'Bel [PHONE_1] graag');
  assert.strictEqual(run('Bel 0612345678.').text, 'Bel [PHONE_1].');
  assert.strictEqual(run('Bel 020 123 4567 ok').text, 'Bel [PHONE_1] ok');
});
t('us phone', () => { assert.strictEqual(run('Call (555) 123-4567 now').text, 'Call [PHONE_1] now'); });
t('dates and years are not phones', () => {
  assert.ok(!has(run('Op 01-02-2024 en 2024-01-15 en 12.5 en 0.5'), 'PHONE'));
});
t('aws key', () => { assert.strictEqual(run('key ' + AWS_EXAMPLE + ' end').text, 'key [SECRET_1] end'); });
t('github token', () => { assert.ok(has(run('ghp_' + 'a'.repeat(36)), 'SECRET')); });
t('stripe key', () => { assert.ok(has(run('sk_live_' + 'A1b2C3d4E5f6G7h8I9j0K1l2'), 'SECRET')); });
t('anthropic key beats openai pattern', () => { assert.strictEqual(run('sk-ant-' + 'api03-abcdefghijklmnopqrstuv').text, '[SECRET_1]'); });
t('jwt', () => { assert.ok(has(run(['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiIxMjM0NTY3ODkwIn0', 'dozjgNryP4J3jVmNHl0w5N'].join('.')), 'SECRET')); });
t('private key block', () => {
  const r = run('x\n' + PEM('BEGIN') + '\nMIIabc\ndef\n' + PEM('END') + '\ny');
  assert.strictEqual(r.text, 'x\n[KEY_1]\ny');
});
t('password assignment keeps the key name', () => {
  assert.strictEqual(run('DB_PASSWORD=hunter2024!').text, 'DB_PASSWORD=[SECRET_1]');
  assert.strictEqual(run('"api_key": "abcdef123456"').text, '"api_key": "[SECRET_1]"');
  assert.strictEqual(run('password: s3cretvalue').text, 'password: [SECRET_1]');
});
t('assignment ignores code and placeholders', () => {
  const s = 'token = getToken()\npassword: ${DB_PASS}\nsecret: <your-secret>\napi_key=process.env.KEY\npassword: ********';
  assert.strictEqual(run(s).text, s);
});
t('url credentials', () => { assert.strictEqual(run('postgres://admin:pa55w0rd@db.internal:5432/app').text, 'postgres://[CRED_1]@db.internal:5432/app'); });
t('bearer token', () => { assert.strictEqual(run('Authorization: Bearer abcdefghijklmnop1234567890').text, 'Authorization: Bearer [SECRET_1]'); });
t('ipv4 but not localhost or versions', () => {
  assert.strictEqual(run('server 192.168.1.20 up').text, 'server [IP_1] up');
  assert.ok(!has(run('127.0.0.1 and v1.2.3.4 and 1.2.3.4.5'), 'IP'));
});
t('mac', () => { assert.strictEqual(run('aa:bb:cc:dd:ee:ff').text, '[MAC_1]'); });
t('vat', () => { assert.strictEqual(run('btw NL123456789B01').text, 'btw [VAT_1]'); });
t('dob only with context', () => {
  assert.strictEqual(run('Geboortedatum: 12-03-1990').text, 'Geboortedatum: [DOB_1]');
  assert.ok(!has(run('Meeting on 12-03-1990'), 'DOB'));
});
t('postcode off by default, on when enabled', () => {
  assert.ok(!has(run('Hoofdstraat 1, 1234 AB Utrecht'), 'POSTCODE'));
  assert.ok(has(run('Hoofdstraat 1, 1234 AB Utrecht', { disabled: { postcode: false } }), 'POSTCODE'));
});
t('disabled detector is skipped', () => { assert.strictEqual(run('a@b.nl', { disabled: { email: true } }).text, 'a@b.nl'); });
t('custom terms with labels, whole word, case insensitive', () => {
  const c = SFA.compileCustom('Acme BV => CLIENT\nProject Falcon', '');
  assert.strictEqual(c.errors.length, 0);
  const r = run('acme bv signed. Acmebv no. Project Falcon ok', { custom: c.rules });
  assert.strictEqual(r.text, '[CLIENT_1] signed. Acmebv no. [TERM_1] ok');
});
t('custom regex and bad regex reported', () => {
  const c = SFA.compileCustom('', 'INV-\\d{6} => INVOICE\n(unclosed');
  assert.strictEqual(c.errors.length, 1);
  assert.strictEqual(run('ref INV-123456', { custom: c.rules }).text, 'ref [INVOICE_1]');
});
t('empty matching regex rejected', () => { assert.strictEqual(SFA.compileCustom('', 'a*').errors.length, 1); });
t('custom term wins over built in', () => {
  const c = SFA.compileCustom('jan@acme.nl => BOSS', '');
  assert.strictEqual(run('mail jan@acme.nl', { custom: c.rules }).text, 'mail [BOSS_1]');
});
t('ignore list keeps a value', () => {
  const r = run('a@b.nl', { ignore: { 'EMAIL\u0000a@b.nl': true } });
  assert.strictEqual(r.text, 'a@b.nl');
});
t('state carries over and input state is not mutated', () => {
  const s0 = SFA.newState();
  const r1 = run('a@b.nl', { state: s0 });
  assert.strictEqual(SFA.stateSize(s0), 0);
  const r2 = run('c@d.nl and a@b.nl', { state: r1.state });
  assert.strictEqual(r2.text, '[EMAIL_2] and [EMAIL_1]');
});
t('restore round trip', () => {
  const src = 'Mail a@b.nl, call 06-12345678, key ' + AWS_EXAMPLE + '';
  const r = run(src);
  const back = SFA.restore('Sure: ' + r.text, r.state);
  assert.strictEqual(back.text, 'Sure: ' + src);
  assert.strictEqual(back.count, 3);
});
t('restore leaves unknown placeholders and reports them', () => {
  const back = SFA.restore('See [EMAIL_9] and [FOO_1]', SFA.newState());
  assert.strictEqual(back.text, 'See [EMAIL_9] and [FOO_1]');
  assert.strictEqual(back.missing.length, 2);
});
t('plain text without sensitive data is unchanged', () => {
  const s = 'Summarize this article about the 2026 AI Act, section 4.2 and page 12.';
  assert.strictEqual(run(s).text, s);
});
t('long text without matches is fast', () => {
  const s = ('lorem ipsum dolor sit amet '.repeat(10000));
  const t0 = Date.now(); run(s); assert.ok(Date.now() - t0 < 1500, 'took ' + (Date.now() - t0));
});
t('long unbroken blob is fast', () => {
  const s = 'A1b2'.repeat(40000) + '@';
  const t0 = Date.now(); run(s); assert.ok(Date.now() - t0 < 2000, 'took ' + (Date.now() - t0));
});

t('summary uses readable names', () => {
  const r = run('a@b.nl c@d.nl NL91ABNA0417164300 ' + AWS_EXAMPLE + '');
  assert.strictEqual(SFA.summarize(r.counts), '2 emails, 1 IBAN, 1 secret');
});

console.log('\n' + passed + ' passed, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
