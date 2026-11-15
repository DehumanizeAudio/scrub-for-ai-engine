# Scrub for AI engine

The detection engine behind [Scrub for AI](https://dehumanize.eu/scrub-for-ai/), a browser extension that replaces personal data and secrets in text with numbered placeholders before you paste it into an AI chat, and puts the real values back in the answer.

This repository holds the engine exactly as it ships: one JavaScript file with no dependencies, no browser APIs and no network access. It is public so you can read what the extension looks for, run it on your own text and report what it misses.

You can try it without installing anything at [dehumanize.eu/scrub](https://dehumanize.eu/scrub/). That page runs this same file in your browser.

## Example

```js
const SFA = require('./sfa-engine.js');

const first = SFA.scrub('Mail sara@example.com, pay NL91 ABNA 0417 1643 00.');
console.log(first.text);
// Mail [EMAIL_1], pay [IBAN_1].

const answer = 'I will write to [EMAIL_1] about [IBAN_1].';
console.log(SFA.restore(answer, first.state).text);
// I will write to sara@example.com about NL91 ABNA 0417 1643 00.
```

The same value always gets the same placeholder, so the AI can still follow who is who. Pass the state back in to keep the numbering across several texts:

```js
const next = SFA.scrub('Also copy sara@example.com and joe@example.org.', { state: first.state });
console.log(next.text);
// Also copy [EMAIL_1] and [EMAIL_2].
```

## What it finds

| Detector | Placeholder | What it matches | Default |
| --- | --- | --- | --- |
| `privatekey` | `[KEY_1]` | Private key blocks | on |
| `urlcred` | `[CRED_1]` | Passwords inside URLs | on |
| `vendortoken` | `[SECRET_1]` | API keys and tokens with a known shape: AWS, GitHub, GitLab, Stripe, OpenAI, Anthropic, Google, Slack, SendGrid, npm, Twilio and JWTs | on |
| `bearer` | `[SECRET_1]` | Bearer tokens | on |
| `assignment` | `[SECRET_1]` | Passwords and secrets in `key=value` or `key: value` text | on |
| `iban` | `[IBAN_1]` | IBAN bank accounts, checked with mod 97 | on |
| `card` | `[CARD_1]` | Payment card numbers, checked with Luhn | on |
| `email` | `[EMAIL_1]` | Email addresses | on |
| `vat` | `[VAT_1]` | Dutch VAT numbers | on |
| `bsn` | `[BSN_1]` | Dutch BSN, only after the word BSN and checked with the 11 test | on |
| `dob` | `[DOB_1]` | Dates of birth, only after words such as "date of birth" or "geboren" | on |
| `phone` | `[PHONE_1]` | Phone numbers | on |
| `ip` | `[IP_1]` | IPv4 and IPv6 addresses | on |
| `mac` | `[MAC_1]` | MAC addresses | on |
| `postcode` | `[POSTCODE_1]` | Dutch postcodes | off |

The postcode detector is off by default because text such as "2026 AI" looks like a Dutch postcode.

## What it does not find

The engine matches patterns. It does not understand meaning.

1. Names of people, companies, streets and places are not recognised, unless you add them as your own terms (see below).
2. A secret with no recognisable shape and no telling word such as "password" or "token" in front of it will pass through.
3. Text longer than 300,000 characters is cut off at that length. The result then has `truncated: true`.

Treat it as a safety net, not as a guarantee, and read the result before you paste it.

## Your own terms and patterns

```js
const { rules, errors } = SFA.compileCustom('Acme BV => CLIENT', '');
console.log(SFA.scrub('Contract with Acme BV.', { custom: rules }).text);
// Contract with [CLIENT_1].
```

The first argument takes one term per line, optionally followed by `=> LABEL`. The second takes one regular expression per line in the same way. Lines that cannot be used are reported in `errors`.

## API

`SFA.scrub(text, options)` returns `{ text, segments, items, counts, state, truncated }`. It never changes the state you pass in.

| Option | Meaning |
| --- | --- |
| `state` | The state of an earlier call, to keep placeholders consistent |
| `disabled` | An object such as `{ phone: true }` to switch a detector off, or `{ postcode: false }` to switch one on |
| `custom` | Rules from `compileCustom` |
| `ignore` | Values to leave alone, keyed as type, a NUL character, then the value |

`SFA.restore(text, state)` returns `{ text, count, missing }`. Placeholders that are not in the state are left as they are and listed in `missing`.

Also exported: `DETECTORS`, `detectorById(id)`, `compileCustom(terms, patterns)`, `newState()`, `cloneState(state)`, `stateSize(state)`, `summarize(counts)` and `MAX_CHARS`.

## In a browser

```html
<script src="sfa-engine.js"></script>
<script>
  const result = SFA.scrub(document.querySelector('textarea').value);
</script>
```

## On the command line

`cli.js` reads standard input and writes standard output, which is handy for logs.

```sh
node cli.js scrub --map map.json < app.log > app.scrubbed.log
node cli.js restore --map map.json < answer.txt > answer.restored.txt
```

The map file holds the real values next to their placeholders. Keep it as private as the original text, and delete it when you are done. Without `--map` nothing is saved and the text cannot be restored.

## Tests

```sh
npm test
```

The tests need Node 18 or newer and nothing else.

## How this relates to the extension

`sfa-engine.js` is byte for byte the file `lib/sfa-engine.js` in the published extension and the file that [dehumanize.eu/scrub](https://dehumanize.eu/scrub/) loads.

| Extension version | SHA-256 of `sfa-engine.js` |
| --- | --- |
| 1.1.0 | `c313fc1e4ef55094514e2236306ea61d46e6e27988df10b1c52e0d906f1a6c85` |

You can check this yourself: download [dehumanize.eu/assets/sfa-engine.js](https://dehumanize.eu/assets/sfa-engine.js) and compare the checksum.

The rest of the extension, such as the popup, Paste Guard and the file scrubber, is not in this repository.

## Reporting a miss

If the engine misses something it should catch, or replaces something it should leave alone, please open an issue with a short example. Use made up values, never real personal data or working keys.

For anything you would rather not post in public, write to support@dehumanize.eu.

## Licence

MIT. See [LICENSE](LICENSE).
