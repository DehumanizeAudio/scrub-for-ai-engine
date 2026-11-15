#!/usr/bin/env node
// Command line use of the Scrub for AI engine. Reads text from standard input, writes to standard output.
//
//   node cli.js scrub   [--map map.json] < input.txt > scrubbed.txt
//   node cli.js restore  --map map.json  < answer.txt > restored.txt
//
// The map file holds the real values next to their placeholders, so treat it like the original text.
'use strict';

const fs = require('fs');
const SFA = require('./sfa-engine.js');

function usage(code) {
  process.stderr.write([
    'Usage:',
    '  node cli.js scrub   [--map map.json] < input.txt > scrubbed.txt',
    '  node cli.js restore  --map map.json  < answer.txt > restored.txt',
    '',
    'scrub    replaces personal data and secrets with numbered placeholders.',
    '         With --map the placeholders are saved, and an existing map is continued,',
    '         so the same value keeps the same placeholder across files.',
    'restore  puts the real values back, using the map written by scrub.',
    ''
  ].join('\n'));
  process.exit(code);
}

function readMap(file) {
  if (!file || !fs.existsSync(file)) return SFA.newState();
  const state = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (!state || typeof state.items !== 'object') throw new Error(file + ' is not a map written by this tool');
  return { items: state.items || {}, byValue: state.byValue || {}, counters: state.counters || {} };
}

function main(argv) {
  const command = argv[0];
  if (command === '--help' || command === '-h') usage(0);
  if (command !== 'scrub' && command !== 'restore') usage(2);
  const at = argv.indexOf('--map');
  const mapFile = at === -1 ? '' : argv[at + 1];
  if (at !== -1 && !mapFile) usage(2);
  if (command === 'restore' && !mapFile) usage(2);

  const input = fs.readFileSync(0, 'utf8');
  if (command === 'scrub') {
    const result = SFA.scrub(input, { state: readMap(mapFile) });
    if (result.truncated) {
      process.stderr.write('Input is longer than ' + SFA.MAX_CHARS + ' characters. Nothing was written, split the input first.\n');
      process.exit(1);
    }
    if (mapFile) fs.writeFileSync(mapFile, JSON.stringify(result.state, null, 2) + '\n', { mode: 0o600 });
    process.stdout.write(result.text);
    process.stderr.write((SFA.summarize(result.counts) || 'nothing') + ' replaced\n');
  } else {
    if (!fs.existsSync(mapFile)) { process.stderr.write('Map file not found: ' + mapFile + '\n'); process.exit(1); }
    const result = SFA.restore(input, readMap(mapFile));
    process.stdout.write(result.text);
    process.stderr.write(result.count + ' placeholders restored' + (result.missing.length ? ', not in the map: ' + result.missing.join(' ') : '') + '\n');
  }
}

try { main(process.argv.slice(2)); } catch (e) { process.stderr.write(e.message + '\n'); process.exit(1); }
