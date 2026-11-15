// Scrub for AI: detection engine. Pure functions, no browser APIs and no network.
// Works in a page, in the service worker (importScripts) and in Node (tests).
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.SFA = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var MAX_CHARS = 300000;

  // ---------- validators ----------
  function digitsOf(s) { return s.replace(/\D/g, ''); }

  function luhn(num) {
    var sum = 0, alt = false;
    for (var i = num.length - 1; i >= 0; i--) {
      var n = num.charCodeAt(i) - 48;
      if (alt) { n *= 2; if (n > 9) n -= 9; }
      sum += n; alt = !alt;
    }
    return sum % 10 === 0;
  }

  function mod97(iban) {
    var s = iban.slice(4) + iban.slice(0, 4);
    var rem = 0;
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      var v = c >= 65 ? c - 55 : c - 48;
      rem = (v > 9 ? rem * 100 + v : rem * 10 + v) % 97;
    }
    return rem === 1;
  }

  // Dutch "11-proef" for a BSN.
  function bsn11(d) {
    if (!/^\d{9}$/.test(d)) return false;
    var sum = 0;
    for (var i = 0; i < 8; i++) sum += (9 - i) * (d.charCodeAt(i) - 48);
    sum -= (d.charCodeAt(8) - 48);
    return sum % 11 === 0;
  }

  function ibanTrim(s) {
    // Over-capture is possible when an IBAN is followed by a 4 letter word; trim groups until valid.
    while (s.length >= 15) {
      if (mod97(s.replace(/ /g, ''))) return s.length;
      var t = s.replace(/ ?[A-Z0-9]{1,4}$/, '');
      if (t.length === s.length) return null;
      s = t;
    }
    return null;
  }

  var PLACEHOLDER_LIKE = /^[\[<{$%(]/;
  var NOT_A_SECRET = /^(?:null|none|nil|true|false|undefined|required|optional|string|number|bearer|basic|example|changeme|your[-_a-z]*|xxx+|redacted)$/i;

  // ---------- built in detectors ----------
  // priority: lower wins when two matches overlap. group: capture group that holds the sensitive part.
  var DETECTORS = [
    { id: 'privatekey', type: 'KEY', label: 'Private key blocks', group: 'Secrets', on: true, priority: 1,
      re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/g },

    { id: 'urlcred', type: 'CRED', label: 'Passwords inside URLs', group: 'Secrets', on: true, priority: 2,
      re: /\b[a-z][a-z0-9+.-]*:\/\/([^\s:@\/]+:[^\s@\/]+)@[^\s\/]+/gi, grp: 1 },

    { id: 'vendortoken', type: 'SECRET', label: 'API keys and tokens (AWS, GitHub, Stripe, OpenAI, Anthropic, Google, Slack, JWT, ...)', group: 'Secrets', on: true, priority: 3,
      re: new RegExp([
        '\\b(?:AKIA|ASIA)[0-9A-Z]{16}\\b',
        '\\bgh[pousr]_[A-Za-z0-9]{36,}\\b',
        '\\bgithub_pat_[A-Za-z0-9_]{40,}\\b',
        '\\bxox[abprs]-[A-Za-z0-9-]{10,}\\b',
        '\\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\\b',
        '\\bAIza[0-9A-Za-z_-]{35}\\b',
        '\\bsk-ant-[A-Za-z0-9_-]{20,}',
        '\\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}',
        '\\beyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}',
        '\\bSG\\.[A-Za-z0-9_-]{16,}\\.[A-Za-z0-9_-]{16,}',
        '\\bnpm_[A-Za-z0-9]{36}\\b',
        '\\bglpat-[A-Za-z0-9_-]{20,}',
        '\\bSK[0-9a-f]{32}\\b'
      ].join('|'), 'g') },

    { id: 'bearer', type: 'SECRET', label: 'Bearer tokens', group: 'Secrets', on: true, priority: 4,
      re: /\bBearer\s+([A-Za-z0-9._~+\/-]{16,}=*)/g, grp: 1 },

    { id: 'assignment', type: 'SECRET', label: 'Passwords and secrets in key=value text', group: 'Secrets', on: true, priority: 5,
      re: /\b[A-Za-z0-9_.-]{0,40}(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret)[A-Za-z0-9_.-]{0,20}["']?\s*[:=]\s*["']?([^\s"',;&]{6,200})/gi,
      grp: 1,
      validate: function (v) {
        if (PLACEHOLDER_LIKE.test(v) || /[()]/.test(v) || NOT_A_SECRET.test(v)) return false;
        if (/^[*x•.#-]+$/i.test(v)) return false;
        if (/^process\.env|^os\.environ|^env\./i.test(v)) return false;
        return true;
      } },

    { id: 'iban', type: 'IBAN', label: 'IBAN bank accounts', group: 'Personal data', on: true, priority: 6,
      re: /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b/g,
      refine: ibanTrim },

    { id: 'card', type: 'CARD', label: 'Payment card numbers (Luhn checked)', group: 'Personal data', on: true, priority: 7,
      re: /(?<![\w.-])(?:\d[ -]?){12,18}\d(?![\w-])/g,
      validate: function (v) {
        var d = digitsOf(v);
        return d.length >= 13 && d.length <= 19 && /^[2-6]/.test(d) && luhn(d);
      } },

    { id: 'email', type: 'EMAIL', label: 'Email addresses', group: 'Personal data', on: true, priority: 8,
      re: /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/g,
      norm: function (v) { return v.toLowerCase(); } },

    { id: 'vat', type: 'VAT', label: 'Dutch VAT numbers (btw-nummer)', group: 'Personal data', on: true, priority: 9,
      re: /\bNL\d{9}B\d{2}\b/g },

    { id: 'bsn', type: 'BSN', label: 'BSN (only after the word BSN, 11 check)', group: 'Personal data', on: true, priority: 10,
      re: /\b(?:bsn|burgerservicenummer|sofi(?:nummer)?)\b[^\d\n]{0,20}(\d{9})\b/gi, grp: 1,
      validate: function (v) { return bsn11(v); } },

    { id: 'dob', type: 'DOB', label: 'Dates of birth (only after "date of birth", "geboren", ...)', group: 'Personal data', on: true, priority: 11,
      re: /\b(?:geboortedatum|geboren(?: op)?|date of birth|birth ?date|dob|d\.o\.b\.?)\b[^\d\n]{0,15}(\d{1,2}[-\/. ]\d{1,2}[-\/. ]\d{2,4}|\d{4}-\d{2}-\d{2})/gi, grp: 1 },

    { id: 'phone', type: 'PHONE', label: 'Phone numbers', group: 'Personal data', on: true, priority: 12,
      re: new RegExp([
        '(?<![\\w.+])(?:\\+|00)\\d{1,3}[\\s.-]?(?:\\(0\\)[\\s.-]?)?\\d(?:[\\s.-]?\\d){6,11}(?!\\w)',
        '(?<![\\w.+\\/-])0\\d{1,3}[\\s.-]\\d{2,4}(?:[\\s.-]\\d{2,4}){1,3}(?!\\w)',
        '(?<![\\w.+\\/-])0\\d{1,3}[\\s.-]\\d{6,9}(?!\\w)',
        '(?<![\\w.+\\/-])0[1-9]\\d{8}(?!\\w)',
        '(?<![\\w.])(?:\\(\\d{3}\\)\\s?|\\d{3}[-.\\s])\\d{3}[-.\\s]\\d{4}(?!\\w)'
      ].join('|'), 'g'),
      validate: function (v) { var n = digitsOf(v).length; return n >= 9 && n <= 15; } },

    { id: 'ip', type: 'IP', label: 'IP addresses (IPv4 and IPv6)', group: 'Network', on: true, priority: 13,
      re: /(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w]|\.\d)|\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\b/g,
      validate: function (v) { return !/^(?:127\.|0\.0\.0\.0$|255\.255\.255\.255$)/.test(v); } },

    { id: 'mac', type: 'MAC', label: 'MAC addresses', group: 'Network', on: true, priority: 14,
      re: /\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g },

    { id: 'postcode', type: 'POSTCODE', label: 'Dutch postcodes (off by default: "2026 AI" looks like one)', group: 'Personal data', on: false, priority: 15,
      re: /\b[1-9]\d{3} ?(?!SS|SD|SA)[A-Z]{2}\b/g }
  ];

  function detectorById(id) {
    for (var i = 0; i < DETECTORS.length; i++) if (DETECTORS[i].id === id) return DETECTORS[i];
    return null;
  }

  // ---------- custom rules (terms and regexes) ----------
  function cleanLabel(l) {
    l = String(l || '').toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^_+|_+$/g, '');
    if (!l || /^\d/.test(l)) return '';
    return l.slice(0, 16);
  }
  function escapeRe(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

  // termsText: one per line, "Acme BV" or "Acme BV => CLIENT". regexText: "pattern" or "pattern => LABEL".
  function compileCustom(termsText, regexText) {
    var rules = [], errors = [];
    String(termsText || '').split(/\r?\n/).forEach(function (line, i) {
      line = line.trim();
      if (!line || line.charAt(0) === '#') return;
      var parts = line.split('=>');
      var term = parts[0].trim();
      if (!term) return;
      var label = cleanLabel(parts[1]) || 'TERM';
      try {
        rules.push({ id: 'term' + i, type: label, priority: 0, custom: true,
          re: new RegExp('(?<![\\p{L}\\p{N}])' + escapeRe(term) + '(?![\\p{L}\\p{N}])', 'giu'),
          norm: function (v) { return v.toLowerCase(); } });
      } catch (e) { errors.push('Term "' + term + '": ' + e.message); }
    });
    String(regexText || '').split(/\r?\n/).forEach(function (line, i) {
      line = line.trim();
      if (!line || line.charAt(0) === '#') return;
      var idx = line.lastIndexOf('=>');
      var pat = idx === -1 ? line : line.slice(0, idx).trim();
      var label = idx === -1 ? 'CUSTOM' : (cleanLabel(line.slice(idx + 2)) || 'CUSTOM');
      if (!pat) return;
      try {
        var re = new RegExp(pat, 'g');
        if (re.test('')) { errors.push('Pattern "' + pat + '" matches empty text and was skipped.'); return; }
        rules.push({ id: 'rx' + i, type: label, priority: 0, custom: true, re: new RegExp(pat, 'g') });
      } catch (e) { errors.push('Pattern "' + pat + '": ' + e.message); }
    });
    return { rules: rules, errors: errors };
  }

  // ---------- state (placeholder map) ----------
  function newState() { return { items: {}, byValue: {}, counters: {} }; }
  function cloneState(s) {
    s = s || newState();
    return { items: Object.assign({}, s.items), byValue: Object.assign({}, s.byValue), counters: Object.assign({}, s.counters) };
  }
  function stateSize(s) { return s && s.items ? Object.keys(s.items).length : 0; }

  // ---------- scrub ----------
  // opts: { disabled: {id:true}, custom: [rules], ignore: {"TYPE\0value": true}, state }
  // Returns { text, segments, items, counts, state } and never changes opts.state.
  function scrub(input, opts) {
    opts = opts || {};
    var text = String(input == null ? '' : input);
    var truncated = false;
    if (text.length > MAX_CHARS) { text = text.slice(0, MAX_CHARS); truncated = true; }
    var disabled = opts.disabled || {};
    var ignore = opts.ignore || {};
    var state = cloneState(opts.state);
    var rules = [];
    DETECTORS.forEach(function (d) {
      var off = Object.prototype.hasOwnProperty.call(disabled, d.id) ? disabled[d.id] : !d.on;
      if (!off) rules.push(d);
    });
    (opts.custom || []).forEach(function (r) { rules.push(r); });

    var cands = [];
    rules.forEach(function (d) {
      var re = new RegExp(d.re.source, d.re.flags.indexOf('d') === -1 ? d.re.flags + 'd' : d.re.flags);
      var m, guard = 0;
      while ((m = re.exec(text)) !== null && guard++ < 20000) {
        if (m[0] === '') { re.lastIndex++; continue; }
        var start, end, val;
        if (d.grp) {
          if (!m.indices || !m.indices[d.grp]) continue;
          start = m.indices[d.grp][0]; end = m.indices[d.grp][1]; val = m[d.grp];
        } else { start = m.index; end = m.index + m[0].length; val = m[0]; }
        if (d.refine) {
          var keep = d.refine(val);
          if (keep == null) continue;
          val = val.slice(0, keep); end = start + keep;
          re.lastIndex = end;
        }
        if (d.validate && !d.validate(val)) continue;
        cands.push({ start: start, end: end, val: val, d: d });
      }
    });

    cands.sort(function (a, b) {
      if (a.d.priority !== b.d.priority) return a.d.priority - b.d.priority;
      return (b.end - b.start) - (a.end - a.start);
    });
    var taken = [];
    cands.forEach(function (c) {
      for (var i = 0; i < taken.length; i++) {
        if (c.start < taken[i].end && c.end > taken[i].start) return;
      }
      taken.push(c);
    });
    taken.sort(function (a, b) { return a.start - b.start; });

    var segments = [], items = [], counts = {}, out = '', pos = 0;
    taken.forEach(function (c) {
      var type = c.d.type;
      var key = type + '\u0000' + (c.d.norm ? c.d.norm(c.val) : c.val);
      if (ignore[key]) return;
      var ph = state.byValue[key];
      if (!ph) {
        state.counters[type] = (state.counters[type] || 0) + 1;
        ph = '[' + type + '_' + state.counters[type] + ']';
        state.byValue[key] = ph;
        state.items[ph] = c.val;
      }
      if (c.start > pos) { var t = text.slice(pos, c.start); out += t; segments.push({ t: 'text', v: t }); }
      out += ph;
      segments.push({ t: 'ph', ph: ph, type: type, value: c.val, key: key });
      items.push({ ph: ph, type: type, value: c.val, key: key });
      counts[type] = (counts[type] || 0) + 1;
      pos = c.end;
    });
    if (pos < text.length) { var tail = text.slice(pos); out += tail; segments.push({ t: 'text', v: tail }); }
    return { text: out, segments: segments, items: items, counts: counts, state: state, truncated: truncated };
  }

  // ---------- restore ----------
  var PH_RE = /\[[A-Z][A-Z0-9_]*_\d+\]/g;
  function restore(input, state) {
    var text = String(input == null ? '' : input);
    var items = (state && state.items) || {};
    var count = 0, missing = {};
    var out = text.replace(PH_RE, function (m) {
      if (Object.prototype.hasOwnProperty.call(items, m)) { count++; return items[m]; }
      missing[m] = true;
      return m;
    });
    return { text: out, count: count, missing: Object.keys(missing) };
  }

  var NAMES = {
    EMAIL: ['email', 'emails'], PHONE: ['phone number', 'phone numbers'], IBAN: ['IBAN', 'IBANs'],
    CARD: ['card number', 'card numbers'], SECRET: ['secret', 'secrets'], KEY: ['private key', 'private keys'],
    CRED: ['URL password', 'URL passwords'], IP: ['IP address', 'IP addresses'], MAC: ['MAC address', 'MAC addresses'],
    BSN: ['BSN', 'BSNs'], VAT: ['VAT number', 'VAT numbers'], DOB: ['birth date', 'birth dates'],
    POSTCODE: ['postcode', 'postcodes']
  };

  function summarize(counts) {
    var parts = [];
    Object.keys(counts).forEach(function (k) {
      var n = counts[k];
      var nm = NAMES[k];
      var word = nm ? nm[n === 1 ? 0 : 1] : (k.toLowerCase().replace(/_/g, ' ') + (n === 1 ? '' : 's'));
      parts.push(n + ' ' + word);
    });
    return parts.join(', ');
  }

  return {
    DETECTORS: DETECTORS, detectorById: detectorById, compileCustom: compileCustom,
    newState: newState, cloneState: cloneState, stateSize: stateSize,
    scrub: scrub, restore: restore, summarize: summarize, MAX_CHARS: MAX_CHARS,
    _v: { luhn: luhn, mod97: mod97, bsn11: bsn11 }
  };
});
