// Standard, dependency-free i18n runtime for Meadeo Remote.
// BCP 47 locale tags, RFC 9110 Accept-Language negotiation,
// ECMA-402 Intl.PluralRules / Intl.NumberFormat / Intl.DateTimeFormat,
// and ICU MessageFormat-style placeholders and plurals.

export const SUPPORTED_LOCALES = ['zh-CN', 'en-US', 'ru-RU', 'kk-KZ'];
export const DEFAULT_LOCALE = 'zh-CN';

export function isSupportedLocale(locale) {
  return SUPPORTED_LOCALES.indexOf(locale) !== -1;
}

export function matchLocaleTag(tag) {
  const t = String(tag || '').trim().toLowerCase();
  if (!t) return null;
  if (t === 'zh' || t.indexOf('zh-') === 0) return 'zh-CN';
  if (t === 'en' || t.indexOf('en-') === 0) return 'en-US';
  if (t === 'ru' || t.indexOf('ru-') === 0) return 'ru-RU';
  if (t === 'kk' || t.indexOf('kk-') === 0) return 'kk-KZ';
  for (let i = 0; i < SUPPORTED_LOCALES.length; i++) {
    if (SUPPORTED_LOCALES[i].toLowerCase() === t) return SUPPORTED_LOCALES[i];
  }
  return null;
}

function matchTag(tag) {
  return matchLocaleTag(tag);
}

export function negotiateLocale(input, fallback) {
  const fallbackLocale = fallback && isSupportedLocale(fallback) ? fallback : DEFAULT_LOCALE;
  if (input == null || String(input).trim() === '') return fallbackLocale;
  if (Array.isArray(input)) {
    for (let i = 0; i < input.length; i++) {
      const hit = matchTag(input[i]);
      if (hit) return hit;
    }
    return fallbackLocale === DEFAULT_LOCALE ? 'en-US' : fallbackLocale;
  }
  const raw = String(input).trim();
  const single = matchTag(raw);
  if (single) return single;
  const parts = raw.split(',').map(function (part, idx) {
    const pieces = part.trim().split(';');
    let q = 1;
    for (let j = 1; j < pieces.length; j++) {
      const kv = pieces[j].trim().split('=');
      if (kv[0].toLowerCase() === 'q') {
        const parsed = parseFloat(kv[1]);
        q = Number.isFinite(parsed) ? parsed : 0;
      }
    }
    return { tag: pieces[0].trim(), q: q, idx: idx };
  }).filter(function (p) { return p.tag && p.tag !== '*' && p.q > 0; });
  parts.sort(function (a, b) { return b.q - a.q || a.idx - b.idx; });
  for (let i = 0; i < parts.length; i++) {
    const hit = matchTag(parts[i].tag);
    if (hit) return hit;
  }
  // Non-empty language list with no Chinese match: default international users to English
  return fallbackLocale === DEFAULT_LOCALE ? 'en-US' : fallbackLocale;
}

function formatNumber(value, locale) {
  const n = Number(value);
  if (!Number.isFinite(n)) return String(value);
  return new Intl.NumberFormat(locale).format(n);
}

function findMatchingBrace(text, start) {
  let depth = 0;
  for (let i = start; i < text.length; i++) {
    const ch = text.charAt(i);
    if (ch === '{') depth++;
    else if (ch === '}') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function parsePluralOptions(body) {
  const out = {};
  const re = /([a-zA-Z0-9_]+|=?\d+)\s*\{/g;
  let m;
  while ((m = re.exec(body)) !== null) {
    const openIdx = body.indexOf('{', m.index + m[1].length);
    const closeIdx = findMatchingBrace(body, openIdx);
    if (closeIdx < 0) break;
    out[m[1]] = body.slice(openIdx + 1, closeIdx);
    re.lastIndex = closeIdx + 1;
  }
  return out;
}

export function formatIcu(template, params, locale) {
  if (typeof template !== 'string') return String(template == null ? '' : template);
  const vars = params || {};
  const loc = locale || DEFAULT_LOCALE;
  let out = '';
  let i = 0;
  while (i < template.length) {
    const ch = template.charAt(i);
    if (ch !== '{') { out += ch; i++; continue; }
    if (template.charAt(i + 1) === '{') { out += '{'; i += 2; continue; }
    const end = findMatchingBrace(template, i);
    if (end < 0) { out += template.slice(i); break; }
    const inner = template.slice(i + 1, end).trim();
    const comma = inner.indexOf(',');
    if (comma < 0) {
      const val = vars[inner];
      out += val == null ? '{' + inner + '}' : String(val);
    } else {
      const name = inner.slice(0, comma).trim();
      const spec = inner.slice(comma + 1).trim();
      const val = vars[name];
      if (spec.indexOf('plural') === 0) {
        const rest = spec.slice('plural'.length).replace(/^\s+/, '').replace(/^,/, '').trim();
        const opts = parsePluralOptions(rest);
        const n = Number(val);
        let branch = opts['=' + n];
        if (branch === undefined) {
          let cat = 'other';
          try { cat = new Intl.PluralRules(loc).select(n); } catch (e) { cat = n === 1 ? 'one' : 'other'; }
          branch = opts[cat] !== undefined ? opts[cat] : opts.other;
        }
        if (branch !== undefined) {
          out += formatIcu(branch.replace(/#/g, formatNumber(n, loc)), vars, loc);
        } else if (val != null) {
          out += String(val);
        }
      } else if (spec.indexOf('number') === 0) {
        out += val == null ? '' : formatNumber(val, loc);
      } else {
        out += val == null ? '{' + name + '}' : String(val);
      }
    }
    i = end + 1;
  }
  return out;
}

export function createI18n(options) {
  const msgs = (options && options.messages) || {};
  let current = negotiateLocale(options && options.locale);

  function lookup(locale, key) {
    const dict = msgs[locale];
    if (!dict) return undefined;
    if (Object.prototype.hasOwnProperty.call(dict, key) && typeof dict[key] === 'string') return dict[key];
    const parts = String(key).split('.');
    let node = dict;
    for (let i = 0; i < parts.length; i++) {
      if (!node || typeof node !== 'object') return undefined;
      node = node[parts[i]];
    }
    return typeof node === 'string' ? node : undefined;
  }

  return {
    t: function (key, params) {
      let str = lookup(current, key);
      if (typeof str !== 'string') {
        for (let i = 0; i < SUPPORTED_LOCALES.length; i++) {
          const l = SUPPORTED_LOCALES[i];
          if (l === current) continue;
          str = lookup(l, key);
          if (typeof str === 'string') break;
        }
      }
      if (typeof str !== 'string') return String(key);
      return formatIcu(str, params, current);
    },
    getLocale: function () { return current; },
    setLocale: function (next) {
      current = negotiateLocale(next);
      return current;
    },
    formatDate: function (value, opts) {
      const d = value instanceof Date ? value : new Date(value);
      if (Number.isNaN(d.getTime())) return '—';
      return new Intl.DateTimeFormat(current, opts).format(d);
    }
  };
}
