// DNS-over-HTTPS (JSON) resolver with timeout, fallback and caching.
// Pure module: the fetch implementation is injected, so it runs in browsers,
// in Node >= 20 (global fetch) and in unit tests (mock fetch).

import { DOH_ENDPOINTS, DNS_TIMEOUT_MS } from './config.js';

export const RR_TYPES = { A: 1, NS: 2, CNAME: 5, SOA: 6, MX: 15, TXT: 16, AAAA: 28 };
const TYPE_NAMES = Object.fromEntries(Object.entries(RR_TYPES).map(([k, v]) => [v, k]));

const RCODES = {
  0: 'NOERROR',
  1: 'FORMERR',
  2: 'SERVFAIL',
  3: 'NXDOMAIN',
  4: 'NOTIMP',
  5: 'REFUSED',
};

/**
 * DoH JSON TXT data comes in two shapes:
 *   Cloudflare: "\"v=spf1 include:a\" \"nd more\""  (quoted, split strings)
 *   Google:     "v=spf1 include:and more"          (already joined)
 * Long TXT records are split into 255-byte strings that must be joined
 * WITHOUT a separator (RFC 7208 section 3.3).
 */
export function normalizeTxt(data) {
  if (typeof data !== 'string') return '';
  const s = data.trim();
  if (!s.startsWith('"')) return s;
  let out = '';
  let i = 0;
  while (i < s.length) {
    if (s[i] !== '"') {
      i += 1;
      continue;
    }
    i += 1;
    while (i < s.length && s[i] !== '"') {
      if (s[i] === '\\' && i + 1 < s.length) {
        const rest = s.slice(i + 1, i + 4);
        if (/^\d{3}$/.test(rest)) {
          out += String.fromCharCode(Number(rest));
          i += 4;
        } else {
          out += s[i + 1];
          i += 2;
        }
      } else {
        out += s[i];
        i += 1;
      }
    }
    i += 1; // closing quote
  }
  return out;
}

function stripDot(name) {
  return typeof name === 'string' ? name.replace(/\.$/, '').toLowerCase() : '';
}

/** Convert a raw DoH JSON body into our result shape. */
export function parseDohJson(body, name, type, resolverId) {
  const rcode = Number(body?.Status);
  const status = RCODES[rcode] || `RCODE${rcode}`;
  const answers = (Array.isArray(body?.Answer) ? body.Answer : []).map((a) => {
    const t = TYPE_NAMES[a.type] || String(a.type);
    const data = t === 'TXT' ? normalizeTxt(a.data) : String(a.data ?? '').trim();
    return { name: stripDot(a.name), type: t, ttl: a.TTL, data };
  });
  return { name, type, status, rcode, answers, resolver: resolverId, error: null };
}

/**
 * Create a resolver.
 * @param {object} [opts]
 * @param {typeof fetch} [opts.fetchImpl]
 * @param {Array} [opts.endpoints]
 * @param {number} [opts.timeoutMs]
 */
export function createResolver(opts = {}) {
  const fetchImpl = opts.fetchImpl || globalThis.fetch?.bind(globalThis);
  const endpoints = opts.endpoints || DOH_ENDPOINTS;
  const timeoutMs = opts.timeoutMs ?? DNS_TIMEOUT_MS;
  const cache = new Map();
  let queryCount = 0;

  async function queryEndpoint(ep, name, type) {
    const url = `${ep.url}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
    const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    let timer;
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => {
        reject(new Error(`timeout after ${timeoutMs} ms`));
        ctrl?.abort();
      }, timeoutMs);
    });
    try {
      const res = await Promise.race([
        fetchImpl(url, { headers: ep.headers || {}, signal: ctrl?.signal, credentials: 'omit', referrerPolicy: 'no-referrer' }),
        timeout,
      ]);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const body = await Promise.race([res.json(), timeout]);
      return parseDohJson(body, name, type, ep.id);
    } finally {
      clearTimeout(timer);
    }
  }

  async function doQuery(name, type) {
    const errors = [];
    for (const ep of endpoints) {
      try {
        queryCount += 1;
        const result = await queryEndpoint(ep, name, type);
        // SERVFAIL / REFUSED are resolver-side problems: try the next one.
        if (result.rcode === 2 || result.rcode === 5) {
          errors.push(`${ep.id}: ${result.status}`);
          continue;
        }
        return result;
      } catch (err) {
        errors.push(`${ep.id}: ${err?.message || err}`);
      }
    }
    return {
      name,
      type,
      status: 'ERROR',
      rcode: -1,
      answers: [],
      resolver: null,
      error: errors.join('; ') || 'no resolver available',
    };
  }

  function query(name, type) {
    const key = `${stripDot(name)}|${type}`;
    if (!cache.has(key)) cache.set(key, doQuery(stripDot(name), type));
    return cache.get(key);
  }

  return {
    query,
    get queryCount() {
      return queryCount;
    },
  };
}

/** TXT strings of the queried name (CNAME targets included, CNAME rows skipped). */
export function txtRecords(result) {
  return (result?.answers || []).filter((a) => a.type === 'TXT').map((a) => a.data);
}

/** CNAME targets seen while resolving (useful as provider hints for DKIM). */
export function cnameTargets(result) {
  return (result?.answers || []).filter((a) => a.type === 'CNAME').map((a) => stripDot(a.data));
}

/** Parse MX answers into [{priority, host}] sorted by priority. */
export function mxRecords(result) {
  return (result?.answers || [])
    .filter((a) => a.type === 'MX')
    .map((a) => {
      const m = a.data.match(/^(\d+)\s+(\S+)$/);
      return m ? { priority: Number(m[1]), host: stripDot(m[2]) } : null;
    })
    .filter(Boolean)
    .sort((a, b) => a.priority - b.priority || a.host.localeCompare(b.host));
}

export function isFailure(result) {
  return !result || result.status === 'ERROR' || result.rcode === 2 || result.rcode === 5;
}
