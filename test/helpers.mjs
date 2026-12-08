// Test helpers: an in-memory DNS resolver with the same interface as
// createResolver() from public/lib/dns.js.

/**
 * zone: { 'name': { MX: ['10 mx.example.'], TXT: ['v=spf1 ...'], NS: [...], CNAME: 'target' } }
 * A name that is absent from the zone returns NXDOMAIN; a present name with
 * no records of the asked type returns NOERROR with no answers.
 * opts.fail: Set of "name|TYPE" (or "name") that return a resolver ERROR.
 */
export function mockResolver(zone, opts = {}) {
  const fail = opts.fail || new Set();
  const calls = [];
  const lower = Object.fromEntries(Object.entries(zone).map(([k, v]) => [k.toLowerCase(), v]));

  function lookup(name, type, answers, depth = 0) {
    const entry = lower[name];
    if (!entry) return depth === 0 ? 'NXDOMAIN' : 'NOERROR';
    if (entry.CNAME && type !== 'CNAME' && depth < 5) {
      answers.push({ name, type: 'CNAME', ttl: 300, data: `${entry.CNAME}.` });
      return lookup(entry.CNAME.toLowerCase(), type, answers, depth + 1);
    }
    for (const data of entry[type] || []) answers.push({ name, type, ttl: 300, data });
    return 'NOERROR';
  }

  return {
    calls,
    get queryCount() {
      return calls.length;
    },
    async query(rawName, type) {
      const name = String(rawName).toLowerCase().replace(/\.$/, '');
      calls.push(`${name}|${type}`);
      if (fail.has(`${name}|${type}`) || fail.has(name)) {
        return { name, type, status: 'ERROR', rcode: -1, answers: [], resolver: null, error: 'mock failure' };
      }
      const answers = [];
      const status = lookup(name, type, answers);
      return { name, type, status, rcode: status === 'NXDOMAIN' ? 3 : 0, answers, resolver: 'mock', error: null };
    },
  };
}

/** Minimal fetch Response stand-in. */
export function jsonResponse(body, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    async json() {
      return body;
    },
  };
}
