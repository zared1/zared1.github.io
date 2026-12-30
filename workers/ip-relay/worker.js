// Cloudflare Worker: private relay for https://zared1.github.io/tools/ip-checker/
// The API keys exist only here, as encrypted secrets (ABUSEIPDB_KEY, VIRUSTOTAL_KEY).
// They are never sent to the browser, never logged and never written in this repository.
// Only two read-only lookups are possible:  GET /abuseipdb/<ip>   GET /virustotal/<ip>

const ALLOWED_ORIGINS = ['https://zared1.github.io'];

const V4 = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
const isIp = s => {
  if (V4.test(s)) return true;
  if (!/^[0-9a-f:]{3,39}$/i.test(s)) return false;
  try { new URL(`http://[${s}]/`); return true; } catch { return false; }
};
const pick = (o, keys) => Object.fromEntries(keys.map(k => [k, o?.[k]]));

// trim(): only the fields the page shows are passed on, never the raw upstream answer.
const SOURCES = {
  abuseipdb: {
    secret: 'ABUSEIPDB_KEY', header: 'Key', perMinute: 60,
    url: ip => `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`,
    trim: b => ({ data: pick(b.data, ['abuseConfidenceScore', 'totalReports', 'numDistinctUsers', 'lastReportedAt', 'countryCode', 'isp', 'domain', 'usageType', 'isTor', 'isWhitelisted']) })
  },
  virustotal: {
    secret: 'VIRUSTOTAL_KEY', header: 'x-apikey', perMinute: 5,
    url: ip => `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ip)}`,
    trim: b => {
      const a = b.data?.attributes;
      const flagged = Object.entries(a?.last_analysis_results || {}).filter(([, r]) => r.category === 'malicious').map(([n]) => [n, { category: 'malicious' }]);
      return { data: { attributes: { ...pick(a, ['last_analysis_stats', 'as_owner', 'asn', 'network', 'country', 'reputation']), last_analysis_results: Object.fromEntries(flagged) } } };
    }
  }
};

// Best-effort limit per visitor and minute, kept in memory only
const hits = new Map();
const allowed = (key, max) => {
  const now = Date.now();
  if (hits.size > 5000) hits.clear();
  const recent = (hits.get(key) || []).filter(t => now - t < 60000);
  if (recent.length >= max) return false;
  recent.push(now);
  hits.set(key, recent);
  return true;
};

export default {
  async fetch(request, env) {
    const origin = request.headers.get('Origin');
    if (!ALLOWED_ORIGINS.includes(origin)) return new Response('Forbidden', { status: 403 });

    const headers = {
      'Access-Control-Allow-Origin': origin,
      'Access-Control-Allow-Methods': 'GET',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Vary': 'Origin'
    };
    const reply = (status, body) => Response.json(body, { status, headers });

    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers });
    if (request.method !== 'GET') return reply(405, { error: 'GET only' });

    const [, name, rawIp, extra] = new URL(request.url).pathname.split('/');
    const source = Object.hasOwn(SOURCES, name) ? SOURCES[name] : null;
    if (!source) return reply(404, { error: 'Unknown source' });
    let ip;
    try { ip = decodeURIComponent(rawIp || ''); } catch { ip = ''; }
    if (extra !== undefined || !isIp(ip)) return reply(400, { error: 'Bad IP' });
    if (!env[source.secret]) return reply(503, { error: 'Source not configured' });

    const visitor = request.headers.get('CF-Connecting-IP') || 'unknown';
    if (!allowed(`${name}|${visitor}`, source.perMinute)) return reply(429, { error: 'Too many lookups' });

    try {
      const res = await fetch(source.url(ip), { headers: { [source.header]: env[source.secret], Accept: 'application/json' }, redirect: 'manual' });
      if (res.status === 429) return reply(429, { error: 'Quota reached' });
      if (!res.ok) return reply(res.status === 401 || res.status === 403 ? 503 : 502, { error: 'Source refused the lookup' });
      return reply(200, source.trim(await res.json()));
    } catch { return reply(502, { error: 'Source unreachable' }); }
  }
};
