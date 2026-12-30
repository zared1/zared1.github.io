// Cloudflare Worker: relay for https://zared1.github.io/tools/ip-checker/
// AbuseIPDB and VirusTotal do not accept calls from web pages, so the page calls this instead.
// It stores and logs nothing: the visitor's own API key is passed on with each lookup.
// Only two read-only lookups are possible:  GET /abuseipdb/<ip>   GET /virustotal/<ip>

const ALLOWED_ORIGINS = ['https://zared1.github.io'];

const V4 = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
const isIp = s => {
  if (V4.test(s)) return true;
  if (!/^[0-9a-f:]{3,39}$/i.test(s)) return false;
  try { new URL(`http://[${s}]/`); return true; } catch { return false; }
};

export default {
  async fetch(request) {
    const origin = request.headers.get('Origin');
    if (!ALLOWED_ORIGINS.includes(origin)) return new Response('Forbidden', { status: 403 });

    const cors = {
      'Access-Control-Allow-Origin': origin,
      'Access-Control-Allow-Methods': 'GET',
      'Access-Control-Allow-Headers': 'X-Api-Key',
      'Access-Control-Max-Age': '86400',
      'Cache-Control': 'no-store',
      'Vary': 'Origin'
    };
    const fail = (status, error) => Response.json({ error }, { status, headers: cors });

    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    if (request.method !== 'GET') return fail(405, 'GET only');

    const [, source, rawIp, extra] = new URL(request.url).pathname.split('/');
    let ip;
    try { ip = decodeURIComponent(rawIp || ''); } catch { return fail(400, 'Bad IP'); }
    if (extra !== undefined || !isIp(ip)) return fail(400, 'Bad IP');

    const key = request.headers.get('X-Api-Key');
    if (!key) return fail(401, 'Missing API key');

    let url, headers;
    if (source === 'abuseipdb') {
      url = `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`;
      headers = { Key: key, Accept: 'application/json' };
    } else if (source === 'virustotal') {
      url = `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ip)}`;
      headers = { 'x-apikey': key, Accept: 'application/json' };
    } else return fail(404, 'Unknown source');

    try {
      const res = await fetch(url, { headers, redirect: 'manual' });
      return new Response(res.body, { status: res.status >= 300 && res.status < 400 ? 502 : res.status, headers: { ...cors, 'Content-Type': 'application/json' } });
    } catch { return fail(502, 'Source unreachable'); }
  }
};
