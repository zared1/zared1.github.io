/* IP Checker: extract public IPs from pasted text, look them up on AbuseIPDB and VirusTotal.
   The pasted text never leaves the page; only the IPs go out, through the relay in workers/ip-relay. */
(() => {
  // ---------- Extraction ----------
  const V4_RESERVED = [
    ['0.0.0.0', 8, 'reserved'], ['10.0.0.0', 8, 'private'], ['100.64.0.0', 10, 'carrier NAT'], ['127.0.0.0', 8, 'loopback'],
    ['169.254.0.0', 16, 'link-local'], ['172.16.0.0', 12, 'private'], ['192.0.0.0', 24, 'reserved'], ['192.0.2.0', 24, 'documentation'],
    ['192.168.0.0', 16, 'private'], ['198.18.0.0', 15, 'reserved'], ['198.51.100.0', 24, 'documentation'],
    ['203.0.113.0', 24, 'documentation'], ['224.0.0.0', 4, 'multicast'], ['240.0.0.0', 4, 'reserved']
  ];
  const toInt = ip => ip.split('.').reduce((n, o) => n * 256 + Number(o), 0);
  const v4Kind = ip => {
    const n = toInt(ip);
    const hit = V4_RESERVED.find(([net, bits]) => { const size = 2 ** (32 - bits); return Math.floor(n / size) === Math.floor(toInt(net) / size); });
    return hit ? hit[2] : 'public';
  };
  const v6Kind = ip => {
    const first = parseInt(ip.split(':')[0] || '0', 16);
    if (first >= 0x2000 && first <= 0x3fff) return /^2001:db8(:|$)/.test(ip) ? 'documentation' : 'public';
    if (first >= 0xfc00 && first <= 0xfdff) return 'private';
    if (first >= 0xfe80 && first <= 0xfebf) return 'link-local';
    if (first >= 0xff00) return 'multicast';
    return ip === '::1' ? 'loopback' : 'reserved';
  };
  const extract = raw => {
    const text = raw
      .replace(/\s?[\[({]\s?(?:\.|dot)\s?[\])}]\s?/gi, '.')   // defanged: 8[.]8, 8(dot)8
      .replace(/\[:\]/g, ':')
      .replace(/\b[a-z_]*[g-z_][a-z_]*[:=]/gi, ' ');           // labels such as src: or dstip=
    const found = new Map();
    const add = (ip, kind, at) => { const f = found.get(ip); f ? f.count++ : found.set(ip, { ip, kind, at, count: 1 }); };
    const oct = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|\\d?\\d)';
    for (const m of text.matchAll(new RegExp(`(?<!\\d)(?<!\\d\\.)${oct}(?:\\.${oct}){3}(?!\\d|\\.\\d)`, 'g'))) {
      const ip = m[0].split('.').map(Number).join('.');
      add(ip, v4Kind(ip), m.index);
    }
    for (const m of text.matchAll(/(?<![\w:.])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:]|\.\d)/gi)) {
      let ip;
      try { ip = new URL(`http://[${m[0]}]/`).hostname.slice(1, -1); } catch { continue; }
      if (ip !== '::') add(ip, v6Kind(ip), m.index);
    }
    const all = [...found.values()].sort((a, b) => a.at - b.at);
    return { pub: all.filter(f => f.kind === 'public'), skipped: all.filter(f => f.kind !== 'public') };
  };

  // ---------- Verdict ----------
  const LEVELS = {
    bad: ['Malicious', 'v-bad', 0], warn: ['Suspicious', 'v-warn', 1], na: ['Incomplete', 'v-na', 2],
    wait: ['Checking', 'v-na', 3], ok: ['No threat found', 'v-ok', 4]
  };
  const abuseLevel = a => (a.score >= 75 ? 'bad' : a.score >= 25 ? 'warn' : 'ok');
  const vtLevel = v => (v.bad >= 5 ? 'bad' : v.bad >= 1 ? 'warn' : 'ok');
  const verdict = r => {
    const l = [r.abuse.data && abuseLevel(r.abuse.data), r.vt.data && vtLevel(r.vt.data)];
    if (l.includes('bad')) return 'bad';
    if (l.includes('warn')) return 'warn';
    if (r.abuse.state === 'wait' || r.vt.state === 'wait') return 'wait';
    return l[0] && l[1] ? 'ok' : 'na';
  };

  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const csvCell = v => { let s = String(v ?? ''); if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; return `"${s.replace(/"/g, '""')}"`; };

  if (typeof module !== 'undefined') { module.exports = { extract, verdict, csvCell }; return; }

  // ---------- Page ----------
  const root = document.getElementById('ipc');
  if (!root) return;
  const $ = id => document.getElementById('ipc-' + id);
  const read = (store, k) => { try { return JSON.parse(store.getItem(k)); } catch { return null; } };
  const write = (store, k, v) => { try { store.setItem(k, JSON.stringify(v)); } catch { /* storage blocked or full */ } };
  const drop = (store, k) => { try { store.removeItem(k); } catch { /* storage blocked */ } };
  const KEYS = 'ipc-keys', CACHE = 'ipc-cache', VT_LOG = 'ipc-vt-calls', DAY = 864e5;

  let conf = read(sessionStorage, KEYS) || read(localStorage, KEYS) || {};
  let found = { pub: [], skipped: [] }, results = [], filter = 'all', run = null;
  const openRows = new Set();
  const relay = () => (conf.relay || root.dataset.relay || '').replace(/\/+$/, '');
  const ready = src => Boolean(relay() && conf[src]);

  const say = t => { $('msg').textContent = t || ''; $('msg').hidden = !t; };
  const showSetup = on => { $('setup').hidden = !on; $('setup-btn').setAttribute('aria-expanded', on); };
  const paintSources = () => ['abuse', 'vt'].forEach(s => {
    const el = $('src-' + s), name = s === 'vt' ? 'VirusTotal' : 'AbuseIPDB';
    el.classList.toggle('is-on', ready(s));
    el.textContent = `${name} ${ready(s) ? 'ready' : 'not connected'}`;
  });

  const parse = () => {
    found = extract($('text').value);
    $('count').textContent = found.pub.length;
    $('ips').innerHTML = found.pub.map(f => `<li>${esc(f.ip)}${f.count > 1 ? `<span>×${f.count}</span>` : ''}</li>`).join('');
    const kinds = {};
    found.skipped.forEach(f => { kinds[f.kind] = (kinds[f.kind] || 0) + 1; });
    $('skipped').textContent = found.skipped.length ? 'Skipped: ' + Object.entries(kinds).map(([k, n]) => `${n} ${k}`).join(', ') : '';
    $('go').disabled = Boolean(run) || !found.pub.length;
    $('go').textContent = found.pub.length ? `Check ${found.pub.length} IP${found.pub.length > 1 ? 's' : ''}` : 'Check IPs';
  };

  // ---------- Lookups ----------
  class Stop extends Error {}   // this source cannot continue (bad key, quota, relay down)
  const sleep = (ms, signal) => new Promise((ok, no) => {
    if (signal.aborted) return no(new DOMException('Stopped', 'AbortError'));
    const abort = () => { clearTimeout(t); no(new DOMException('Stopped', 'AbortError')); };
    const t = setTimeout(() => { signal.removeEventListener('abort', abort); ok(); }, ms);
    signal.addEventListener('abort', abort, { once: true });
  });
  const cached = (src, ip) => { const c = (read(localStorage, CACHE) || {})[`${src}|${ip}`]; return c && Date.now() - c.t < DAY ? c.d : null; };
  const remember = (src, ip, d) => {
    const c = read(localStorage, CACHE) || {};
    Object.keys(c).forEach(k => { if (Date.now() - c[k].t > DAY) delete c[k]; });
    c[`${src}|${ip}`] = { t: Date.now(), d };
    write(localStorage, CACHE, c);
  };

  const call = async (src, ip, signal) => {
    let res;
    try {
      res = await fetch(`${relay()}/${src === 'vt' ? 'virustotal' : 'abuseipdb'}/${encodeURIComponent(ip)}`, {
        headers: { 'X-Api-Key': conf[src] }, signal: AbortSignal.any ? AbortSignal.any([signal, AbortSignal.timeout(25000)]) : signal
      });
    } catch (e) {
      if (signal.aborted) throw e;
      if (e.name === 'TimeoutError') throw new Error('Timed out');
      throw new Stop('Relay unreachable');
    }
    if (res.status === 401 || res.status === 403) throw new Stop('Key or relay access refused');
    if (res.status === 429) { const e = new Stop('Quota reached'); e.quota = true; throw e; }
    if (!res.ok) throw new Error(`Error ${res.status}`);
    const body = await res.json().catch(() => null);
    if (src === 'abuse') {
      const d = body && body.data;
      if (!d || typeof d.abuseConfidenceScore !== 'number') throw new Error('Unexpected answer');
      return { score: d.abuseConfidenceScore, reports: d.totalReports || 0, users: d.numDistinctUsers || 0, last: d.lastReportedAt, country: d.countryCode, isp: d.isp, domain: d.domain, usage: d.usageType, tor: !!d.isTor, white: !!d.isWhitelisted };
    }
    const a = body && body.data && body.data.attributes, s = a && a.last_analysis_stats;
    if (!s) throw new Error('Unexpected answer');
    return {
      bad: s.malicious || 0, sus: s.suspicious || 0, total: Object.values(s).reduce((n, x) => n + x, 0),
      engines: Object.entries(a.last_analysis_results || {}).filter(([, x]) => x.category === 'malicious').map(([n]) => n),
      owner: a.as_owner, asn: a.asn, network: a.network, country: a.country, rep: a.reputation
    };
  };

  // VirusTotal free keys: 4 calls in any 60 s window. The log survives a reload.
  const vtSlot = async signal => {
    for (;;) {
      const now = Date.now();
      const log = (read(localStorage, VT_LOG) || []).filter(t => t <= now && now - t < 61000);
      if (log.length < 4) { log.push(now); write(localStorage, VT_LOG, log); run.next = 0; return; }
      run.next = log[0] + 61000;
      await sleep(Math.min(1000, run.next - now), signal);
      status();
    }
  };

  const lookup = async (src, r, signal) => {
    const hit = cached(src, r.ip);
    if (hit) { r[src] = { state: 'done', data: hit, cached: true }; return; }
    if (src === 'vt') await vtSlot(signal);
    let data;
    try { data = await call(src, r.ip, signal); }
    catch (e) {
      if (!(src === 'vt' && e.quota)) throw e;
      run.next = Date.now() + 61000;                      // minute limit or daily limit? one retry tells
      while (Date.now() < run.next) { await sleep(1000, signal); status(); }
      run.next = 0;
      data = await call(src, r.ip, signal);
    }
    remember(src, r.ip, data);
    r[src] = { state: 'done', data };
  };

  const runSource = async (src, workers, signal) => {
    if (!ready(src)) { results.forEach(r => { r[src] = { state: 'off', note: 'Not connected' }; }); paint(); return; }
    const queue = [...results];
    let dead = null;
    const work = async () => {
      while (queue.length) {
        const r = queue.shift();
        if (signal.aborted) { r[src] = { state: 'fail', note: 'Stopped' }; continue; }
        if (dead) { const hit = cached(src, r.ip); r[src] = hit ? { state: 'done', data: hit, cached: true } : { state: 'fail', note: dead }; continue; }
        try { await lookup(src, r, signal); }
        catch (e) {
          if (e instanceof Stop) { dead = e.message; say(`${src === 'vt' ? 'VirusTotal' : 'AbuseIPDB'}: ${e.message.toLowerCase()}. The remaining lookups for this source were skipped.`); }
          r[src] = { state: 'fail', note: signal.aborted ? 'Stopped' : e.message };
        }
        paint();
      }
    };
    await Promise.all(Array.from({ length: workers }, work));
  };

  const start = async () => {
    if (run || !found.pub.length) return;
    say('');
    if (!ready('abuse') && !ready('vt')) {
      showSetup(true);
      say('Connect at least one source to get verdicts. Until then, Details has a direct link to each IP on both sites.');
    } else showSetup(false);
    const ctl = new AbortController();
    run = { ctl, next: 0 };
    openRows.clear(); filter = 'all';
    results = found.pub.map((f, i) => ({ ip: f.ip, count: f.count, i, abuse: { state: 'wait' }, vt: { state: 'wait' } }));
    $('results').hidden = false; $('stop').hidden = false; $('go').disabled = true;
    paint();
    await runSource('abuse', 4, ctl.signal);
    results.sort((a, b) => ((b.abuse.data || {}).score ?? -1) - ((a.abuse.data || {}).score ?? -1) || a.i - b.i);
    paint();
    await runSource('vt', 1, ctl.signal);
    results.sort((a, b) => LEVELS[verdict(a)][2] - LEVELS[verdict(b)][2] || ((b.abuse.data || {}).score ?? -1) - ((a.abuse.data || {}).score ?? -1) || a.i - b.i);
    run = null;
    $('stop').hidden = true;
    paint(); parse();
  };

  // ---------- Rendering ----------
  const status = () => {
    const done = s => results.filter(r => r[s].state !== 'wait').length, n = results.length;
    $('progress-bar').style.width = n ? `${(done('abuse') + done('vt')) / (2 * n) * 100}%` : 0;
    if (!run) { $('status').textContent = `${n} IP${n > 1 ? 's' : ''} processed`; return; }
    const wait = run.next ? Math.max(0, Math.ceil((run.next - Date.now()) / 1000)) : 0;
    $('status').textContent = `AbuseIPDB ${done('abuse')}/${n}, VirusTotal ${done('vt')}/${n}` + (wait ? `, VirusTotal limit: next lookup in ${wait} s` : '');
  };
  const cell = (r, src) => {
    const s = r[src];
    if (s.state === 'wait') return '<span class="ipc-wait">Waiting…</span>';
    if (!s.data) return `<span class="ipc-wait">${esc(s.note)}</span>`;
    const d = s.data;
    if (src === 'abuse') {
      const l = abuseLevel(d);
      return `<div class="ipc-score is-${l}"><span class="ipc-meter"><i style="width:${Math.min(100, Math.max(0, d.score))}%"></i></span><b>${esc(d.score)}%</b></div><span class="ipc-sub">${Number(d.reports).toLocaleString('en')} report${d.reports === 1 ? '' : 's'}</span>`;
    }
    return `<div><b>${esc(d.bad)}</b> / ${esc(d.total)} engines</div>${d.sus ? `<span class="ipc-sub">${esc(d.sus)} marked suspicious</span>` : ''}`;
  };
  const origin = r => ({ country: (r.abuse.data || {}).country || (r.vt.data || {}).country || '', net: (r.abuse.data || {}).isp || (r.vt.data || {}).owner || '' });
  const names = (() => { try { return new Intl.DisplayNames(['en'], { type: 'region' }); } catch { return null; } })();
  const land = c => { try { return (c && names && names.of(c)) || c; } catch { return c; } };
  const detail = r => {
    const a = r.abuse.data || {}, v = r.vt.data || {};
    const last = a.last && !isNaN(new Date(a.last)) ? new Date(a.last).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' }) : '';
    const items = [['Last reported', last], ['Reporters', a.users], ['Usage type', a.usage], ['Domain', a.domain], ['Tor exit node', r.abuse.data && (a.tor ? 'Yes' : 'No')], ['Whitelisted by AbuseIPDB', a.white && 'Yes'], ['AS', v.asn && `AS${v.asn} ${v.owner || ''}`], ['Network', v.network], ['VirusTotal community score', v.rep]]
      .filter(([, x]) => x !== undefined && x !== null && x !== '' && x !== false);
    const u = encodeURIComponent(r.ip);
    return `<tr class="ipc-detail"><td colspan="6"><dl>${items.map(([k, x]) => `<div><dt>${k}</dt><dd>${esc(x)}</dd></div>`).join('')}${(v.engines || []).length ? `<div class="ipc-wide"><dt>Engines that flagged it</dt><dd>${esc(v.engines.join(', '))}</dd></div>` : ''}</dl>
      <div class="ipc-ext"><a href="https://www.abuseipdb.com/check/${u}" target="_blank" rel="noopener noreferrer">Open on AbuseIPDB</a><a href="https://www.virustotal.com/gui/ip-address/${u}" target="_blank" rel="noopener noreferrer">Open on VirusTotal</a></div></td></tr>`;
  };
  const paint = () => {
    status();
    const count = { all: results.length };
    results.forEach(r => { const l = verdict(r); count[l] = (count[l] || 0) + 1; });
    if (!count[filter]) filter = 'all';
    const focus = document.activeElement && document.activeElement.dataset ? { ...document.activeElement.dataset } : {};
    $('filters').innerHTML = ['all', 'bad', 'warn', 'na', 'wait', 'ok'].filter(k => count[k])
      .map(k => `<button type="button" class="chip${k === filter ? ' is-on' : ''}" aria-pressed="${k === filter}" data-f="${k}">${k === 'all' ? 'All' : LEVELS[k][0]}<b>${count[k]}</b></button>`).join('');
    $('rows').innerHTML = results.filter(r => filter === 'all' || verdict(r) === filter).map(r => {
      const l = LEVELS[verdict(r)], o = origin(r), open = openRows.has(r.ip);
      return `<tr class="ipc-row"><td class="ipc-ip"><button type="button" data-copy="${esc(r.ip)}" title="Copy">${esc(r.ip)}</button>${r.count > 1 ? `<small>×${r.count}</small>` : ''}</td>
        <td><span class="v ${l[1]}">${l[0]}</span></td><td data-l="AbuseIPDB"><div>${cell(r, 'abuse')}</div></td><td data-l="VirusTotal"><div>${cell(r, 'vt')}</div></td>
        <td class="ipc-origin" data-l="Origin"><div>${esc(land(o.country)) || '<span class="ipc-wait">–</span>'}${o.net ? `<br><span class="ipc-sub">${esc(o.net)}</span>` : ''}</div></td>
        <td class="ipc-act"><button type="button" class="ipc-more" data-open="${esc(r.ip)}" aria-expanded="${open}" aria-label="Details for ${esc(r.ip)}">${open ? 'Hide' : 'Details'}</button></td></tr>${open ? detail(r) : ''}`;
    }).join('');
    for (const k of ['f', 'copy', 'open']) if (focus[k]) { const el = [...root.querySelectorAll(`[data-${k}]`)].find(e => e.dataset[k] === focus[k]); el && el.focus({ preventScroll: true }); }
    $('copy-bad').disabled = !count.bad;
  };

  // ---------- Output ----------
  const flash = (el, t) => { const was = el.textContent; if (el.dataset.busy) return; el.dataset.busy = 1; el.textContent = t; setTimeout(() => { el.textContent = was; delete el.dataset.busy; }, 1300); };
  const copy = (text, el) => navigator.clipboard.writeText(text).then(() => flash(el, 'Copied'), () => flash(el, 'Copy blocked'));
  const word = r => LEVELS[verdict(r)][0];
  const report = () => results.map(r => {
    const a = r.abuse.data, v = r.vt.data, o = origin(r);
    return [r.ip, word(r), a ? `AbuseIPDB ${a.score}% (${a.reports} reports)` : `AbuseIPDB: ${r.abuse.note || 'pending'}`, v ? `VirusTotal ${v.bad}/${v.total}` : `VirusTotal: ${r.vt.note || 'pending'}`, land(o.country), o.net].filter(Boolean).join(' | ');
  }).join('\n');
  const csv = () => [['IP', 'Verdict', 'Occurrences', 'AbuseIPDB score', 'AbuseIPDB reports', 'Last reported', 'VirusTotal malicious', 'VirusTotal engines', 'Country', 'ISP', 'ASN', 'Usage type', 'Tor']]
    .concat(results.map(r => { const a = r.abuse.data || {}, v = r.vt.data || {}, o = origin(r); return [r.ip, word(r), r.count, a.score, a.reports, a.last, v.bad, v.total, o.country, o.net, v.asn, a.usage, r.abuse.data ? (a.tor ? 'yes' : 'no') : '']; }))
    .map(l => l.map(csvCell).join(',')).join('\r\n');

  // ---------- Events ----------
  $('text').addEventListener('input', parse);
  $('text').addEventListener('keydown', e => { if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') start(); });
  $('go').addEventListener('click', start);
  $('stop').addEventListener('click', () => run && run.ctl.abort());
  $('clear').addEventListener('click', () => { $('text').value = ''; parse(); $('text').focus(); });
  $('sample').addEventListener('click', () => {
    $('text').value = 'Offense 4821  Multiple login failures followed by success\nsrc=185.220.101.1 dst=10.20.4.15 dstport=22 user=root events=214\nsrc=185.220.101.1 dst=10.20.4.18 dstport=22 user=admin events=96\nsrc=192.168.1.44 dst=8.8.8.8 dstport=53 proto=udp\nsrc=172.16.9.2 dst=1.1.1.1 dstport=443 proto=tcp\nIOC from report: 45[.]155[.]205[.]233';
    parse();
  });
  $('setup-btn').addEventListener('click', () => { showSetup($('setup').hidden); if (!$('setup').hidden) $('key-abuse').focus(); });
  $('setup').addEventListener('submit', e => {
    e.preventDefault();
    const url = $('relay').value.trim();
    if (url && !/^https:\/\/|^http:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/.test(url)) { say('The relay URL must start with https://'); return; }
    conf = { abuse: $('key-abuse').value.trim(), vt: $('key-vt').value.trim(), relay: url };
    const keep = $('remember').checked;
    drop(localStorage, KEYS); drop(sessionStorage, KEYS);
    write(keep ? localStorage : sessionStorage, KEYS, conf);
    paintSources();
    if ((conf.abuse || conf.vt) && !relay()) say('Keys saved. Add the relay URL to start checking.');
    else { showSetup(false); say(''); }
  });
  $('forget').addEventListener('click', () => {
    [localStorage, sessionStorage].forEach(s => [KEYS, CACHE].forEach(k => drop(s, k)));
    conf = {}; ['key-abuse', 'key-vt', 'relay'].forEach(i => { $(i).value = ''; });
    paintSources(); say('Keys and cached results deleted from this browser.');
  });
  $('filters').addEventListener('click', e => { const b = e.target.closest('[data-f]'); if (b) { filter = b.dataset.f; paint(); } });
  $('rows').addEventListener('click', e => {
    const c = e.target.closest('[data-copy]'), o = e.target.closest('[data-open]');
    if (c) copy(c.dataset.copy, c);
    if (o) { const ip = o.dataset.open; openRows.has(ip) ? openRows.delete(ip) : openRows.add(ip); paint(); }
  });
  $('copy-bad').addEventListener('click', e => copy(results.filter(r => verdict(r) === 'bad').map(r => r.ip).join('\n'), e.currentTarget));
  $('copy-report').addEventListener('click', e => copy(report(), e.currentTarget));
  $('csv').addEventListener('click', () => {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob(['\ufeff' + csv()], { type: 'text/csv;charset=utf-8' }));
    a.download = `ip-check-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });

  $('key-abuse').value = conf.abuse || ''; $('key-vt').value = conf.vt || ''; $('relay').value = conf.relay || '';
  if (root.dataset.relay && !conf.relay) $('relay').parentElement.hidden = true;   // built-in relay: nothing to fill in
  paintSources(); parse();
})();
