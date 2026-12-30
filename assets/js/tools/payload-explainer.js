/* Payload Explainer: turns raw FortiGate and Palo Alto logs into plain English.
   Works entirely in the page. Meanings come from firewall-dictionary.js. */
(() => {
  const node = typeof module !== 'undefined';
  const D = node ? require('./firewall-dictionary.js') : window.FW_DICT;
  const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

  // ---------- Small helpers ----------
  const num = v => (/^\d+$/.test(v || '') ? Number(v) : null);
  const bytes = n => { if (n === null) return ''; const u = ['bytes', 'KB', 'MB', 'GB', 'TB']; let i = 0; while (n >= 1000 && i < 4) { n /= 1000; i++; } return `${i ? n.toFixed(n < 10 ? 2 : n < 100 ? 1 : 0) : n} ${n === 1 && !i ? 'byte' : u[i]}`; };
  const span = s => { if (s === null) return ''; if (s < 1) return 'less than 1 second'; const p = [[86400, 'day'], [3600, 'hour'], [60, 'minute'], [1, 'second']], out = []; for (const [n, w] of p) { const q = Math.floor(s / n); if (q) { out.push(`${q} ${w}${q > 1 ? 's' : ''}`); s -= q * n; } if (out.length === 2) break; } return out.join(' '); };
  const isV4 = ip => /^(\d{1,3}\.){3}\d{1,3}$/.test(ip || '');
  const isIp = ip => isV4(ip) || /^[0-9a-f:]*:[0-9a-f:]+$/i.test(ip || '');
  const isPrivate = ip => {
    if (isV4(ip)) { const [a, b] = ip.split('.').map(Number); return a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127) || a >= 224; }
    return /^(f[cdef]|::1$)/i.test(ip || '');
  };
  const port = p => (has(D.PORTS, p) ? D.PORTS[p] : null);
  const meaning = (vendor, key, value) => {
    const m = D[vendor].values[key];
    if (!m || value === '') return '';
    if (has(m, value)) return m[value];
    const low = String(value).toLowerCase(), k = Object.keys(m).find(x => x.toLowerCase() === low);
    return k ? m[k] : '';
  };

  // ---------- Reading the raw text ----------
  const splitLogs = text => {
    const lines = text.replace(/\r/g, '').replace(/(\S)\s*(?=<\d{1,3}>(?:date=|\d+ |[A-Z][a-z]{2}\s+\d))/g, '$1\n').split('\n').map(l => l.trim()).filter(Boolean);
    const start = l => /^(<\d{1,3}>)?\s*date=\d{4}/.test(l) || /\b(logid|devid)="?\w+/.test(l) || /,(TRAFFIC|THREAT|SYSTEM|CONFIG|GLOBALPROTECT|USERID|AUTHENTICATION|HIP-?MATCH|DECRYPTION|URL|DATA|WILDFIRE|TUNNEL|CORRELATION|SCTP|IPTAG|AUDIT|GTP),/i.test(l) || /(CEF|LEEF):/.test(l);
    const logs = [], junk = [];
    lines.forEach(l => {
      if (start(l)) logs.push(l);
      else if (logs.length && /(^|\s)[a-z_]+=("|\S)/i.test(l) && !/[.!?]$/.test(l)) logs[logs.length - 1] += ' ' + l;   // wrapped line
      else junk.push(l);
    });
    return { logs, junk };
  };
  const csv = line => { const out = []; let cur = '', q = false; for (let i = 0; i < line.length; i++) { const c = line[i]; if (q) { if (c === '"') { if (line[i + 1] === '"') { cur += '"'; i++; } else q = false; } else cur += c; } else if (c === '"') q = true; else if (c === ',') { out.push(cur.trim()); cur = ''; } else cur += c; } out.push(cur.trim()); return out; };
  const pri = raw => { const m = raw.match(/^<(\d{1,3})>/); if (!m || +m[1] > 191) return null; const n = +m[1]; return { n, facility: Math.floor(n / 8), severity: D.SYSLOG[n % 8] }; };

  const CEF_KEYS = { src: 'srcip', dst: 'dstip', spt: 'srcport', dpt: 'dstport', act: 'action', out: 'sentbyte', in: 'rcvdbyte', deviceExternalId: 'devid', deviceInboundInterface: 'srcintf', deviceOutboundInterface: 'dstintf', suser: 'user', duser: 'user', shost: 'srcname', dhost: 'hostname', fname: 'filename', request: 'url', app: 'service', sourceTranslatedAddress: 'transip', sourceTranslatedPort: 'transport', externalId: 'sessionid', cnt: 'count' };
  const readForti = raw => {
    const f = {}, cef = raw.match(/CEF:\s*0\|Fortinet\|Fortigate\|/i);
    if (cef) {
      const head = raw.slice(cef.index).split(/(?<!\\)\|/), ext = head.slice(7).join('|');
      const marks = [...ext.matchAll(/(?:^|\s)([A-Za-z]\w*)=/g)];
      marks.forEach((m, i) => { const from = m.index + m[0].length, to = i + 1 < marks.length ? marks[i + 1].index : ext.length; const k = m[1].replace(/^(FTNTFGT|ad\.)/, ''); f[has(CEF_KEYS, k) ? CEF_KEYS[k] : k] = ext.slice(from, to).trim().replace(/\\=/g, '='); });
      if (f.cat && /:/.test(f.cat)) { const [t, s] = f.cat.split(':'); f.type = f.type || t; f.subtype = f.subtype || (s || '').split(' ')[0]; delete f.cat; }
    } else {
      for (const m of raw.matchAll(/([A-Za-z][\w.-]*)=("(?:\\.|[^"\\])*"|[^\s"]*)/g)) if (!has(f, m[1])) f[m[1]] = m[2].replace(/^"|"$/g, '').replace(/\\"/g, '"');
    }
    return Object.keys(f).length >= 5 && (f.type || f.logid || f.devid) ? { vendor: 'fortinet', f, raw, pri: pri(raw) } : null;
  };
  const readPalo = raw => {
    const c = csv(raw), at = c.findIndex((v, i) => i >= 2 && i <= 5 && /^[A-Z-]{3,}$/.test(v) && /^\d+$|^$|^\w{8,}$/.test(c[i - 1]) && /\d{4}\/\d\d\/\d\d/.test(c[i - 2]));
    if (at < 0) return null;
    const type = c[at].replace('-', ''), order = has(D.ORDER, type) ? D.ORDER[type] : null, v = c.slice(at - 3), f = {}, extra = [];
    if (!order) return { vendor: 'paloalto', unsupported: c[at], raw };
    v.forEach((x, i) => { if (i < order.length) { if (!/^future/.test(order[i])) f[order[i]] = x; } else if (x !== '') extra.push(x); });
    if (v[v.length - 1] === '' && v.length < order.length) delete f[order[v.length - 1]];
    return { vendor: 'paloalto', f, extra, raw, pri: pri(raw) };
  };
  const read = raw => (/CEF:\s*0\|Palo Alto|LEEF:/i.test(raw) ? { unsupported: /LEEF/i.test(raw) ? 'LEEF' : 'Palo Alto CEF', raw } : readPalo(raw) || readForti(raw));

  // ---------- Same vocabulary for both vendors ----------
  const BLOCK = /^(deny|denied|block|blocked|drop|dropped|reset|reset[-_ ]|drop[-_ ]|block-|clear_session|quarantine|sinkhole|random-drop|override-lockout)/i;
  const normal = log => {
    const f = log.f, g = k => f[k] || '';
    if (log.vendor === 'fortinet') {
      const type = g('type'), utm = type === 'utm' || (type !== 'event' && type !== 'traffic' && !!(g('attack') || g('virus') || g('qname') || g('catdesc')));
      const n = {
        kind: type === 'event' ? 'event' : utm ? 'threat' : 'traffic', time: [g('date'), g('time')].join(' ').trim(), device: g('devname') || g('devid'), family: type, sub: g('subtype'),
        src: g('srcip'), sport: g('srcport'), dst: g('dstip'), dport: g('dstport'), proto: num(g('proto')), app: g('app'), service: g('service'), rule: g('policyname'), ruleId: g('policyid'), user: g('user') || g('xauthuser') || g('unauthuser'),
        action: g('action'), sent: num(g('sentbyte')), rcvd: num(g('rcvdbyte')), psent: num(g('sentpkt')), prcvd: num(g('rcvdpkt')), dur: num(g('duration')), sc: g('srccountry'), dc: g('dstcountry'), inIf: g('srcintf'), outIf: g('dstintf'), nat: /snat/.test(g('trandisp')) ? g('transip') : '', dnat: /dnat/.test(g('trandisp')) ? g('tranip') : '',
        owner: g('dstinetsvc') || g('dstowner'), threat: g('attack') || g('virus') || g('botnetdomain') || g('botnetip'), sev: (g('severity') || g('crlevel')).toLowerCase(), url: g('url') ? (g('hostname') && !g('url').includes(g('hostname')) ? g('hostname') : '') + g('url') : g('hostname') || g('qname'), file: g('filename'), cat: g('catdesc'),
        interim: /0020$/.test(g('logid')) && type === 'traffic', local: g('subtype') === 'local', session: g('sessionid')
      };
      n.blocked = BLOCK.test(n.action) || /^(block|reset)/i.test(g('utmaction')) || /^(block|reset)/i.test(g('appact'));
      n.byProfile = !/^deny/i.test(n.action) && n.blocked && n.kind === 'traffic';
      return n;
    }
    const zero = v => (v === '0.0.0.0' || v === '::' ? '' : v), type = f.type || '';
    const n = {
      kind: type === 'TRAFFIC' || type === 'DECRYPTION' ? 'traffic' : type === 'THREAT' ? 'threat' : 'event', time: g('time_generated') || g('receive_time'), device: g('device_name') || g('serial'), family: type, sub: g('subtype'),
      src: g('src') || g('ip') || g('public_ip'), sport: g('sport'), dst: g('dst'), dport: g('dport'), proto: g('proto'), app: g('app'), service: '', rule: g('rule'), ruleId: '', user: g('srcuser') || g('user') || g('admin'),
      action: g('action'), sent: num(g('bytes_sent')), rcvd: num(g('bytes_received')), psent: num(g('pkts_sent')), prcvd: num(g('pkts_received')), dur: num(g('elapsed')), sc: g('srcloc'), dc: g('dstloc'), inIf: g('from'), outIf: g('to'),
      nat: zero(g('natsrc')) !== g('src') ? zero(g('natsrc')) : '', dnat: zero(g('natdst')) !== g('dst') ? zero(g('natdst')) : '', owner: '', threat: type === 'THREAT' && g('subtype') !== 'url' ? g('threatid') : '', sev: g('severity').toLowerCase(), url: g('subtype') === 'url' ? g('misc') : '', file: /virus|wildfire|file|data/.test(g('subtype')) ? g('misc') : '', cat: /^any$/i.test(g('category')) ? '' : g('category'),
      interim: /^(start|alive)$/.test(g('subtype')) && type === 'TRAFFIC', session: g('sessionid')
    };
    if (/^\d|-/.test(n.sc) && /\d+\.\d+/.test(n.sc)) n.sc = ''; if (/\d+\.\d+/.test(n.dc)) n.dc = '';
    n.blocked = BLOCK.test(n.action) || g('session_end_reason') === 'threat' || g('session_end_reason') === 'policy-deny';
    n.byProfile = n.kind === 'traffic' && g('session_end_reason') === 'threat';
    return n;
  };

  // ---------- Plain-English analysis ----------
  const ADMIN = [22, 23, 135, 139, 445, 1433, 1521, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 9200, 27017];
  const explain = log => {
    const n = normal(log), f = log.f, V = log.vendor, p = num(n.dport), svc = n.dport && port(n.dport), out = { n, points: [], checks: [], level: 0 };
    const add = (lvl, title, text) => { out.points.push([title, text]); out.level = Math.max(out.level, lvl); };
    const check = t => { if (!out.checks.includes(t)) out.checks.push(t); };
    const srcIn = isPrivate(n.src), dstIn = isPrivate(n.dst), pair = n.src && n.dst;
    const dir = !pair ? '' : srcIn && dstIn ? 'internal' : srcIn ? 'outbound' : dstIn || n.dnat ? 'inbound' : 'external';
    out.dir = dir;
    const place = (ip, inside, c, owner) => (inside ? 'internal' : [owner, c && c !== 'Reserved' ? c : ''].filter(Boolean).join(', ') || 'internet');
    const what = n.app && !/^(unknown|incomplete|insufficient-data|not-applicable|unscanned)/i.test(n.app) ? (svc && svc[0].toLowerCase() !== n.app.toLowerCase() ? `${n.app} over ${svc[0]}` : svc ? svc[0] : n.app) : svc ? svc[0] : n.dport ? `port ${n.dport}` : n.service || (n.proto === 1 || n.proto === 'icmp' ? 'ping (ICMP)' : 'network traffic');
    const S = n.user && n.kind !== 'event' ? `${n.src} (user ${n.user})` : n.src, seen = !n.blocked && /^(alert|detected|monitored|passthrough|pass|pass_session)$/i.test(n.action);
    out.state = n.kind === 'event' ? 'event' : n.blocked ? 'no' : n.kind === 'threat' && seen ? 'seen' : 'ok';
    out.stateText = { event: 'Event', no: 'Blocked', seen: 'Seen, not blocked', ok: n.interim ? 'Allowed, still open' : 'Allowed' }[out.state];
    const to = n.dst ? `${n.dst} (${place(n.dst, dstIn, n.dc, n.owner)})` : 'its destination';

    // One-sentence summary
    if (n.kind === 'traffic') {
      if (n.byProfile) out.say = `The rule allowed ${S} to reach ${to} using ${what}, but a security check then blocked it.`;
      else if (n.blocked) out.say = `The firewall blocked ${S} from reaching ${to} using ${what}.`;
      else if (n.action === 'ip-conn') out.say = `${S} tried to reach ${to} using ${what}. The firewall allowed it, but nobody answered.`;
      else out.say = `${S} (${place(n.src, srcIn, n.sc)}) connected to ${to} using ${what}. The firewall allowed it${n.interim ? ', and the connection was still open when this log was written' : ''}.`;
    } else if (n.kind === 'threat') {
      const thing = n.threat ? `"${n.threat}"` : /webfilter|url/.test(n.sub) ? 'a website visit' : n.sub === 'dns' ? 'a domain name lookup' : /app-ctrl/.test(n.sub) ? `the application ${n.app || ''}`.trim() : n.file ? `the file "${n.file}"` : `a ${n.sub || 'security'} event`;
      const extra = n.url && !n.threat ? ` to ${n.url}` : '';
      out.say = `The firewall ${n.blocked ? 'blocked' : seen ? 'saw, but did not block,' : 'allowed'} ${thing}${extra}${n.cat && /webfilter|url/.test(n.sub) ? ` (category: ${n.cat})` : ''}${n.src ? `, from ${S}` : ''}${n.dst ? ` to ${to}` : ''}.`;
    } else {
      const text = f.msg || f.opaque || f.desc || f.logdesc || f.eventid || n.sub;
      const who = n.user ? `User ${n.user}` : '', from = f.remip || f.public_ip || (f.ui && (f.ui.match(/\(([^)]+)\)/) || [])[1]) || f.srcip || f.ip || f.host || '';
      if (log.vendor === 'paloalto' && n.family === 'CONFIG') out.say = `Administrator ${f.admin || 'unknown'} ran "${f.cmd}" on ${f.path || 'the configuration'} from ${f.host || 'an unknown address'}. Result: ${f.result || 'unknown'}.`;
      else out.say = `${f.logdesc && f.logdesc !== text ? `${f.logdesc}: ` : ''}${text}${/[.!]$/.test(text) ? '' : '.'}${who && !text.includes(n.user) ? ` ${who}.` : ''}${from && isIp(from) && !text.includes(from) ? ` From ${from}.` : ''}`;
    }

    // Why this log exists
    if (V === 'fortinet') { const id = String(num((f.logid || '').slice(-6)) ?? ''); out.why = n.kind === 'traffic' && has(D.FORTI_ID, id) ? D.FORTI_ID[id] : meaning(V, 'subtype', n.sub) || meaning(V, 'type', n.family); }
    else out.why = meaning(V, 'subtype', n.sub) || meaning(V, 'type', n.family);

    // What it means
    const act = n.kind === 'traffic' && !n.interim && (V === 'fortinet' ? meaning(V, 'action', n.action) : meaning(V, 'session_end_reason', f.session_end_reason));
    if (act) add(0, V === 'fortinet' ? 'Action' : n.blocked ? 'Why it was blocked' : 'How it ended', act);
    else if (n.kind === 'threat') { const a = meaning(V, 'action', n.action); if (a) add(0, 'Action', a); }
    if (n.kind !== 'event' && pair) {
      const t = { internal: 'Both addresses are internal, so this traffic never left the company network.', outbound: 'An internal machine contacted the internet.', inbound: 'Something on the internet contacted an internal machine. Inbound traffic always deserves more attention.', external: 'Both addresses are public.' }[dir];
      add(0, 'Direction', t);
    }
    if (n.kind === 'threat') {
      const lv = /critical|high/.test(n.sev) ? 2 : /medium/.test(n.sev) ? 1 : 0;
      if (n.sev) add(n.blocked ? Math.min(lv, 1) : lv, 'Severity', `${n.sev}. ${n.blocked ? 'It was blocked, so the immediate risk is lower.' : seen && lv ? 'It was not blocked, so check whether the attack worked.' : 'This rates the type of event, not whether it worked.'}`);
      if (f.botnetdomain || f.botnetip || /command-and-control|dns-c2/i.test(`${n.cat} ${f.thr_category || ''}`) || (n.sub === 'spyware' && srcIn)) { add(2, 'Possible infected machine', `${n.src} may have contacted a malware control server. Being blocked does not make the machine clean.`); check(`Find who owns ${n.src} and run an antivirus or EDR scan on it.`); }
      if (n.sub === 'ips' || n.sub === 'vulnerability') { check(`Check whether ${n.dst} really runs the software targeted by this attack, and whether it is patched.`); check(`Look for more events from ${n.src} in the hour before and after.`); }
      if (/virus|wildfire/.test(n.sub)) { check('Search the file hash on VirusTotal.'); check(`Check whether the file is still on ${dir === 'inbound' ? n.dst : n.src}.`); }
      if (/webfilter|url|dns/.test(n.sub)) check('Ask whether the visit makes sense for this user, and look at what happened just before it.');
    }
    if (n.kind === 'traffic') {
      const total = (n.sent || 0) + (n.rcvd || 0);
      if (!n.blocked && total) {
        const big = Math.max(n.sent || 0, n.rcvd || 0) >= 1e9 || (dir === 'outbound' && (n.sent || 0) >= 1e8), up = (n.sent || 0) > (n.rcvd || 0);
        add(big ? 1 : 0, big ? 'Large transfer' : 'Data', `${n.src} sent ${bytes(n.sent)} and received ${bytes(n.rcvd)}${n.dur ? ` in ${span(n.dur)}` : ''}. ${up ? 'It mostly uploaded.' : 'It mostly downloaded.'}${big ? ' That is a lot for one connection. It can be a backup or a big copy, or someone collecting data.' : ''}`);
        if (big) check(`Compare with a normal day: does ${n.src} usually move this much data to or from ${n.dst}?`);
        if (dir === 'outbound' && up && !big && n.sent >= 5e4 && n.sent >= 5 * (n.rcvd || 1)) { add(1, 'Mostly upload', 'An internal machine sent much more than it received. Check what was sent out.'); check(`Find which program on ${n.src} sent this data.`); }
      }
      if (n.interim && V === 'fortinet') {
        const recent = num(f.sentdelta) !== null ? num(f.sentdelta) + (num(f.rcvddelta) || 0) : null;
        if (recent !== null) add(0, 'Still open', `In the last ${span(num(f.durationdelta) || 120)}, only ${bytes(recent)} moved, ${recent < 1e4 ? 'so the connection was almost idle' : 'so it was still active'}. The totals above are for the whole session so far.`);
        check(`Search session ${n.session} for the final log (log ID ending in 13) to see how it ended.`);
      }
      if (!n.blocked && n.prcvd === 0) add(1, 'No answer', 'The destination never replied. It may be down, or this may be a scan if it repeats on many addresses or ports.');
      if (n.dur >= 28800 && !n.blocked) add(1, 'Very long connection', `It lasted ${span(n.dur)}. Normal for servers and VPNs, unusual for a web visit.`);
      if (/server-rst|tcp-rst-from-server/.test(`${n.action} ${f.session_end_reason || ''}`)) check('A reset alone is not an attack. Look further only if users report cuts or if it repeats often.');
      if (n.blocked) { check(srcIn ? `Find out why ${n.src} tried this. A program, a wrong setting or malware can all cause it.` : `Look for other targets of ${n.src} in the same period, to see if it is a scan.`); check('Count how many times it repeats, and on how many ports or machines.'); }
    }
    // Sensitive services
    if (p !== null && n.kind !== 'event' && pair && !n.blocked) {
      if (dir === 'inbound' && ADMIN.includes(p)) { add(2, 'Sensitive service open to the internet', `${svc[0]} (${svc[1]}) was reached from the internet. This is a common way in for attackers.`); check(`Confirm that ${n.dst} is meant to be reachable from the internet on port ${p}.`); }
      if (dir === 'outbound' && [23, 135, 139, 445, 3389, 5900, 5985].includes(p)) { add(2, 'Unusual service towards the internet', `${svc[0]} (${svc[1]}) should normally stay inside the company.`); check(`Find which program on ${n.src} opened this connection.`); }
      if (dir === 'outbound' && [21, 22, 69].includes(p)) { add(1, 'Remote access or file copy to the internet', `${svc[0]} is used for ${svc[1]}. It is normal for some administrators and scheduled jobs, but it can also move data out.`); check(`Ask the owner of ${n.src} whether this connection is expected, and whether it runs on a schedule.`); }
    }
    if (svc && dir === 'internal' && !n.blocked && [445, 139].includes(p)) add(0, 'Service', `${svc[0]} is ${svc[1]}. ${n.dst} is probably a file server or a machine sharing files.`);
    if (n.kind === 'traffic' && (f.appcat === 'unscanned')) add(0, 'Not inspected', 'Application control did not check this session, so the firewall only knows the port, not the content.');
    const rep = num(f.dstreputation) || num(f.srcreputation);
    if (rep && rep <= 2) { add(rep === 1 ? 2 : 1, 'Bad reputation', `Fortinet rates this address ${rep} out of 5: ${meaning(V, 'dstreputation', String(rep))}`); }
    if (f.srcthreatfeed || f.dstthreatfeed || f.src_edl || f.dst_edl) add(1, 'On an external list', `Matched list: ${f.srcthreatfeed || f.dstthreatfeed || f.src_edl || f.dst_edl}. Check whether it is a block list or an allow list.`);
    if (/^(high|critical)$/.test(f.apprisk || '') || num(f.risk_of_app) === 5) add(1, 'Risky application', `${n.app} has a high general risk score. This is about the application, not proof of a problem here.`);
    if (n.nat) add(0, 'Address translation', `Outside, this machine appears as ${n.nat}. That is the address the other side sees.`);
    if (n.dnat) add(0, 'Published server', `The traffic was sent on to the internal server ${n.dnat}.`);
    // Rule name that does not match the port
    const names = { smtp: [25, 465, 587], ssh: [22], rdp: [3389], ftp: [20, 21], dns: [53], imap: [143, 993], ldap: [389, 636], smb: [139, 445] };
    const hint = p !== null && !n.blocked && Object.keys(names).find(k => new RegExp(`(^|[^a-z])${k}([^a-z]|$)`, 'i').test(n.rule) && !names[k].includes(p));
    if (hint) { add(0, 'Rule name and traffic differ', `The rule is called "${n.rule}", but this is ${svc ? svc[0] : `port ${p}`} traffic. The rule may allow more than its name says.`); check(`Ask the firewall team whether rule "${n.rule}" is meant to allow this.`); }
    // Events
    if (n.kind === 'event') {
      const txt = `${f.action || ''} ${f.status || ''} ${f.msg || ''} ${f.logdesc || ''} ${f.opaque || ''} ${f.event || ''} ${f.eventid || ''}`, failed = /fail|denied|invalid|unauthori[sz]ed/i.test(txt);
      const m = meaning(V, 'action', n.action) || meaning(V, 'status', f.status || ''); if (m) add(0, 'Action', m);
      if (failed && /log ?in|auth|vpn|admin/i.test(txt)) { add(1, 'Failed login', 'One failure is usually a typing mistake. Many failures, or many user names from one address, suggest password guessing.'); check('Count the failures by user and by source address over the last 24 hours.'); check('Check whether a successful login follows the failures.'); }
      else if (/ssl-tunnel|tunnel-up|gateway-connected|login/i.test(txt) && (f.remip || f.public_ip)) check('Check that the country and the time are usual for this user.');
      if (f.cfgpath || n.family === 'CONFIG') { add(1, 'Configuration change', 'Someone changed the firewall. Every change should match an approved request.'); check('Ask the administrator, or find the change request.'); }
      if (f.reason && !/^n\/?a$/i.test(f.reason)) add(0, 'Reason', f.reason);
    }
    // General next steps
    const pub = [n.src, n.dst, f.remip, f.public_ip].filter((x, i, a) => isIp(x) && !isPrivate(x) && a.indexOf(x) === i);
    out.pub = pub;
    if (pub.length) check(`Check the reputation of ${pub.join(' and ')}.`);
    if (n.kind === 'traffic' && !n.blocked && srcIn && !n.user) check(`Identify the machine and user behind ${n.src}. This log has no user name.`);
    if (dir === 'internal' && n.kind === 'traffic' && !n.blocked) check(`In your SIEM, look at who else connects to ${n.dst} on port ${n.dport}, to see if ${n.src} stands out.`);
    out.level = n.kind === 'traffic' && n.blocked ? Math.min(out.level, 1) : out.level;
    out.levelText = ['Looks routine', 'Worth a check', 'Look closer'][out.level];
    return out;
  };

  // ---------- Every field, explained ----------
  const guess = k => (/uuid$/.test(k) ? 'Internal ID.' : /mac$/.test(k) ? 'Hardware address.' : /delta$/.test(k) ? 'Change since the previous log of the same session.' : /^count/.test(k) ? 'Number of linked security events.' : /port$/.test(k) ? 'Port number.' : /ip$/.test(k) ? 'IP address.' : /intf$/.test(k) ? 'Network interface.' : '');
  const valueText = (log, k, v) => {
    const V = log.vendor, m = meaning(V, k, v), n = num(v);
    if (k === 'proto' && V === 'fortinet') return has(D.PROTO, v) ? D.PROTO[v] : '';
    if (/^(dstport|dport)$/.test(k)) { const s = port(v); return s ? `${s[0]}: ${s[1]}.` : n > 1023 ? 'Not a well-known port.' : ''; }
    if (m) return m;
    if (/^(sentbyte|rcvdbyte|sentdelta|rcvddelta|bytes|bytes_sent|bytes_received|filesize|lanin|lanout|wanin|wanout)$/.test(k) && n !== null) return bytes(n);
    if (/^(duration|durationdelta|elapsed|login_duration)$/.test(k) && n !== null) return span(n);
    if (/ip$|^(src|dst|natsrc|natdst|public_ip|private_ip|ip|host)$/.test(k) && isIp(v)) return isPrivate(v) ? 'Private or special address.' : 'Public address, on the internet.';
    if (k === 'eventtime' && n) { const t = Number(v.slice(0, 13).padEnd(13, '0')); return isNaN(t) ? '' : new Date(t).toISOString().replace('T', ' ').replace(/\.\d+Z/, ' UTC'); }
    if (k === 'logid') { const id = String(Number(v.slice(-6))); return `Message ID ${id}. ${log.f.type === 'traffic' && has(D.FORTI_ID, id) ? D.FORTI_ID[id] : ''}`.trim(); }
    if (k === 'policyid' && v === '0') return 'No specific rule. Either nothing allowed it, or it is traffic for the firewall itself.';
    if (k === 'characteristic_of_app') return v.split(',').map(t => (has(D.TRAITS, t.trim()) ? D.TRAITS[t.trim()] : t.trim())).join(' ');
    if (k === 'flags' && /^0x/i.test(v)) { const x = parseInt(v, 16), on = D.PAN_FLAGS.filter(([b]) => Math.floor(x / b) % 2 === 1).map(b => b[1]); return on.length ? `Set: ${on.join(', ')}.` : 'None of the documented flags is set.'; }
    if (k === 'threatid') { const id = Number((v.match(/\((\d+)\)/) || [])[1]); const r = [[8000, 8099, 'scan detection'], [8500, 8599, 'flood detection'], [9999, 9999, 'URL filtering'], [10000, 19999, 'spyware contacting its server'], [20000, 29999, 'spyware download'], [30000, 44999, 'exploit of a vulnerability'], [52000, 52999, 'file type'], [60000, 69999, 'data filtering']].find(([a, b]) => id >= a && id <= b); return r ? `Number range: ${r[2]}.` : ''; }
    return '';
  };
  const fields = log => {
    const dict = D[log.vendor].fields, rows = [], empty = [];
    if (log.pri) rows.push({ key: `<${log.pri.n}>`, label: 'Syslog priority', value: String(log.pri.n), val: `Level: ${log.pri.severity}.`, text: 'Added by syslog. It combines the sending facility and the level. It is not a threat score.' });
    Object.entries(log.f).forEach(([k, v]) => {
      const d = has(dict, k) ? dict[k] : null;
      if (v === '' || meaning(log.vendor, k, v) === 'Not used here.') { empty.push(d ? d.label : k); return; }
      rows.push({ key: k, label: d ? d.label : k, value: v, val: valueText(log, k, v), text: d ? d.text : guess(k) || 'Not in the dictionary yet.' });
    });
    (log.extra || []).forEach((v, i) => rows.push({ key: `extra ${i + 1}`, label: 'Extra field', value: v, val: '', text: 'Added by a newer PAN-OS version. Not in the dictionary yet.' }));
    return { rows, empty };
  };
  const summary = (log, x) => { const n = x.n; return [x.say, '', `Time: ${n.time}`, `Firewall: ${n.device} (${D[log.vendor].name})`, n.src && `Source: ${n.src}${n.sport ? `:${n.sport}` : ''}`, n.dst && `Destination: ${n.dst}${n.dport ? `:${n.dport}` : ''}`, n.rule && `Rule: ${n.rule}${n.ruleId ? ` (${n.ruleId})` : ''}`, `Result: ${x.stateText}`, '', 'What it means:', ...x.points.map(([a, b]) => `- ${a}: ${b}`), '', 'To check:', ...x.checks.map(c => `- ${c}`)].filter(l => l !== false && l !== undefined && l !== '' || l === '').filter(l => l !== undefined && l !== false && l !== null).join('\n'); };

  if (node) { module.exports = { splitLogs, read, explain, fields, summary }; return; }

  // ---------- Page ----------
  const root = document.getElementById('pe');
  if (!root || !D) return;
  const $ = id => document.getElementById('pe-' + id);
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const SAMPLES = {
    forti: '<189>date=2026-12-30 time=10:12:44 devname="FGT-LAB-01" devid="FGT00000000001" eventtime=1798625564000000000 logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=10.1.20.45 srcport=51544 srcintf="port2" srcintfrole="lan" dstip=192.0.2.80 dstport=443 dstintf="wan1" dstintfrole="wan" srccountry="Reserved" dstinetsvc="Microsoft-Azure" dstcountry="Netherlands" dstreputation=5 sessionid=104233 proto=6 action="close" policyid=12 policytype="policy" policyname="LAN_to_Internet" service="HTTPS" trandisp="snat" transip=198.51.100.7 transport=51544 appid=41469 app="Microsoft.Portal" appcat="Collaboration" apprisk="elevated" applist="default" appact="detected" duration=91 sentbyte=4842 rcvdbyte=10683 sentpkt=21 rcvdpkt=15\n<185>date=2026-12-30 time=10:15:02 devname="FGT-LAB-01" devid="FGT00000000001" logid="0419016384" type="utm" subtype="ips" eventtype="signature" level="alert" vd="root" severity="high" srcip=203.0.113.66 srccountry="France" dstip=10.1.50.10 dstcountry="Reserved" srcintf="wan1" srcintfrole="wan" dstintf="dmz" dstintfrole="dmz" sessionid=104511 action="dropped" proto=6 service="HTTP" policyid=30 attack="Apache.HTTP.Server.cgi-bin.Path.Traversal" srcport=40022 dstport=80 hostname="www.example.com" url="/cgi-bin/.%2e/.%2e/bin/sh" direction="outgoing" attackid=50825 profile="protect_server" msg="web_server: Apache.HTTP.Server.cgi-bin.Path.Traversal" crscore=30 crlevel="high"',
    palo: '<14>Dec 30 11:20:07 PA-LAB-01 1,2026/12/30 11:20:07,010000000001,TRAFFIC,end,2817,2026/12/30 11:20:07,192.168.10.25,203.0.113.50,198.51.100.9,203.0.113.50,Servers_to_Internet,,,ssh,vsys1,INSIDE,OUTSIDE,ae1.10,ae1.20,SIEM,2026/12/30 11:20:07,55012,1,62619,22,31022,22,0x400000,tcp,allow,93336,87849,5487,109,2026/12/30 11:19:50,2,any,,7000000000000000001,0x0,192.168.0.0-192.168.255.255,France,,78,31,tcp-fin,0,0,0,0,,PA-LAB-01,from-policy,,,0,,0,,N/A,0,0,0,0,00000000-0000-4000-8000-000000000001,0,0,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,,2026-12-30T11:20:07.883+00:00,,,encrypted-tunnel,networking,client-server,4,"used-by-malware,able-to-transfer-file,has-known-vulnerability,tunnel-other-application,pervasive-use",,ssh,no,no,0,NonProxyTraffic,'
  };

  const flow = (log, x) => {
    const n = x.n; if (!n.src || !n.dst) return '';
    const max = Math.max(n.sent || 0, n.rcvd || 0, 1), bar = (label, v) => `<span>${label}</span><i><u style="width:${v ? Math.max(2, v / max * 100) : 0}%"></u></i><b>${esc(bytes(v))}</b>`;
    const where = (ip, c, owner, iface) => [isPrivate(ip) ? 'Internal address' : [owner, c && c !== 'Reserved' ? c : ''].filter(Boolean).join(', ') || 'Public address', iface && `via ${iface}`].filter(Boolean);
    const s = port(n.dport);
    return `<div class="pe-flow"><div class="pe-node"><small>Source</small><strong>${esc(n.src)}</strong>${where(n.src, n.sc, '', n.inIf).map(t => `<span>${esc(t)}</span>`).join('')}${n.user ? `<span>User ${esc(n.user)}</span>` : ''}</div>
      <div class="pe-node fw is-${x.state}"><small>Firewall</small><strong>${esc(x.stateText)}</strong><span>${n.rule ? `Rule ${esc(n.rule)}` : n.ruleId ? `Rule number ${esc(n.ruleId)}` : 'No rule name in the log'}</span>${n.sent !== null || n.rcvd !== null ? `<div class="pe-vol">${bar('Sent', n.sent)}${bar('Received', n.rcvd)}</div>` : ''}</div>
      <div class="pe-node"><small>Destination</small><strong>${esc(n.dst)}</strong>${where(n.dst, n.dc, n.owner, n.outIf).map(t => `<span>${esc(t)}</span>`).join('')}${n.dport ? `<span>Port ${esc(n.dport)}${s ? `, ${esc(s[0])} (${esc(s[1])})` : ''}</span>` : ''}</div></div>`;
  };
  const card = (log, i) => {
    const x = explain(log), n = x.n, { rows, empty } = fields(log), kind = [D[log.vendor].name, n.family.toLowerCase(), n.sub].filter(Boolean).join(' / ');
    log.x = x;
    return `<article class="pe-card"><div class="pe-top"><span class="v ${['v-ok', 'v-warn', 'v-bad'][x.level]}">${x.levelText}</span><b>${esc(kind)}</b><span>${esc(n.time)}</span><span>${esc(n.device)}</span><button type="button" class="ipc-more" data-copy="${i}">Copy summary</button></div>
      <div class="pe-body"><p class="pe-say">${esc(x.say)}</p>${x.why ? `<p class="pe-why">Why this log exists: ${esc(x.why)}</p>` : ''}${flow(log, x)}
        <div class="pe-cols"><section><h3>What it means</h3><ul>${x.points.map(([a, b]) => `<li><b>${esc(a)}.</b> ${esc(b)}</li>`).join('') || '<li>Nothing more to add. The fields below have the details.</li>'}</ul></section>
        <section><h3>What to check next</h3>${x.checks.length ? `<ol>${x.checks.map(c => `<li>${esc(c)}</li>`).join('')}</ol>` : '<p class="pe-why">No specific check for this event.</p>'}${x.pub.length ? `<p class="pe-note"><a class="ipc-link" href="/tools/ip-checker/#ips=${esc(x.pub.join(','))}" target="_blank" rel="noopener">Open ${x.pub.length > 1 ? 'these IPs' : esc(x.pub[0])} in IP Checker</a></p>` : ''}</section></div>
        <p class="pe-note">The label is a guide from this one log. It does not replace your analysis.</p></div>
      <details class="pe-fields"${i ? '' : ' open'}><summary>All fields explained (${rows.length})</summary><table class="pe-table"><thead><tr><th scope="col">Field</th><th scope="col">Value</th><th scope="col">Meaning</th></tr></thead><tbody>${rows.map(r => `<tr><td>${esc(r.label)}<code>${esc(r.key)}</code></td><td>${esc(r.value)}</td><td>${r.val ? `<span class="val">${esc(r.val)}</span>` : ''}${esc(r.text)}</td></tr>`).join('')}</tbody></table>${empty.length ? `<p class="pe-empty">Empty or not used in this log: ${esc(empty.join(', '))}.</p>` : ''}</details></article>`;
  };

  let shown = [];
  const say = t => { $('msg').textContent = t || ''; $('msg').hidden = !t; };
  const run = () => {
    const { logs, junk } = splitLogs($('text').value), parsed = logs.map(read), notes = [];
    shown = parsed.filter(l => l && l.f).slice(0, 50);
    const no = [...new Set(parsed.filter(l => l && l.unsupported).map(l => l.unsupported))], bad = parsed.filter(l => !l).length + (logs.length ? 0 : junk.length);
    if (!$('text').value.trim()) notes.push('Paste a payload first.');
    else if (!shown.length && !no.length) notes.push('This does not look like a FortiGate or Palo Alto log. Paste the full raw payload, including the start of the line.');
    if (no.length) notes.push(`Not supported yet: ${no.join(', ')}.`);
    if (shown.length && bad) notes.push(`${bad} line${bad > 1 ? 's were' : ' was'} not recognised.`);
    if (parsed.filter(l => l && l.f).length > 50) notes.push('Only the first 50 logs are shown.');
    say(notes.join(' '));
    $('out').innerHTML = shown.map(card).join('');
  };

  // ---------- Dictionary ----------
  const FIRST = {   // most useful fields for an analyst, shown before a search
    fortinet: ['action', 'srcip', 'dstip', 'dstport', 'policyname', 'sentbyte', 'rcvdbyte', 'app', 'utmaction', 'dstreputation'],
    paloalto: ['action', 'src', 'dst', 'dport', 'rule', 'app', 'bytes_sent', 'bytes_received', 'session_end_reason', 'threatid']
  };
  let vendor = 'fortinet', all = false;
  const terms = () => {
    const q = $('search').value.trim().toLowerCase(), d = D[vendor];
    let hits = Object.entries(d.fields).map(([k, x]) => {
      const vals = Object.entries(d.values[k] || {}), vHits = q ? vals.filter(([a, b]) => `${a} ${b}`.toLowerCase().includes(q)) : vals;
      const own = !q || `${k} ${x.label} ${x.text}`.toLowerCase().includes(q), exact = k === q || vals.some(([a]) => a.toLowerCase() === q);
      return own || vHits.length ? { k, x, vals: own ? vals : vHits, rank: exact ? 0 : k.startsWith(q) || x.label.toLowerCase().startsWith(q) ? 1 : 2 } : null;
    }).filter(Boolean);
    if (q) hits.sort((a, b) => a.rank - b.rank);
    const total = hits.length; if (!q && !all) hits = FIRST[vendor].map(k => hits.find(h => h.k === k));
    $('dict-count').textContent = total ? `${total} ${d.name} field${total > 1 ? 's' : ''}${q ? ' found' : ''}` : 'Nothing found. Try another word, or the other vendor.';
    $('more').hidden = Boolean(q) || all;
    $('terms').innerHTML = hits.map(({ k, x, vals }) => `<div><dt>${esc(x.label)}<code>${esc(k)}</code></dt><dd>${esc(x.text)}${vals.length ? `<ul>${vals.map(([a, b]) => `<li><code>${esc(a)}</code><span>${esc(b)}</span></li>`).join('')}</ul>` : ''}</dd></div>`).join('');
  };

  // ---------- Events ----------
  $('go').addEventListener('click', run);
  $('text').addEventListener('keydown', e => { if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') run(); });
  $('text').addEventListener('paste', () => setTimeout(run));
  $('clear').addEventListener('click', () => { $('text').value = ''; $('out').innerHTML = ''; shown = []; say(''); $('text').focus(); });
  root.querySelectorAll('[data-sample]').forEach(b => b.addEventListener('click', () => { $('text').value = SAMPLES[b.dataset.sample]; run(); }));
  $('out').addEventListener('click', e => { const b = e.target.closest('[data-copy]'); if (!b) return; const l = shown[b.dataset.copy]; navigator.clipboard.writeText(summary(l, l.x)).then(() => { b.textContent = 'Copied'; }, () => { b.textContent = 'Copy blocked'; }).then(() => setTimeout(() => { b.textContent = 'Copy summary'; }, 1300)); });
  root.querySelectorAll('[data-vendor]').forEach(b => b.addEventListener('click', () => { vendor = b.dataset.vendor; all = false; root.querySelectorAll('[data-vendor]').forEach(x => { x.classList.toggle('is-on', x === b); x.setAttribute('aria-pressed', x === b); }); terms(); }));
  $('search').addEventListener('input', terms);
  $('more').addEventListener('click', () => { all = true; terms(); });
  terms();
})();
