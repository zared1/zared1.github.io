/* zared1.github.io — small, dependency-free site script */
(() => {
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];

  // Remove the old theme's service worker for returning visitors
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.getRegistrations().then(rs => rs.forEach(r => r.unregister())).catch(() => {});
  }
  if (window.caches) {
    caches.keys().then(ks => ks.filter(k => k.startsWith('chirpy')).forEach(k => caches.delete(k))).catch(() => {});
  }

  // Mobile menu
  const menu = $('#menu-btn'), nav = $('#nav');
  menu && menu.addEventListener('click', () => {
    const open = nav.classList.toggle('is-open');
    menu.setAttribute('aria-expanded', open);
  });

  // Home filters
  const rows = $$('#rows .row');
  $$('.chip').forEach(chip => chip.addEventListener('click', () => {
    $$('.chip').forEach(c => c.classList.toggle('is-on', c === chip));
    const f = chip.dataset.chip;
    rows.forEach(r => { r.hidden = f !== 'all' && !r.dataset.filter.split(' ').includes(f); });
  }));

  // Code blocks: language label + copy button
  $$('.prose div.highlighter-rouge').forEach(block => {
    const lang = ([...block.classList].find(c => c.startsWith('language-')) || 'language-text').slice(9);
    const head = document.createElement('div');
    head.className = 'code-head';
    head.innerHTML = `<span>${lang === 'plaintext' ? 'text' : lang}</span><button type="button" class="code-copy">Copy</button>`;
    block.prepend(head);
    head.querySelector('button').addEventListener('click', e => {
      const code = block.querySelector('pre code') || block.querySelector('pre');
      navigator.clipboard.writeText(code.innerText).then(() => {
        e.target.textContent = 'Copied';
        setTimeout(() => (e.target.textContent = 'Copy'), 1500);
      });
    });
  });

  // Copy link (share)
  $$('.copy-link').forEach(b => b.addEventListener('click', () => {
    navigator.clipboard.writeText(b.dataset.url).then(() => { b.textContent = 'Link copied'; setTimeout(() => (b.textContent = 'Copy link'), 1500); });
  }));

  // Table of contents + active section + reading progress
  const prose = $('#prose'), toc = $('#toc');
  if (prose && toc) {
    const heads = $$('h2, h3', prose).filter(h => h.textContent.trim());
    const slug = t => t.toLowerCase().trim().replace(/[^\w\s-]/g, '').replace(/\s+/g, '-');
    heads.forEach(h => {
      if (!h.id) h.id = slug(h.textContent);
      const li = document.createElement('li');
      li.className = h.tagName.toLowerCase();
      li.innerHTML = `<a href="#${h.id}"></a>`;
      li.firstChild.textContent = h.textContent.trim();
      toc.append(li);
    });
    if (!heads.length) toc.closest('.toc').hidden = true;
    const links = $$('a', toc);
    const bar = $('#progress');
    const onScroll = () => {
      const y = window.scrollY + 120;
      let cur = 0;
      heads.forEach((h, i) => { if (h.offsetTop <= y) cur = i; });
      links.forEach((a, i) => a.classList.toggle('is-active', i === cur));
      const total = prose.offsetTop + prose.offsetHeight - window.innerHeight;
      if (bar) bar.style.width = Math.min(100, Math.max(0, (window.scrollY / Math.max(total, 1)) * 100)) + '%';
    };
    document.addEventListener('scroll', onScroll, { passive: true });
    onScroll();
  }

  // Search (Ctrl K)
  const box = $('#search'), input = $('#search-input'), out = $('#search-results');
  let index = null, sel = 0;
  const open = () => {
    box.hidden = false; input.value = ''; out.innerHTML = ''; input.focus();
    if (!index) fetch('/search.json').then(r => r.json()).then(d => { index = d; render(); }).catch(() => {});
  };
  const close = () => { box.hidden = true; };
  const esc = s => s.replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const render = () => {
    if (!index) return;
    const q = input.value.trim().toLowerCase();
    const terms = q.split(/\s+/).filter(Boolean);
    const scored = index.map(p => {
      const hay = { t: p.t.toLowerCase(), k: (p.k || '').toLowerCase(), s: (p.s || '').toLowerCase(), x: (p.x || '').toLowerCase() };
      let score = 0;
      for (const t of terms) {
        if (hay.t.includes(t)) score += 10; else if (hay.k.includes(t)) score += 6; else if (hay.s.includes(t)) score += 3; else if (hay.x.includes(t)) score += 1; else return null;
      }
      return { p, score };
    }).filter(Boolean).sort((a, b) => b.score - a.score).slice(0, terms.length ? 12 : 8);
    sel = 0;
    out.innerHTML = scored.length
      ? scored.map((r, i) => `<li><a href="${r.p.u}" class="${i === 0 ? 'is-sel' : ''}"><b>${esc(r.p.t)}</b><span>${esc(r.p.c || '')} · ${r.p.d}</span></a></li>`).join('')
      : `<li class="empty">No results for “${esc(q)}”.</li>`;
  };
  if (box) {
    $('#search-open').addEventListener('click', open);
    input.addEventListener('input', render);
    box.addEventListener('click', e => { if (e.target === box) close(); });
    document.addEventListener('keydown', e => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); box.hidden ? open() : close(); }
      else if (e.key === '/' && box.hidden && !/input|textarea/i.test(document.activeElement.tagName)) { e.preventDefault(); open(); }
      else if (!box.hidden) {
        const items = $$('a', out);
        if (e.key === 'Escape') close();
        else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
          e.preventDefault();
          sel = (sel + (e.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length;
          items.forEach((a, i) => a.classList.toggle('is-sel', i === sel));
          items[sel] && items[sel].scrollIntoView({ block: 'nearest' });
        } else if (e.key === 'Enter' && items[sel]) { location.href = items[sel].href; }
      }
    });
  }
})();
