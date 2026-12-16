'use strict';
(() => {
  const C = window.Core, B = window.BASELINE;
  const $ = id => document.getElementById(id);
  const STORE = 'iiq-stack-tracker';
  const SAMPLE = { tomcat: '9.0.120', java: '11.0.32', iiq: '8.3' };
  // Earlier example values. Browsers that saved them before versions were marked as the user's own get the current example.
  const OLD_SAMPLE = { tomcat: '9.0.120', java: '17.0.20', iiq: '8.4p3' };
  const NAMES = { tomcat: 'Tomcat', java: 'Java', iiq: 'SailPoint' };
  const STATES = { direct: 'Affects', conditional: 'Check Config', mitigated: 'Mitigated', fixed: 'Fixed', na: 'Not affected' };
  const SEVS = ['critical', 'high', 'medium', 'low', 'unrated'];
  const cap = s => s[0].toUpperCase() + s.slice(1);

  let records = new Map(B.cves.map(r => [r.id, r]));
  let versions = { ...SAMPLE }, efixes = new Set();
  let dist = 'openjdk'; // which Java numbering to use
  let mine = new Set(); // components whose version the user entered or confirmed
  const filters = { comp: 'all', state: 'active', sev: 'all', sort: 'app', q: '' };
  const open = new Set();
  let view = [], refreshed = null;

  try {
    const s = JSON.parse(localStorage.getItem(STORE));
    if (s && s.versions) {
      if (s.dist === 'oracle') dist = 'oracle';
      for (const k in SAMPLE) if (typeof s.versions[k] === 'string') versions[k] = s.versions[k];
      efixes = new Set((s.efixes || []).filter(x => /^[A-Z]+-\d+$/.test(x)));
      mine = new Set(Array.isArray(s.mine) ? s.mine.filter(k => k in SAMPLE) : Object.keys(SAMPLE).filter(k => versions[k] !== SAMPLE[k] && versions[k] !== OLD_SAMPLE[k]));
      for (const k in SAMPLE) if (!mine.has(k)) versions[k] = SAMPLE[k];
    }
  } catch { /* storage unavailable: run without it */ }
  const save = () => { try { localStorage.setItem(STORE, JSON.stringify({ versions, efixes: [...efixes], mine: [...mine], dist })); } catch { /* ignore */ } };

  function el(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (k === 'class') n.className = v;
      else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
      else if (v != null) n.setAttribute(k, v);
    }
    n.append(...kids.filter(x => x != null && x !== ''));
    return n;
  }
  const say = (id, msg, err) => { $(id).textContent = msg; $(id).classList.toggle('err', !!err); };

  // ---------- state ----------
  const isActive = r => r.state === 'direct' || r.state === 'conditional';
  function evaluate() {
    view = [...records.values()].map(r => C.forDist(r, dist)).map(r => ({ ...r, state: C.applicability(r, versions[r.comp], efixes), sev: C.severity(r) })).filter(r => r.state !== 'na');
  }
  const count = f => view.filter(f).length;

  function versionWarning(comp) {
    const t = versions[comp];
    if (!t) return 'Enter a version to check this component.';
    const v = C.parseVersion(comp, t);
    if (!v) return 'Version not recognised, so nothing is checked.';
    const b = C.branch(comp, v);
    const known = new Set(B.cves.map(r => C.forDist(r, dist)).filter(r => r.comp === comp).flatMap(r => r.ranges.map(x => C.branch(comp, C.parseVersion(comp, x.to || x.lt)))));
    if (!known.has(b) && !(comp === 'iiq' && C.cmp(v, [8, 0]) < 0)) return `No advisory data for ${b}. An empty result does not mean it is safe.`;
    if (comp === 'java' && v.length === 3 && t.split('.').length >= 5) return `Read as ${v.join('.')}. The last digits look like a build number, so recent interim patches may still show as open.`;
    if (comp === 'iiq' && C.cmp(v, [8, 2]) < 0) return 'Old release: recent advisories say only "all previous versions".';
    return '';
  }

  // ---------- render ----------
  function render() {
    evaluate();
    $('tracked').textContent = `${view.length} CVEs relevant to these versions (${count(isActive)} active, ${count(r => r.state === 'mitigated')} mitigated, ${count(r => r.state === 'fixed')} fixed)`;
    $('baseline').textContent = refreshed ? 'Refreshed from NVD · ' + refreshed : 'Baseline · ' + B.asOf.slice(0, 10);
    for (const c of Object.keys(NAMES)) {
      const of = s => count(r => r.comp === c && r.state === s), bad = !C.parseVersion(c, versions[c]);
      $('c-' + c).textContent = bad ? 'not checked' : `${of('direct')} direct, ${of('conditional')} cond` + (c === 'iiq' ? ` (${of('mitigated')} mitigated)` : '');
      $('w-' + c).textContent = versionWarning(c);
      if (document.activeElement !== $('v-' + c)) $('v-' + c).value = versions[c];
    }
    $('dist').value = dist;
    renderExample(); renderChips(); renderTiles(); renderTable();
  }

  const examples = () => Object.keys(SAMPLE).filter(k => !mine.has(k));
  const FULL = { tomcat: 'Tomcat', java: 'Java', iiq: 'IdentityIQ' };
  function renderExample() {
    const left = examples(), names = left.map(k => FULL[k]);
    $('example').hidden = !left.length;
    $('example-title').textContent = left.length === 3 ? 'These are example versions.' : `Still an example: ${names.join(' and ')}.`;
    $('example-text').textContent = left.length === 3 ? 'The results below are not for your environment yet. Enter your own Tomcat, Java and IdentityIQ versions, or paste your About page.' : `Enter your own ${names.join(' and ')} ${left.length > 1 ? 'versions' : 'version'} so the results match your environment.`;
    for (const k in SAMPLE) $('v-' + k).classList.toggle('is-example', !mine.has(k));
  }

  function renderChips() {
    const hits = id => B.cves.filter(r => (r.efix || []).includes(id));
    $('efix-count').textContent = efixes.size ? `${efixes.size} loaded · ${count(r => r.state === 'mitigated')} CVEs mitigated` : 'none loaded';
    $('clear-efix').hidden = !efixes.size;
    $('chips').replaceChildren(...[...efixes].sort().map(id => {
      const h = hits(id);
      return el('span', { class: 'chip' + (h.length ? ' hit' : ''), title: h.length ? 'Covers ' + h.map(r => r.id).join(', ') : 'No public CVE mapping known for this e-fix' },
        id + (h.length ? ' · ' + h.length : ''),
        el('button', { type: 'button', 'aria-label': 'Remove ' + id, onclick: () => { efixes.delete(id); save(); render(); } }, '×'));
    }));
  }

  function renderTiles() {
    const tile = (label, n, sub, cls, on, click) => el('button', { type: 'button', class: 'tile ' + cls.replace('s-', 'k-'), 'aria-pressed': String(on), onclick: click },
      el('span', { class: 't' }, label, el('span', { class: 'dot ' + cls })), el('b', {}, String(n)), el('span', { class: 'muted' }, sub));
    const pick = (state, sev) => () => {
      const same = filters.state === state && filters.sev === sev;
      setFilters(same ? { state: 'active', sev: 'all' } : { state, sev });
    };
    const sevs = ['critical', 'high', 'medium', 'low'];
    $('tiles').replaceChildren(
      ...sevs.map(s => {
        const n = st => count(r => r.sev === s && r.state === st);
        return tile(cap(s) + ' (Active)', n('direct') + n('conditional'), `${n('direct')} direct, ${n('conditional')} conditional`, 's-' + s, filters.state === 'active' && filters.sev === s, pick('active', s));
      }),
      tile('Mitigated by E-Fix', count(r => r.state === 'mitigated'), `${efixes.size} e-fixes loaded`, 's-ok', filters.state === 'mitigated', pick('mitigated', 'all')),
      tile('Fixed in Running', count(r => r.state === 'fixed'), 'Patched in your versions', 's-ok', filters.state === 'fixed', pick('fixed', 'all')));
  }

  function setFilters(f) {
    Object.assign(filters, f);
    $('f-state').value = filters.state; $('f-sev').value = filters.sev; $('f-sort').value = filters.sort;
    if ($('f-q').value !== filters.q) $('f-q').value = filters.q;
    renderTiles(); renderTable();
  }
  const inState = r => filters.state === 'all' || (filters.state === 'active' ? isActive(r) : r.state === filters.state);

  function visible() {
    const q = filters.q.trim().toLowerCase();
    const list = view.filter(r => inState(r) && (filters.comp === 'all' || r.comp === filters.comp) && (filters.sev === 'all' || r.sev === filters.sev) &&
      (!q || [r.id, r.title, r.desc, r.condition, r.cwe.join(' '), NAMES[r.comp], C.fixedIn(r, versions[r.comp])].join(' ').toLowerCase().includes(q)));
    const st = Object.keys(STATES), num = id => id.split('-').slice(1).map(Number);
    const bySev = (a, b) => SEVS.indexOf(a.sev) - SEVS.indexOf(b.sev) || (b.score || 0) - (a.score || 0);
    const byId = (a, b) => C.cmp(num(b.id), num(a.id));
    const sorts = { app: (a, b) => st.indexOf(a.state) - st.indexOf(b.state) || bySev(a, b), sev: bySev, date: (a, b) => (b.published || '').localeCompare(a.published || ''), id: byId };
    return list.sort((a, b) => sorts[filters.sort](a, b) || byId(a, b));
  }

  function renderTable() {
    const tabs = { all: 'All', ...NAMES };
    $('tabs').replaceChildren(...Object.entries(tabs).map(([k, n]) => el('button', { type: 'button', 'aria-pressed': String(filters.comp === k), onclick: () => setFilters({ comp: k }) },
      n + ' ', el('span', { class: 'muted' }, String(count(r => inState(r) && (k === 'all' || r.comp === k)))))));
    const list = visible();
    $('showing').textContent = `Showing ${list.length} of ${view.length} vulnerabilities`;
    const body = [];
    for (const r of list) body.push(row(r), ...(open.has(r.id) ? [detail(r)] : []));
    if (!list.length) body.push(el('tr', {}, el('td', { colspan: 7, class: 'empty' }, 'No vulnerabilities match these filters.')));
    $('rows').replaceChildren(...body);
  }

  function row(r) {
    const meta = [r.published && 'Published ' + r.published, r.vendorRating && 'Apache: ' + r.vendorRating, r.cwe.join(', '), r.live && 'New from NVD'].filter(Boolean).join(' · ');
    const isOpen = open.has(r.id);
    return el('tr', { class: 'row-main' },
      el('td', { class: 'id' }, r.id),
      el('td', { class: 'comp' }, NAMES[r.comp]),
      el('td', { class: 'sum' }, el('strong', {}, r.title), el('span', { class: 'muted' }, meta)),
      el('td', { class: 'st' }, el('span', { class: 'badge b-' + r.state }, STATES[r.state])),
      el('td', { class: 'sv' }, el('span', { class: 'badge b-' + r.sev }, cap(r.sev) + (r.score != null ? ' · ' + r.score.toFixed(1) : r.sev === 'unrated' ? '' : ' · vendor'))),
      el('td', { class: 'fix' }, C.fixedIn(r, versions[r.comp])),
      el('td', { class: 'tog' }, el('button', { type: 'button', class: 'link', 'aria-expanded': String(isOpen), 'aria-label': 'Details for ' + r.id, 'data-id': r.id, onclick: () => {
        isOpen ? open.delete(r.id) : open.add(r.id); renderTable();
        const b = document.querySelector(`button[data-id="${r.id}"]`); if (b) b.focus();
      } }, isOpen ? '▴' : '▾')));
  }

  function detail(r) {
    const link = (u, t) => el('a', { href: u, target: '_blank', rel: 'noopener noreferrer' }, t);
    const dl = el('dl', {});
    const add = (k, v) => v && dl.append(el('dt', {}, k), el('dd', {}, v));
    add('CVSS', r.score != null ? String(r.score) : 'Not scored yet');
    add('Vector', r.vector);
    add('Weakness', r.cwe.join(', '));
    add('Affected', r.unfixed ? 'From ' + r.ranges.map(x => x.from).join(', ') + ', still open' : r.ranges.map(x => r.comp === 'java' ? `${x.from}: up to ${x.to}` : x.lt ? `${x.from || 'any'} to before ${x.lt}` : x.from && x.from !== x.to ? `${x.from} to ${x.to}` : x.to).join('; ') + (r.prior ? '; all earlier releases' : ''));
    add('Fix', C.fixedIn(r, versions[r.comp]));
    const why = r.state === 'mitigated' ? `Installed e-fix ${r.efix.filter(e => efixes.has(e)).join(', ')} covers this CVE.` : r.state === 'fixed' ? 'Your version is newer than the affected range.' : r.condition || 'Your version is in the affected range.';
    return el('tr', { class: 'more' }, el('td', { colspan: 7 }, el('div', { class: 'detail' },
      el('div', {}, el('h3', {}, 'Why this status'), el('p', {}, why), el('h3', {}, 'Vulnerability details'), el('p', {}, r.desc || 'The vendor has not published more detail.'), r.note ? el('p', {}, 'Note: ' + r.note) : null),
      el('div', {}, dl, el('p', {}, link(r.url, 'Vendor advisory'), ' · ', link('https://nvd.nist.gov/vuln/detail/' + r.id, 'NVD'))))));
  }

  // ---------- NVD refresh ----------
  const DAY = 864e5;
  async function refresh() {
    const btn = $('refresh'), key = $('key').value.trim();
    const queries = ['keywordSearch=Tomcat', 'keywordSearch=Oracle%20Java%20SE', 'sourceIdentifier=psirt@sailpoint.com'];
    const jobs = [], now = Date.now();
    // NVD accepts at most 120 days per request.
    for (let a = Date.parse(B.asOf) - DAY; a < now; a += 119 * DAY)
      for (const q of queries) jobs.push(q + '&lastModStartDate=' + new Date(a).toISOString() + '&lastModEndDate=' + new Date(Math.min(a + 119 * DAY, now)).toISOString());
    btn.disabled = true;
    const next = new Map(records);
    let added = 0, updated = 0, calls = 0;
    try {
      for (let i = 0; i < jobs.length; i++) {
        say('status', `Checking NVD, request ${i + 1} of ${jobs.length}…`);
        for (let start = 0, total = 1; start < total; start += 2000) {
          if (calls++ >= 4) await new Promise(r => setTimeout(r, key ? 700 : 6500));
          const res = await fetch('https://services.nvd.nist.gov/rest/json/cves/2.0?' + jobs[i] + '&resultsPerPage=2000&startIndex=' + start, { headers: key ? { apiKey: key } : {}, signal: AbortSignal.timeout(60000), credentials: 'omit' });
          if (!res.ok) throw new Error(res.status === 403 || res.status === 429 ? 'NVD rate limit reached. Wait 30 seconds and try again' : res.status === 404 && key ? 'NVD rejected the API key' : 'NVD returned HTTP ' + res.status);
          const d = await res.json();
          total = d.totalResults;
          for (const { cve } of d.vulnerabilities) {
            const old = next.get(cve.id);
            if (old && !old.live) {
              const m = C.nvdMeta(cve);
              // SailPoint and Apache ranges stay as published by the vendor. NVD only updates scoring.
              if (m.score != null && m.score !== old.score) { next.set(cve.id, { ...old, score: m.score, vector: m.vector }); updated++; }
              continue;
            }
            const r = C.fromNvd(cve);
            if (r && (r.comp !== 'java' || r.published >= B.javaSince)) { if (!old) added++; next.set(cve.id, { ...r, live: true }); }
          }
        }
      }
      records = next;
      refreshed = new Date().toISOString().slice(0, 10);
      say('status', `NVD checked. ${added} new ${added === 1 ? 'CVE' : 'CVEs'}, ${updated} updated ${updated === 1 ? 'score' : 'scores'} since the ${B.asOf.slice(0, 10)} baseline.`);
      render();
    } catch (e) {
      const msg = e.name === 'TimeoutError' ? 'NVD did not respond in time' : e instanceof TypeError ? 'Could not reach NVD' : e.message;
      say('status', msg + '. Nothing was changed; the list below is still the previous data.', true);
    } finally { btn.disabled = false; }
  }

  // ---------- inventory ----------
  function ingest(text) {
    const { ids, versions: found, dist: seen } = C.parseInventory(text);
    const fresh = ids.filter(i => !efixes.has(i));
    fresh.forEach(i => efixes.add(i));
    const set = Object.keys(found).filter(k => C.parseVersion(k, found[k]));
    set.forEach(k => { mine.add(k); versions[k] = found[k]; $('v-' + k).value = found[k]; });
    if (!ids.length && !set.length) return say('parse-status', 'No e-fix IDs or versions found in that text.', true);
    if (seen && found.java) dist = seen;
    const vs = set.map(k => `${k === 'java' ? javaName() : NAMES[k]} ${found[k]}`).join(', ');
    say('parse-status', (ids.length ? `Found ${ids.length} e-fix ${ids.length === 1 ? 'ID' : 'IDs'} (${fresh.length} new).` : 'No e-fix IDs found.') + (vs ? ` Versions set from the text: ${vs}.` : ''));
    save(); render();
  }
  async function readFile(f) {
    if (!f) return;
    if (f.size > 5e6) return say('parse-status', 'That file is over 5 MB. Export just the About page or jar list.', true);
    ingest(f.name + '\n' + await f.text());
  }

  // ---------- export ----------
  const javaName = () => dist === 'oracle' ? 'Oracle JDK' : 'OpenJDK';
  const stack = () => Object.keys(FULL).map(k => `${k === 'java' ? javaName() : FULL[k]} ${versions[k] || 'not set'}${mine.has(k) ? '' : ' (example)'}`).join(', ');
  const asOf = () => refreshed || B.asOf.slice(0, 10);
  function download(name, type, data) {
    const a = el('a', { href: URL.createObjectURL(new Blob([data], { type })), download: name });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }
  const flat = () => visible().map(r => ({ cve: r.id, component: NAMES[r.comp], version: versions[r.comp], status: STATES[r.state], severity: r.sev, cvss: r.score ?? '', vendorRating: r.vendorRating || '', published: r.published || '', fixedIn: C.fixedIn(r, versions[r.comp]), cwe: r.cwe.join(' '), title: r.title, condition: r.condition || '', advisory: r.url }));
  $('csv').onclick = () => {
    const rows = flat(), cols = ['cve', 'component', 'version', 'status', 'severity', 'cvss', 'vendorRating', 'published', 'fixedIn', 'cwe', 'title', 'condition', 'advisory'];
    download('iiq-stack-cves.csv', 'text/csv', '﻿' + [cols, ...rows.map(r => cols.map(c => r[c]))].map(r => r.map(C.csvCell).join(',')).join('\r\n'));
  };
  $('json').onclick = () => download('iiq-stack-cves.json', 'application/json', JSON.stringify({ dataAsOf: asOf(), versions, javaDistribution: javaName(), efixes: [...efixes].sort(), vulnerabilities: flat() }, null, 2));
  $('copy').onclick = async () => {
    const act = view.filter(isActive).sort((a, b) => SEVS.indexOf(a.sev) - SEVS.indexOf(b.sev));
    const text = [`IIQ stack vulnerability summary (data as of ${asOf()})`, stack(), `E-fixes: ${[...efixes].sort().join(', ') || 'none'}`,
      `${act.length} active, ${count(r => r.state === 'mitigated')} mitigated by e-fix`, '',
      ...act.map(r => `${r.id} [${cap(r.sev)}] ${NAMES[r.comp]}: ${r.title} (${STATES[r.state]}; fix: ${C.fixedIn(r, versions[r.comp])})`)].join('\n');
    try { await navigator.clipboard.writeText(text); $('copy').textContent = 'Copied'; } catch { $('copy').textContent = 'Copy blocked'; }
    setTimeout(() => { $('copy').textContent = 'Copy Summary'; }, 1800);
  };

  // ---------- events ----------
  $('theme').onclick = () => {
    const t = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = t;
    try { localStorage.setItem('theme', t); } catch { /* ignore */ }
  };
  for (const c of Object.keys(NAMES)) $('v-' + c).addEventListener('input', e => { mine.add(c); versions[c] = e.target.value.trim(); save(); render(); });
  $('dist').onchange = e => { dist = e.target.value; save(); render(); };
  $('example-ok').onclick = () => { mine = new Set(Object.keys(SAMPLE)); save(); render(); $('v-tomcat').focus(); };
  $('refresh').onclick = refresh;
  $('reset').onclick = () => {
    try { localStorage.removeItem(STORE); } catch { /* ignore */ }
    versions = { ...SAMPLE }; efixes = new Set(); mine = new Set(); dist = 'openjdk'; refreshed = null; records = new Map(B.cves.map(r => [r.id, r])); open.clear();
    $('paste').value = ''; $('key').value = ''; say('status', ''); say('parse-status', '');
    Object.assign(filters, { comp: 'all', state: 'active', sev: 'all', sort: 'app', q: '' });
    render(); setFilters({});
  };
  $('parse').onclick = () => ingest($('paste').value);
  $('upload').onclick = () => $('file').click();
  $('file').onchange = e => { readFile(e.target.files[0]); e.target.value = ''; };
  const drop = $('drop');
  drop.ondragover = e => { e.preventDefault(); drop.classList.add('over'); };
  drop.ondragleave = () => drop.classList.remove('over');
  drop.ondrop = e => { e.preventDefault(); drop.classList.remove('over'); readFile(e.dataTransfer.files[0]); };
  $('clear-efix').onclick = () => { efixes.clear(); save(); say('parse-status', ''); render(); };
  $('f-state').onchange = e => setFilters({ state: e.target.value });
  $('f-sev').onchange = e => setFilters({ sev: e.target.value });
  $('f-sort').onchange = e => setFilters({ sort: e.target.value });
  $('f-q').oninput = e => setFilters({ q: e.target.value });
  $('clear-f').onclick = () => setFilters({ comp: 'all', state: 'active', sev: 'all', sort: 'app', q: '' });
  $('expand').onclick = () => { visible().forEach(r => open.add(r.id)); renderTable(); };
  $('collapse').onclick = () => { open.clear(); renderTable(); };
  render();
})();
