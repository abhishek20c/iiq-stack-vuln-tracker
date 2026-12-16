// Rebuilds data/baseline.js from Apache, SailPoint and NVD. Usage: node scripts/build-baseline.js
// Optional: NVD_API_KEY environment variable for a higher rate limit.
'use strict';
const fs = require('fs'), path = require('path');
const C = require('../core.js');
const NVD = 'https://services.nvd.nist.gov/rest/json/cves/2.0?';
const SP = 'https://www.sailpoint.com';
const KEY = process.env.NVD_API_KEY;
const JAVA_SINCE = '2021-01-01';
const sleep = ms => new Promise(r => setTimeout(r, ms));

async function get(url, json) {
  for (let i = 0; ; i++) {
    try {
      const r = await fetch(url, { headers: url.startsWith(NVD) && KEY ? { apiKey: KEY } : { 'user-agent': 'Mozilla/5.0' }, signal: AbortSignal.timeout(90000) });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return json ? await r.json() : await r.text();
    } catch (e) {
      if (i === 3) throw new Error(url + ': ' + e.message);
      await sleep(8000 * (i + 1));
    }
  }
}
async function nvd(q) {
  const out = [];
  for (let start = 0, total = 1; start < total; start += 2000) {
    const d = await get(NVD + q + '&startIndex=' + start, true);
    total = d.totalResults;
    out.push(...d.vulnerabilities.map(v => v.cve));
    await sleep(KEY ? 700 : 6500);
  }
  return out;
}
const ENT = { amp: '&', lt: '<', gt: '>', quot: '"', nbsp: ' ', '#39': "'", '#x27': "'", ndash: '–' };
const text = h => C.clean(h.replace(/<(script|style)[\s\S]*?<\/\1>/g, ' ').replace(/<[^>]+>/g, ' ').replace(/&([a-z]+|#x?\w+);/gi, (m, e) => ENT[e.toLowerCase()] ?? m));

function tomcatPage(html, page, recs) {
  for (const sec of html.split(/<h3 id="Fixed_in_Apache_Tomcat_/).slice(1)) {
    const fix = sec.match(/Fixed in Apache Tomcat ([\d.]+(?:[.-]?(?:M|RC)\d+)?)/);
    if (!fix) continue;
    const blocks = sec.split(/<p>\s*<strong>(?=(?:Low|Moderate|Important|Critical)\s*:)/i).slice(1);
    for (const b of blocks) {
      const [head, ...rest] = b.split('</p>');
      const t = text(head.split('</strong>')[0]).match(/^(\w+)\s*:\s*(.*)$/);
      const ids = [...new Set([...head.matchAll(/>\s*(CVE-\d+-\d+)/g)].map(m => m[1]))];
      const paras = rest.map(p => text(p.replace(/<h[1-6][\s\S]*/, '')));
      const aff = paras.find(p => /^Affects:/.test(p));
      if (!aff || !ids.length) { console.warn('skipped', page, t && t[2]); continue; }
      const ranges = aff.replace(/^Affects:/, '').replace(/\s[A-Z][a-z]+ [a-z][\s\S]*$/, '').split(',').map(x => x.trim().match(/^(\d\S*)(?:\s*(?:to|-)\s*(\d\S*))?$/)).filter(Boolean)
        .map(m => ({ from: m[1], to: m[2] || m[1], fix: fix[1] }));
      const bad = !ranges.length || ranges.some(r => !C.parseVersion('tomcat', r.from) || !C.parseVersion('tomcat', r.to));
      if (bad) { console.warn('unparsed range', page, ids, aff); continue; }
      const desc = paras.filter(p => p && !/^(Affects:|This was fixed|This issue was (reported|identified)|The issue was|Note: The issue below)/.test(p)).join(' ');
      for (const id of ids) {
        const r = recs.get(id) || { id, comp: 'tomcat', title: t[2], desc, vendorRating: t[1], ranges: [], condition: C.tomcatCondition(t[2], desc), url: `https://tomcat.apache.org/security-${page}.html` };
        r.ranges.push(...ranges);
        // Apache lists some issues under a release although the text says they remain open.
        if (/have not been addressed/i.test(desc)) r.unfixed = true;
        recs.set(id, r);
      }
    }
  }
}

function sailpoint(html, url) {
  const t = text(html);
  const id = (url.match(/cve-\d+-\d+$/i) || [''])[0].toUpperCase();
  const body = t.slice(t.lastIndexOf('Description', t.indexOf('Affected product')));
  const part = (a, b) => { const i = body.indexOf(a), j = body.indexOf(b, i); return i < 0 || j < 0 ? '' : body.slice(i + a.length, j).trim(); };
  const aff = part('Affected product and versions', 'Resolution') || part('Affected products and versions', 'Resolution');
  const ranges = [];
  for (const m of aff.matchAll(/(?:IdentityIQ )(\d\.\d)(?:,?\s+and all (?:IdentityIQ )?(?:\d\.\d )?patch levels?\s+(prior to|through|including|up to and including)\s+(?:IdentityIQ )?(\d\.\dp\d+))?/g))
    ranges.push(m[2] === 'prior to' ? { from: m[1], lt: m[3] } : { from: m[1], to: m[3] || m[1] });
  if (!id || !ranges.length) throw new Error('Could not parse ' + url + ' :: ' + aff);
  const heading = html.match(/<h1[^>]*>([\s\S]*?)<\/h1>/);
  const title = heading ? text(heading[1]).replace(/^SailPoint\s+/, '').replace(/\s*[-–]\s*CVE-.*$/, '') : id;
  // Only IDs SailPoint names as the released fix. Other IDs on a page can be earlier, partial fixes.
  const efix = [...part('Resolution', 'CVE details').matchAll(/has released ((?:IIQ[A-Z]+|CON[A-Z]+)-\d+)/g)].map(m => m[1]);
  const score = body.match(/CVSS v3 Score: ([\d.]+)/), vec = body.match(/CVSS v3 Vector: (\S+)/), cwe = body.match(/CWE-\d+/), d = body.match(/Published Date: (\d+)\/(\d+)\/(\d+)/);
  return { id, comp: 'iiq', title, desc: part('Description', 'Affected product'), ranges, prior: /All (previous|prior) versions(?! are not)/i.test(aff), efix, condition: '', url,
    published: d ? `${d[3]}-${d[1].padStart(2, '0')}-${d[2].padStart(2, '0')}` : '', score: score ? +score[1] : undefined, vector: vec ? vec[1] : '', cwe: cwe ? [cwe[0]] : [] };
}

const iiqIds = b => new Set(b.cves.filter(r => r.comp === 'iiq').map(r => r.id));

(async () => {
  const asOf = new Date().toISOString();
  const tom = new Map();
  for (const p of [9, 10, 11]) tomcatPage(await get(`https://tomcat.apache.org/security-${p}.html`), p, tom);

  const index = await get(SP + '/security-advisories');
  const links = [...new Set([...index.matchAll(/href="(?:https:\/\/www\.sailpoint\.com)?(\/security-advisories\/[a-z0-9-]*identityiq[a-z0-9-]*cve-\d+-\d+)\/?"/g)].map(m => SP + m[1]))];
  const iiq = [];
  for (const u of links) iiq.push(sailpoint(await get(u), u));

  // SailPoint's page and its NVD entry disagree on this one. Keep the stricter level from NVD.
  const c32217 = iiq.find(r => r.id === 'CVE-2023-32217');
  if (c32217) {
    c32217.ranges = [['8.3', '8.3p3'], ['8.2', '8.2p6'], ['8.1', '8.1p7'], ['8.0', '8.0p6']].map(([from, lt]) => ({ from, lt }));
    c32217.note = "SailPoint's advisory page lists fix levels one patch lower than the NVD entry. This tool uses the stricter NVD levels.";
  }

  console.log('NVD: Tomcat'); const meta = new Map((await nvd('keywordSearch=Apache%20Tomcat&resultsPerPage=2000')).map(c => [c.id, c]));
  for (const id of tom.keys()) if (!meta.has(id)) for (const c of await nvd('cveId=' + id + '&resultsPerPage=1')) meta.set(id, c);
  for (const r of tom.values()) { const c = meta.get(r.id); if (c) Object.assign(r, C.nvdMeta(c)); else r.cwe = []; }

  console.log('NVD: Java');
  const java = (await nvd('keywordSearch=Oracle%20Java%20SE&resultsPerPage=2000')).filter(c => c.published >= JAVA_SINCE).map(C.fromNvd).filter(r => r && r.comp === 'java');
  for (const r of java) if (r.id === 'CVE-2026-114820') Object.assign(r, {
    title: 'JSSE truststore includes eMudhra-related root CAs', url: 'https://www.oracle.com/security-alerts/alert-cve-2026-114820.html', residual: true,
    condition: 'The Java update removes the impacted root CAs from the bundled truststore. Check any custom or copied truststore used by Tomcat or IdentityIQ, which an update does not change.' });

  console.log('OpenJDK');
  const OJ = 'https://openjdk.org/groups/vulnerability/advisories/';
  const dates = [...new Set([...(await get(OJ)).matchAll(/href="(\d{4}-\d\d-\d\d)"/g)].map(m => m[1]))].filter(d => d >= JAVA_SINCE).sort();
  if (dates.length < 20) throw new Error('OpenJDK advisory list looks incomplete');
  // This page marks 17 as affected but omits it from the version list. Only the first release, 17, existed then.
  const OJ_EXTRA = { '2021-10-19': { 17: '17' } };
  const byId = new Map(java.map(r => [r.id, r])), added = [];
  for (const d of dates) {
    const list = C.parseOpenjdk(await get(OJ + d), OJ_EXTRA[d]);
    if (!list) throw new Error('Could not parse OpenJDK advisory ' + d);
    for (const o of list) {
      if (!o.ranges.length && !byId.has(o.id)) continue; // only families older than 8, or none marked
      let r = byId.get(o.id);
      if (!r) {
        r = { id: o.id, comp: 'java', title: C.javaTitle(o.component, o.vector), desc: '', cwe: [], published: d, score: o.score, vector: o.vector, ranges: [], condition: '', url: OJ + d };
        byId.set(o.id, r); java.push(r); added.push(r);
      }
      // A CVE can be fixed in steps. Keep the highest affected update per family.
      r.oj = r.oj || [];
      for (const x of o.ranges) {
        const same = r.oj.find(y => y.from === x.from);
        if (!same) r.oj.push(x); else if (C.cmp(C.parseVersion('java', x.to), C.parseVersion('java', same.to)) > 0) same.to = x.to;
      }
      r.ojUrl = OJ + d;
    }
  }
  const last = dates[dates.length - 1];
  for (const r of java) if (!r.oj && r.published <= last) r.oj = [];
  // Listed by OpenJDK but not in Oracle's NVD format: use OpenJDK's ranges for both.
  for (const r of added) {
    r.ranges = r.oj;
    for (const c of await nvd('cveId=' + r.id + '&resultsPerPage=1')) {
      const m = C.nvdMeta(c);
      r.desc = C.clean(C.en(c.descriptions)); r.cwe = m.cwe;
      if (m.score != null) { r.score = m.score; r.vector = m.vector; }
    }
  }
  console.log('Listed by OpenJDK without a supported family: ' + java.filter(r => r.ojUrl && !r.oj.length).map(r => r.id).join(', '));
  console.log('Java CVEs added from OpenJDK: ' + added.map(r => r.id).join(', '));

  if (tom.size < 150 || java.length < 50 || iiq.length < 13) throw new Error(`Suspiciously small result: ${tom.size} / ${java.length} / ${iiq.length}`);
  const cves = [...tom.values(), ...java, ...iiq].sort((a, b) => a.id < b.id ? -1 : 1);
  const file = path.join(__dirname, '../data/baseline.js');
  let old = null;
  if (fs.existsSync(file)) { global.self = {}; require(file); old = self.BASELINE; }
  if (old) {
    // A source page that changed layout can silently drop entries. Stop instead of publishing less.
    const now = new Set(cves.map(r => r.id)), lost = old.cves.filter(r => !now.has(r.id)).map(r => r.id);
    if (lost.length > 5 || lost.some(id => iiqIds(old).has(id))) throw new Error('Entries disappeared, not saving: ' + lost.join(', '));
    const unlinked = old.cves.filter(r => (r.efix || []).length && !(cves.find(x => x.id === r.id).efix || []).length).map(r => r.id);
    if (unlinked.length) throw new Error('E-fix links disappeared, not saving: ' + unlinked.join(', '));
    if (JSON.stringify(old.cves) === JSON.stringify(cves)) return console.log('No changes since ' + old.asOf);
    console.log('Added: ' + (cves.filter(r => !old.cves.some(o => o.id === r.id)).map(r => r.id).join(', ') || 'none'));
  }
  fs.writeFileSync(file, '// Generated by scripts/build-baseline.js. Do not edit.\nself.BASELINE = ' + JSON.stringify({ asOf, javaSince: JAVA_SINCE, cves }, null, 1) + ';\n');
  console.log({ asOf, tomcat: tom.size, java: java.length, iiq: iiq.length });
})().catch(e => { console.error(e.message); process.exit(1); });
