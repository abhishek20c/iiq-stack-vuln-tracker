// Version matching, e-fix parsing and NVD record conversion.
// Shared by the page (window.Core), the baseline builder and the tests (require).
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.Core = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // ---------- versions ----------
  // Every version becomes an array of numbers. Milestones sort below the release.
  function parseVersion(comp, raw) {
    const s = String(raw == null ? '' : raw).trim().toLowerCase();
    let m;
    if (comp === 'iiq') {
      m = s.match(/^v?(\d+)\.(\d+)(?:\s*(?:p|patch)\s*(\d+))?$/);
      return m ? [+m[1], +m[2], +(m[3] || 0)] : null;
    }
    if (comp === 'java') {
      m = s.match(/^(?:1\.)?8(?:\.0)?(?:u|_|\.)(\d+)(?:-?(?:perf|b\d+|ea))*(?:\+\d+)?$/) || (/^(1\.8(\.0)?|8)$/.test(s) ? [0, 0] : null);
      if (m) return [8, +m[1]];
      m = s.match(/^(\d+(?:\.\d+)*)(?:[-+].*)?$/);
      return m && !/^1\./.test(s) ? m[1].split('.').map(Number) : null;
    }
    m = s.match(/^(\d+)\.(\d+)\.(\d+)(?:[.-]?(m|rc)(\d+))?$/);
    if (!m) return null;
    const v = [+m[1], +m[2], +m[3]];
    if (m[4]) v.push((m[4] === 'm' ? -2000 : -1000) + +m[5]);
    return v;
  }
  function cmp(a, b) {
    for (let i = 0; i < Math.max(a.length, b.length); i++) {
      const d = (a[i] || 0) - (b[i] || 0);
      if (d) return d < 0 ? -1 : 1;
    }
    return 0;
  }
  const branch = (comp, v) => comp === 'java' ? String(v[0]) : v[0] + '.' + v[1];

  // ---------- applicability ----------
  // ranges: [{from?, to?, lt?}] with version strings. Returns affected | fixed | na.
  function matchVersion(rec, v) {
    const comp = rec.comp, b = branch(comp, v);
    let fixed = false, lowest = null;
    for (const r of rec.ranges) {
      const from = r.from ? parseVersion(comp, r.from) : null;
      const end = parseVersion(comp, r.to || r.lt);
      if (!end) continue;
      if (!lowest || cmp(end, lowest) < 0) lowest = end;
      if (rec.unfixed && branch(comp, end) === b && from && cmp(v, from) >= 0) return 'affected';
      const below = r.to ? cmp(v, end) <= 0 : cmp(v, end) < 0;
      if (below && (!from || cmp(v, from) >= 0)) return 'affected';
      if (!below && branch(comp, end) === b) fixed = true;
    }
    if (fixed) return 'fixed';
    if (rec.prior && lowest && cmp(v, lowest) < 0 && !rec.ranges.some(r => branch(comp, parseVersion(comp, r.to || r.lt)) === b)) return 'affected';
    return 'na';
  }
  // direct | conditional | mitigated | fixed | na
  function applicability(rec, versionText, efixes) {
    const v = parseVersion(rec.comp, versionText);
    if (!v) return 'na';
    const m = matchVersion(rec, v);
    if (m === 'fixed' && rec.residual) return 'conditional';
    if (m !== 'affected') return m;
    if ((rec.efix || []).some(e => efixes.has(e))) return 'mitigated';
    return rec.condition ? 'conditional' : 'direct';
  }
  function fixedIn(rec, versionText) {
    const v = parseVersion(rec.comp, versionText);
    if (rec.unfixed) return 'No fix, see details';
    const parts = [];
    const mine = v && rec.ranges.filter(r => branch(rec.comp, parseVersion(rec.comp, r.to || r.lt)) === branch(rec.comp, v));
    const use = mine && mine.length ? mine : rec.ranges;
    for (const r of use) parts.push(r.fix || r.lt || 'after ' + r.to);
    const e = (rec.efix || []).join(', ');
    return [...new Set(parts)].join(', ') + (e ? (parts.length ? ' or ' : '') + 'e-fix ' + e : '');
  }

  // ---------- severity ----------
  function severity(rec) {
    if (rec.score != null) return rec.score >= 9 ? 'critical' : rec.score >= 7 ? 'high' : rec.score >= 4 ? 'medium' : rec.score > 0 ? 'low' : 'unrated';
    return { critical: 'critical', important: 'high', high: 'high', moderate: 'medium', medium: 'medium', low: 'low' }[(rec.vendorRating || '').toLowerCase()] || 'unrated';
  }

  // ---------- pasted inventory ----------
  function parseInventory(text) {
    const t = String(text || '').replace(/<[^>]*>/g, ' ').replace(/&nbsp;/gi, ' ');
    const ids = new Set();
    const re = /(?<![A-Za-z])(IIQ[A-Z]{2,6}|CON[A-Z]{2,5})[-_ ]?(\d{2,6})(?!\d)/gi;
    for (const m of t.matchAll(re)) ids.add(m[1].toUpperCase() + '-' + m[2]);
    const versions = {};
    let m = t.match(/(?:IdentityIQ|(?:^|\n)\s*Version)\D{0,25}?(\d\.\d(?:\s?p\d+)?)(?![\d.])/i);
    if (m) versions.iiq = m[1].replace(/\s/g, '');
    m = t.match(/Tomcat\D{0,25}?(\d+\.\d+\.\d+)/i);
    if (m) versions.tomcat = m[1];
    m = t.match(/(?:java|jdk|jre|openjdk)(?:[ _.-]?(?:runtime|vm|se|version|home))*[^\d\n]{0,12}\n?\s*"?((?:1\.8\.0_\d+)|8u\d+|(?:11|17|21|25|27)(?:\.\d+)+)/i);
    if (m) versions.java = m[1];
    return { ids: [...ids].sort(), versions };
  }

  // ---------- conditions ----------
  // First match wins. Keyword rules on the advisory title and text.
  const TOMCAT_RULES = [
    [/EncryptInterceptor|cluster/i, 'Applies only if Tomcat clustering is configured (a Cluster element in server.xml).'],
    [/\bAJP\b/i, 'Applies only if an AJP connector is enabled in server.xml.'],
    [/WebDAV/i, 'Applies only if the WebDAV servlet is enabled.'],
    [/HTTP\/2|\bh2c\b|HPACK/i, 'Applies only if HTTP/2 is enabled (an UpgradeProtocol element on a connector).'],
    [/WebSocket/i, 'Applies only if a deployed application exposes WebSocket endpoints.'],
    [/\bCGI/i, 'Applies only if the CGI servlet is enabled.'],
    [/rewrite/i, 'Applies only if the RewriteValve is configured.'],
    [/OCSP|\bCRLs?\b|client certificate|\bSNI\b/i, 'Applies only if Tomcat terminates TLS with client certificates, revocation checks or strict SNI.'],
    [/FFM|OpenSSL|\bAPR\b|Tomcat Native|Unix Domain/i, 'Applies only with the OpenSSL, APR/Native or Unix domain socket connector.'],
    [/JNDIRealm/i, 'Applies only if Tomcat authenticates users through JNDIRealm.'],
    [/DIGEST auth/i, 'Applies only if DIGEST authentication is used.'],
    [/JASPIC|Jakarta Authentication/i, 'Applies only if Jakarta Authentication (JASPIC) is configured.'],
    [/\bOWB\b|OpenWebBeans/i, 'Applies only with the OpenWebBeans integration.'],
    [/ExpiresFilter/i, 'Applies only if ExpiresFilter is configured.'],
    [/Remote\*?(?:Addr|Host|CIDR)?\*?Valve|invalidAuthenticationWhenDeny/i, 'Applies only if a request filter valve uses invalidAuthenticationWhenDeny.'],
    [/\bexamples?\b/i, 'Applies only if the Tomcat examples web application is deployed.'],
    [/PersistenceManager|PersistentManager|FileStore|session persistence/i, 'Applies only if persistent sessions with file storage are configured.'],
    [/\bSSI\b/i, 'Applies only if server-side includes are enabled.'],
    [/JSON access log/i, 'Applies only if JSON access logging is configured.'],
    [/installer/i, 'Applies only if Tomcat was installed with the Windows installer.'],
    [/TLS 1\.3|TLS cipher/i, 'Applies only if Tomcat terminates TLS itself.'],
    [/PUT is enabled|partial PUT|(?:enabled|readonly).{0,40}(?:default servlet|write)/i, 'Applies only if the default servlet allows writes (readonly=false).'],
  ];
  function tomcatCondition(title, text) {
    for (const src of [title, text]) for (const [re, why] of TOMCAT_RULES) if (re.test(src || '')) return why;
    return '';
  }
  function javaCondition(component, text) {
    if (/JavaFX|plug-?in|Install|Deployment/i.test(component)) return 'Desktop component (' + component + '). Not normally used by a Tomcat server.';
    if (/does not apply to Java deployments, typically in servers/i.test(text)) return 'Oracle: applies to clients running sandboxed untrusted code, not to servers that run only trusted code.';
    return '';
  }

  // ---------- NVD ----------
  const en = a => ((a || []).find(x => x.lang === 'en') || {}).value || '';
  const clean = s => s.replace(/\s+/g, ' ').trim();
  function nvdMeta(c) {
    const out = { published: (c.published || '').slice(0, 10), cwe: [] };
    for (const w of c.weaknesses || []) for (const d of w.description) if (/^CWE-\d+$/.test(d.value) && !out.cwe.includes(d.value)) out.cwe.push(d.value);
    for (const k of ['cvssMetricV31', 'cvssMetricV30', 'cvssMetricV40']) {
      const list = (c.metrics || {})[k];
      if (!list || !list.length) continue;
      const pick = list.find(x => x.type === 'Primary') || list[0];
      out.score = pick.cvssData.baseScore;
      out.vector = pick.cvssData.vectorString;
      break;
    }
    return out;
  }
  // "Oracle Java SE: 8u503, 8u503-perf, 17.0.20.1" means that update and earlier ones in the family.
  function javaRanges(text) {
    const m = text.match(/(?:Oracle )?Java SE: ([^;]*?)(?:;|\. |\.$|$)/);
    if (!m) return [];
    const top = new Map();
    for (const raw of m[1].split(/,|\band\b/)) {
      const v = parseVersion('java', raw.trim());
      if (!v) continue;
      const b = branch('java', v);
      if (!top.has(b) || cmp(v, top.get(b).v) > 0) top.set(b, { v, raw: raw.trim().replace(/-perf/, '') });
    }
    return [...top].map(([b, t]) => ({ from: b, to: t.raw }));
  }
  const IMPACT = { C: 'confidentiality', I: 'integrity', A: 'availability' };
  function javaTitle(component, vector) {
    const hit = Object.keys(IMPACT).filter(k => new RegExp('/' + k + ':[HL]').test(vector || '')).map(k => IMPACT[k]);
    return 'Java SE ' + component + ' vulnerability' + (hit.length ? ' affecting ' + hit.join(', ').replace(/, ([^,]*)$/, ' and $1') : '');
  }
  // Convert an NVD record. Returns null when it is not about one of the three products.
  function fromNvd(c) {
    if (/^Rejected$/i.test(c.vulnStatus || '')) return null;
    const desc = clean(en(c.descriptions));
    const base = Object.assign({ id: c.id, desc }, nvdMeta(c));
    const comp0 = desc.match(/\(component: ([^)]*(?:\([^)]*\))?[^)]*)\)/);
    const jr = /Java SE/.test(desc) && comp0 ? javaRanges(desc) : [];
    if (jr.length) {
      const component = comp0[1].trim();
      return Object.assign(base, { comp: 'java', title: javaTitle(component, base.vector), ranges: jr, condition: javaCondition(component, desc), url: 'https://nvd.nist.gov/vuln/detail/' + c.id });
    }
    for (const a of c.affected || []) for (const p of a.affectedData || []) {
      const comp = /^(apache )?tomcat$/i.test(p.product || '') ? 'tomcat' : /^identityiq$/i.test(p.product || '') ? 'iiq' : '';
      if (!comp) continue;
      const ranges = [];
      for (const v of p.versions || []) {
        if (v.status !== 'affected') continue;
        const r = v.lessThan ? { lt: v.lessThan } : { to: v.lessThanOrEqual || v.version };
        if (!parseVersion(comp, r.to || r.lt)) continue;
        if (parseVersion(comp, v.version)) r.from = v.version;
        ranges.push(r);
      }
      if (!ranges.length) continue;
      const title = desc.split(/(?<=\.)\s/)[0].slice(0, 160);
      const ref = (c.references || []).map(r => r.url).find(u => /^https:\/\//.test(u));
      return Object.assign(base, { comp, title, ranges, condition: comp === 'tomcat' ? tomcatCondition(title, desc) : '', prior: comp === 'iiq' && /all (prior|previous) versions|impacts all versions/i.test(desc), url: ref || 'https://nvd.nist.gov/vuln/detail/' + c.id });
    }
    return null;
  }

  function csvCell(v) {
    let s = String(v == null ? '' : v);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  }

  return { parseVersion, cmp, branch, matchVersion, applicability, fixedIn, severity, parseInventory, tomcatCondition, fromNvd, nvdMeta, clean, en, csvCell };
});
