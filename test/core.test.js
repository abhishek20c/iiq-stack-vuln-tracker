'use strict';
const test = require('node:test'), assert = require('node:assert');
const C = require('../core.js');
global.self = {}; require('../data/baseline.js');
const all = self.BASELINE.cves, get = id => all.find(r => r.id === id);
const ap = (id, v, e = []) => C.applicability(get(id), v, new Set(e));

test('version ordering', () => {
  const lt = (c, a, b) => assert.equal(C.cmp(C.parseVersion(c, a), C.parseVersion(c, b)), -1, a + ' < ' + b);
  lt('tomcat', '9.0.0.M1', '9.0.0'); lt('tomcat', '9.0.9', '9.0.124'); lt('tomcat', '10.1.0-M3', '10.1.0-M20');
  lt('iiq', '8.4', '8.4p1'); lt('iiq', '8.4p9', '8.4p10');
  lt('java', '17.0.21.0.2', '17.0.21.1'); lt('java', '8u503', '8u511'); lt('java', '17', '17.0.1');
  for (const s of ['1.8.0_503', '8u503', '8u503-perf', '8u503-b09']) assert.deepEqual(C.parseVersion('java', s), [8, 503]);
  for (const [c, s] of [['tomcat', '9'], ['iiq', 'abc'], ['java', ''], ['tomcat', '<b>']]) assert.equal(C.parseVersion(c, s), null);
});
test('every baseline range parses', () => {
  for (const r of all) { assert.ok(r.ranges.length, r.id); for (const x of r.ranges) { assert.ok(C.parseVersion(r.comp, x.to || x.lt), r.id); assert.ok(C.parseVersion(r.comp, x.from), r.id); } assert.match(r.url, /^https:\/\//); }
});
test('IdentityIQ patch levels and e-fixes', () => {
  assert.equal(ap('CVE-2025-10280', '8.4p3'), 'direct'); assert.equal(ap('CVE-2025-10280', '8.4p4'), 'fixed');
  assert.equal(ap('CVE-2026-12342', '8.4p4'), 'direct'); assert.equal(ap('CVE-2026-12342', '8.4p4', ['IIQSR-983']), 'mitigated');
  assert.equal(ap('CVE-2026-12342', '8.4p4', ['IIQSR-982']), 'direct');
  assert.equal(ap('CVE-2026-12342', '8.1p3'), 'direct', 'all previous versions'); assert.equal(ap('CVE-2026-4857', '8.3p1'), 'na', 'earlier not affected');
  assert.equal(ap('CVE-2023-32217', '8.3p2'), 'direct', 'stricter NVD level');
});
test('Tomcat', () => {
  assert.equal(ap('CVE-2026-133325', '9.0.124'), 'conditional'); assert.equal(ap('CVE-2026-133325', '9.0.123'), 'na'); assert.equal(ap('CVE-2026-133325', '9.0.125'), 'fixed');
  assert.equal(ap('CVE-2026-95517', '9.0.125'), 'conditional', 'Apache says not addressed');
});
test('Java families and residual truststore risk', () => {
  assert.equal(ap('CVE-2026-91403', '17.0.20'), ap('CVE-2026-91403', '17.0.10'));
  assert.equal(ap('CVE-2026-114820', '17.0.21.1'), 'conditional');
  assert.equal(ap('CVE-2026-101516', '17.0.21.1'), 'fixed');
});
test('OpenJDK and Oracle JDK use their own fix levels', () => {
  const on = (id, v, d) => C.applicability(C.forDist(get(id), d), v, new Set());
  assert.equal(on('CVE-2026-91403', '11.0.33', 'oracle'), 'direct'); assert.equal(on('CVE-2026-91403', '11.0.33', 'openjdk'), 'fixed');
  assert.equal(on('CVE-2026-91403', '17.0.21', 'openjdk'), 'direct');
  assert.equal(on('CVE-2026-62574', '11.0.32', 'openjdk'), 'na', 'Oracle installer only');
  assert.equal(on('CVE-2026-41254', '11.0.31', 'openjdk'), 'direct', 'missing from Oracle-format NVD text');
  const fresh = { comp: 'java', ranges: [{ from: '11', to: '11.0.40' }] };
  assert.equal(C.applicability(C.forDist(fresh, 'openjdk'), '11.0.32', new Set()), 'direct', 'too new for an OpenJDK advisory');
});
test('vendor build numbers are never read as newer patches', () => {
  assert.deepEqual(C.parseVersion('java', '11.0.32.9.1'), [11, 0, 32]); assert.deepEqual(C.parseVersion('java', '8.503.08.1'), [8, 503]);
  assert.deepEqual(C.parseVersion('java', '11.0.33.0.2'), [11, 0, 33, 0, 2]); assert.deepEqual(C.parseVersion('java', '11.0.32+9'), [11, 0, 32]);
  assert.equal(C.parseVersion('java', '11.90.15'), null, 'Zulu package number');
  assert.equal(C.parseInventory('openjdk version "11.0.32" 2026-07-21\nOpenJDK Runtime Environment Zulu11.90+15-CA (build 11.0.32+9-LTS)').versions.java, '11.0.32');
  const c = C.parseInventory('OpenJDK Runtime Environment Corretto-11.0.32.9.1 (build 11.0.32+9-LTS)');
  assert.equal(c.versions.java, '11.0.32.9.1'); assert.equal(c.dist, 'openjdk');
  assert.equal(C.parseInventory('java version "17.0.21"\nJava(TM) SE Runtime Environment').dist, 'oracle');
});
test('Oracle text without a space after the colon', () => {
  assert.equal(C.applicability(get('CVE-2025-21587'), '8u441', new Set()), 'direct');
  assert.equal(C.applicability(get('CVE-2025-21587'), '11.0.27', new Set()), 'fixed');
});
test('parse a pasted About page', () => {
  const p = C.parseInventory('SailPoint IdentityIQ\nVersion 8.4p2 Build 1234\nE-Fixes: IIQSR-983, iiqsr_991 identityiq-8.4p2-IIQTC-776.jar CONETN-5070\nApplication Server: Apache Tomcat/9.0.120\nJava Version 17.0.20');
  assert.deepEqual(p.ids, ['CONETN-5070', 'IIQSR-983', 'IIQSR-991', 'IIQTC-776']);
  assert.deepEqual(p.versions, { iiq: '8.4p2', tomcat: '9.0.120', java: '17.0.20' });
  assert.deepEqual(C.parseInventory('CVE-2026-1234 hello'), { ids: [], versions: {}, dist: '' });
  assert.equal(C.parseInventory('java version "1.8.0_503"').versions.java, '1.8.0_503');
  assert.equal(C.parseInventory('Java Version\t17.0.20').versions.java, '17.0.20');
});
test('CSV cells are safe', () => { assert.equal(C.csvCell('=1+1'), "'=1+1"); assert.equal(C.csvCell('a,"b"'), '"a,""b"""'); });
