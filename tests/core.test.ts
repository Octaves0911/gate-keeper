import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULT_BRANDS } from '../src/shared/config';
import { findLookalike, registrableDomain, toUnicodeHost, isPunycode } from '../src/shared/domain';
import { assessDownload, checkRequest, checkResponse, isDisguised, sniffMagic } from '../src/shared/tier1';
import { broadRuleWarning, buildSpoofPrompt, describeRule, parseVerdict, relevantBrands, validateRule } from '../src/shared/prompts';
import { checkDomain } from '../src/shared/tier1';
import { matchDownload, matchRequest } from '../src/shared/rulematch';

const RISKY = ['exe', 'msi', 'scr', 'bat', 'apk', 'js', 'vbs', 'iso', 'lnk'];

test('registrableDomain handles two-level suffixes', () => {
  assert.equal(registrableDomain('login.hdfcbank.com'), 'hdfcbank.com');
  assert.equal(registrableDomain('www.bbc.co.uk'), 'bbc.co.uk');
});

test('lookalike detection: legit domains pass, spoofs hit', () => {
  assert.equal(findLookalike('netbanking.hdfcbank.com', DEFAULT_BRANDS), null);
  assert.equal(findLookalike('github.com', DEFAULT_BRANDS), null);
  assert.equal(findLookalike('hdfcbank-secure-login.com', DEFAULT_BRANDS)?.brand, 'HDFC Bank');
  assert.equal(findLookalike('paypa1.com', DEFAULT_BRANDS)?.brand, 'PayPal');
  assert.equal(findLookalike('arnazon.com', DEFAULT_BRANDS)?.brand, 'Amazon');
});

test('punycode hosts are detected and decoded', () => {
  assert.ok(isPunycode('xn--pypal-4ve.com'));
  assert.notEqual(toUnicodeHost('xn--pypal-4ve.com'), 'xn--pypal-4ve.com');
  // Cyrillic "а" in place of Latin "a": folds back to paypal.
  assert.equal(findLookalike('xn--pypal-4ve.com', DEFAULT_BRANDS)?.brand, 'PayPal');
});

test('credential post to another domain is flagged, same-site is not', () => {
  const base = { method: 'POST', type: 'xmlhttprequest', redirectCount: 0, redirectHosts: [] as string[], rawBodySnippet: undefined };
  const hit = checkRequest({ ...base, url: 'https://collector.evil-site.net/p', initiator: 'https://hdfc-login.example', formKeys: ['user', 'password'] }, DEFAULT_BRANDS);
  assert.ok(hit.some((h) => h.code === 'credential-cross-domain'));
  const ok = checkRequest({ ...base, url: 'https://api.shop.example/login', initiator: 'https://shop.example', formKeys: ['password'] }, DEFAULT_BRANDS);
  assert.equal(ok.length, 0);
});

test('long redirect chains are flagged', () => {
  const hits = checkRequest({ url: 'https://d.example/', method: 'GET', type: 'main_frame', initiator: '', formKeys: [], redirectCount: 5, redirectHosts: ['a', 'b', 'c', 'd'] }, DEFAULT_BRANDS);
  assert.ok(hits.some((h) => h.code === 'long-redirect-chain'));
});

test('response checks: iframe attachment, disguised name, exe-as-document', () => {
  const a = checkResponse({ url: 'https://x.test/a', type: 'sub_frame', contentType: 'application/octet-stream', contentDisposition: 'attachment; filename="invoice.pdf.exe"', initiator: '' });
  assert.ok(a.some((h) => h.code === 'iframe-download'));
  assert.ok(a.some((h) => h.code === 'disguised-extension'));
  const b = checkResponse({ url: 'https://x.test/report.pdf', type: 'main_frame', contentType: 'application/x-msdownload', contentDisposition: '', initiator: '' });
  assert.ok(b.some((h) => h.code === 'executable-as-document'));
});

test('download assessment', () => {
  assert.ok(isDisguised('invoice.pdf.exe', RISKY));
  assert.equal(assessDownload({ filename: 'invoice.pdf.exe', mime: '', sniffed: 'exe', sourceDomain: 'x', riskyExtensions: RISKY }).risk, 'high');
  assert.equal(assessDownload({ filename: 'report.pdf', mime: '', sniffed: 'exe', sourceDomain: 'x', riskyExtensions: RISKY }).code, 'type-mismatch');
  assert.equal(assessDownload({ filename: 'setup.exe', mime: '', sniffed: 'exe', sourceDomain: 'x', riskyExtensions: RISKY }).risk, 'ask');
  assert.equal(assessDownload({ filename: 'setup.exe', mime: '', sniffed: 'exe', sourceDomain: 'x', pageVerdict: 'malicious', riskyExtensions: RISKY }).risk, 'high');
  assert.equal(assessDownload({ filename: 'notes.pdf', mime: 'application/pdf', sniffed: 'pdf', sourceDomain: 'x', riskyExtensions: RISKY }).risk, 'none');
});

test('magic bytes', () => {
  assert.equal(sniffMagic(new Uint8Array([0x4d, 0x5a, 0x90])), 'exe');
  assert.equal(sniffMagic(new Uint8Array([0x25, 0x50, 0x44, 0x46])), 'pdf');
  assert.equal(sniffMagic(new Uint8Array([1, 2, 3])), 'unknown');
});

test('parseVerdict validates and defaults to suspicious on failure', () => {
  const v = parseVerdict('{"verdict":"malicious","spoof":true,"brand":"HDFC Bank","confidence":0.9,"reason":"fake"}', 'on-device');
  assert.equal(v.verdict, 'malicious');
  assert.equal(v.source, 'on-device');
  assert.equal(parseVerdict('not json at all', 'cloud').verdict, 'suspicious');
  assert.equal(parseVerdict('{"verdict":"evil","confidence":2}', 'cloud').verdict, 'suspicious');
  assert.equal(parseVerdict('{"verdict":"safe","spoof":false,"brand":"","confidence":7,"reason":""}', 'cloud').confidence, 1);
});

test('validateRule drops unsupported fields and describes rules', () => {
  const r = validateRule({ description: 'x', target: 'download', action: 'block', match: { extensions: ['.EXE', 'apk'], bogus: 1, resourceTypes: ['nope'] }, except: { domains: ['GitHub.com'] }, needs_clarification: '' });
  assert.deepEqual(r.match.extensions, ['exe', 'apk']);
  assert.deepEqual(r.match.resourceTypes, []);
  assert.deepEqual(r.except.domains, ['github.com']);
  assert.match(describeRule(r), /\.exe/);
  assert.throws(() => validateRule({ target: 'weird', action: 'block' }));
  const broad = validateRule({ description: 'x', target: 'request', action: 'block', match: { resourceTypes: ['script'] }, except: {} });
  assert.ok(broadRuleWarning(broad));
});

test('custom rule matching', () => {
  const dl = validateRule({ description: 'zip', target: 'download', action: 'block', match: { extensions: ['zip'] }, except: { domains: ['github.com'] } });
  assert.ok(matchDownload(dl, { filename: 'a.zip', mime: '', domain: 'evil.example' }));
  assert.ok(!matchDownload(dl, { filename: 'a.zip', mime: '', domain: 'github.com' }));
  const rq = validateRule({ description: 'post', target: 'request', action: 'warn', match: { methods: ['post'], crossDomain: true }, except: {} });
  assert.ok(matchRequest(rq, { url: 'https://b.example/x', domain: 'b.example', initiatorDomain: 'a.example', method: 'POST', type: 'xmlhttprequest' }));
  assert.ok(!matchRequest(rq, { url: 'https://a.example/x', domain: 'a.example', initiatorDomain: 'a.example', method: 'POST', type: 'xmlhttprequest' }));
});

test('relevantBrands keeps the prompt small and puts matched brands first', () => {
  const sig = { domain: 'x.test', registrableDomain: 'x.test', title: '', brandsFound: ['PayPal'], formTargets: [], hasPassword: true, hasOtp: false, hasCard: false, fieldTypes: ['password'], domainAgeHint: '', visibleText: 'hello', tier1Flags: [] };
  const picked = relevantBrands(sig, DEFAULT_BRANDS, 'HDFC Bank');
  assert.ok(picked.length <= 6);
  assert.deepEqual(picked.slice(0, 2).map((b) => b.name).sort(), ['HDFC Bank', 'PayPal']);
  const small = buildSpoofPrompt(sig, picked, false).length;
  const full = buildSpoofPrompt(sig, DEFAULT_BRANDS, false).length;
  assert.ok(small < full);
});

test('checkDomain memoises per host and invalidates when brands change', () => {
  const a = checkDomain('hdfcbank-secure-login.com', DEFAULT_BRANDS);
  const b = checkDomain('hdfcbank-secure-login.com', DEFAULT_BRANDS);
  assert.equal(a, b);
  assert.equal(checkDomain('hdfcbank-secure-login.com', []), null);
});

test('custom rules apply to trusted sites too (no verified-site exemption)', () => {
  const tld = validateRule({ description: 'no xyz', target: 'request', action: 'block', match: { tlds: ['xyz'] }, except: {} });
  assert.ok(matchRequest(tld, { url: 'https://shop.xyz/', domain: 'shop.xyz', initiatorDomain: '', method: 'GET', type: 'main_frame' }));
  const dl = validateRule({ description: 'no exe', target: 'download', action: 'block', match: { extensions: ['exe'] }, except: {} });
  // google.com is a top site; the rule still matches downloads served from it.
  assert.ok(matchDownload(dl, { filename: 'setup.exe', mime: '', domain: 'www.google.com' }));
});
