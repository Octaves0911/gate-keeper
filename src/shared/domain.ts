import type { BrandEntry } from './types';

const TWO_LEVEL_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'co.in', 'gov.in', 'ac.in', 'net.in', 'org.in', 'nic.in', 'res.in',
  'com.au', 'net.au', 'org.au', 'co.nz', 'co.jp', 'com.br', 'com.cn', 'com.mx', 'com.sg', 'co.za',
  'com.tr', 'com.hk', 'co.kr', 'bank.in',
]);

export function hostnameOf(url: string): string {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return '';
  }
}

export function registrableDomain(host: string): string {
  host = host.toLowerCase().replace(/\.$/, '');
  if (!host || /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(':')) return host;
  const parts = host.split('.');
  if (parts.length <= 2) return host;
  const last2 = parts.slice(-2).join('.');
  if (TWO_LEVEL_SUFFIXES.has(last2)) return parts.slice(-3).join('.');
  return last2;
}

export function tldOf(host: string): string {
  const parts = host.split('.');
  return parts[parts.length - 1] ?? '';
}

export function isSameSite(a: string, b: string): boolean {
  return registrableDomain(a) === registrableDomain(b);
}

export function isIpHost(host: string): boolean {
  return /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.startsWith('[');
}

export function isLocalHost(host: string): boolean {
  return host === 'localhost' || host.endsWith('.localhost') || host === '127.0.0.1' || host === '[::1]';
}

export function isPunycode(host: string): boolean {
  return host.split('.').some((l) => l.startsWith('xn--'));
}

// --- Punycode decoder (RFC 3492), enough to show and normalise IDN labels ---
export function punycodeDecode(input: string): string {
  const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
  let n = 128, i = 0, bias = 72;
  const output: number[] = [];
  let basic = input.lastIndexOf('-');
  if (basic < 0) basic = 0;
  for (let j = 0; j < basic; j++) output.push(input.charCodeAt(j));
  const adapt = (delta: number, numPoints: number, first: boolean) => {
    let k = 0;
    delta = first ? Math.floor(delta / damp) : delta >> 1;
    delta += Math.floor(delta / numPoints);
    for (; delta > ((base - tMin) * tMax) >> 1; k += base) delta = Math.floor(delta / (base - tMin));
    return Math.floor(k + ((base - tMin + 1) * delta) / (delta + skew));
  };
  for (let idx = basic > 0 ? basic + 1 : 0; idx < input.length; ) {
    const oldi = i;
    for (let w = 1, k = base; ; k += base) {
      if (idx >= input.length) return input;
      const c = input.charCodeAt(idx++);
      const digit = c - 48 < 10 ? c - 22 : c - 65 < 26 ? c - 65 : c - 97 < 26 ? c - 97 : base;
      if (digit >= base) return input;
      i += digit * w;
      const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
      if (digit < t) break;
      w *= base - t;
    }
    const out = output.length + 1;
    bias = adapt(i - oldi, out, oldi === 0);
    n += Math.floor(i / out);
    i %= out;
    output.splice(i++, 0, n);
  }
  return String.fromCodePoint(...output);
}

export function toUnicodeHost(host: string): string {
  return host
    .split('.')
    .map((l) => (l.startsWith('xn--') ? punycodeDecode(l.slice(4)) : l))
    .join('.');
}

const CONFUSABLES: Record<string, string> = {
  а: 'a', е: 'e', о: 'o', р: 'p', с: 'c', х: 'x', у: 'y', і: 'i', ј: 'j', ѕ: 's', һ: 'h', ԁ: 'd', ɡ: 'g',
  ο: 'o', α: 'a', ν: 'v', ι: 'i', ρ: 'p', τ: 't', κ: 'k', ı: 'i', ǝ: 'e', ɑ: 'a', ⅼ: 'l',
};

/** Fold lookalike characters so `hdfcbank` and `hdfcbаnk` (Cyrillic а) compare equal. */
export function foldConfusables(label: string): string {
  let s = '';
  for (const ch of label.normalize('NFKD').replace(/[̀-ͯ]/g, '')) s += CONFUSABLES[ch] ?? ch;
  return s.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/5/g, 's').replace(/\$/g, 's');
}

export function levenshtein(a: string, b: string): number {
  if (a === b) return 0;
  const m = a.length, n = b.length;
  if (!m) return n;
  if (!n) return m;
  let prev = Array.from({ length: n + 1 }, (_, i) => i);
  for (let i = 1; i <= m; i++) {
    const cur = [i];
    for (let j = 1; j <= n; j++) {
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    prev = cur;
  }
  return prev[n];
}

export interface LookalikeHit {
  brand: string;
  realDomain: string;
  why: string;
}

/**
 * Tier 1 lookalike check. Returns a hit when `host` is not owned by a protected brand
 * but imitates one (typo, homoglyph, punycode, or brand-name-in-domain).
 */
export function findLookalike(host: string, brands: BrandEntry[]): LookalikeHit | null {
  const reg = registrableDomain(toUnicodeHost(host));
  const regAscii = registrableDomain(host);
  for (const b of brands) {
    if (b.domains.some((d) => regAscii === d || regAscii.endsWith('.' + d))) return null;
  }
  const label = reg.split('.')[0] ?? '';
  const folded = foldConfusables(label);
  const puny = isPunycode(host);
  for (const b of brands) {
    const real = b.domains[0];
    for (const d of b.domains) {
      const brandLabel = d.split('.')[0];
      if (brandLabel.length < 4) continue;
      const foldedBrand = foldConfusables(brandLabel);
      const dist = levenshtein(folded, foldedBrand);
      if (folded === foldedBrand && label !== brandLabel) {
        return { brand: b.name, realDomain: real, why: puny ? 'homoglyph-punycode' : 'homoglyph' };
      }
      if (dist === 1 && foldedBrand.length >= 5) {
        return { brand: b.name, realDomain: real, why: 'typosquat' };
      }
      // brand label embedded with extra words, e.g. hdfcbank-secure-login.com
      const tokens = label.split(/[-_.]/).map(foldConfusables);
      const joined = foldConfusables(host.split('.').slice(0, -1).join(''));
      if (tokens.includes(foldedBrand) || (foldedBrand.length >= 5 && joined.includes(foldedBrand))) {
        return { brand: b.name, realDomain: real, why: 'brand-in-domain' };
      }
    }
  }
  if (puny) return { brand: '', realDomain: '', why: 'punycode' };
  return null;
}

export function fileExtension(name: string): string {
  const clean = name.split(/[?#]/)[0];
  const base = clean.split(/[\\/]/).pop() ?? '';
  const i = base.lastIndexOf('.');
  return i > 0 ? base.slice(i + 1).toLowerCase() : '';
}

/** Returns all extensions in a filename, e.g. invoice.pdf.exe -> ['pdf','exe']. */
export function allExtensions(name: string): string[] {
  const base = (name.split(/[\\/]/).pop() ?? '').toLowerCase();
  const parts = base.split('.');
  return parts.length > 1 ? parts.slice(1) : [];
}
