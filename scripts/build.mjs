import { build } from 'vite';
import { deflateSync } from 'node:zlib';
import { cpSync, mkdirSync, writeFileSync, readFileSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const dist = resolve(root, 'dist');
const common = { root, configFile: false, logLevel: 'warn' };

// 1) Extension pages (popup, dashboard, interstitial, download prompt, onboarding, offscreen AI host).
await build({
  ...common,
  base: './',
  build: {
    outDir: dist, emptyOutDir: true, target: 'es2022', sourcemap: false,
    rollupOptions: {
      input: Object.fromEntries(['popup', 'dashboard', 'interstitial', 'download', 'onboarding', 'offscreen']
        .map((n) => [n, resolve(root, `src/${n}/${n}.html`)])),
    },
  },
});

// 2) Service worker (single ES module) and 3) content script (classic IIFE, content scripts cannot be modules).
for (const [entry, name, format] of [['src/background/index.ts', 'background', 'es'], ['src/content/content.ts', 'content', 'iife']]) {
  await build({
    ...common,
    build: {
      outDir: dist, emptyOutDir: false, target: 'es2022', minify: false,
      lib: { entry: resolve(root, entry), formats: [format], name: 'gatekeeper_' + name, fileName: () => `${name}.js` },
    },
  });
}

// 4) Manifest and generated shield icons (no binary assets in the repo).
cpSync(resolve(root, 'manifest.json'), resolve(dist, 'manifest.json'));
mkdirSync(resolve(dist, 'icons'), { recursive: true });

const crcTable = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
const crc = (b) => { let c = 0xffffffff; for (const x of b) c = crcTable[(c ^ x) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
const chunk = (type, data) => { const t = Buffer.from(type); const len = Buffer.alloc(4); len.writeUInt32BE(data.length); const c = Buffer.alloc(4); c.writeUInt32BE(crc(Buffer.concat([t, data]))); return Buffer.concat([len, t, data, c]); };

function shieldPng(size) {
  const raw = Buffer.alloc((size * 4 + 1) * size);
  const inShield = (x, y) => {
    const u = x / size, v = y / size;
    if (v < 0.05 || v > 0.96) return false;
    const half = v < 0.55 ? 0.42 : 0.42 * Math.max(0, 1 - ((v - 0.55) / 0.41) ** 1.6);
    return Math.abs(u - 0.5) <= half;
  };
  const inCheck = (x, y) => {
    const u = x / size, v = y / size, w = 0.07;
    const seg = (ax, ay, bx, by) => {
      const dx = bx - ax, dy = by - ay; const t = Math.max(0, Math.min(1, ((u - ax) * dx + (v - ay) * dy) / (dx * dx + dy * dy)));
      return Math.hypot(u - (ax + t * dx), v - (ay + t * dy)) < w;
    };
    return seg(0.3, 0.52, 0.45, 0.67) || seg(0.45, 0.67, 0.72, 0.36);
  };
  for (let y = 0; y < size; y++) {
    raw[y * (size * 4 + 1)] = 0;
    for (let x = 0; x < size; x++) {
      const o = y * (size * 4 + 1) + 1 + x * 4;
      const s = inShield(x + 0.5, y + 0.5), c = s && inCheck(x + 0.5, y + 0.5);
      const rgba = c ? [255, 255, 255, 255] : s ? [26, 86, 219, 255] : [0, 0, 0, 0];
      raw.set(rgba, o);
    }
  }
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(size, 0); ihdr.writeUInt32BE(size, 4); ihdr[8] = 8; ihdr[9] = 6;
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', ihdr), chunk('IDAT', deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]);
}
for (const s of [16, 32, 48, 128]) writeFileSync(resolve(dist, `icons/icon${s}.png`), shieldPng(s));

const m = JSON.parse(readFileSync(resolve(dist, 'manifest.json'), 'utf8'));
console.log(`Gatekeeper ${m.version} built to ${dist}`);
