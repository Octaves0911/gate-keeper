import type { PageState } from '../shared/types';

const COLORS: Record<PageState, string> = {
  safe: '#1b8a3a', allowed: '#1b8a3a', checking: '#6b7280', suspicious: '#c77700', malicious: '#c62828',
};

/** Draw the shield icon in the state colour (colour plus glyph, never colour alone). */
function draw(size: number, state: PageState): ImageData {
  const c = new OffscreenCanvas(size, size);
  const g = c.getContext('2d')!;
  const s = size;
  g.fillStyle = COLORS[state];
  g.beginPath();
  g.moveTo(s * 0.5, s * 0.04);
  g.lineTo(s * 0.92, s * 0.2);
  g.lineTo(s * 0.86, s * 0.6);
  g.quadraticCurveTo(s * 0.8, s * 0.86, s * 0.5, s * 0.97);
  g.quadraticCurveTo(s * 0.2, s * 0.86, s * 0.14, s * 0.6);
  g.lineTo(s * 0.08, s * 0.2);
  g.closePath();
  g.fill();
  g.strokeStyle = '#fff'; g.fillStyle = '#fff';
  g.lineWidth = Math.max(1.5, s * 0.1); g.lineCap = 'round'; g.lineJoin = 'round';
  g.beginPath();
  if (state === 'safe' || state === 'allowed') {
    g.moveTo(s * 0.3, s * 0.52); g.lineTo(s * 0.45, s * 0.67); g.lineTo(s * 0.72, s * 0.36); g.stroke();
  } else if (state === 'checking') {
    g.arc(s * 0.5, s * 0.52, s * 0.17, 0, Math.PI * 1.5); g.stroke();
  } else {
    g.moveTo(s * 0.5, s * 0.28); g.lineTo(s * 0.5, s * 0.58); g.stroke();
    g.beginPath(); g.arc(s * 0.5, s * 0.74, s * 0.06, 0, Math.PI * 2); g.fill();
  }
  return g.getImageData(0, 0, s, s);
}

export async function setBadge(tabId: number, state: PageState, blocked: number): Promise<void> {
  try {
    await chrome.action.setIcon({ tabId, imageData: { 16: draw(16, state), 32: draw(32, state) } });
    await chrome.action.setBadgeText({ tabId, text: blocked > 0 ? String(Math.min(blocked, 99)) : '' });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: '#c62828' });
    await chrome.action.setTitle({ tabId, title: `Gatekeeper: ${state}` });
  } catch { /* tab may have closed */ }
}
