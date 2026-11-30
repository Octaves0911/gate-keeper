import { $, esc } from '../shared/dom';
import { sendBg } from '../shared/messages';

interface Info { id: number; filename: string; claimed: string; actual: string; domain: string; reason: string; detail: string; source: string }
const id = Number(new URLSearchParams(location.search).get('id'));
const app = $('#app');

(async () => {
  const info = await sendBg<Info | null>({ type: 'get-download-info', downloadId: id });
  if (!info) { app.innerHTML = '<h1>This download has already been handled.</h1>'; setTimeout(() => window.close(), 1500); return; }
  app.innerHTML = `
    <h1>⚠ Download paused</h1>
    <div class="reason" role="alert">${esc(info.reason)}</div>
    <dl><dt>File</dt><dd>${esc(info.filename)}</dd>
    <dt>It claims to be</dt><dd>${esc(info.claimed)}</dd>
    <dt>It really is</dt><dd>${esc(info.actual)}</dd>
    <dt>From</dt><dd>${esc(info.domain || 'unknown site')}</dd></dl>
    <p class="muted">Checked ${info.source === 'on-device' ? 'on your device' : info.source === 'cloud' ? 'with a cloud model' : 'with Gatekeeper rules'}. Gatekeeper does not scan file contents for viruses.</p>
    <div class="btns"><button class="primary" id="del" autofocus>Delete</button><button id="keep">Keep anyway</button></div>`;
  const done = async (keep: boolean) => { await sendBg({ type: 'download-decision', downloadId: id, keep }); window.close(); };
  $('#del').onclick = () => done(false);
  $('#keep').onclick = () => done(true);
  $('#del').focus();
})();
