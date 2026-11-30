import { $, esc } from '../shared/dom';
import { sendBg } from '../shared/messages';
import { getSettings, setSettings } from '../shared/storage';

let step = 0;
let status = 'Checking…';
let progress = -1;

const LM = () => (self as unknown as { LanguageModel?: { availability: (o?: unknown) => Promise<string>; create: (o?: unknown) => Promise<{ destroy(): void }> } }).LanguageModel;
const opts = { expectedInputs: [{ type: 'text', languages: ['en'] }], expectedOutputs: [{ type: 'text', languages: ['en'] }] };

async function checkNano() {
  const lm = LM();
  if (!lm) { status = 'unsupported'; return; }
  try { status = await lm.availability(opts); } catch { status = 'unavailable'; }
}

async function downloadNano() {
  const lm = LM();
  if (!lm) return;
  progress = 0; render();
  try {
    const s = await lm.create({ ...opts, monitor: (m: EventTarget) => m.addEventListener('downloadprogress', (e) => { progress = (e as unknown as { loaded: number }).loaded; render(); }) });
    s.destroy();
    status = 'available'; progress = -1;
  } catch { status = 'unavailable'; progress = -1; }
  render();
}

function render() {
  const nanoText: Record<string, string> = {
    available: 'Gemini Nano is ready. Gatekeeper will analyse pages on this device.',
    downloadable: 'Gemini Nano can be downloaded to this device (about 2 GB, one time).',
    downloading: 'Gemini Nano is downloading…',
    unavailable: 'Gemini Nano is not available on this device or profile. Gatekeeper will use the cloud model for hard cases and rules for the rest.',
    unsupported: 'This Chrome does not expose the on-device model yet. Gatekeeper will use the cloud model for hard cases and rules for the rest.',
  };
  const bodies = [
    `<h1>Gatekeeper watches out for you</h1>
     <ul><li>Warns you <b>before</b> you type a password or card number on a fake copy of a real site.</li>
     <li>Pauses risky downloads, such as a program disguised as <code>invoice.pdf</code>.</li>
     <li>Keeps one list of everything it blocked, so you can check and undo its decisions.</li></ul>`,
    `<h1>Check on-device AI</h1><p>${esc(nanoText[status] ?? status)}</p>
     ${progress >= 0 ? `<progress max="1" value="${progress}" aria-label="Model download progress"></progress>` : ''}
     ${status === 'downloadable' ? '<button class="primary" id="dl">Download Gemini Nano</button>' : ''}
     <p class="muted">If this says unavailable, enable <code>chrome://flags/#prompt-api-for-gemini-nano</code> and <code>chrome://flags/#optimization-guide-on-device-model</code>, then restart Chrome.</p>`,
    `<h1>Our privacy promise</h1>
     <ul><li>Your browsing history, page text and verdicts <b>stay on this device</b>.</li>
     <li>Only when the on-device model is unavailable or unsure, a short summary of <i>one page</i> (domain, title, field types, a few hundred characters) goes to a cloud model. Never cookies, form values or full URLs.</li>
     <li>Reports you send contain the site's domain, the verdict and the reason, tied to an anonymous ID.</li></ul>`,
  ];
  $('#app').innerHTML = `<div class="card"><div class="steps" aria-hidden="true">${[0, 1, 2].map((i) => `<span class="${i <= step ? 'on' : ''}"></span>`).join('')}</div>
    ${bodies[step]}
    <div class="btns"><button id="prev" ${step === 0 ? 'disabled' : ''}>Back</button><button class="primary" id="next">${step === 2 ? 'Start protecting' : 'Next'}</button></div></div>`;
  $('#prev').onclick = () => { step--; render(); };
  $('#next').onclick = async () => {
    if (step < 2) { step++; render(); return; }
    await setSettings({ ...(await getSettings()), onboardingDone: true });
    await sendBg({ type: 'refresh-config' });
    window.close();
  };
  const dl = document.getElementById('dl');
  if (dl) dl.onclick = downloadNano;
}

void checkNano().then(render);
render();
