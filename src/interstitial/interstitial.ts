import { $, esc } from '../shared/dom';
import { sendBg } from '../shared/messages';

const q = new URLSearchParams(location.search);
const tabId = Number(q.get('tab'));
const url = q.get('u') ?? '';
const brand = q.get('brand') ?? '';
const real = q.get('real') ?? '';
const reason = q.get('reason') ?? '';
const src = q.get('src') ?? 'rules';
let fake = '';
try { fake = new URL(url).hostname; } catch { /* ignore */ }

const where = src === 'on-device' ? 'checked on your device' : src === 'cloud' ? 'checked with a cloud model' : 'caught by Gatekeeper rules';
$('#app').innerHTML = `
<section class="box" role="alertdialog" aria-labelledby="t" aria-describedby="r">
  <h1 id="t"><span class="icon" aria-hidden="true">⚠</span>Dangerous website blocked</h1>
  <p class="reason" id="r">${esc(reason || 'This page is pretending to be another website to steal your information.')}</p>
  <p>${brand ? `Your password or card details could be stolen if you type them here. This page copies <b>${esc(brand)}</b>.` : 'Your password or card details could be stolen if you type them here.'}</p>
  <div class="compare">
    <div class="fake"><small>⚠ You are about to open</small><code>${esc(fake || 'unknown')}</code></div>
    <div class="real"><small>✓ The real website</small><code>${esc(real || (brand ? 'the official ' + brand + ' website' : 'not known'))}</code></div>
  </div>
  <div class="btns">
    <button class="back" id="back" autofocus>Go back to safety</button>
    <button class="proceed" id="proceed" type="button">Proceed anyway</button>
  </div>
  <div id="confirm"></div>
  <p class="meta">Gatekeeper ${where}. Nothing you typed or your browsing history was sent anywhere.</p>
</section>`;
const back = $('#back');
back.focus();
back.onclick = () => sendBg({ type: 'interstitial-back', tabId });
$('#proceed').onclick = () => {
  $('#confirm').innerHTML = `<div class="confirm" role="alert"><b>Are you sure?</b> This website is very likely fake. Scammers can see anything you type.
    <div class="btns"><button id="yes" type="button">Yes, I understand the risk. Continue</button><button id="no" type="button">No, take me back</button></div></div>`;
  $('#yes').onclick = () => sendBg({ type: 'interstitial-proceed', tabId, url });
  $('#no').onclick = () => sendBg({ type: 'interstitial-back', tabId });
  $('#no').focus();
};
