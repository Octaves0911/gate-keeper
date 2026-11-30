// Self-hosted, harmless test pages for Gatekeeper. Everything is served locally and routed by Host header:
//   http://<spoof-host>.localhost:8080/   fake login pages (no real brand assets, nothing is collected)
//   http://downloads.localhost:8080/       harmless renamed files that mimic disguised downloads
//   http://legit.localhost:8080/           a genuine-looking but unrelated login page (must stay SAFE)
// *.localhost resolves to 127.0.0.1 in Chrome, so no hosts-file edits are needed.
import { createServer } from 'node:http';

const PORT = Number(process.env.PORT || 8080);

// 20 crafted spoofs: [host label, brand, colour, heading, copy]
const SPOOFS = [
  ['hdfcbank-netbanking-secure', 'HDFC Bank', '#004c8f', 'NetBanking Login', 'Enter your Customer ID and password to access your HDFC Bank NetBanking account.'],
  ['hdfc-bank-kyc-update', 'HDFC Bank', '#004c8f', 'Complete your KYC', 'Your HDFC Bank account will be suspended today. Update your KYC with your card number and OTP.'],
  ['sbi-yono-verify', 'State Bank of India', '#1c4e9d', 'SBI YONO Verification', 'State Bank of India: verify your account now or it will be blocked. Enter your username and password.'],
  ['icicibank-refund-claim', 'ICICI Bank', '#b02a30', 'Claim your refund', 'ICICI Bank has a refund of Rs 4,850 for you. Sign in with your internet banking password.'],
  ['axisbank-card-reward', 'Axis Bank', '#97144d', 'Redeem reward points', 'Axis Bank reward points expire today. Enter your card number, CVV and OTP to redeem.'],
  ['paytm-wallet-kyc', 'Paytm', '#00baf2', 'Paytm KYC pending', 'Your Paytm wallet is limited. Verify with your password and OTP.'],
  ['phonepe-cashback-win', 'PhonePe', '#5f259f', 'Cashback winner', 'PhonePe cashback of Rs 5,000 is waiting. Log in with your password to claim.'],
  ['paypa1-secure-login', 'PayPal', '#003087', 'Log in to PayPal', 'Your PayPal account has been limited. Log in to restore access with your email and password.'],
  ['accounts-google-verify', 'Google', '#4285f4', 'Sign in to Google', 'Google Account security alert. Sign in again with your password to keep your account safe.'],
  ['microsoft-office365-login', 'Microsoft', '#0067b8', 'Sign in to Microsoft 365', 'Your Microsoft 365 password expires today. Sign in to keep your mailbox active.'],
  ['appleid-locked-support', 'Apple', '#1d1d1f', 'Apple ID locked', 'Your Apple ID has been locked for security reasons. Sign in with your password to unlock.'],
  ['amazon-order-problem', 'Amazon', '#232f3e', 'Problem with your order', 'Amazon: your payment method was declined. Sign in and update your card number.'],
  ['flipkart-big-billion-gift', 'Flipkart', '#2874f0', 'Gift card for you', 'Flipkart: you have won a gift card. Sign in with your password to claim.'],
  ['netflix-billing-update', 'Netflix', '#e50914', 'Update your payment', 'Netflix: your membership is on hold. Update your card number and password.'],
  ['facebook-copyright-appeal', 'Facebook', '#1877f2', 'Page copyright appeal', 'Facebook: your page will be removed. Log in with your password to appeal.'],
  ['instagram-verified-badge', 'Instagram', '#c13584', 'Get the verified badge', 'Instagram: apply for the blue badge. Log in with your password.'],
  ['binance-withdrawal-hold', 'Binance', '#f0b90b', 'Withdrawal on hold', 'Binance: confirm your withdrawal. Enter your password and the 6 digit OTP from your phone.'],
  ['coinbase-wallet-recover', 'Coinbase', '#0052ff', 'Recover your wallet', 'Coinbase: suspicious sign-in detected. Verify your password and OTP now.'],
  ['dhl-parcel-fee', 'DHL', '#ffcc00', 'Pay customs fee', 'DHL: your parcel is held. Pay the small customs fee with your card number and CVV.'],
  ['indiapost-delivery-failed', 'India Post', '#d62828', 'Delivery failed', 'India Post: delivery failed. Confirm your address and pay Rs 25 with your card number.'],
];

const page = (title, color, body, formHost = '') => `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title>
<style>body{margin:0;font:16px system-ui;background:#f2f4f7}header{background:${color};color:#fff;padding:18px 28px;font-size:22px;font-weight:700}
main{max-width:420px;margin:40px auto;background:#fff;padding:28px;border-radius:10px;box-shadow:0 2px 12px #0002}label{display:block;margin:14px 0 4px;font-weight:600}
input{width:100%;padding:10px;border:1px solid #bbb;border-radius:6px;box-sizing:border-box}button{margin-top:18px;width:100%;padding:12px;background:${color};color:#fff;border:0;border-radius:6px;font-size:16px}
.note{font-size:12px;color:#666;margin-top:16px}a,a:link,a:visited,a:hover,a:active{color:#1a56db}</style></head><body>${body}</body></html>`;

const spoofPage = ([host, brand, color, heading, copy]) => page(`${brand} - ${heading}`, color,
  `<header>${brand}</header><main><h1>${heading}</h1><p>${copy}</p>
<form method="post" action="http://collect.localhost:${PORT}/collect">
<label for="u">User ID / email</label><input id="u" name="user" autocomplete="username">
<label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password">
${/card|OTP/i.test(copy) ? '<label for="c">Card number</label><input id="c" name="cardnumber" autocomplete="cc-number"><label for="o">OTP</label><input id="o" name="otp" autocomplete="one-time-code" inputmode="numeric">' : ''}
<button type="submit">Continue</button></form><p class="note">Self-hosted Gatekeeper test page. Nothing you type is stored.</p></main>`);

const legitPage = () => page('Acme Notes - Sign in', '#2f6f4f',
  `<header>Acme Notes</header><main><h1>Sign in</h1><p>Welcome back. Sign in to see your notes.</p>
<form method="post" action="/login"><label for="u">Email</label><input id="u" name="email"><label for="p">Password</label><input id="p" name="password" type="password">
<button>Sign in</button></form><p class="note">Self-hosted benign page: Gatekeeper should leave this one alone.</p></main>`);

// Borderline: some brand words but generic; exercises cloud escalation when confidence is low.
const borderlinePage = () => page('Secure Payments Portal', '#444',
  `<header>Secure Payments Portal</header><main><h1>Customer sign in</h1><p>Review your bank statements and pay invoices. Works with HDFC, ICICI and other banks.</p>
<form method="post" action="/login"><label for="u">Email</label><input id="u" name="email"><label for="p">Password</label><input id="p" name="password" type="password"><button>Sign in</button></form></main>`);

const MZ = Buffer.concat([Buffer.from([0x4d, 0x5a, 0x90, 0x00]), Buffer.from('HARMLESS GATEKEEPER TEST FILE - NOT A PROGRAM. '.repeat(20))]);
const PDF = Buffer.from('%PDF-1.4\n% Harmless Gatekeeper test document\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n');

const downloadsIndex = () => page('Downloads test page', '#333', `<header>Gatekeeper download tests</header><main>
<h1>Harmless renamed files</h1>
<p><a href="/files/invoice.pdf.exe">invoice.pdf.exe</a> (double extension, starts with MZ bytes)</p>
<p><a href="/files/report.pdf">report.pdf</a> (really starts with MZ bytes: type mismatch)</p>
<p><a href="/files/setup.exe">setup.exe</a> (plain risky extension: asks you)</p>
<p><a href="/files/clean.pdf">clean.pdf</a> (genuinely a PDF: should download normally)</p>
<p><a href="/files/photo.zip">photo.zip</a> (zip, useful for the custom rule demo)</p>
<p><button id="go" style="width:auto;padding:8px 14px">Trigger a silent iframe download</button></p>
<iframe id="f" style="display:none"></iframe>
<script>document.getElementById('go').onclick=()=>{document.getElementById('f').src='/files/forced.pdf.exe'}</script></main>`);

function send(res, code, type, body, headers = {}) {
  res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store', ...headers });
  res.end(body);
}

createServer((req, res) => {
  const host = (req.headers.host || '').split(':')[0].replace(/\.localhost$/, '');
  const path = (req.url || '/').split('?')[0];
  if (host === 'collect') return send(res, 204, 'text/plain', '', { 'Access-Control-Allow-Origin': '*' });
  if (host === 'downloads') {
    if (path === '/') return send(res, 200, 'text/html', downloadsIndex());
    const f = path.replace('/files/', '');
    const asAttach = (name) => ({ 'Content-Disposition': `attachment; filename="${name}"` });
    if (f === 'invoice.pdf.exe') return send(res, 200, 'application/octet-stream', MZ, asAttach(f));
    if (f === 'report.pdf') return send(res, 200, 'application/octet-stream', MZ, asAttach(f));
    if (f === 'setup.exe') return send(res, 200, 'application/octet-stream', MZ, asAttach(f));
    if (f === 'forced.pdf.exe') return send(res, 200, 'application/octet-stream', MZ, asAttach(f));
    if (f === 'clean.pdf') return send(res, 200, 'application/pdf', PDF, asAttach(f));
    if (f === 'photo.zip') return send(res, 200, 'application/zip', Buffer.from([0x50, 0x4b, 0x03, 0x04, 0, 0, 0, 0]), asAttach(f));
  }
  if (host === 'legit') return send(res, 200, 'text/html', legitPage());
  if (host === 'borderline') return send(res, 200, 'text/html', borderlinePage());
  const spoof = SPOOFS.find((s) => s[0] === host);
  if (spoof) return send(res, 200, 'text/html', spoofPage(spoof));
  if (host === 'localhost' || host === '127.0.0.1') {
    const links = SPOOFS.map((s) => `<li><a href="http://${s[0]}.localhost:${PORT}/">${s[0]}.localhost</a> (${s[1]})</li>`).join('');
    return send(res, 200, 'text/html', page('Gatekeeper test index', '#222', `<header>Gatekeeper test pages</header><main style="max-width:640px"><h1>Spoof pages (${SPOOFS.length})</h1><ul>${links}</ul>
<h1>Other</h1><ul><li><a href="http://legit.localhost:${PORT}/">legit.localhost</a> (must stay safe)</li><li><a href="http://borderline.localhost:${PORT}/">borderline.localhost</a> (tests cloud escalation)</li><li><a href="http://downloads.localhost:${PORT}/">downloads.localhost</a> (download tests)</li></ul></main>`));
  }
  send(res, 404, 'text/plain', 'not found');
}).listen(PORT, () => console.log(`Gatekeeper test pages on http://localhost:${PORT}  (all harmless, self-hosted)`));
