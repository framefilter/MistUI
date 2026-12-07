// Drive the MistUI SPA end to end in headless Chromium against the dev VM
// (scripts/dev-vm.sh), with a virtual WebAuthn authenticator standing in
// for a phone/security key.
//
//   node scripts/vm/ui-smoke.mjs [screenshot-dir]
//
// The target must be FRESH (unprovisioned): `scripts/dev-vm.sh reset && up
// && deploy`. Trust is established the way a user does it — the device CA
// from /ca.pem goes into the NSS store Chromium reads (~/.pki/nssdb) —
// because browsers refuse WebAuthn on any certificate error.
import { createRequire } from 'node:module';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

// require(), not import: a globally installed Playwright is found via
// NODE_PATH, which ES-module resolution ignores.
const { chromium } = createRequire(import.meta.url)('playwright');

const BASE = 'https://mist.lan';
const OUT = process.argv[2] || 'ui-smoke-out';
mkdirSync(OUT, { recursive: true });

// --- trust the device CA (fetched with the VM's own cert unverified, then pinned) ---
const caPem = execFileSync('curl', ['-fsSk', '--noproxy', '*', '--resolve',
  'mist.lan:443:127.0.0.1', `${BASE}/ca.pem`]).toString();
const caFile = join(OUT, 'mistui-ca.pem');
writeFileSync(caFile, caPem);
const nssdb = `sql:${join(homedir(), '.pki', 'nssdb')}`;
const nssdir = join(homedir(), '.pki', 'nssdb');
if (!existsSync(join(nssdir, 'cert9.db'))) {
  // Only on a missing store: -N on an existing one prompts on the tty.
  mkdirSync(nssdir, { recursive: true });
  execFileSync('certutil', ['-N', '-d', nssdb, '--empty-password'], { stdio: 'ignore' });
}
try { execFileSync('certutil', ['-D', '-d', nssdb, '-n', 'mistui-dev-vm'], { stdio: 'ignore' }); } catch {}
execFileSync('certutil', ['-A', '-d', nssdb, '-n', 'mistui-dev-vm', '-t', 'C,,', '-i', caFile]);

// If the host routes HTTPS through a proxy, keep it for everything except
// the VM (QEMU forwards 127.0.0.1:443 to it).
const envProxy = process.env.HTTPS_PROXY || process.env.https_proxy;
const browser = await chromium.launch({
  args: ['--host-resolver-rules=MAP mist.lan 127.0.0.1'],
  ...(envProxy ? { proxy: { server: envProxy, bypass: 'mist.lan,127.0.0.1' } } : {}),
});
// reducedMotion: screenshots shouldn't catch the cards' fade-in halfway.
const ctx = await browser.newContext({ viewport: { width: 1100, height: 900 },
  deviceScaleFactor: 2, reducedMotion: 'reduce' });
const page = await ctx.newPage();
const cdp = await ctx.newCDPSession(page);
await cdp.send('WebAuthn.enable');
const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
  options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true },
});

const consoleErrors = [];
page.on('console', (m) => { if (m.type() === 'error') consoleErrors.push(m.text()); });
// Name refused requests: Chromium's console line for them has no URL.
page.on('response', async (r) => {
  if (r.status() !== 401) return;
  // Was it refused with the session the page holds now, or an older one
  // (a reply that outlived a lock/unlock)? Only the former is a lapse.
  const sent = ((await r.request().allHeaders()).cookie || '').match(/mistui_session=([^;]+)/);
  const now = (await ctx.cookies(BASE)).find((c) => c.name === 'mistui_session');
  const which = !sent ? 'no cookie' : now && sent[1] === now.value ? 'CURRENT session' : 'an older session';
  consoleErrors.push(`401 ${r.request().method()} ${new URL(r.url()).pathname} (during: ${currentStep}; ${which})`);
});
page.on('dialog', async (d) => { consoleErrors.push(`dialog: ${d.message()}`); await d.dismiss(); });

let n = 0;
const shot = async (name) => {
  const f = join(OUT, `${String(++n).padStart(2, '0')}-${name}.png`);
  await page.screenshot({ path: f, fullPage: true });
  console.log('screenshot', f);
};
let currentStep = '';
const step = (s) => { currentStep = s; console.log('--', s); };

// On any failure: a screenshot plus which view and status were showing.
async function onFailure(e) {
  await page.screenshot({ path: join(OUT, 'FAILED.png'), fullPage: true }).catch(() => {});
  const state = await page.evaluate(() => ({
    view: [...document.querySelectorAll('[id^="view-"]')]
      .filter((v) => !v.classList.contains('hidden')).map((v) => v.id),
    status: document.getElementById('status').textContent,
    outs: [...document.querySelectorAll('pre.out:not(.hidden), .warn-text:not(.hidden)')]
      .map((o) => `${o.id}: ${o.textContent.trim().slice(0, 160)}`),
  })).catch(() => ({}));
  console.log('!! FAILED:', e.message.split('\n')[0]);
  console.log('   state:', JSON.stringify(state));
  console.log('   console errors:', consoleErrors);
  await browser.close();
  process.exit(1);
}

try {
step('load + setup');
await page.goto(BASE + '/');
await page.locator('#view-setup').waitFor({ state: 'visible' });
await shot('setup');
await page.click('#setup-create');

step('recovery code');
await page.locator('#view-recovery').waitFor({ state: 'visible', timeout: 20000 });
const code = (await page.textContent('#recovery-code')).trim();
console.log('recovery code length', code.length);
await shot('recovery');
await page.click('#recovery-saved');

step('wizard 1: travel network');
await page.locator('#wiz-1').waitFor({ state: 'visible' });
await page.fill('#wiz-ap-ssid', 'MistTravel');
await page.fill('#wiz-ap-key', 'correct-horse-battery');
await shot('wizard-ap');
await page.click('#wiz-ap-save');

step('wizard 2: uplink scan');
await page.locator('#wiz-2').waitFor({ state: 'visible', timeout: 60000 });
await page.click('#wiz-scan');
await page.locator('#wiz-networks .net-item, #wiz-networks:has-text("fail")')
  .first().waitFor({ timeout: 60000 });
await shot('wizard-scan');
const hotel = page.locator('#wiz-networks .net-item', { hasText: 'HotelGuest' });
if (await hotel.count()) {
  await hotel.first().click();
  await page.click('#wiz-join-go');
  // Joins and then probes for a portal; the VM's "hotel" has no internet,
  // so expect the portal / offline path rather than step 3.
  await page.waitForFunction(() => {
    const o = document.getElementById('wiz-uplink-out');
    return o && /connected|failed|couldn't/i.test(o.textContent);
  }, null, { timeout: 90000 }).catch(() => {});
  // The VM's hotel has no internet: expect the "no internet yet" state.
  await page.locator('#wiz-offline, #wiz-portal').first()
    .waitFor({ state: 'visible', timeout: 20000 }).catch(() => {});
  await shot('wizard-join');
  if (await page.locator('#wiz-offline').isVisible()) await page.click('#wiz-offline-continue');
} else {
  console.log('HotelGuest not in scan results');
}
if (await page.locator('#wiz-2').isVisible()) await page.click('#wiz-skip-uplink');

step('wizard 3: skip VPN');
await page.locator('#wiz-3').waitFor({ state: 'visible' });
await page.click('#wiz-skip-vpn');

step('dashboard');
await page.locator('#view-dash').waitFor({ state: 'visible', timeout: 20000 });
await page.waitForTimeout(2000);
await shot('dashboard');
await page.emulateMedia({ colorScheme: 'dark' });
await shot('dashboard-dark');
await page.setViewportSize({ width: 390, height: 844 });
await shot('dashboard-phone-dark');
await page.setViewportSize({ width: 1100, height: 900 });
await page.emulateMedia({ colorScheme: 'light' });

step('vpn: import a placeholder config');
if (!(await page.locator('#vpn-none').isVisible())) console.log('!! expected the no-VPN state');
// Throwaway keys and a documentation-range endpoint (RFC 5737): exercises
// import and the configured state without a real server.
const key = () => Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64');
await page.fill('#vpn-conf', `[Interface]\nPrivateKey = ${key()}\nAddress = 10.66.0.2/32\n\n` +
  `[Peer]\nPublicKey = ${key()}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.10:51820\n`);
await page.click('#vpn-import');
await page.locator('#vpn-controls').waitFor({ state: 'visible', timeout: 20000 });
if (await page.locator('#vpn-none').isVisible()) console.log('!! no-VPN state still shown after import');
await shot('dashboard-vpn-configured');

step('vpn: a tunnel that never connects is not "Protected"');
// The placeholder's endpoint is a documentation address: nothing answers,
// as on a network that blocks WireGuard. The interface still comes up.
await page.click('#vpn-up');
await page.waitForFunction(() => /Connecting|Not connecting/.test(document.getElementById('vpn-status').textContent),
  null, { timeout: 20000 }).catch(() => {});
console.log('vpn status right after connect:', (await page.textContent('#vpn-status')).trim().slice(0, 60));
await page.waitForFunction(() => /Not connecting/.test(document.getElementById('vpn-status').textContent),
  null, { timeout: 40000 }).catch(() => console.log('!! never said the VPN is not connecting'));
const pill = (await page.textContent('#status')).trim();
if (/Protected/.test(pill)) console.log('!! pill claims protection with a dead tunnel:', pill);
console.log('pill with a dead tunnel:', pill);
await page.waitForFunction(() => !document.getElementById('vpn-up').disabled, null, { timeout: 10000 }).catch(() => {});
await page.locator('#vpn-status').scrollIntoViewIfNeeded();
await shot('vpn-not-connecting');
await page.click('#vpn-down');
await page.waitForFunction(() => /Disconnected/.test(document.getElementById('vpn-status').textContent),
  null, { timeout: 20000 }).catch(() => console.log('!! never showed Disconnected'));

step('dashboard: change network');
await page.click('#net-change');
await page.locator('#dash-networks .net-item').first().waitFor({ timeout: 60000 });
await page.locator('#dash-change').scrollIntoViewIfNeeded();
await shot('dashboard-change-network');
await page.click('#dash-change-cancel');

step('lock + passkey unlock');
await page.click('#lock');
await page.locator('#view-login').waitFor({ state: 'visible' });
await page.click('#login-passkey');
await page.locator('#view-dash').waitFor({ state: 'visible', timeout: 20000 });
await shot('unlocked');

step('lost passkey: recovery code, then a new passkey and a new code');
await cdp.send('WebAuthn.clearCredentials', { authenticatorId }); // the passkey is gone
await page.click('#lock');
await page.locator('#view-login').waitFor({ state: 'visible' });
await page.click('#view-login summary');
await page.fill('#recovery-input', code);
await page.click('#login-recovery');
await page.locator('#view-rekey').waitFor({ state: 'visible', timeout: 20000 });
await shot('rekey');
await page.click('#rekey-create');
await page.locator('#view-recovery').waitFor({ state: 'visible', timeout: 20000 });
const code2 = (await page.textContent('#recovery-code')).trim();
if (!code2 || code2 === code) console.log('!! no new recovery code after re-keying');
await page.click('#recovery-saved');
await page.locator('#view-dash').waitFor({ state: 'visible', timeout: 20000 });
await page.locator('#dash-recovery-banner').waitFor({ state: 'hidden', timeout: 15000 })
  .catch(() => console.log('!! no-recovery-code banner still shown'));
// The session that used the code gets guidance, not "was this you?".
await page.locator('#dash-security-notice').waitFor({ state: 'visible', timeout: 15000 })
  .catch(() => console.log('!! no recovery notice after re-keying'));
if (!/You signed in with your recovery code/.test(await page.textContent('#sn-title')))
  console.log('!! recovery notice is not the "yours" variant');
await shot('recovery-notice');

step('remove the lost passkey');
await page.locator('#pk-list li').nth(1).waitFor({ timeout: 10000 });
const before = await page.locator('#pk-list li').count();
const rm = page.locator('#pk-list li').first().locator('button');
await rm.click();            // arms it
await rm.click();            // confirms; then the passkey touch
await page.locator('#pk-out').waitFor({ state: 'visible', timeout: 20000 });
await page.waitForFunction((n) => document.querySelectorAll('#pk-list li').length === n,
  before - 1, { timeout: 10000 }).catch(() => {});
console.log('passkeys:', before, '->', await page.locator('#pk-list li').count(),
  '|', (await page.textContent('#pk-out')).trim());
await page.locator('#pk-list').scrollIntoViewIfNeeded();
await shot('passkeys');
// The lost passkey was the only one from before the recovery: the notice
// has nobody left to warn and clears itself.
await page.locator('#dash-security-notice').waitFor({ state: 'hidden', timeout: 10000 })
  .catch(() => console.log('!! recovery notice still shown after removing the lost passkey'));

step('add a phone by QR code');
const keysBefore = await page.locator('#pk-list li').count();
await page.click('#pk-pair');
await page.locator('#pair-panel').waitFor({ state: 'visible', timeout: 20000 });
const link = (await page.textContent('#pair-link')).trim();
if (!/^https:\/\/mist\.lan\/#pair=[A-Za-z0-9_-]{16,}$/.test(link)) console.log('!! odd pairing link', link);
// What the camera sees must be the link: decode the on-screen QR.
const qrPng = join(OUT, 'pair-qr.png');
await page.locator('#pair-qr').screenshot({ path: qrPng });
try {
  const decoded = execFileSync('zbarimg', ['--raw', '-q', qrPng]).toString().trim();
  if (decoded !== link) console.log('!! on-screen QR decodes to', decoded);
  else console.log('on-screen QR decodes to the link');
} catch (e) {
  console.log('!! on-screen QR did not decode:', e.message.split('\n')[0]);
}
await page.locator('#pair-panel').scrollIntoViewIfNeeded();
await shot('pairing');

// The phone: a separate browser profile with its own authenticator.
const phoneCtx = await browser.newContext({ viewport: { width: 390, height: 844 },
  deviceScaleFactor: 2, reducedMotion: 'reduce' });
const phone = await phoneCtx.newPage();
const phoneCdp = await phoneCtx.newCDPSession(phone);
await phoneCdp.send('WebAuthn.enable');
await phoneCdp.send('WebAuthn.addVirtualAuthenticator', {
  options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true },
});
await phone.goto(link);
await phone.locator('#view-pair').waitFor({ state: 'visible', timeout: 20000 });
if (await phone.evaluate(() => location.hash)) console.log('!! pairing token left in the address bar');
await phone.fill('#pair-label', 'Phone');
await phone.screenshot({ path: join(OUT, 'pair-device.png') });
await phone.click('#pair-create');
await phone.locator('#view-dash').waitFor({ state: 'visible', timeout: 20000 })
  .catch(() => console.log('!! paired phone did not reach the dashboard'));
await phone.screenshot({ path: join(OUT, 'pair-device-signed-in.png') });

await page.waitForFunction(() => /Added/.test(document.getElementById('pair-timer').textContent),
  null, { timeout: 15000 }).catch(() => console.log('!! laptop never saw the pairing finish'));
await page.waitForFunction((n) => document.querySelectorAll('#pk-list li').length === n,
  keysBefore + 1, { timeout: 10000 }).catch(() => {});
console.log('passkeys:', keysBefore, '->', await page.locator('#pk-list li').count(),
  '|', (await page.textContent('#pair-timer')).trim());
await shot('paired');
// The link is spent: opening it again gets a clear refusal.
await phone.goto('about:blank');
await phone.goto(link);
await phone.click('#pair-create');
await phone.locator('#pair-dev-out').waitFor({ state: 'visible', timeout: 20000 });
console.log('reused link:', (await phone.textContent('#pair-dev-out')).trim());
await phoneCtx.close();

} catch (e) {
  await onFailure(e);
}

console.log('console errors:', consoleErrors.length ? consoleErrors : 'none');
await browser.close();
