// Sign-in, run by scripts/ns-smoke.sh: claiming the router with a passkey,
// locking and unlocking, losing the passkey and getting back in with the
// recovery code, adding a phone by pairing link, and a factory reset
// letting a new owner claim it. Passkeys are Chromium virtual
// authenticators. Host mistd has no OpenWRT under it: no travel network
// can exist, so each browser is told one does (the one faked answer, see
// pretendSetUp) to reach the dashboard, whose network panels then stay
// empty. This is about who gets in, not networking.
import { join } from 'node:path';
import {
  BASE, RP, OUT, caPath, step, check, startMistd, nssInit, trustCA, launch, chromium,
  addAuthenticator, visibleView, waitView, run,
} from './lib.mjs';

// pretendSetUp makes /api/wifi/status report a travel network, so the app
// shows the dashboard (with the passkey list) instead of the setup wizard.
// Everything about signing in still goes to mistd untouched.
async function pretendSetUp(ctx) {
  // Host mistd has no real answer to pass on (no uci), so this is the
  // whole of it.
  await ctx.route('**/api/wifi/status', (route) => route.fulfill({ json: { apEnabled: true, ssid: 'Test' } }));
}

const shot = (page, name) => page.screenshot({ path: join(OUT, `auth-${name}.png`), fullPage: true });
const signedIn = async (page) => ['view-dash', 'view-wizard'].includes(await visibleView(page));
const waitSignedIn = (page) => page.waitForFunction(() => ['view-dash', 'view-wizard'].some((id) =>
  !document.getElementById(id).classList.contains('hidden')), null, { timeout: 20000 });

async function lock(page) {
  await page.click('#lock');
  await waitView(page, 'view-login');
}

async function recoveryLogin(page, code) {
  if (!(await page.locator('#recovery-input').isVisible())) await page.click('#view-login summary');
  await page.fill('#recovery-input', code);
  await page.click('#login-recovery');
}

await run(async () => {
  nssInit();
  const caCode = await startMistd(true);
  trustCA(caPath, `MistUI ${caCode}`);
  const ctx = await launch();
  await pretendSetUp(ctx);
  const page = ctx.pages()[0] || await ctx.newPage();
  const { cdp, authenticatorId } = await addAuthenticator(ctx, page);

  step('claim the router');
  await page.goto(BASE + '/');
  await waitView(page, 'view-setup');
  await page.click('#setup-create');
  await waitView(page, 'view-recovery', 30000);
  const code = (await page.textContent('#recovery-code')).trim();
  check(code.length >= 16, 'a recovery code is shown', code.length);
  await shot(page, '1-recovery');
  await page.click('#recovery-saved');
  await waitSignedIn(page);
  check(true, `signed in (${await visibleView(page)})`);

  step('a second browser is not let in');
  const stranger = await chromium.launch({ args: [`--host-resolver-rules=MAP ${RP} 127.0.0.1`] });
  const sp = await (await stranger.newContext()).newPage();
  await sp.goto(BASE + '/');
  await waitView(sp, 'view-login');
  check(true, 'it gets the sign-in screen');
  const api = await sp.evaluate(async () => (await fetch('/api/session')).json());
  check(api.authenticated === false, '/api/session says not authenticated', api);
  await stranger.close();

  step('lock, then unlock with the passkey');
  await lock(page);
  await page.click('#login-passkey');
  await waitSignedIn(page);
  check(await signedIn(page), 'unlocked');

  step('a wrong recovery code is refused');
  await lock(page);
  await recoveryLogin(page, 'AAAA-BBBB-CCCC-DDDD-EEEE');
  await page.locator('#login-out:not(.hidden)').waitFor({ timeout: 10000 });
  check(await visibleView(page) === 'view-login', 'still on the sign-in screen');
  check((await page.textContent('#login-out')).trim().length > 0,
    `with a reason: "${(await page.textContent('#login-out')).trim()}"`);

  step('lost passkey: the recovery code gets back in');
  await cdp.send('WebAuthn.clearCredentials', { authenticatorId });
  await page.reload();
  await waitView(page, 'view-login');
  await recoveryLogin(page, code);
  await waitView(page, 'view-rekey');
  check(true, 'asked for a new passkey');
  await shot(page, '2-rekey');
  await page.click('#rekey-create');
  await waitView(page, 'view-recovery');
  const code2 = (await page.textContent('#recovery-code')).trim();
  check(code2 && code2 !== code, 'and given a new recovery code');
  await page.click('#recovery-saved');
  await waitSignedIn(page);
  check(await signedIn(page), 'signed in with the new passkey');

  step('the spent code no longer works');
  await lock(page);
  await recoveryLogin(page, code);
  await page.locator('#login-out:not(.hidden)').waitFor({ timeout: 10000 });
  check(await visibleView(page) === 'view-login', 'old recovery code refused');
  await page.click('#login-passkey');
  await waitSignedIn(page);

  step('remove the lost passkey');
  await page.locator('#pk-list li').nth(1).waitFor({ timeout: 10000 });
  const before = await page.locator('#pk-list li').count();
  const rm = page.locator('#pk-list li').first().locator('button');
  await rm.click(); // arms it
  await rm.click(); // confirms; then the passkey touch
  await page.waitForFunction((n) => document.querySelectorAll('#pk-list li').length === n,
    before - 1, { timeout: 15000 }).catch(() => {});
  const after = await page.locator('#pk-list li').count();
  check(after === before - 1, `passkeys ${before} -> ${after}`);
  check(await page.locator('#pk-list li button').first().isDisabled(), 'the last passkey cannot be removed');

  step('add a phone by pairing link');
  await page.click('#pk-pair');
  await page.locator('#pair-panel').waitFor({ state: 'visible', timeout: 20000 });
  const link = (await page.textContent('#pair-link')).trim();
  check(/^https:\/\/mist\.lan\/#pair=[A-Za-z0-9_-]{16,}$/.test(link), 'a pairing link is shown', link);
  const phoneBrowser = await chromium.launch({ args: [`--host-resolver-rules=MAP ${RP} 127.0.0.1`] });
  const phoneCtx = await phoneBrowser.newContext({ viewport: { width: 390, height: 844 } });
  await pretendSetUp(phoneCtx);
  const phone = await phoneCtx.newPage();
  await addAuthenticator(phoneCtx, phone);
  await phone.goto(link);
  await waitView(phone, 'view-pair');
  check(!(await phone.evaluate(() => location.hash)), 'the token is cleared from the address bar');
  await phone.fill('#pair-label', 'Phone');
  await phone.click('#pair-create');
  await waitSignedIn(phone);
  check(await signedIn(phone), 'the phone is signed in');
  await page.waitForFunction((n) => document.querySelectorAll('#pk-list li').length === n,
    after + 1, { timeout: 15000 }).catch(() => {});
  check(await page.locator('#pk-list li').count() === after + 1, 'the laptop lists the phone\'s passkey');
  await phone.goto('about:blank');
  await phone.goto(link);
  await phone.click('#pair-create');
  await phone.locator('#pair-dev-out').waitFor({ state: 'visible', timeout: 20000 });
  check(!(await signedIn(phone)), `the link is spent: "${(await phone.textContent('#pair-dev-out')).trim()}"`);
  await phoneBrowser.close();
  await shot(page, '3-passkeys');

  step('factory reset: a new owner can claim it');
  const caCode2 = await startMistd(true);
  trustCA(caPath, `MistUI ${caCode2}`);
  await ctx.close();
  const ctx2 = await launch();
  const p2 = ctx2.pages()[0] || await ctx2.newPage();
  const auth2 = await addAuthenticator(ctx2, p2);
  await p2.goto(BASE + '/');
  await waitView(p2, 'view-setup');
  check(true, 'setup screen again');
  await p2.click('#setup-create');
  await waitView(p2, 'view-recovery', 30000);
  await p2.click('#recovery-saved');
  await waitSignedIn(p2);
  check(await signedIn(p2), 'claimed by the new owner');
  const { credentials } = await auth2.cdp.send('WebAuthn.getCredentials', { authenticatorId: auth2.authenticatorId });
  check(credentials.length === 1, 'with one passkey');
  await ctx2.close();
});
