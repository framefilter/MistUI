// Shared by the scripts/ui/*-flow.mjs browser tests, which run under
// scripts/ns-smoke.sh: inside private namespaces, with WORK (mistd binary,
// its state), OUT (screenshots) and a throwaway HOME set.
import { createRequire } from 'node:module';
import { spawn, execFileSync } from 'node:child_process';
import { mkdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';

// require(), not import: a global Playwright is found via NODE_PATH,
// which ES-module resolution ignores.
export const { chromium } = createRequire(import.meta.url)('playwright');

export const { WORK, OUT, HOME } = process.env;
export const RP = 'mist.lan';
export const BASE = `https://${RP}`;
const tlsDir = join(WORK, 'tls');
export const caPath = join(tlsDir, 'ca.pem');
const nssdir = join(HOME, '.pki', 'nssdb');

let failed = 0;
export const step = (s) => console.log('--', s);
export function check(ok, what, got) {
  console.log(ok ? '   ok  ' : '   FAIL', what, ok || got === undefined ? '' : `(got ${JSON.stringify(got)})`);
  if (!ok) failed++;
  return ok;
}

let mistd;
// startMistd boots the router; wipe makes it a factory reset (new CA, no
// owner). Returns the CA's code, read from the certificate itself.
export async function startMistd(wipe) {
  await stopMistd();
  if (wipe) {
    rmSync(tlsDir, { recursive: true, force: true });
    rmSync(join(WORK, 'state.json'), { force: true });
  }
  mistd = spawn(join(WORK, 'mistd'), ['-tls-addr', '127.0.0.1:443', '-trust-addr', '127.0.0.1:80',
    '-tls-dir', tlsDir, '-db', join(WORK, 'state.json'), '-rp', RP], { stdio: 'ignore' });
  for (let i = 0; i < 100; i++) {
    try {
      await fetch('http://127.0.0.1/', { redirect: 'manual' });
      break;
    } catch {
      await new Promise((r) => setTimeout(r, 100));
    }
  }
  const subject = execFileSync('openssl', ['x509', '-noout', '-subject', '-in', caPath]).toString();
  return subject.match(/\) ([0-9A-F]{4}-[0-9A-F]{4})/)[1];
}

export async function stopMistd() {
  if (!mistd) return;
  const m = mistd;
  mistd = null;
  m.kill();
  await new Promise((r) => (m.exitCode !== null ? r() : m.once('exit', r)));
}

// The browser's own certificate store, in the throwaway HOME.
export function nssInit() {
  mkdirSync(nssdir, { recursive: true });
  execFileSync('certutil', ['-N', '-d', `sql:${nssdir}`, '--empty-password']);
}

// trustCA installs a CA the way Chrome's certificate manager would. A
// browser already running doesn't see an outside write: launch after.
export function trustCA(file, name) {
  execFileSync('certutil', ['-A', '-d', `sql:${nssdir}`, '-n', name, '-t', 'C,,', '-i', file]);
}

export const launch = (opts = {}) => chromium.launchPersistentContext(join(HOME, 'profile'), {
  args: [`--host-resolver-rules=MAP ${RP} 127.0.0.1`], acceptDownloads: true,
  viewport: { width: 900, height: 1000 }, reducedMotion: 'reduce', ...opts,
});

// A virtual platform authenticator (passkey store) for page.
export async function addAuthenticator(ctx, page) {
  const cdp = await ctx.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true },
  });
  return { cdp, authenticatorId };
}

// The app's visible view, e.g. "view-dash".
export const visibleView = (page) => page.evaluate(() =>
  [...document.querySelectorAll('[id^="view-"]')].find((v) => !v.classList.contains('hidden'))?.id);

export async function waitView(page, id, timeout = 20000) {
  await page.waitForFunction((v) => {
    const el = document.getElementById(v);
    return el && !el.classList.contains('hidden');
  }, id, { timeout });
}

// run wraps a flow: any exception is a failure; the exit code says how it went.
export async function run(flow) {
  try {
    await flow();
  } catch (e) {
    console.log('   FAIL', e.message.split('\n')[0]);
    failed++;
  } finally {
    await stopMistd();
  }
  console.log(failed ? `${failed} failed` : 'all passed', `· screenshots in ${OUT}`);
  process.exit(failed ? 1 : 0);
}
