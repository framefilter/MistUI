// What a browser meets around the trust page, run by scripts/ns-smoke.sh:
// a fresh install it doesn't trust yet, installing the CA, and a factory
// reset that leaves it trusting a CA the router no longer has.
//
// Installing is done with certutil into the browser's own (throwaway) NSS
// store, then a browser restart: Chrome's certificate manager would take
// effect live, but an outside write to an open store is not seen.
import { createRequire } from 'node:module';
import { spawn, execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';

// require(), not import: a global Playwright is found via NODE_PATH,
// which ES-module resolution ignores.
const { chromium } = createRequire(import.meta.url)('playwright');

const { WORK, OUT, HOME } = process.env;
const RP = 'mist.lan';
const tlsDir = join(WORK, 'tls');
const caPath = join(tlsDir, 'ca.pem');

let failed = 0;
const step = (s) => console.log('--', s);
function check(ok, what, got) {
  console.log(ok ? '   ok  ' : '   FAIL', what, ok || got === undefined ? '' : `(got ${JSON.stringify(got)})`);
  if (!ok) failed++;
}

let mistd;
// startMistd boots the router; wipe makes it a factory reset (new CA,
// no owner). Returns the CA's code, read from the certificate itself.
async function startMistd(wipe) {
  if (mistd) {
    mistd.kill();
    await new Promise((r) => mistd.once('exit', r));
  }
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

const nssdir = join(HOME, '.pki', 'nssdb');
mkdirSync(nssdir, { recursive: true });
execFileSync('certutil', ['-N', '-d', `sql:${nssdir}`, '--empty-password']);

const launch = () => chromium.launchPersistentContext(join(HOME, 'profile'), {
  args: [`--host-resolver-rules=MAP ${RP} 127.0.0.1`], acceptDownloads: true,
  viewport: { width: 900, height: 1000 }, reducedMotion: 'reduce',
});
const pill = async (page) => {
  await page.waitForFunction(() => document.getElementById('status')?.textContent !== 'checking…',
    null, { timeout: 10000 });
  return page.textContent('#status');
};
// The certificate error page commits after goto() rejects; let it, or
// the next navigation is reported as interrupted.
async function httpsFails(page) {
  try {
    await page.goto(`https://${RP}/`);
    return 'loaded';
  } catch (e) {
    await page.waitForTimeout(1500);
    return /ERR_CERT_AUTHORITY_INVALID/.test(e.message) ? true : e.message.split('\n')[0];
  }
}

try {
  step('fresh install, untrusting browser');
  const code = await startMistd(true);
  let ctx = await launch();
  let page = ctx.pages()[0] || await ctx.newPage();
  let r = await httpsFails(page);
  check(r === true, 'https://mist.lan/ is a certificate error', r);

  await page.goto('http://127.0.0.1/');
  check(page.url() === `http://${RP}/`, 'the router\'s IP lands on the trust page by name', page.url());
  r = await pill(page);
  check(r === 'Not trusted yet', 'page says not trusted', r);
  check((await page.textContent('main')).includes(code), `page shows this router's code ${code}`);
  r = await page.$eval('#steps details[open]', (d) => d.dataset.os).catch(() => 'none');
  check(r === 'linux', 'steps for this platform are open', r);
  await page.screenshot({ path: join(OUT, '1-untrusted.png'), fullPage: true });

  const [dl] = await Promise.all([page.waitForEvent('download'), page.click('text=Download certificate')]);
  const crt = join(WORK, 'download.crt');
  await dl.saveAs(crt);
  check(dl.suggestedFilename() === `MistUI-CA-${code}.crt`, 'download is named after the code', dl.suggestedFilename());
  check(readFileSync(crt, 'utf8') === readFileSync(caPath, 'utf8'), 'download is the router\'s CA');

  await page.click('#check');
  await page.waitForSelector('#check-out:not(.hidden)');
  check(/^Not yet/.test(await page.textContent('#check-out')), '"check again" before installing says not yet');

  step('install the certificate');
  execFileSync('certutil', ['-A', '-d', `sql:${nssdir}`, '-n', `MistUI ${code}`, '-t', 'C,,', '-i', crt]);
  await ctx.close();
  ctx = await launch();
  page = ctx.pages()[0] || await ctx.newPage();
  await page.goto(`http://${RP}/`);
  r = await page.waitForURL(`https://${RP}/`, { timeout: 10000 }).then(() => true, () => page.url());
  check(r === true, 'trusted browser goes straight on to the app', r);
  await page.waitForLoadState('networkidle');
  await page.screenshot({ path: join(OUT, '2-app.png') });

  await page.goto(`http://${RP}/?help`);
  r = await pill(page);
  check(r === 'Trusted', 'opened from the app\'s help link: says trusted', r);
  await page.waitForTimeout(1000);
  check(page.url() === `http://${RP}/?help`, '...and stays put instead of bouncing back', page.url());

  step('factory reset');
  const code2 = await startMistd(true);
  check(code2 !== code, `the router has a new code (${code} -> ${code2})`);
  r = await httpsFails(page);
  check(r === true, 'the browser no longer trusts https://mist.lan/', r);
  await page.goto(`http://${RP}/`);
  r = await pill(page);
  check(r === 'Not trusted yet', 'trust page says not trusted', r);
  const text = await page.textContent('main');
  check(text.includes(code2) && !text.includes(code), 'it shows the new code, not the old');
  await page.screenshot({ path: join(OUT, '3-after-reset.png'), fullPage: true });
  await ctx.close();
} catch (e) {
  console.log('   FAIL', e.message.split('\n')[0]);
  failed++;
} finally {
  mistd?.kill();
}
console.log(failed ? `${failed} failed` : 'all passed', `· screenshots in ${OUT}`);
process.exit(failed ? 1 : 0);
