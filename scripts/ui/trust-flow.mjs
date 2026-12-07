// What a browser meets around the trust page, run by scripts/ns-smoke.sh:
// a fresh install it doesn't trust yet, installing the CA, and a factory
// reset that leaves it trusting a CA the router no longer has.
//
// Installing is done with certutil into the browser's own (throwaway) NSS
// store, then a browser restart: Chrome's certificate manager would take
// effect live, but an outside write to an open store is not seen.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { RP, WORK, OUT, caPath, step, check, startMistd, nssInit, trustCA, launch, run } from './lib.mjs';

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

await run(async () => {
  nssInit();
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
  await page.screenshot({ path: join(OUT, 'trust-1-untrusted.png'), fullPage: true });

  const [dl] = await Promise.all([page.waitForEvent('download'), page.click('text=Download certificate')]);
  const crt = join(WORK, 'download.crt');
  await dl.saveAs(crt);
  check(dl.suggestedFilename() === `MistUI-CA-${code}.crt`, 'download is named after the code', dl.suggestedFilename());
  check(readFileSync(crt, 'utf8') === readFileSync(caPath, 'utf8'), 'download is the router\'s CA');

  await page.click('#check');
  await page.waitForSelector('#check-out:not(.hidden)');
  check(/^Not yet/.test(await page.textContent('#check-out')), '"check again" before installing says not yet');

  step('install the certificate');
  trustCA(crt, `MistUI ${code}`);
  await ctx.close();
  ctx = await launch();
  page = ctx.pages()[0] || await ctx.newPage();
  await page.goto(`http://${RP}/`);
  r = await page.waitForURL(`https://${RP}/`, { timeout: 10000 }).then(() => true, () => page.url());
  check(r === true, 'trusted browser goes straight on to the app', r);
  await page.waitForLoadState('networkidle');
  await page.screenshot({ path: join(OUT, 'trust-2-app.png') });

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
  await page.screenshot({ path: join(OUT, 'trust-3-after-reset.png'), fullPage: true });
  await ctx.close();
});
