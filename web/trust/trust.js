// The "trust this router" page, served over plain HTTP so a browser that
// does not trust the router yet still reaches something helpful. It never
// talks to the API: it only checks whether https://<rp>/ loads without a
// certificate error, and goes there once it does.
'use strict';

const app = document.getElementById('app');
const rp = app.dataset.rp;
const help = app.dataset.help === 'true';
const status = document.getElementById('status');
const out = document.getElementById('check-out');

// trusted resolves true when this browser completes a TLS handshake with
// https://<rp>/ — i.e. it trusts the router's certificate. A no-cors fetch
// needs no CORS headers: it succeeds (opaquely) on any HTTP answer and
// rejects on a network error, which is what a certificate error is.
async function trusted() {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 5000);
  try {
    await fetch(`https://${rp}/api/health`, { mode: 'no-cors', cache: 'no-store', signal: ctl.signal });
    return true;
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

function go() {
  location.href = `https://${rp}/`;
}

async function check(manual) {
  status.textContent = 'checking…';
  status.className = 'pill';
  const ok = await trusted();
  if (ok) {
    status.textContent = 'Trusted';
    status.className = 'pill ok';
    // Opened from the app's help link: the browser can trust the
    // certificate and still refuse passkeys (e.g. a Firefox "accept the
    // risk" exception), so don't bounce straight back — let them choose.
    if (help && !manual) {
      out.textContent = `This browser can reach https://${rp}/ securely. ` +
        'If passkeys still fail there, check the Firefox note below.';
      out.classList.remove('hidden');
      return;
    }
    go();
    return;
  }
  status.textContent = 'Not trusted yet';
  status.className = 'pill warn';
  if (manual) {
    out.textContent = 'Not yet: this browser still does not trust the router. ' +
      'Check that the certificate is installed and marked as trusted, then ' +
      'try again. Some browsers need a restart after installing it.';
    out.classList.remove('hidden');
  }
}

// Open the steps for this platform first. Firefox keeps its own trust list
// on every desktop OS, so it wins over the OS guess there.
function platform() {
  const ua = navigator.userAgent;
  if (/iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1)) return 'ios';
  if (/Android/.test(ua)) return 'android';
  if (/Firefox\//.test(ua)) return 'firefox';
  if (/Macintosh/.test(ua)) return 'mac';
  if (/Windows/.test(ua)) return 'windows';
  if (/Linux|CrOS/.test(ua)) return 'linux';
  return '';
}

const mine = document.querySelector(`#steps details[data-os="${platform()}"]`);
if (mine) {
  mine.open = true;
  mine.parentElement.prepend(mine);
}

document.getElementById('check').addEventListener('click', () => check(true));
check(false);
