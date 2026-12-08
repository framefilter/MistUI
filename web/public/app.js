// MistUI SPA. Vanilla ES modules, no build step — small enough that a
// framework would cost more than it saves at this stage.
//
// Auth model: WebAuthn passkey (or the one-time recovery code) is the only
// way in. The Go []byte JSON convention is standard base64; WebAuthn
// identifiers travel as base64url.

const $ = (id) => document.getElementById(id);

// --- encoding helpers ---

const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const b64urlToBuf = (s) => {
  const std = s.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(std + '='.repeat((4 - (std.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0)).buffer;
};
const bufToB64url = (buf) =>
  b64(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

// Auth endpoints legitimately return 401 as part of their flow; every other
// 401 means the session lapsed (idle timeout), so we bounce to the lock
// screen instead of showing a cryptic error.
const AUTH_PATHS = ['/api/login', '/api/register', '/api/session', '/api/pair/begin', '/api/pair/finish'];

// opts.background marks the dashboard's own status polling: the server
// does not count it as use, so an unattended tab still locks itself.
async function api(method, path, body, opts = {}) {
  const epoch = viewEpoch;
  const headers = {};
  if (body) headers['Content-Type'] = 'application/json';
  if (opts.background) headers['X-Mist-Background'] = '1';
  const res = await fetch(path, {
    method,
    credentials: 'same-origin',
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let data;
  try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
  // A 401 means the session lapsed only if nothing changed while the
  // request was out: on a slow router, a reply can arrive after the owner
  // locked, unlocked or registered a passkey (each a new session), and the
  // old session's refusal says nothing about the current one. Background
  // polls never decide this here; pollStatus does.
  if (res.status === 401 && !opts.background && epoch === viewEpoch &&
      !AUTH_PATHS.some((p) => path.startsWith(p))) {
    sessionLapsed();
  }
  return { ok: res.ok, status: res.status, data };
}

let lapsing = false;
function sessionLapsed() {
  if (lapsing) return; // avoid a storm from concurrent calls
  lapsing = true;
  setStatus('Locked', 'warn');
  $('lock').classList.add('hidden');
  show('view-login');
  say('login-out', 'Locked after 15 minutes without use. Unlock to continue.');
  setTimeout(() => { lapsing = false; }, 1000);
}

// --- view plumbing ---

const VIEWS = ['view-setup', 'view-recovery', 'view-rekey', 'view-pair', 'view-login', 'view-wizard', 'view-dash'];
// Bumped on every view change and every new session: a result from before
// (lock, unlock, recovery, a passkey added) describes a page or session that
// is no longer current.
let viewEpoch = 0;
function show(view) {
  viewEpoch++;
  for (const v of VIEWS) $(v).classList.toggle('hidden', v !== view);
}

function setStatus(label, kind) {
  const el = $('status');
  el.textContent = label;
  el.className = 'pill' + (kind ? ' ' + kind : '');
}

function say(id, msg) {
  const el = $(id);
  el.textContent = msg;
  el.classList.remove('hidden');
}

// busy disables a button while its request runs, so a second click can't
// send it twice, and says what is happening on the button itself.
function busy(btn, on, label) {
  if (on) {
    btn.dataset.label = btn.textContent;
    if (label) btn.textContent = label;
    btn.disabled = true;
    btn.setAttribute('aria-busy', 'true');
  } else {
    if (btn.dataset.label) btn.textContent = btn.dataset.label;
    btn.disabled = false;
    btn.removeAttribute('aria-busy');
  }
}

// A name for a new passkey, guessed from the browser; the owner can edit it.
function deviceLabel() {
  const ua = navigator.userAgent;
  const os = /iPhone/.test(ua) ? 'iPhone' : /iPad/.test(ua) ? 'iPad'
    : /Android/.test(ua) ? 'Android' : /Mac OS X/.test(ua) ? 'Mac'
    : /Windows/.test(ua) ? 'Windows' : /Linux/.test(ua) ? 'Linux' : 'This device';
  const br = /Edg\//.test(ua) ? 'Edge' : /Firefox\//.test(ua) ? 'Firefox'
    : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : '';
  return br ? `${os}, ${br}` : os;
}

// --- WebAuthn ceremonies ---

async function register(label = '') {
  let begin = await api('POST', '/api/register/begin');
  if (begin.status === 428) {
    // Adding a passkey to a provisioned router: confirm it's you first.
    await stepUp(begin.data.purpose);
    begin = await api('POST', '/api/register/begin');
  }
  if (!begin.ok) throw new Error(`begin: ${begin.status}`);
  const cred = await createCredential(begin.data);
  const finish = await api('POST', '/api/register/finish', {
    clientDataJSON: b64(cred.response.clientDataJSON),
    attestationObject: b64(cred.response.attestationObject),
    label,
  });
  if (!finish.ok) throw new Error(`finish: ${finish.status}`);
  viewEpoch++; // the first passkey, or a recovery session's, issues a new session
  return finish.data; // { registered, credentialId, recoveryCode? }
}

// createCredential asks the browser for a new passkey, from the options a
// register/begin (or pair/begin) answered with.
async function createCredential(o) {
  return navigator.credentials.create({
    publicKey: {
      rp: { id: o.rpId, name: 'MistUI' },
      user: {
        id: b64urlToBuf(o.user.id),
        name: o.user.name,
        displayName: o.user.name,
      },
      challenge: b64urlToBuf(o.challenge),
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }], // ES256 only
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
      excludeCredentials: (o.excludeCredentialIds || []).map((id) => ({
        type: 'public-key',
        id: b64urlToBuf(id),
      })),
      attestation: 'none', // trust-on-first-use: the server ignores it anyway
    },
  });
}

async function loginPasskey() {
  const begin = await api('POST', '/api/login/begin');
  if (!begin.ok) throw new Error(`begin: ${begin.status}`);
  const o = begin.data;
  const cred = await navigator.credentials.get({
    publicKey: {
      rpId: o.rpId,
      challenge: b64urlToBuf(o.challenge),
      allowCredentials: (o.credentialIds || []).map((id) => ({
        type: 'public-key',
        id: b64urlToBuf(id),
      })),
      userVerification: 'preferred',
    },
  });
  const finish = await api('POST', '/api/login/finish', {
    credentialId: bufToB64url(cred.rawId),
    authenticatorData: b64(cred.response.authenticatorData),
    clientDataJSON: b64(cred.response.clientDataJSON),
    signature: b64(cred.response.signature),
  });
  if (!finish.ok) throw new Error(`finish: ${finish.status}`);
}

// stepUp runs the fresh-assertion ceremony (§4.2). The passkey must verify
// the person (fingerprint, face or PIN), not just register a touch.
// purpose: 'action' (one destructive action), 'manage' (a few minutes of
// adding and removing passkeys) or 'notice' (answering the recovery
// notice, with a passkey from before it); the server's 428 names it.
async function stepUp(purpose = 'action') {
  const begin = await api('POST', '/api/stepup/begin', { purpose });
  if (!begin.ok) throw new Error(`step-up begin: ${begin.status}`);
  const o = begin.data;
  const cred = await navigator.credentials.get({
    publicKey: {
      rpId: o.rpId,
      challenge: b64urlToBuf(o.challenge),
      allowCredentials: (o.credentialIds || []).map((id) => ({
        type: 'public-key',
        id: b64urlToBuf(id),
      })),
      userVerification: 'required',
    },
  });
  const finish = await api('POST', '/api/stepup/finish', {
    credentialId: bufToB64url(cred.rawId),
    authenticatorData: b64(cred.response.authenticatorData),
    clientDataJSON: b64(cred.response.clientDataJSON),
    signature: b64(cred.response.signature),
    purpose,
  });
  if (finish.data.notVerified) {
    const e = new Error('not verified');
    e.name = 'NotVerifiedError';
    throw e;
  }
  if (!finish.ok) throw new Error(`step-up finish: ${finish.status}`);
}

// withStepUp calls a destructive endpoint, satisfying the 428 contract:
// confirm first, and if the credit lapsed anyway (expiry, daemon restart),
// confirm once more and retry.
async function withStepUp(method, path, body) {
  await stepUp('action');
  let r = await api(method, path, body);
  if (r.status === 428) {
    await stepUp(r.data.purpose);
    r = await api(method, path, body);
  }
  return r;
}

// withConfirm calls a passkey-management endpoint: straight away if the
// owner confirmed in the last few minutes, otherwise after confirming.
async function withConfirm(method, path, body) {
  let r = await api(method, path, body);
  if (r.status === 428) {
    await stepUp(r.data.purpose);
    r = await api(method, path, body);
  }
  return r;
}

// --- flows ---

let hasRecoveryCode = true;

async function refresh() {
  $('lock').classList.add('hidden'); // shown only once authenticated
  let h;
  try { h = await api('GET', '/api/health'); } catch { h = { ok: false }; }
  if (!h.ok) { setStatus('Router unreachable', 'err'); return; }

  if (!h.data.provisioned) {
    setStatus('Setup needed', 'warn');
    show('view-setup');
    return;
  }
  const s = await api('GET', '/api/session');
  if (!s.data.authenticated) {
    setStatus('Locked', 'warn');
    show('view-login');
    return;
  }
  hasRecoveryCode = s.data.recoveryCode !== false;
  // Authenticated: wizard until the travel network exists, then dashboard.
  const wifi = await api('GET', '/api/wifi/status');
  if (wifi.ok && !wifi.data.apEnabled) {
    setStatus('Setup', 'warn');
    $('lock').classList.remove('hidden');
    show('view-wizard');
    wizardStep(1);
    return;
  }
  setStatus('Checking…');
  $('lock').classList.remove('hidden');
  show('view-dash');
  await refreshDash(wifi.ok ? wifi.data : {});
  startPolling();
}

// What the dashboard knows right now; renderProtection() turns it into the
// header pill, so the pill answers "am I protected?" rather than "is the
// page loaded?".
// portal: undefined until the first internet check answers, null if the
// check itself failed.
const dash = { wifi: null, vpnUp: false, vpnConfigured: null, ks: false, portal: undefined,
  vpnLive: false, vpnHandshake: 0, vpnSince: 0 };

// The tunnel existing is not the tunnel working: on a network that blocks
// WireGuard it comes up, never handshakes, and carries nothing. The
// server reports both; a fresh tunnel gets a few seconds to handshake
// before it is called stuck.
const VPN_GRACE_MS = 15000;

function applyVpn(v) {
  if (!v.ok) return;
  const up = !!v.data.up;
  if (up && !dash.vpnUp) dash.vpnSince = Date.now();
  dash.vpnUp = up;
  dash.vpnLive = !!v.data.connected;
  dash.vpnHandshake = v.data.handshake ? Date.parse(v.data.handshake) : 0;
}

// 'down' | 'live' | 'connecting' | 'blocked' (never answered) | 'stale'
function vpnState() {
  if (!dash.vpnUp) return 'down';
  if (dash.vpnLive) return 'live';
  if (!dash.vpnHandshake && Date.now() - dash.vpnSince < VPN_GRACE_MS) return 'connecting';
  return dash.vpnHandshake ? 'stale' : 'blocked';
}

function ago(t) {
  const s = Math.max(0, Math.round((Date.now() - t) / 1000));
  return s < 90 ? `${s} s ago` : `${Math.round(s / 60)} min ago`;
}

async function refreshDash(wifiData) {
  // Like pollStatus: results that arrive after a view change are dropped.
  const epoch = viewEpoch;
  const [v, c, ks, mm, mp, dn] = await Promise.all([
    api('GET', '/api/vpn/status'),
    api('GET', '/api/vpn/config'),
    api('GET', '/api/vpn/killswitch'),
    api('GET', '/api/privacy/mac-schedule'),
    api('GET', '/api/privacy/mac-profile'),
    api('GET', '/api/dns'),
  ]);
  if (epoch !== viewEpoch) return;
  if (c.ok) dash.vpnConfigured = !!c.data.configured;
  if (ks.ok) dash.ks = !!ks.data.enabled;
  applyVpn(v);
  renderVpn(v);
  if (c.ok && c.data.configured) {
    const s = c.data.summary || {};
    $('vpn-summary').textContent =
      `Endpoint ${(s.endpoints || []).join(', ') || 'unknown'} · ` +
      `routes ${(s.allowedIPs || []).join(', ') || 'none'}`;
    $('vpn-summary').classList.remove('hidden');
    $('vpn-import-details').open = false;
  } else if (c.ok) {
    $('vpn-summary').classList.add('hidden');
    $('vpn-import-details').open = true;
  }
  if (dn.ok) renderDNS(dn.data);
  refreshMaint();
  refreshPasskeys();
  refreshNotice();
  if (mm.ok) $('mac-mode').value = mm.data.mode;
  if (mp.ok) {
    const sel = $('mac-profile');
    sel.replaceChildren(...(mp.data.profiles || []).map((p) => {
      const o = document.createElement('option');
      o.value = p.key;
      o.textContent = p.label;
      return o;
    }));
    sel.value = mp.data.current;
  }

  const w = wifiData.apEnabled !== undefined
    ? { ok: true, data: wifiData }
    : await api('GET', '/api/wifi/status');
  if (epoch !== viewEpoch) return;
  if (w.ok) renderNetwork(w.data);
  renderProtection();
  const p = await checkPortal('dash');
  if (epoch !== viewEpoch) return;
  dash.portal = p.ok ? p.data : null;
  renderProtection();
}

// renderVpn shows the VPN card for the current state. With no tunnel it
// says so instead of offering Connect/Disconnect, and leads with the
// import. The kill switch stays reachable only if it is on, so a switch
// left on (which blocks everything) can still be turned off.
function renderVpn(v) {
  const noVpn = dash.vpnConfigured === false;
  $('killswitch').checked = dash.ks;
  $('vpn-none').classList.toggle('hidden', !noVpn);
  $('vpn-controls').classList.toggle('hidden', noVpn);
  $('vpn-status').classList.toggle('hidden', noVpn);
  $('killswitch-row').classList.toggle('hidden', noVpn && !dash.ks);
  if (!v) return;
  if (!v.ok) { $('vpn-status').textContent = 'Status unavailable'; return; }
  // Up and not connecting: the tunnel routes everything into itself, so
  // nothing gets through until it connects or is disconnected.
  const way = dash.ks
    ? ' Nothing gets through until it connects. To use this network without the VPN, disconnect it and turn off the kill switch.'
    : ' Nothing gets through until it connects. Disconnect it to use this network without the VPN.';
  $('vpn-status').textContent = {
    down: 'Disconnected',
    live: `Connected · last handshake ${ago(dash.vpnHandshake)}`,
    connecting: 'Connecting…',
    blocked: 'Not connecting: the VPN server hasn\'t answered. This network may be blocking VPNs, or the server may be down.' + way,
    stale: `Not responding: no answer from the VPN server since ${ago(dash.vpnHandshake)}.` + way,
  }[vpnState()];
}

function renderNetwork(d) {
  dash.wifi = d;
  $('net-ap').textContent = d.apEnabled && d.apSsid ? d.apSsid : 'Off';
  $('net-uplink').textContent = !d.uplinkSsid
    ? 'No Wi-Fi network chosen'
    : d.uplinkUp
      ? `${d.uplinkSsid} · ${d.uplinkIp || 'getting an address'}`
      : `${d.uplinkSsid} · not connected`;
}

function renderProtection() {
  // The pill speaks for the dashboard only; other views set their own.
  if ($('view-dash').classList.contains('hidden')) return;
  const w = dash.wifi;
  const p = dash.portal;
  const paused = p && p.pause && p.pause.active;
  const online = p ? !!p.online : !!(w && w.uplinkUp);
  $('dash-offline').classList.toggle('hidden',
    !(w && w.uplinkUp && p && !p.online && !p.captive && !paused));
  $('dash-recovery-banner').classList.toggle('hidden', hasRecoveryCode);

  if (paused) return setStatus('Protections paused', 'warn');
  // Don't call it online on the strength of a Wi-Fi link alone.
  const vs = vpnState();
  if (p === undefined && vs !== 'live' && w && w.uplinkUp) return setStatus('Checking connection…');
  if (p && p.captive && !p.online) return setStatus('Sign-in needed', 'warn');
  if (!online) return setStatus('No internet', 'err');
  if (vs === 'live') return setStatus('Protected', 'ok');
  if (vs === 'connecting') return setStatus('Connecting VPN…');
  if (vs !== 'down') return setStatus('VPN not connecting · no traffic', 'err');
  if (dash.vpnConfigured && dash.ks) return setStatus('VPN down · traffic blocked', 'warn');
  if (dash.vpnConfigured) return setStatus('VPN off', 'warn');
  return setStatus('Online · no VPN', 'warn');
}

// --- background status (the dashboard stays current while open) ---

const POLL_MS = 15000;
let pollTimer = null;
let pollTick = 0;

function startPolling() {
  if (pollTimer) return;
  pollTimer = setInterval(() => {
    if (document.hidden || $('view-dash').classList.contains('hidden')) return;
    pollStatus().catch(() => {});
  }, POLL_MS);
}

async function pollStatus() {
  const bg = { background: true };
  const epoch = viewEpoch;
  const stale = () => epoch !== viewEpoch || $('view-dash').classList.contains('hidden');
  const [w, v, ks] = await Promise.all([
    api('GET', '/api/wifi/status', null, bg),
    api('GET', '/api/vpn/status', null, bg),
    api('GET', '/api/vpn/killswitch', null, bg),
  ]);
  if (stale()) return;
  // Still on the same dashboard and refused: the session really lapsed.
  if ([w, v, ks].some((r) => r.status === 401)) { sessionLapsed(); return; }
  if (w.ok) renderNetwork(w.data);
  applyVpn(v);
  if (ks.ok) dash.ks = !!ks.data.enabled;
  renderVpn(v);
  // The portal check probes the internet, so only every fourth tick.
  if (++pollTick % 4 === 0) {
    const p = await checkPortal('dash', bg);
    if (stale()) return;
    if (p.status === 401) { sessionLapsed(); return; }
    dash.portal = p.ok ? p.data : null;
  }
  renderProtection();
}

// --- encrypted DNS (§5 item 5) ---

function renderDNS(d) {
  $('dns-toggle').checked = !!d.enabled;
  $('dns-warning').classList.toggle('hidden', !!d.enabled);
  const sel = $('dns-provider');
  sel.replaceChildren(...(d.providers || []).map((p) => {
    const o = document.createElement('option');
    o.value = p.key;
    o.textContent = p.label;
    return o;
  }));
  sel.value = d.provider;
  const st = d.stats || {};
  $('dns-status').textContent = !d.enabled
    ? 'off — devices use whatever DNS the current network hands out'
    : st.queries
      ? `${st.queries} lookups encrypted` +
        (st.failures ? `, ${st.failures} failed (last: ${st.lastError || 'unknown'})` : '')
      : 'on — no lookups yet';
}

async function refreshDNS() {
  const r = await api('GET', '/api/dns');
  if (r.ok) renderDNS(r.data);
}

$('dns-toggle').addEventListener('change', async (e) => {
  const r = await api('POST', '/api/dns', { enabled: e.target.checked });
  if (!r.ok) {
    e.target.checked = !e.target.checked;
    alert(r.data.raw || 'encrypted DNS change failed');
  }
  await refreshDNS();
});

$('dns-provider').addEventListener('change', async (e) => {
  const r = await api('POST', '/api/dns/provider', { provider: e.target.value });
  if (!r.ok) alert('could not switch DNS resolver');
});

// --- captive portal (§5.1) ---
//
// mistd runs the portal state machine itself: it scouts new uplinks,
// pauses the protections a sign-in needs punched through, and restores
// them (plus the VPN) once real connectivity appears. The UI's job is to
// show that state honestly and offer the manual pause/restore levers.

let portalTimer = null;

async function checkPortal(prefix, opts) {
  const p = await api('GET', '/api/net/portal', null, opts);
  const box = $(prefix + '-portal');
  if (!p.ok || !box) return p;
  const d = p.data;
  $(prefix + '-portal-note').textContent = d.note || '';
  const paused = d.pause && d.pause.active;
  if (d.captive || paused) {
    box.classList.remove('hidden');
    // A hijack portal with no redirect URL still triggers on any http page.
    $(prefix + '-portal-link').href = d.portalUrl || 'http://neverssl.com';
    const txt = box.querySelector('.warn-text');
    if (paused) {
      const mins = Math.max(1, Math.round((d.pause.secondsLeft || 0) / 60));
      txt.textContent =
        'Sign-in required. Protections are paused so the sign-in can go ' +
        `through — everything restores automatically once you're online ` +
        `(or in ~${mins} min).`;
      $(prefix + '-portal-pause').classList.add('hidden');
      $(prefix + '-portal-restore').classList.remove('hidden');
      watchPortalPause(prefix);
    } else {
      txt.textContent =
        'Sign-in required. If the sign-in page won’t load, pause ' +
        'protections first — they restore themselves after.';
      $(prefix + '-portal-pause').classList.remove('hidden');
      $(prefix + '-portal-restore').classList.add('hidden');
    }
  } else {
    box.classList.add('hidden');
  }
  return p;
}

// While a pause is active, poll so the countdown stays honest and the UI
// snaps back the moment the machine restores protections.
function watchPortalPause(prefix) {
  if (portalTimer) return;
  portalTimer = setInterval(async () => {
    const p = await checkPortal(prefix);
    const still = p.ok && p.data.pause && p.data.pause.active;
    if (!still) {
      clearInterval(portalTimer);
      portalTimer = null;
      if (p.ok && p.data.online && prefix === 'wiz') wizardStep(3);
      if (prefix === 'dash') refresh(); // toggles changed under us
    }
  }, 5000);
}

for (const prefix of ['wiz', 'dash']) {
  $(prefix + '-portal-pause').addEventListener('click', async () => {
    const r = await api('POST', '/api/net/portal-mode', { active: true });
    if (!r.ok) alert('could not pause protections');
    await checkPortal(prefix);
  });
  $(prefix + '-portal-restore').addEventListener('click', async () => {
    const r = await api('POST', '/api/net/portal-mode', { active: false });
    if (!r.ok) alert('could not restore protections');
    if (prefix === 'dash') { await refresh(); } else { await checkPortal(prefix); }
  });
}

// --- first-boot wizard ---

function wizardStep(n) {
  $('wiz-step').textContent = n;
  $('view-wizard').dataset.step = n;
  for (const i of [1, 2, 3]) $('wiz-' + i).classList.toggle('hidden', i !== n);
}

$('wiz-ap-save').addEventListener('click', async (e) => {
  const ssid = $('wiz-ap-ssid').value.trim();
  const key = $('wiz-ap-key').value;
  const bad = apInputProblem(ssid, key);
  if (bad) { say('wiz-ap-out', bad); return; }
  busy(e.target, true, 'Creating…');
  const r = await api('POST', '/api/wifi/ap', { ssid, key });
  busy(e.target, false);
  if (!r.ok) { say('wiz-ap-out', `Not created: ${r.data.error || r.status}`); return; }
  $('wiz-ap-out').classList.add('hidden');
  wizardStep(2);
});

// --- choosing the internet uplink (wizard step 2 and the dashboard) ---

function renderNetworks(prefix, nets) {
  const list = document.createElement('div');
  for (const n of nets.sort((a, b) => b.signal - a.signal)) {
    const b = document.createElement('button');
    b.className = 'ghost net-item';
    const name = document.createElement('span');
    name.className = 'ssid';
    name.textContent = n.ssid;
    const meta = document.createElement('span');
    meta.className = 'meta';
    meta.textContent = `${n.encryption === 'none' ? 'open' : 'secured'} · ${n.signal} dBm`;
    const bars = document.createElement('span');
    bars.className = 'bars';
    bars.dataset.level = n.signal >= -55 ? 4 : n.signal >= -65 ? 3 : n.signal >= -75 ? 2 : 1;
    bars.append(...[1, 2, 3, 4].map(() => document.createElement('i')));
    meta.append(bars);
    b.append(name, meta);
    b.addEventListener('click', () => {
      $(prefix + '-join-ssid').textContent = n.ssid;
      $(prefix + '-join').classList.remove('hidden');
      const key = $(prefix + '-join-key');
      key.value = '';
      key.placeholder = n.encryption === 'none' ? 'open network, no password' : 'network password';
      key.disabled = n.encryption === 'none';
      (n.encryption === 'none' ? $(prefix + '-join-go') : key).focus();
    });
    list.appendChild(b);
  }
  if (!nets.length) {
    const none = document.createElement('p');
    none.className = 'dim small';
    none.textContent = 'No networks found. Move closer, or scan again.';
    list.appendChild(none);
  }
  $(prefix + '-networks').replaceChildren(list);
}

async function scan(prefix) {
  const btn = $(prefix + '-scan');
  busy(btn, true, 'Scanning…');
  $(prefix + '-uplink-out').classList.add('hidden');
  const r = await api('POST', '/api/wifi/scan');
  busy(btn, false);
  if (!r.ok) {
    say(prefix + '-uplink-out', `Scan failed${r.data.error ? `: ${r.data.error}` : ''}. Try again.`);
    return;
  }
  renderNetworks(prefix, r.data.networks || []);
}

// A newer join (or leaving the panel) abandons an older one's wait.
let joinGen = 0;

// joinUplink joins the chosen network and waits for an address. It returns
// true once connected, false if it gave up or was superseded.
async function joinUplink(prefix) {
  const gen = ++joinGen;
  const ssid = $(prefix + '-join-ssid').textContent;
  const btn = $(prefix + '-join-go');
  busy(btn, true, 'Joining…');
  try {
    const r = await api('POST', '/api/wifi/uplink', { ssid, key: $(prefix + '-join-key').value });
    if (!r.ok) {
      say(prefix + '-uplink-out', `Couldn't join “${ssid}”: ${r.data.error || r.status}`);
      return false;
    }
    say(prefix + '-uplink-out', `Joining “${ssid}”…`);
    for (let i = 0; i < 30; i++) {
      await new Promise((res) => setTimeout(res, 2000));
      if (gen !== joinGen) return false;
      const s = await api('GET', '/api/wifi/status');
      if (s.ok && s.data.uplinkUp) {
        say(prefix + '-uplink-out', `Connected to “${ssid}” (${s.data.uplinkIp || 'no address yet'}).`);
        return true;
      }
    }
    say(prefix + '-uplink-out', `Not connected to “${ssid}” after a minute. Check the password and try again.`);
    return false;
  } finally {
    if (gen === joinGen) busy(btn, false);
  }
}

$('wiz-scan').addEventListener('click', () => scan('wiz'));

$('wiz-join-go').addEventListener('click', async () => {
  $('wiz-offline').classList.add('hidden');
  if (!(await joinUplink('wiz'))) return;
  await wizardAfterJoin();
});

// After joining: straight on if online; the portal box if the network wants
// a sign-in (checkPortal shows it); otherwise say plainly that there's no
// internet yet rather than sitting on "connected".
async function wizardAfterJoin() {
  const p = await checkPortal('wiz');
  if (p.ok && p.data.online) { wizardStep(3); return; }
  const portal = p.ok && (p.data.captive || (p.data.pause && p.data.pause.active));
  $('wiz-offline').classList.toggle('hidden', !!portal);
}

$('wiz-offline-recheck').addEventListener('click', async (e) => {
  busy(e.target, true, 'Checking…');
  await wizardAfterJoin();
  busy(e.target, false);
});
$('wiz-offline-continue').addEventListener('click', () => { joinGen++; wizardStep(3); });

$('wiz-portal-recheck').addEventListener('click', async () => {
  const p = await checkPortal('wiz');
  if (p.ok && p.data.online) wizardStep(3);
});

$('wiz-skip-uplink').addEventListener('click', () => { joinGen++; wizardStep(3); });

// Dashboard: change the uplink, or edit the travel network.
function openPanel(id) {
  for (const x of ['dash-change', 'dash-ap']) $(x).classList.toggle('hidden', x !== id);
}

$('net-change').addEventListener('click', () => {
  openPanel('dash-change');
  $('dash-join').classList.add('hidden');
  $('dash-uplink-out').classList.add('hidden');
  scan('dash');
});
$('dash-scan').addEventListener('click', () => scan('dash'));
$('dash-change-cancel').addEventListener('click', () => { joinGen++; openPanel(null); });
$('dash-join-go').addEventListener('click', async () => {
  if (!(await joinUplink('dash'))) return;
  dash.portal = undefined; // a new network: what we knew no longer holds
  const w = await api('GET', '/api/wifi/status');
  if (w.ok) renderNetwork(w.data);
  const p = await checkPortal('dash');
  dash.portal = p.ok ? p.data : null;
  renderProtection();
  openPanel(null);
});

$('net-edit-ap').addEventListener('click', () => {
  openPanel('dash-ap');
  $('dash-ap-ssid').value = (dash.wifi && dash.wifi.apSsid) || '';
  $('dash-ap-key').value = '';
  $('dash-ap-out').classList.add('hidden');
  $('dash-ap-ssid').focus();
});
$('dash-ap-cancel').addEventListener('click', () => openPanel(null));
$('dash-ap-save').addEventListener('click', async (e) => {
  const ssid = $('dash-ap-ssid').value.trim();
  const key = $('dash-ap-key').value;
  const bad = apInputProblem(ssid, key);
  if (bad) { say('dash-ap-out', bad); return; }
  busy(e.target, true, 'Saving…');
  // A device on this Wi-Fi loses the page mid-request; say so up front.
  say('dash-ap-out', `Saving. If you're on “${(dash.wifi && dash.wifi.apSsid) || 'the travel network'}”, ` +
    `rejoin as “${ssid}” and reload this page.`);
  const r = await api('POST', '/api/wifi/ap', { ssid, key });
  busy(e.target, false);
  if (!r.ok) { say('dash-ap-out', `Not saved: ${r.data.error || r.status}`); return; }
  const w = await api('GET', '/api/wifi/status');
  if (w.ok) renderNetwork(w.data);
  openPanel(null);
});

// The same limits the router enforces, checked before the request so a
// typo doesn't cost a round trip (or, for the AP, a dropped connection).
function apInputProblem(ssid, key) {
  const bytes = new TextEncoder().encode(ssid).length;
  if (bytes < 1 || bytes > 32) return 'The network name must be 1 to 32 characters.';
  if (key.length < 8 || key.length > 63) return 'The password must be 8 to 63 characters.';
  return '';
}

$('wiz-vpn-import').addEventListener('click', async () => {
  const config = $('wiz-vpn-conf').value.trim();
  if (!config) return;
  const r = await api('POST', '/api/vpn/import', { config });
  if (!r.ok) { say('wiz-vpn-out', r.data.error || `import failed (${r.status})`); return; }
  await refresh();
});

$('wiz-skip-vpn').addEventListener('click', () => refresh());

// --- dashboard controls ---

$('lock').addEventListener('click', async () => {
  await api('POST', '/api/logout');
  $('lock').classList.add('hidden');
  setStatus('Locked', 'warn');
  show('view-login');
});

$('dash-portal-recheck').addEventListener('click', () => checkPortal('dash'));

$('killswitch').addEventListener('change', async (e) => {
  const r = await api('POST', '/api/vpn/killswitch', { enabled: e.target.checked });
  if (!r.ok) {
    e.target.checked = !e.target.checked;
    alert('kill switch change failed');
  }
  dash.ks = e.target.checked;
  renderVpn();
  renderProtection();
});

$('mac-mode').addEventListener('change', async (e) => {
  const r = await api('POST', '/api/privacy/mac-schedule', { mode: e.target.value });
  if (!r.ok) alert('could not save identity schedule');
});

$('mac-profile').addEventListener('change', async (e) => {
  const r = await api('POST', '/api/privacy/mac-profile', { profile: e.target.value });
  if (!r.ok) alert('could not save identity profile');
});

// The trust guide lives on the router's plain-HTTP listener, so it is
// reachable even from a browser that does not trust the router; ?help keeps
// it from bouncing straight back here.
const trustHelpURL = `http://${location.hostname}/?help`;
document.querySelectorAll('a.trust-help').forEach((a) => { a.href = trustHelpURL; });
document.querySelectorAll('a.trust-help-plain').forEach((a) => {
  a.href = `http://${location.hostname}/`;
  a.textContent = location.hostname;
});

// A certificate problem, as opposed to a cancelled prompt. Chrome reports
// it as NotAllowedError with a message about TLS certificate errors.
function isTrustFailure(e) {
  return !!e && (e.name === 'SecurityError' || /certificate/i.test(e.message || ''));
}

// passkeyError turns a WebAuthn failure into something a person can act on.
function passkeyError(e) {
  if (isTrustFailure(e)) {
    return `The browser refused passkeys here because it doesn't trust this router's certificate yet. Open ${trustHelpURL} for the steps.`;
  }
  switch (e && e.name) {
    case 'NotAllowedError':
      return 'The passkey prompt was cancelled or timed out. Try again.';
    case 'InvalidStateError':
      return 'This device already has a passkey for this router. Use another device or security key.';
    case 'NotVerifiedError':
      return 'That passkey only registered a touch. Use one that checks your fingerprint, face or PIN (on a security key, set a PIN first).';
    default:
      return `Passkey step failed: ${(e && e.message) || e}`;
  }
}

function showRecoveryCode(code) {
  hasRecoveryCode = true;
  $('recovery-code').textContent = code;
  show('view-recovery');
  setStatus('Save your code', 'warn');
}

// addPasskey registers one more passkey from a live session. If no recovery
// code exists (one was just spent), the router mints one with it.
async function addPasskey(btn, label, outId) {
  busy(btn, true, 'Waiting for passkey…');
  try {
    const out = await register(label || deviceLabel());
    if (out.recoveryCode) { showRecoveryCode(out.recoveryCode); return true; }
    return true;
  } catch (e) {
    say(outId, passkeyError(e));
    return false;
  } finally {
    busy(btn, false);
  }
}

$('setup-create').addEventListener('click', async (e) => {
  busy(e.target, true, 'Waiting for passkey…');
  try {
    const out = await register(deviceLabel());
    if (out.recoveryCode) showRecoveryCode(out.recoveryCode);
    else await refresh();
  } catch (err) {
    say('setup-out', passkeyError(err));
  } finally {
    busy(e.target, false);
  }
});

$('recovery-saved').addEventListener('click', () => {
  $('recovery-code').textContent = '';
  refresh();
});

$('login-passkey').addEventListener('click', async (e) => {
  busy(e.target, true, 'Waiting for passkey…');
  try {
    await loginPasskey();
    $('login-out').classList.add('hidden');
    await refresh();
  } catch (err) {
    say('login-out', passkeyError(err));
  } finally {
    busy(e.target, false);
  }
});

$('login-recovery').addEventListener('click', async (e) => {
  const code = $('recovery-input').value.trim();
  if (!code) return;
  busy(e.target, true, 'Checking…');
  const r = await api('POST', '/api/login/recovery', { code });
  busy(e.target, false);
  if (!r.ok) {
    say('login-out', 'That recovery code was not accepted. Each code works only once.');
    return;
  }
  $('recovery-input').value = '';
  $('login-out').classList.add('hidden');
  // The code is spent: get a passkey (and with it the next code) first.
  hasRecoveryCode = false;
  $('rekey-label').value = deviceLabel();
  $('lock').classList.remove('hidden');
  setStatus('Add a passkey', 'warn');
  show('view-rekey');
});

$('rekey-create').addEventListener('click', async (e) => {
  if (await addPasskey(e.target, $('rekey-label').value.trim(), 'rekey-out')
      && $('view-rekey').offsetParent) await refresh();
});
$('rekey-later').addEventListener('click', () => refresh());

$('banner-add-passkey').addEventListener('click', (e) =>
  addPasskey(e.target, deviceLabel(), 'pk-out'));

$('pk-add').addEventListener('click', async (e) => {
  if (await addPasskey(e.target, $('pk-label').value.trim(), 'pk-out')) {
    $('pk-label').value = '';
    if (!$('view-dash').classList.contains('hidden')) {
      say('pk-out', 'Passkey added.');
      refreshPasskeys();
      refreshNotice();
    }
  }
});

async function refreshPasskeys() {
  const r = await api('GET', '/api/passkeys');
  $('recovery-state').textContent = hasRecoveryCode
    ? 'Set. It works once, for when every passkey is lost. Regenerating replaces it.'
    : 'None: the last one was used. Regenerate one, or add a passkey to get one.';
  if (!r.ok) return;
  const keys = r.data.passkeys || [];
  $('pk-list').replaceChildren(...keys.map((k, i) => {
    const li = document.createElement('li');
    const info = document.createElement('div');
    const name = document.createElement('span');
    name.className = 'pk-name';
    name.textContent = k.label || `Passkey ${i + 1}`;
    const when = document.createElement('span');
    when.className = 'dim small';
    when.textContent = k.added
      ? `Added ${new Date(k.added).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' })}`
      : 'Added before passkeys had names';
    info.append(name, when);
    const rm = document.createElement('button');
    rm.className = 'ghost small';
    rm.textContent = 'Remove';
    if (keys.length === 1) {
      rm.disabled = true;
      rm.title = 'Your only passkey. Add another before removing this one.';
    }
    rm.addEventListener('click', () => removePasskey(k, name.textContent, rm));
    li.append(info, rm);
    return li;
  }));
}

// Two clicks (the second within a few seconds), then a passkey touch: the
// touch prompt can't say which passkey is going, so the button does.
async function removePasskey(k, label, btn) {
  if (btn.dataset.armed !== '1') {
    btn.dataset.armed = '1';
    btn.textContent = `Remove “${label}”?`;
    btn.classList.add('danger');
    setTimeout(() => {
      if (btn.dataset.armed === '1' && !btn.disabled) {
        btn.dataset.armed = '';
        btn.textContent = 'Remove';
        btn.classList.remove('danger');
      }
    }, 6000);
    return;
  }
  busy(btn, true, 'Removing…');
  try {
    const r = await withConfirm('POST', '/api/passkeys/remove', { id: k.id });
    if (!r.ok) { say('pk-out', `Not removed: ${r.data.error || r.status}`); busy(btn, false); return; }
  } catch (e) {
    say('pk-out', passkeyError(e));
    busy(btn, false);
    return;
  }
  say('pk-out', `Removed “${label}”. Anyone signed in with it has been signed out.`);
  refreshPasskeys();
  refreshNotice();
}

// --- the recovery notice ---
//
// After the recovery code is used, the owner is told at their next unlock.
// Only a passkey they had before then can answer; "Not me" removes every
// passkey added since and replaces the recovery code.

const shortDate = (t) => new Date(t).toLocaleString(undefined,
  { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
const quoteList = (xs) => xs.map((x) => `“${x}”`).join(', ');
let noticeBefore = [];

async function refreshNotice() {
  const epoch = viewEpoch;
  const r = await api('GET', '/api/security/notice', null, { background: true });
  if (epoch !== viewEpoch || !r.ok) return;
  const n = r.data.notice;
  const card = $('dash-security-notice');
  card.classList.toggle('hidden', !n);
  if (!n) return;
  const added = (n.added || []).map((k, i) => k.label || `Passkey ${i + 1}`);
  const before = noticeBefore = n.confirmWith || [];
  if (n.yours) {
    $('sn-title').textContent = 'You signed in with your recovery code';
    $('sn-text').textContent = 'If you lost a passkey, remove it under Sign-in below, so whoever finds it cannot use it.';
    $('sn-hint').textContent = `Passkeys from before: ${quoteList(before)}.`;
    $('sn-actions').classList.add('hidden');
    return;
  }
  $('sn-title').textContent = 'Your recovery code was used';
  $('sn-text').textContent = `On ${shortDate(n.recoveryUsedAt)}, someone signed in with the recovery code` +
    (added.length ? ` and added ${added.length === 1 ? 'the passkey' : 'the passkeys'} ${quoteList(added)}.` : '.') +
    ' If that wasn\'t you, choose Not me: it removes ' +
    (added.length ? (added.length === 1 ? 'that passkey' : 'those passkeys') + ', ' : '') +
    'signs everyone else out and gives you a new recovery code.';
  $('sn-hint').textContent = `To answer, use a passkey you had before then: ${quoteList(before)}. ` +
    'Lost those too? Remove them under Sign-in and this notice goes away.';
  $('sn-actions').classList.remove('hidden');
}

async function answerNotice(btn, path) {
  busy(btn, true, 'Waiting for passkey…');
  try {
    const r = await withConfirm('POST', path);
    if (r.status === 428) {
      say('sn-out', 'That passkey was added after the recovery code was used, so it cannot answer. Use one you had before.');
      return;
    }
    if (!r.ok) { say('sn-out', `Not done: ${r.data.error || r.status}`); return; }
    $('sn-out').classList.add('hidden');
    if (r.data.recoveryCode) {
      showRecoveryCode(r.data.recoveryCode);
      return;
    }
    refreshNotice();
  } catch (e) {
    say('sn-out', e && e.name === 'NotAllowedError'
      ? `Cancelled, or none of ${quoteList(noticeBefore)} is on this device.`
      : passkeyError(e));
  } finally {
    busy(btn, false);
  }
}

$('sn-ack').addEventListener('click', (e) => answerNotice(e.target, '/api/security/notice/ack'));
$('sn-reject').addEventListener('click', (e) => answerNotice(e.target, '/api/security/notice/reject'));

// --- maintenance (§5 item 7) ---

async function refreshMaint() {
  const r = await api('GET', '/api/maintenance/board');
  if (!r.ok) return;
  const b = r.data.board || {};
  $('maint-board').textContent =
    `${b.model || 'unknown device'} · OpenWrt ${b.release || '?'} (${b.target || '?'})`;
  renderBootloader(r.data.bootloader);
}

// The router's own check of its bootloader (DESIGN.md §6). It reads the
// flash through the running system, so it spots a swapped or altered
// bootloader, not one built to hide from it.
function renderBootloader(bl) {
  const el = $('maint-boot');
  if (!bl) { el.classList.add('hidden'); return; }
  let text;
  let warn = true;
  switch (bl.kind) {
    case 'mistui':
      text = `Bootloader: ${bl.name}, checked. Its serial console takes no commands.`;
      warn = false;
      break;
    case 'vendor':
      text = `Bootloader: ${bl.name}. Anyone holding the router can use its serial `
        + 'console or recovery page to read the flash or put other firmware on it.';
      break;
    case 'unknown':
      text = 'Bootloader: not one MistUI recognises. It may have been replaced. '
        + `Fingerprint ${bl.sha256.slice(0, 16)}…`;
      break;
    default:
      text = `Bootloader: could not be checked${bl.error ? ` (${bl.error})` : ''}.`;
  }
  if (bl.envWritten) text += ' Its settings area has been written, which can change what it starts.';
  el.textContent = text;
  el.title = bl.sha256 ? `sha256 ${bl.sha256}` : '';
  el.classList.toggle('warn-text', warn);
  el.classList.toggle('dim', !warn);
  el.classList.remove('hidden');
}

// --- SSH (§4.1): off by default, key-only, on from here only ---

function renderSSH(st) {
  const keys = st.keys || [];
  $('ssh-state').textContent = st.enabled
    ? `On — ${keys.length} key${keys.length === 1 ? '' : 's'}, from this network only.`
    : 'Off.';
  $('ssh-keys').replaceChildren(...keys.map((k) => {
    const li = document.createElement('li');
    const name = document.createElement('strong');
    name.textContent = k.comment || k.type;
    const fp = document.createElement('code');
    fp.textContent = k.fingerprint;
    li.append(name, ' ', fp);
    if (k.unusable) {
      const bad = document.createElement('span');
      bad.className = 'warn-text';
      bad.textContent = ` — this router can't use ${k.type} keys; it will never let this one in`;
      li.append(bad);
    }
    return li;
  }));
  // The box holds the whole list: saving replaces it, so an added key
  // never silently drops the others.
  $('ssh-keys-in').value = keys.map((k) => k.line).join('\n');
  const types = st.keyTypes || [];
  const rsaOnly = types.length === 1 && types[0] === 'ssh-rsa';
  $('ssh-types').textContent = rsaOnly
    ? 'This router takes RSA keys only. Make one with: ssh-keygen -t rsa -b 3072'
    : `Key types this router takes: ${types.join(', ')}.`;
  $('ssh-keys-in').placeholder = rsaOnly ? 'ssh-rsa AAAA… you@laptop' : 'ssh-ed25519 AAAA… you@laptop';
  $('ssh-enable').textContent = st.enabled ? 'Save keys (touch required)' : 'Turn on SSH (touch required)';
  $('ssh-disable').classList.toggle('hidden', !st.enabled);
}

async function refreshSSH() {
  const r = await api('GET', '/api/ssh');
  if (r.ok) renderSSH(r.data);
}

$('ssh').addEventListener('toggle', () => { if ($('ssh').open) refreshSSH(); });

$('ssh-enable').addEventListener('click', async (e) => {
  const keys = $('ssh-keys-in').value;
  if (!keys.trim()) { say('ssh-out', 'Paste at least one public key first.'); return; }
  busy(e.target, true, 'Waiting for passkey…');
  let r;
  try {
    r = await withStepUp('POST', '/api/ssh/enable', { keys });
  } catch (err) {
    say('ssh-out', `passkey confirmation failed: ${err.message || err}`);
    return;
  } finally {
    busy(e.target, false); // before renderSSH, which relabels the button
  }
  if (!r.ok) {
    say('ssh-out', (r.data && r.data.error) || `Not changed (${r.status}).`);
    return;
  }
  $('ssh-out').classList.add('hidden');
  renderSSH(r.data);
});

$('ssh-disable').addEventListener('click', async (e) => {
  busy(e.target, true, 'Turning off…');
  let r;
  try {
    r = await api('POST', '/api/ssh/disable');
  } finally {
    busy(e.target, false);
  }
  if (!r.ok) { say('ssh-out', `Not changed (${r.status}).`); return; }
  $('ssh-out').classList.add('hidden');
  renderSSH(r.data);
});

$('regen-recovery').addEventListener('click', async (e) => {
  busy(e.target, true, 'Waiting for passkey…');
  $('regen-note').classList.add('hidden');
  try {
    const r = await withStepUp('POST', '/api/recovery/regenerate');
    if (!r.ok) { say('regen-note', `Not regenerated (${r.status}).`); return; }
    say('regen-out', r.data.recoveryCode);
    $('regen-note').textContent = 'Write this down now. It replaces the old code, ' +
      'is shown only once, and works once.';
    $('regen-note').classList.remove('hidden');
    hasRecoveryCode = true;
    renderProtection();
    refreshPasskeys();
  } catch (err) {
    say('regen-note', passkeyError(err));
  } finally {
    busy(e.target, false);
  }
});

$('fw-upload').addEventListener('click', async () => {
  const file = $('fw-file').files[0];
  if (!file) { say('fw-out', 'choose a sysupgrade image first'); return; }
  say('fw-out', `uploading ${file.name} (${(file.size / 1048576).toFixed(1)} MB)…`);
  $('fw-flash').classList.add('hidden');
  const res = await fetch('/api/maintenance/firmware', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/octet-stream' },
    body: file,
  });
  if (res.status === 401) { sessionLapsed(); return; }
  let data = {};
  try { data = await res.json(); } catch { /* keep {} */ }
  if (!res.ok) {
    say('fw-out', `image rejected: ${data.error || res.status}`);
    return;
  }
  say('fw-out', 'image verified for this device — ready to flash');
  $('fw-flash').classList.remove('hidden');
});

$('fw-flash').addEventListener('click', async () => {
  try {
    const r = await withStepUp('POST', '/api/maintenance/firmware/flash');
    if (!r.ok) { say('fw-out', `flash refused: ${r.data.error || r.status}`); return; }
    say('fw-out', 'flashing… the router reboots itself. This page will ' +
      'reconnect when it is back (2–4 minutes). Settings are kept.');
    $('fw-flash').classList.add('hidden');
    awaitReboot('fw-out');
  } catch (e) {
    say('fw-out', `passkey confirmation failed: ${e.message || e}`);
  }
});

$('factory-reset').addEventListener('click', async () => {
  const sure = confirm(
    'Factory reset erases EVERYTHING on this router:\n\n' +
    '• all settings, Wi-Fi networks and the VPN config\n' +
    '• every passkey and the recovery code\n' +
    '• the device certificate you installed\n\n' +
    'The router reboots as freshly flashed and must be set up from ' +
    'scratch. Continue to the passkey confirmation?');
  if (!sure) return;
  try {
    const r = await withStepUp('POST', '/api/maintenance/factory-reset');
    if (!r.ok) { say('reset-out', `reset refused (${r.status})`); return; }
    say('reset-out', 'resetting… the router is wiping itself and will ' +
      'reboot with its default network. This page will go dark.');
  } catch (e) {
    say('reset-out', `passkey confirmation failed: ${e.message || e}`);
  }
});

// awaitReboot polls health until the device answers again, then reloads.
async function awaitReboot(outId) {
  for (let i = 0; i < 60; i++) {
    await new Promise((res) => setTimeout(res, 5000));
    try {
      const h = await api('GET', '/api/health');
      if (h.ok) { location.reload(); return; }
    } catch { /* still down */ }
  }
  say(outId, 'still unreachable — check the router and reload this page.');
}

// ifup/ifdown are asynchronous in netifd — poll status until it settles.
// pollVpnStatus follows a Connect until the tunnel handshakes or is
// called stuck, or a Disconnect until the tunnel is gone.
async function pollVpnStatus(wantUp, tries = 20) {
  for (let i = 0; i < tries; i++) {
    const v = await api('GET', '/api/vpn/status');
    if (v.ok) {
      applyVpn(v);
      renderVpn(v);
      renderProtection();
      const st = vpnState();
      if (wantUp ? st !== 'down' && st !== 'connecting' : st === 'down') return;
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
  if (!wantUp) $('vpn-status').textContent = 'Still disconnecting…';
}

for (const [id, wantUp] of [['vpn-up', true], ['vpn-down', false]]) {
  $(id).addEventListener('click', async (e) => {
    busy(e.target, true, wantUp ? 'Connecting…' : 'Disconnecting…');
    const r = await api('POST', wantUp ? '/api/vpn/up' : '/api/vpn/down');
    if (r.ok) await pollVpnStatus(wantUp);
    else $('vpn-status').textContent = `${wantUp ? 'Connect' : 'Disconnect'} failed: ${r.data.error || r.data.raw || r.status}`;
    busy(e.target, false);
  });
}

$('vpn-import').addEventListener('click', async () => {
  const config = $('vpn-conf').value.trim();
  if (!config) return;
  const r = await api('POST', '/api/vpn/import', { config });
  if (!r.ok) {
    say('vpn-import-out', r.data.error || `import failed (${r.status})`);
    return;
  }
  $('vpn-conf').value = '';
  $('vpn-import-out').classList.add('hidden');
  await refresh();
});

$('roll-mac').addEventListener('click', async () => {
  const r = await api('POST', '/api/privacy/roll-mac');
  if (!r.ok) { $('mac-out').textContent = r.data.error || `error ${r.status}`; return; }
  const id = r.data.identity || {};
  $('mac-out').textContent = id.hostname
    ? `now appearing as “${id.hostname}” · ${id.mac}`
    : `uplink MAC → ${id.mac}`;
});

// --- pairing: "Add a phone or another device" ---
//
// This device (signed in) shows a one-time link as a QR code; the other
// device opens it, creates a passkey, and is signed in. The token is in
// the URL fragment, which never reaches the server's request line.

let pairTimer = null;
let pairPoll = null;
let pairUntil = 0;

function stopPairing() {
  clearInterval(pairTimer);
  clearInterval(pairPoll);
  pairTimer = pairPoll = null;
}

function pairEnded(msg) {
  stopPairing();
  $('pair-qr').classList.add('spent');
  $('pair-timer').textContent = msg;
  $('pair-cancel').textContent = 'Close';
}

function watchPairing() {
  stopPairing();
  const epoch = viewEpoch;
  const tick = () => {
    const left = Math.max(0, Math.round((pairUntil - Date.now()) / 1000));
    $('pair-timer').textContent = 'Waiting for the other device · the link expires in ' +
      `${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}`;
  };
  tick();
  pairTimer = setInterval(tick, 1000);
  pairPoll = setInterval(async () => {
    if (epoch !== viewEpoch) { // locked or signed out meanwhile
      stopPairing();
      $('pair-panel').classList.add('hidden');
      return;
    }
    const r = await api('GET', '/api/pair/status', null, { background: true }).catch(() => null);
    if (!r || !r.ok || epoch !== viewEpoch) return;
    if (r.data.state === 'added') {
      pairEnded(`Added “${r.data.label || 'the new device'}”. It is signed in and can unlock on its own.`);
      refreshPasskeys();
      refreshNotice();
    } else if (r.data.state === 'none') {
      pairEnded('The link expired. Start again if you still need it.');
    } else {
      pairUntil = Date.now() + r.data.expiresIn * 1000;
    }
  }, 3000);
}

$('pk-pair').addEventListener('click', async (e) => {
  busy(e.target, true, 'Waiting for passkey…');
  try {
    const r = await withConfirm('POST', '/api/pair/start');
    if (!r.ok) { say('pk-out', `Could not start: ${r.data.error || r.status}`); return; }
    $('pk-out').classList.add('hidden');
    // The router's own SVG, drawn from its own link: no outside markup.
    $('pair-qr').innerHTML = r.data.qrSvg;
    $('pair-qr').classList.remove('spent');
    $('pair-link').textContent = r.data.url;
    $('pair-ssid').textContent = (dash.wifi && dash.wifi.apSsid) || 'MistUI\'s';
    $('pair-cancel').textContent = 'Cancel';
    pairUntil = Date.now() + r.data.expiresIn * 1000;
    $('pair-panel').classList.remove('hidden');
    $('pair-panel').scrollIntoView({ block: 'nearest' });
    watchPairing();
  } catch (err) {
    say('pk-out', passkeyError(err));
  } finally {
    busy(e.target, false);
  }
});

$('pair-cancel').addEventListener('click', async () => {
  const open = pairPoll !== null;
  stopPairing();
  $('pair-panel').classList.add('hidden');
  $('pair-qr').replaceChildren();
  if (open) await api('POST', '/api/pair/cancel');
});

// The other side: this page was opened from a pairing link.
let pairLinkToken = '';

function takePairToken() {
  const m = location.hash.match(/^#pair=([A-Za-z0-9_-]+)$/);
  if (!m) return '';
  // Out of the address bar and history: the link works once anyway, but
  // it shouldn't linger where it can be copied or synced.
  history.replaceState(null, '', location.pathname + location.search);
  return m[1];
}

const pairGone = 'This link has expired or was already used. Start a new one on the other device.';

$('pair-create').addEventListener('click', async (e) => {
  busy(e.target, true, 'Waiting for passkey…');
  try {
    const begin = await api('POST', '/api/pair/begin', { token: pairLinkToken });
    if (begin.status === 410) { say('pair-dev-out', pairGone); return; }
    if (!begin.ok) throw new Error(`begin: ${begin.status}`);
    const cred = await createCredential(begin.data);
    const finish = await api('POST', '/api/pair/finish', {
      token: pairLinkToken,
      clientDataJSON: b64(cred.response.clientDataJSON),
      attestationObject: b64(cred.response.attestationObject),
      label: $('pair-label').value.trim() || deviceLabel(),
    });
    if (finish.status === 410) { say('pair-dev-out', pairGone); return; }
    if (!finish.ok) throw new Error(`finish: ${finish.status}`);
    pairLinkToken = '';
    viewEpoch++; // signed in now
    await refresh();
  } catch (err) {
    say('pair-dev-out', passkeyError(err));
  } finally {
    busy(e.target, false);
  }
});

pairLinkToken = takePairToken();
if (pairLinkToken) {
  $('pair-label').value = deviceLabel();
  setStatus('Add this device', 'warn');
  show('view-pair');
} else {
  refresh();
}
