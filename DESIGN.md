# MistUI — Design

## 1. Purpose

MistUI gives people **better, user-friendly privacy options** on small,
inexpensive travel routers. It runs on vanilla OpenWRT — no vendor firmware,
no LuCI — and targets hardware the heavier control panels exclude.

The north star: a non-technical traveler can flash stock OpenWRT, install
one package, and get a clean UI for "connect my VPN, keep me private," with
nothing to configure by hand.

Being private and reasonably secure should be the easy default, which
means making **opinionated decisions** on the user's behalf — and that
reach extends below the OS to the **boot process**. A vendor bootloader
that grants unauthenticated access is as much a hole in the product as a
vendor cloud agent is; "we only ship the firmware" is not a boundary we
hide behind (see §6 "To explore").

## 2. Hardware target

Reference device: **GL.iNet GL-MT300N-V2 ("Mango")** — MediaTek MT7628,
**16 MB flash, 128 MB RAM, single 2.4 GHz radio**, `ramips/mt76x8`
(`mipsle`, softfloat). This is the floor; anything larger is easier.

Implications, all forced by the hardware:

- **One static binary.** Four daemons don't fit; `mistd` is a single
  CGO-free Go binary, ~7 MB raw / ~1.8 MB in a squashfs image.
- **No database.** `modernc.org/sqlite` has no MIPS port, and bbolt cannot
  open its file on the jffs2 overlay (it needs a shared writable mmap,
  which jffs2 refuses). The state is a few KB: passkeys and settings live
  in memory and are written to one JSON file (temp file + fsync + rename)
  only when they change; sessions are memory-only, so the per-request
  idle-timeout bump never touches flash and a reboot signs everyone out.
- **No heavyweight WebAuthn.** A full WebAuthn library is ~11 MB. MistUI
  verifies login assertions with stdlib crypto and treats registration as
  trust-on-first-use (no attestation). See §4.
- **Single-radio reality.** AP and STA share one 2.4 GHz radio, so the
  "rebroadcast a hotel network" mode lives on the upstream's channel. The
  UX is designed around that rather than assuming dual-band.

## 3. Architecture

```
Browser (SPA)
   │  HTTPS (leaf signed by the on-device CA, name-constrained to mist.lan)
   ▼
mistd (:443, native TLS — no proxy in front)
   ├─ state   (/etc/mistui/state.json; sessions in memory)
   ├─ uci / ifup / wg (WireGuard via netifd proto wireguard)
   └─ ip link         (MAC roll)
```

`mistd` terminates TLS itself with Go's stdlib — an earlier draft put nginx
in front, but a proxy that exists only to terminate TLS is a daemon, a
config surface, and ~1 MB of image the 16 MB tier doesn't have to spend.

`mistd` never speaks DSA or switch config. It manipulates named UCI
interfaces and shells out to standard OpenWRT tools; OpenWRT owns topology.
That is what lets one package work across every supported device.

## 4. Authentication & access model

The access *policy* is inherited from BubbleUI §5.1/§6.7; the *mechanism* is
MistUI's own minimal WebAuthn (sized for small flash). The one deliberate
divergence from BubbleUI is **no LuCI** — see the sole-surface point below.

### 4.1 Access policy (the boundary)

- **All management access requires a hardware-backed credential.** No
  anonymous status page, no password fallback, no remote root, no support
  backdoor.
- **No passwords anywhere** — not for the web UI, not for SSH. Auth is
  purely hardware-backed (WebAuthn).
- **MistUI is the *sole* management surface.** *This is the divergence from
  BubbleUI*, which keeps LuCI installed for power users. MistUI's product
  image ships **without LuCI/uhttpd**; mistd, serving TLS itself on :443,
  is the only web UI. Consequence: MistUI must own all essential device
  config (§5) — there is no LuCI fallback.
- **SSH is an off-by-default, user-enable option.** When the user turns it on
  *from within MistUI*, dropbear runs **key-based only** (`PasswordAuth no`,
  root login gated, user-managed keys) — never a password login surface.
  Enabling it is itself gated behind a MistUI login.
  *Built* (`internal/sshd`, Maintenance → SSH access): the image turns
  dropbear off at first boot (stock OpenWRT ships it on, with password
  logins and an empty root password — a root shell for anyone on the LAN
  or the travel Wi-Fi); turning it on takes a passkey touch, writes
  `authorized_keys`, and runs dropbear key-only, bound to the LAN. Only key
  types the installed dropbear understands are accepted, read from its
  binary: small targets build it RSA-only (the Mango's has no ed25519 or
  ECDSA), and a key it can't use would otherwise be saved, shown, and
  silently refused at login. Turning it off keeps the keys.
- **Physical recovery is wipe-first.** *Decided.* The bootloader's
  hold-reset recovery stays — non-technical owners must be able to
  un-brick without tools — but it erases the config/keys before it
  accepts any image. The principle: a physical action can *reset* the
  router, never *read* it or quietly change it. Someone with the device
  can reflash it but leaves with no secrets, and the reset is itself the
  evidence (the owner's passkey stops working, the wizard reappears).
  No signing key: an owner-held key gets lost (→ SPI-clip recovery), and
  a project-held key recreates the vendor's assured access. Known
  weakness: wipe + flash a lookalike that the owner then re-provisions —
  so the owner rule is "if it ever comes back reset, reflash it yourself
  from a known-good image before restoring". The encrypted settings
  backup (§5 item 8) keeps this from being miserable. Today the path is
  still the vendor U-Boot's (unauthenticated, browser-reachable,
  memory-unsafe — §6 "To explore"); wipe-first needs the replacement
  bootloader.

### 4.2 Mechanism (minimal WebAuthn)

- **Passwordless WebAuthn (FIDO2).** A registered passkey / platform
  authenticator (Touch ID, Android, security key). Multiple credentials
  allowed; any one suffices.
- **Trust-on-first-use registration.** Store the credential's COSE public
  key without verifying attestation — drops the heavy half of WebAuthn,
  keeps the binary small. Allowed anonymously only while the device is
  unprovisioned; after that, only from a live session that has confirmed
  it's the owner (below), or once from a recovery-code session.
- **Passkey management.** Each passkey carries an owner-chosen label and
  its registration date. The owner can list them, add one and remove one;
  the last one cannot be removed, since with none the device reads as
  unprovisioned and anyone nearby could claim it. Removing a passkey ends
  every other session, because whoever holds a lost passkey may be signed
  in with it.
- **"Confirm it's you" for managing sign-in.** Adding or removing a
  passkey needs a step-up whose authenticator *verified* the person
  (fingerprint, face or PIN: the UV flag), not a bare touch — otherwise
  anyone holding an unlocked session (a borrowed laptop, a stolen cookie)
  could add their own passkey and keep access after the session ends.
  One confirmation opens a 5-minute window for that session (in memory),
  so "add the new phone, remove the lost one" is one prompt. A
  recovery-code session holds no passkey to confirm with, so it may
  register exactly **one** passkey without confirming; doing so turns it
  into an ordinary session (server-side session kinds: `passkey`,
  `recovery`, `recovered`).
- **Adding another device (pairing).** "Add a phone or another device"
  (after confirming) shows a one-time link as a QR code:
  `https://mist.lan/#pair=<token>`. The token is 128 random bits, lives
  5 minutes in memory, works once, and only one pairing is open at a
  time; it rides in the URL fragment, which browsers never send in a
  request line, and the page strips it from the address bar on arrival.
  The other device must be on the travel network (for `mist.lan`) and
  trust the device CA (`/ca.pem`), as every browser using MistUI must.
  It creates a passkey and is signed in; the first device's panel sees
  the pairing complete. The QR encoder is MistUI's own (`internal/qr`:
  byte mode, level M, versions 1–10, SVG), checked in tests against an
  independent decoder (zbar), to keep the binary's dependencies as they
  are.
- **Recovery notice.** The recovery code is a master key, so its use is
  reported at the owner's next unlock: when it was used and which
  passkeys were added since. Only a passkey registered *before* the code
  was used can answer — "That was me" clears it; "Not me" removes every
  passkey added since, signs out every other session and replaces the
  recovery code (whoever used it was shown a fresh one). The session that
  used the code sees guidance instead ("remove the passkey you lost"). If
  no passkey from before remains — the owner removed the one they lost —
  nobody is left to warn and the notice clears itself. The limit is
  inherent: someone holding the recovery code can also remove the owner's
  passkeys; the owner then finds out by being locked out, and the way
  back is a factory reset.
- **Cheap login.** Verify the ES256 assertion over
  `authenticatorData ‖ SHA-256(clientDataJSON)` (`internal/auth`).
- **Recovery:** a single 128-bit recovery code, shown once, hashed at rest,
  single-use, regenerable. No password recovery / email reset / backdoor —
  lose every credential *and* the code and the only path is factory reset.
  A recovery login spends the code, and the UI then asks for a new passkey
  first. Registering a passkey while no code exists mints the next one, so
  recovering never leaves the owner without a way back in. An existing
  code is never replaced that way: replacing one needs step-up.
- Sessions: random 128-bit tokens held in mistd's memory (a reboot or
  daemon restart ends them all), `HttpOnly; Secure;
  SameSite=Strict` cookies. **Short-lived by design**: a 15-minute idle
  timeout (slid forward on each authenticated request) plus a 12-hour
  absolute cap, and a logout endpoint that revokes server-side. Because
  re-auth is a single WebAuthn touch, sessions are cheap to expire — an
  unattended browser loses access in minutes, not hours. Passive checks
  (`/api/session`) and the dashboard's own status polling (GETs marked
  `X-Mist-Background: 1`) do not slide the timeout, so an open tab cannot
  keep a session alive.
- **Step-up re-auth:** destructive actions — factory reset, flashing
  firmware, rotating the recovery code, and (future) enabling SSH —
  require a *fresh*, user-verified WebAuthn assertion, not merely a live
  session. A step-up ceremony grants the session exactly **one**
  short-lived credit (in-memory, 2-minute TTL); each gated endpoint
  consumes it. The client names the step-up's purpose (`action`,
  `manage`, `notice`); a credit and a management window do not stand in
  for each other. Endpoints answer 428 with the purpose they need and the
  UI re-runs the ceremony, so an expiry or daemon restart costs one extra
  prompt, never a dead end. A passkey that cannot verify the person (a
  U2F-only key, a security key without a PIN) can still unlock, but not
  confirm; every platform passkey can.
- **Hostname & TLS.** WebAuthn requires a secure context and a DNS-name
  RP ID (an IP is not a valid RP ID), so the UI lives at **`https://mist.lan`**:
  dnsmasq resolves `mist.lan` to the router's LAN address (uci-defaults).
  Browsers refuse WebAuthn on sites with *any* certificate error — clicking
  through the warning is not enough — so a warning-and-proceed cert can't
  work. Instead the device mints its own CA at first boot
  (`internal/certgen`), **name-constrained to `mist.lan`** so trusting it
  grants no authority over any other site, and serves it at `/ca.pem`.
  The constraint has to close every name type: one left unconstrained is
  unconstrained (RFC 5280), so all IP addresses are excluded, the CA is
  limited to TLS server certificates (EKU) and may not sign CAs. A stored
  CA that lacks any of that, or whose key isn't its own, is replaced at
  startup rather than served as the one to install.
  The user installs that CA once per client device; the TLS leaf is signed
  by it and auto-renewed. A keep-settings firmware update keeps it (keep.d);
  a factory reset or `sysupgrade -n` mints a new one, so every browser has
  to trust the router again. Mitigations for that re-trust:
  - Each CA's name carries a code from its own key ("MistUI Device CA
    (mist.lan) DC7F-99FD"). Browsers find issuers by name, so a shared name
    made a browser that trusted the old CA fail with "invalid signature" —
    no click-through in Firefox. A unique name makes the new CA a plain
    stranger, and the code tells the owner which list entry is current.
  - A plain-HTTP **trust page** on :80 (only the guide and the CA download:
    no API, no session, nothing secret — spoofable on the LAN exactly as
    the CA download always was). It checks whether the browser already
    trusts `https://mist.lan` and goes there if so; otherwise per-platform
    install steps. Browsers that try HTTPS first fall back to it on the
    certificate error; the router's IP redirects to it.
  - **Never send HSTS.** A browser remembering HSTS for `mist.lan` refuses
    both the click-through and the HTTP trust page after a reset, leaving
    the owner no way in from that browser. A test enforces it.
  - **What to tell people to type** (open). `.lan` is not a real
    top-level domain, so Chrome may treat a bare `mist.lan` typed in the
    address bar as a search; `mist.lan/` (trailing slash) or
    `http://mist.lan` is always taken as an address. The router's IP
    (`192.168.1.1`) always works and redirects to the trust page under
    the right name, so it is the safest thing to print on a card or in a
    first-run guide. Worth weighing before any onboarding is written:
    an RP name under `home.arpa` (RFC 8375, a real special-use domain
    browsers treat as an address) — longer to type, and a change of RP ID
    invalidates every existing passkey.
- Ceremony hygiene: server-issued single-use challenges (2-min TTL,
  in-memory), and clientDataJSON origin + type checks and the
  authenticator-data RP-hash/user-present checks on every ceremony.

## 5. MVP features

Because MistUI is the sole management surface (§4.1), the MVP must cover
everything needed to make the device usable as a travel router — anything
missing is something the user simply *cannot* configure (no LuCI fallback).

1. **First-boot wizard** — provision the first passkey, then walk uplink →
   travel SSID → VPN. The only path to a working device.
2. **Secure login** — minimal WebAuthn (§4.2), plus the key-only SSH toggle.
3. **Network / uplink** — join an upstream/hotel Wi-Fi (STA), set the travel
   SSID + password (AP), WAN/LAN basics. Single 2.4 GHz radio on the Mango,
   so AP+STA share the band (§2). Includes captive-portal handling (§5.1) —
   hotel networks are the primary use case, and most of them gate access.
4. **WireGuard** — import a config, connect/disconnect, kill switch. A user
   with no VPN subscription can import a free Cloudflare WARP profile like
   any other config (`docs/no-vpn-provider.md`); whether MistUI should
   enrol in WARP *itself* is open, and blocked on Cloudflare's terms rather
   than on effort — see `docs/cloudflare-warp.md`.
5. **DNS** — encrypted DNS (DoH) on by default: dnsmasq forwards every
   lookup — LAN clients' and the router's own — to a DoH client embedded in
   `mistd` (curated resolvers, Quad9 default; endpoints IP-pinned so there
   is no plaintext bootstrap query). The firewall rejects plaintext port 53
   toward the WAN (OUTPUT and FORWARD), DNATs hardcoded client DNS into the
   encrypted path, and — while the kill switch is on — rejects DoH on the
   raw WAN too, so "tunnel or nothing" includes name lookups. The router
   has no battery-backed clock and boots at its firmware's build date until
   NTP answers, and NTP's pool names go through this same DoH path; so a
   provider certificate that is "not valid yet" on that clock is accepted
   (still checked for name and CA, never when expired), or a router reset
   months after its build would never get DNS or the time.
6. **MAC privacy** — roll the uplink identity the hotel network sees. Not
   just the MAC: a bare locally-administered random MAC advertises itself
   as spoofed (the LA bit) and pairs oddly with the router's hostname. So
   the roll is an *identity profile* — a real vendor OUI plus a matching
   DHCP hostname, applied together to the STA before association. Profiles:
   Generic (honest LA-random, no hostname) / Apple iPhone / Samsung Galaxy
   / Google Pixel, user-selectable. Schedule: on-join (default) / daily /
   off. Ported from BubbleUI.
7. **Maintenance** — factory reset (jffs2reset: wipes settings, passkeys,
   VPN config, the device CA — back to first boot) and firmware update
   (upload a sysupgrade image, validated with `sysupgrade --test` before
   the flash is offered; settings kept, `/etc/mistui` preserved via the
   package's keep.d entry). Both gated behind step-up re-auth (§4.2).
8. **Encrypted settings backup** *(planned — required by wipe-first
   recovery, §4.1).* Export/restore of the user's settings from the UI, so
   a wipe costs a restore rather than a rebuild. Requirements: encrypted
   and authenticated (a tampered or forged backup is rejected, not
   applied — a backup is a config-injection path); no passphrase (§4.1
   forbids passwords). Proposed, not decided: the browser derives the key
   from the WebAuthn PRF extension of a registered passkey (RP ID
   `mist.lan` survives a wipe, so the same passkey re-derives it), so the
   key never lives on the router; AEAD over UCI config + the mistd store;
   the device CA is regenerated rather than restored. Open: a fallback
   when the passkey is lost (e.g. also wrapping under the 128-bit
   recovery code); uneven PRF support across browsers/authenticators.

Interface names (radio/AP/`lan`/`wan`) are read from `board.json`/UCI, never
hardcoded — they vary per device (the Mango is swconfig: `eth0.1`/`eth0.2`,
`wlan0`), the same "ask the platform" pattern BubbleUI uses.

### 5.1 Captive portals: portal mode, not a proxy

No proxying is needed and none is built. The router joins the hotel network
as a STA, so the portal sees *the router's* MAC; when any client behind NAT
completes the sign-in, the authorization lands on the router and unlocks the
uplink for everyone behind it. The portal page itself flows through NAT like
any other page. What actually breaks portals is MistUI's own posture: the
kill switch (portals need raw pre-VPN traffic), encrypted DNS (portals
announce themselves by hijacking plaintext DNS), and MAC randomization
(rolling after sign-in discards the authorization).

So `mistd` runs an explicit **portal-mode state machine** on every uplink
join:

1. **Probe.** HTTP request expecting 204 (plus RFC 8910's DHCP option when
   present). A redirect ⇒ captive, and the redirect target is the portal URL.
2. **Portal mode.** VPN held down, direct WAN allowed, encrypted-DNS
   enforcement relaxed so the hijack can work. The UI says plainly: "this
   network requires a sign-in; your traffic is unprotected until it's done"
   — with the detected portal link. No pretense of filtering portal traffic;
   an honest, bounded window instead.
3. **Clear.** Re-probe until connectivity is real, then bring up the VPN and
   kill switch and exit portal mode.
4. **Confirm the tunnel.** An interface that exists is not a tunnel that
   works: on a network that blocks WireGuard, `ifup` succeeds and nothing
   ever handshakes. "Connected" means a handshake in the last 3 minutes
   (`wg show … latest-handshakes`; import adds a 25 s keepalive when the
   config names none, so a working tunnel stays fresh). After restoring,
   mistd waits briefly for one and otherwise says the VPN isn't
   connecting; the dashboard never calls a tunnel that doesn't handshake
   *Protected*. With `AllowedIPs = 0.0.0.0/0` a dead tunnel black-holes
   traffic whether or not the kill switch is on, so the advice is to
   disconnect it. This is also the trigger a WARP fallback would use
   (`docs/cloudflare-warp.md` §5).

Corollary policy: the STA MAC is rolled *before* joining an uplink, never
while one is authorized.

## 6. Milestones

- **M0 — walking skeleton (current).** One binary, builds host + `mipsle`,
  serves the SPA, login + WireGuard + MAC-roll endpoints. ✅
- **M1 — on hardware. ✅** Runs on a stock-OpenWRT Mango; login end to end
  from a real browser; WireGuard import (wg-quick *format*, applied as UCI
  `proto wireguard` — wg-quick itself needs bash and doesn't exist on
  OpenWRT). Verified by an opt-in live E2E test (`MISTUI_E2E_BASE`) that
  drives registration → login → import → ifup → ifdown against the device.
- **M2 — wizard + privacy. ✅** First-boot flow (travel SSID → uplink with
  scan + captive-portal detection → VPN import), MAC rotation (on-join
  default / daily / off — always rolled *before* association, §5.1), and
  the kill switch (wg0 in its own `vpn` zone; the switch is the presence
  of the lan→wan forwarding, so state lives in the firewall config and
  survives reboot by construction — plus, since M2.5, a conntrack flush on
  engage, because fw4 accepts established flows before zone rules run and
  a rule change alone would let live connections keep leaking). Portal handling ships the detection +
  guided-sign-in half of §5.1; automatic kill-switch relaxing during
  portal mode is deferred (landed in M2.7) — the UI instead tells the
  user to toggle it, which is honest and one line. Live-verified via
  TestLiveM2Network.
- **M2.5 — encrypted DNS. ✅** The §5-item-5 stack, with no new packages:
  a DoH forwarder inside `mistd` (127.0.0.1#5335), dnsmasq `noresolv` +
  forward, and port-53 REJECTs on the wan zone — closing the kill switch's
  documented router-originated DNS leak (OUTPUT, which its FORWARD lever
  never governed). A LAN redirect hijacks hardcoded client DNS into the
  encrypted path. The fail-closed rule rides the kill switch and is
  tunnel-aware for free: fw4 classifies OUTPUT by egress zone, so DoH rides
  wg0 when the tunnel is up and is rejected on the raw wan when it is down
  (warm upstream connections are cut when the rule lands — established
  flows bypass fw4 rules). Hostname VPN endpoints are resolved over DoH and
  pinned at import time, so fail-closed DNS can never strand `ifup`. On by
  default from the wizard's AP step; switching it off is honest about the
  leak returning. Live-verified via TestLiveDNS (uncached-name oracle
  against the router's own resolver).
- **M2.6 — maintenance + step-up. ✅** §4.2's step-up re-auth shipped
  (one-shot credits, 428 contract), gating recovery-code rotation, factory
  reset, and firmware update (§5 item 7). Live-verified on the Mango the
  hard way: a real keep-settings flash of the stock 25.12.5 image (the
  `/etc/mistui` keep.d marker survived; apk-installed packages did not —
  §8's the-image-is-the-product point, demonstrated) and a real factory
  reset (overlay verifiably wiped: config, credentials, CA, keys all gone).
- **M2.7 — portal-mode automation. ✅** The deferred half of §5.1: mistd
  itself scouts every uplink join, pauses exactly the protections that
  are on (tunnel held down, kill switch, encrypted DNS — the posture is
  recorded in the state file *first*, so a daemon restart mid-pause resumes the
  machine rather than stranding the router unprotected), and restores
  them — plus the VPN, when one is configured — the moment the probe sees
  real connectivity. The window is hard-bounded (10 min, then forced
  restore); a manual pause/restore endpoint covers mid-stay
  re-captivation (hotel daily re-auth); and a manual kill-switch or DNS
  toggle during a pause cancels the machine — an explicit user action
  outranks a saved posture. Live-verified on the Mango by blinding the
  probe with a temporary egress rule, observing the paused posture, then
  unblinding and watching the automatic restore.
- **M3 — images.** Ready-to-flash factory/sysupgrade images for a small,
  curated set of supported models, composed via the Image Builder with
  LuCI/uhttpd left out (see §8); the per-arch `.apk`/`.ipk` is the build
  artifact feeding them, not a separate product. Optionally publish a feed
  for the OpenWRT firmware selector / ASU (its package list is also
  composition-time, so the sole-surface guarantee can hold there).

### To explore

- **Bootloader access assurance (vendor U-Boot).** Prompted by GL.iNet's
  Dec 2026 admission that it opened root reverse shells on customer
  routers during its GoodCloud breach response. The question: does the
  *bootloader* give anyone assured access that survives flashing vanilla
  OpenWRT? Findings from reading GL.iNet's published source
  (`gl-inet/uboot-source-for_mtk` — MediaTek SDK U-Boot 1.1.3 + a
  pepe2k-style web failsafe) and its prebuilt `uboot-mt300n-v2.bin`:
  - *Remote:* none found. No network activity unless reset is held 5 s;
    the kernel is booted unmodified; OpenWRT's mt76x8 kernel ignores
    bootloader bootargs (`CONFIG_MIPS_CMDLINE_FROM_DTB=y`). Unverified
    residue: the `u-boot-env` partition (`bootcmd` lives there and
    survives an OpenWRT flash) and whether the bootloader on a given
    unit matches the published binary (sha256
    `d80c9fd3…a973a6`, first 122856 bytes of `mtd0`).
  - *Physical:* assured, to anyone. Hold reset → an unauthenticated,
    unsigned upload page that rewrites firmware, the bootloader itself
    and `factory`. Open the case → a serial console behind the fixed
    stop string `gl` with `md`/`mm`/`erase`/`spi`/`loadb`+`go`; flash
    is memory-mapped, so the overlay (WireGuard private key, on-device
    CA key, mistd state file — all plaintext) can be read out. This is the
    real cost of keeping the vendor's recovery as-is (§4.1).
  - *Serial console detail* (GL's prebuilt binary). Banner prints the
    stop string itself; no password option. Read: `md`/`spi read`/
    `cp2ram` over the whole 16 MB flash (slow over serial — hours for a
    full hex dump, minutes for the overlay). Write: `erase`/`cp`/
    `spi write`, `setenv`+`saveenv` (persistent `bootcmd`). Execute:
    `loadb`+`go`, and `tftpboot`+`bootm` — boot an attacker kernel from
    RAM that copies the overlay out over Ethernet, then power-cycle:
    **no flash change, so no hash or seal notices**. GL's `run lu/lf/lc`
    TFTP-pulls and writes the bootloader / firmware / `factory` (MAC).
    `httpd` starts the recovery page without the button. This is an
    ordinary unlocked vendor console, not a GoodCloud-style backdoor —
    but for a travel router the evil-maid case is the realistic one.
  - *What recovery mode does on the network* (`NetLoopHttpd`,
    `net/net.c:1860`, uIP stack): static `ipaddr` (default
    192.168.1.1), hard-coded /24, no gateway, no DHCP/DNS. Listens on
    TCP 80 only (`UIP_UDP 0`, `UIP_ACTIVE_OPEN 0`); answers ARP and
    ping; never initiates. Serves five static pages and accepts
    multipart POSTs named `firmware` / `uboot` / `art`. **No timeout** —
    it runs until an upload completes (flash, reset) or Ctrl+C on
    serial; a failed upload loops back to listening. Problems:
    1. *Cross-site flashing.* No Origin/Referer check, and a multipart
       POST is a CORS "simple request" (no preflight), so any page open
       in the recovering person's browser (laptop on Wi-Fi + cable to
       the router) can upload its own firmware. Recent Chrome gates
       public→local requests behind a permission; not every browser
       does. "Physical only" is really "physical, or the browser of
       whoever is doing the recovery".
    2. *Unbounded RAM write.* The firmware size check is commented out
       (`httpd/httpd.c:215-222`); body bytes are `memcpy`'d to
       0x81000000 with no upper limit (`httpd/httpd.c:568`), so a large
       Content-Length overruns into relocated U-Boot near the top of
       RAM → code execution in the bootloader. No new power today (the
       page already flashes anything), but it means signatures cannot
       be bolted onto this code: the parser is its own bypass. The flash
       write itself *is* bounded (`raspi_erase_write`).
    3. *WAN port reach unknown.* GL documents LAN-port recovery; the
       repo's checked-in config isn't the Mango's, so whether the CPU
       also answers on WAN is unresolved. Test: recovery mode, laptop on
       WAN, ping 192.168.1.1. If yes, a router in recovery on a hotel
       jack is exposed to that network.
  - *To explore — replace, don't patch:* a mainline-U-Boot board port
    for the Mango (MT7628 is supported upstream; no Mango board yet)
    built with no console, compiled-in env only
    (`CONFIG_ENV_IS_NOWHERE`), and **wipe-first** button recovery
    (§4.1, decided) — must fit the 192 KB `u-boot` partition. The
    recovery page needs a per-page one-time token plus an Origin check
    (closes cross-site flashing) and bounded buffers. Also:
    permanent SPI-NOR write-protect of the bootloader region
    (irreversible, chip-dependent; see *Physical access* below for the
    reversible lock-down chosen instead); a mistd check of `mtd0`/`mtd1`
    (done, below); encrypting secrets at rest. Hard limit: MT7628 has
    no hardware root of trust, so an SPI clip always wins — the goal is
    raising the bar from "hold a button" to "open the case with tools"
    and making it evident.
  - *The button leaks secrets today, case closed.* Vendor recovery
    erases only as many bytes as the upload is long, from 0x50000
    (`do_http_upgrade` → `raspi_erase_write`), and the overlay sits
    after the installed image. Upload something small — OpenWRT's stock
    `initramfs-kernel.bin` for this board — and the old overlay
    survives; the uploaded Linux boots and reads it off flash. Minutes,
    no tools. This is why the bootloader replacement is the priority:
    locking serial alone buys little while this path exists.
  - First step: `scripts/check-bootloader.py` (read-only: copies
    `u-boot` / `u-boot-env` off the router, matches the image against
    the published build, flags appended data and non-stock env vars).
    Run on the dev Mango (2026-12-07): its U-Boot is **not** the
    published build: "U-Boot 1.1.3 (Apr 26 2018)", 125,552 bytes plus
    zero padding, same features (`gl` stop string, web failsafe,
    `run lu/lf/lc`). Probably just a factory build, but it means no unit
    can be assumed to run the source we read, one more reason to replace
    rather than audit. `u-boot-env` is all zeros: no environment, so
    built-in defaults and no persistent `bootcmd` override.
  - *Mainline U-Boot feasibility* (v2026.10, built, not flashed): MT7628
    is upstream (`mt7628_rfb` has 128 MiB DDR2 like the Mango; DDR is
    sized and calibrated by the SPL; `MT7628_ETH`, `MT7621_SPI` and
    Winbond SPI-NOR drivers exist). `mt7628_rfb` as shipped:
    `u-boot-with-spl.bin` = 145 KB. With `CMDLINE=n`,
    `ENV_IS_NOWHERE`: **75 KB** of the 192 KB partition, no console to
    break into. Booting then goes through `board_run_command()` (called
    with `bootcmd` when there is no command line), so the board code
    boots OpenWRT, checks the reset button and runs recovery in C.
    Mango specifics (from its device tree): reset button GPIO 38, LEDs
    GPIO 42/43/44, all active-low; W25Q128 16 MiB flash. Not upstream:
    any HTTP server (only a `wget` client and the small TCP stack
    fastboot uses), so the recovery page is ours to write. Hardware
    needed before any flashing: a 3.3 V USB-UART (to RAM-load and test
    builds from the vendor console without writing flash) and an SPI
    programmer with a SOIC-8 clip (the only way back from a bad
    bootloader write; first use is a verified full-chip backup,
    including `factory`, this unit's calibration and MACs).

- **Physical access: the goal (decided 2026-12-08).** Kept simple, not
  a defence against a lab: the serial port can only restart, factory
  reset or reflash the router; the bootloader is hard to remove or
  replace; and the OS checks the bootloader it booted from. A flash clip
  on the chip still wins on this hardware (no root of trust, see above);
  that is accepted.
  - *Done (OS side), no bootloader work needed:*
    - **Serial console: restart or factory reset only.** Stock OpenWRT's
      `/usr/libexec/login.sh` logs the serial console in as root with no
      password (`ttylogin` would need a root password, which §4.1
      forbids). The image replaces it with one line that runs
      `/usr/libexec/mistui-console`: type `reboot` or `reset` (then
      `ERASE`), nothing else; Ctrl-C is ignored and init restarts it if
      it exits. No passkey, as the reset button already does both.
      Replaced, not `/etc/inittab`: inittab is a settings file, so a
      keep-settings update would carry the stock one forward (seen on
      the dev Mango). Image only (`scripts/image-files/`), because
      base-files owns the file.
    - **Failsafe off.** Holding reset (or `f` on serial) while booting
      gave a password-free root shell on serial and on the LAN port, and
      `mount_root` from there opens every setting and key.
      `/lib/preinit/01_mistui_no_failsafe` sets
      `pi_preinit_no_failsafe="y"`; it is read from the squashfs before
      the overlay is mounted. Getting back in stays as §4.1 has it:
      passkey, recovery code, factory reset (button held 5 s once
      booted, or the console's `reset`). A broken firmware is reflashed
      from the bootloader's recovery mode.
    - **Bootloader check.** mistd hashes the `u-boot` partition (padding
      stripped, the same hash as `scripts/check-bootloader.py`) and
      Maintenance says what it is: a MistUI build; the vendor's,
      recognised but open ("anyone holding the router can use its serial
      console or recovery page..."); or unknown ("may have been
      replaced"); plus whether `u-boot-env` has been written. Known
      hashes are compiled in (`internal/maint/bootloader.go`). It reads
      through the running kernel, so it catches a swapped or edited
      bootloader, not one built to patch the kernel it boots.
  - *Still open until the bootloader is replaced:* the vendor U-Boot's
    serial console (`gl` stops autoboot; from its prompt any kernel
    command line, e.g. `init=/bin/sh`, bypasses all of the above) and
    its button recovery page (reads the old overlay, see *The button
    leaks secrets* above; it also flashes a new U-Boot). The check above
    names this on every vendor unit.
  - *Bootloader side (MistUI U-Boot, after the serial adapter and SPI
    programmer arrive):*
    - No command interpreter (`CONFIG_CMDLINE=n`), compiled-in env,
      no autoboot delay: serial input does nothing.
    - Reset button held at power-on: recovery page that erases the
      settings first, then writes only the `firmware` partition. It
      never writes the bootloader, so replacing U-Boot needs the clip.
    - Flash write-protect: on every boot, before Linux, set the
      W25Q128's block-protect bits over the bottom 256 KB (`u-boot` +
      `u-boot-env`) and lock the status register until power-off
      (power-supply lock-down, not the one-time permanent lock). Nothing
      running later, even root with its own kernel module, can then
      write the bootloader. To verify on the chip: that this part
      revision supports the lock-down, and that `factory` (calibration,
      just above) stays writable or is protected deliberately.
    - Its hash goes into `knownBootloaders` as `mistui`, so the check
      above confirms it.
  - *What root realistically yields* (unchanged; the reason for all of
    this): the WireGuard key, the device CA key, the Wi-Fi passwords;
    persistence through init scripts or `keep.d` that survives
    keep-settings updates (not a factory reset); an implant that is the
    router, seeing LAN traffic and able to lie in the UI.
- **Separate LAN-side and WAN-side identities (to do).** The identity
  profile (§5, item 6) covers only the uplink — what the hotel network
  sees. The network MistUI broadcasts has its own fingerprint, visible to
  anyone nearby and to the venue's wireless monitoring: the AP's BSSID
  (today the radio's real MediaTek/GL.iNet MAC), the SSID, and the beacon's
  capabilities. Goal: a separate selector for each side — e.g. the LAN
  looks like a phone's personal hotspot (iPhone or Android: matching OUI,
  hotspot-style SSID), while the WAN appears as a different device — and
  the two must never be linkable (different vendor, no shared MAC bits).
  Open: how far the beacon can be made to match a real phone (MT7628's
  rates/HT capabilities and vendor IEs may still say "MediaTek router");
  whether the AP and STA on the one radio take independent MACs on this
  driver; rolling the AP side kicks every client, so it rolls rarely and
  never on a schedule mid-use.
- **Encryption at rest (to do).** Everything on the overlay is plaintext
  today: the mistd state file, the WireGuard private key and saved uplink
  credentials in UCI, the device CA key. Anyone with the flash (serial,
  failsafe, desoldering — see above) reads them. Needs a scheme: what is
  encrypted, where the key lives (no TPM on MT7628), and what still has to
  work unattended at boot (the VPN). Ties into the PRF-unlock idea above
  and the encrypted settings backup (§5, item 8).

## 7. Relationship to BubbleUI

Shared: visual language, UX patterns, the "above-UCI, vanilla-OpenWRT"
philosophy, the **opinionated-defaults stance down to the boot process**
(§1), and the **access *policy*** (§4.1: WebAuthn gates everything, no
passwords, key-only SSH as a user option) — inherited from BubbleUI §5.1/§6.7.

Not shared: (1) the backend — MistUI re-decides every backend choice for the
small tier (see README table); and (2) the **access *posture*** — BubbleUI
keeps LuCI installed for power users and is "a focused UI, not a replacement
OS"; MistUI removes LuCI and is the *sole* management surface (§4.1).

Improvements that are size-neutral (e.g. the minimal-WebAuthn approach) may
flow back upstream.

## 8. Distribution

**Principle: subtraction happens at image-composition time, never at
runtime.** The product image is *composed without* LuCI/uhttpd and anything
else the access model (§4.1) forbids; packages are never removed on a live
device. On squashfs, removing a baked-in package reclaims no flash — it
burns overlay space writing whiteout markers and leaves config residue —
and a rip-out script is neither atomic nor verifiable. No MistUI install
step may depend on removing packages at runtime.

**The flashable image is the product.** For a small, curated set of
supported models we publish factory / sysupgrade images with MistUI baked
in and the unwanted surfaces absent: flash once, no OpenWRT knowledge
required. This is appropriate *because* the model list is deliberately
short — a large per-device matrix is what turns a package into a
distribution, so we keep the list small on purpose.

The `.apk`/`.ipk` package still exists, but as a **build artifact, not an
end-user channel**: the Image Builder consumes packages, so producing one is
simply how the images get made. Installing it on top of an existing OpenWRT
system is *not* a supported path — it cannot remove that system's baked-in
LuCI and therefore cannot honor the sole-management-surface guarantee
(§4.1). Experts may do it anyway; the caveat gets documented, not engineered
around.

**How the images are built — and why DSA never bites.** Images come from the
official **OpenWRT Image Builder** for each device profile, with the MistUI
package dropped into a local feed and pulled in via `PACKAGES="mistui"`. The
Image Builder inherits the device's DSA / board.json / kmod set from the
official target, so we never author switch topology — the same reason the
live-dev loop avoids it. (BubbleUI's CI already does this for one device;
MistUI generalizes it to a short profile matrix.)

Practicalities: images track one OpenWRT release at a time; unsigned at first
(flash via vendor recovery or `sysupgrade -n`), with signing a post-MVP item;
artifacts are published on GitHub Releases.
