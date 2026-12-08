# MistUI

A small, friendly web UI for travel routers — built for the lightweight
hardware that the bigger control panels leave behind.

MistUI exists so that more people can get **better, user-friendly privacy
options** on the cheap, ubiquitous travel routers they already own: a clean
WireGuard control, passwordless login, and automatic MAC-address
randomization, all on top of **vanilla OpenWRT** — no vendor firmware, no
LuCI required.

It is the lightweight sibling of [BubbleUI](https://github.com/framefilter/BubbleUI).
Where BubbleUI targets capable routers (128 MB+ flash) with a four-daemon
backend, MistUI collapses to **one tiny static binary** that fits on
16 MB-flash MIPS devices like the GL.iNet GL-MT300N-V2 ("Mango").

## Why a separate project

The constraint that drives everything: a 16 MB-flash, single-radio MIPS
router can't run BubbleUI's stack (SQLite has no MIPS port; the WebAuthn
library alone is ~11 MB). MistUI re-picks each backend choice for the small
tier:

| Concern | BubbleUI | MistUI |
|---|---|---|
| Process model | four Go daemons | one binary (`mistd`) |
| Store | SQLite (modernc) | one JSON state file + in-memory sessions (jffs2-safe) |
| Login | full WebAuthn library | minimal WebAuthn (trust-on-first-use, assertion verify only) |
| Footprint (mipsle) | doesn't compile | ~7 MB raw, ~1.8 MB in a squashfs image |

The Svelte design language and UX ideas are shared; the backend is not.

## Status

**M2.7** — running on hardware. On a stock-OpenWRT Mango: WebAuthn login,
WireGuard with kill switch, the first-boot wizard, MAC identity profiles,
encrypted DNS (DoH) on by default — including the firewall work that stops
plaintext DNS from ever leaving the WAN — maintenance (factory reset,
verified firmware update) behind step-up re-auth, and automated
captive-portal handling: the router pauses its own protections for the
sign-in and restores them (VPN included) the moment you're online. Next:
ready-to-flash images (M3).

## Layout

```
cmd/mistd/            the daemon — main entrypoint
internal/store/       credential/config state file + in-memory sessions
internal/auth/        minimal WebAuthn (COSE parse + assertion verify)
internal/vpn/         WireGuard: wg-quick conf import, applied as UCI (netifd)
internal/dns/         encrypted DNS: embedded DoH forwarder + dnsmasq/firewall wiring
internal/maint/       maintenance: factory reset, firmware update (sysupgrade)
internal/netcfg/      MAC randomization
internal/httpapi/     HTTP API + embedded SPA mount
web/                  the SPA (vanilla, embedded via go:embed)
package/mistui/       OpenWRT package (Makefile, procd init, uci-defaults)
scripts/dev-deploy.sh build for a target + deploy to a live router
scripts/build-image.sh flashable image with MistUI baked in (Image Builder)
scripts/dev-vm.sh     a disposable OpenWRT VM (QEMU) to run MistUI without a router
scripts/ns-smoke.sh   browser tests of trust + sign-in, no VM or root (namespaces)
scripts/vm/           VM helpers: serial-console shell, feed proxy, UI smoke test
scripts/check-bootloader.py  read-only check of a router's U-Boot + its env
```

## Quick start (dev)

```sh
go test ./...
go run ./cmd/mistd -addr 127.0.0.1:8080 -db /tmp/mistui-state.json
# browse http://127.0.0.1:8080
```

## Test the trust page and sign-in without a VM

```sh
scripts/ns-smoke.sh   # every scripts/ui/*-flow.mjs, each on a fresh router:
                      #  trust-flow: untrusted → install CA → app → factory reset
                      #  auth-flow:  claim → lock/unlock → lost passkey → recovery
                      #              → pair a phone → factory reset → new owner
```

Runs a host-built `mistd` and headless Chromium inside private user,
network and PID namespaces: real ports 80/443 on a loopback only the test
sees, a throwaway browser certificate store (never yours), nothing left
running afterwards. Needs Node + Playwright (`NODE_PATH` for a global
install), `certutil` and `openssl`; no root, no QEMU. Host `mistd` has no
OpenWRT underneath, so it covers the trust page, certificates and sign-in,
not networking.

## Test without a router (VM)

`scripts/dev-vm.sh` boots the official OpenWRT `malta/le` build under QEMU —
the same MIPS little-endian ISA as the Mango, so the same `mistd` binary —
with two simulated Wi-Fi radios: MistUI gets `radio0`, and `radio1` plays an
open `HotelGuest` network for the uplink step. Needs `qemu-system-mips`,
`curl`, `ssh`, Python 3, and access to `downloads.openwrt.org`.

```sh
./scripts/dev-vm.sh up        # download + verify image, boot, provision (~1 min)
./scripts/dev-vm.sh deploy    # build mistd, install the package files as an image would
node scripts/vm/ui-smoke.mjs out/   # drive the UI end to end (Playwright, virtual passkey)
./scripts/dev-vm.sh reset     # back to a freshly flashed disk
```

The UI is at `https://mist.lan/` on the host (QEMU forwards 127.0.0.1:443);
map `mist.lan` to 127.0.0.1 and trust the device CA from `/ca.pem`, as a user
would. Not a real Mango: no switch, no real radio, no flash partitions, and
the "hotel" has no internet behind it.

## Build for a router

Flash stock OpenWRT first (the official image has the correct DSA / board
config for the device — MistUI never touches the switch topology, only UCI).
Then:

```sh
./scripts/dev-deploy.sh                       # build mipsle binary
ROUTER=192.168.1.1 ./scripts/dev-deploy.sh    # build + scp + restart
```

Deploying needs SSH. A MistUI image turns it off; turn it on in the UI
(Maintenance → SSH access, with your public key). The Mango's dropbear
takes RSA keys only: `ssh-keygen -t rsa -b 3072`.

To test what users actually get — MistUI baked into a flashable image, no
LuCI — build one with the official Image Builder (downloaded and
signature-checked on first run) and flash it with `sysupgrade -n`:

```sh
./scripts/build-image.sh   # -> ~/mistui-ib/out/*-squashfs-sysupgrade.bin
```

## Docs

- [DESIGN.md](./DESIGN.md) — architecture, threat model, milestones
- [docs/no-vpn-provider.md](./docs/no-vpn-provider.md) — getting a free
  WireGuard config from Cloudflare WARP when you don't have a VPN
  subscription, and what it does and doesn't protect
- [docs/cloudflare-warp.md](./docs/cloudflare-warp.md) — the investigation
  behind that: whether WARP should become a built-in option

## License

GPL-3.0-or-later. See [LICENSE](./LICENSE).
