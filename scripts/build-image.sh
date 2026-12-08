#!/usr/bin/env bash
# Build a flashable OpenWRT image with MistUI baked in, using the official
# Image Builder (DESIGN §8). Defaults target the GL-MT300N-V2 "Mango".
#
#   ./scripts/build-image.sh            # -> $IB_DIR/out/*-squashfs-sysupgrade.bin
#
# Dev shortcut: instead of building the mistui .apk with the SDK (CI's job)
# and feeding it through a local repository, this hands the Image Builder
# the same files directly (FILES=), and lists the package's DEPENDS in
# PACKAGES. The device ends up with the same files either way.
#
# The Image Builder download is verified twice: its SHA-256 against
# sha256sums, and sha256sums' usign signature against the key in OpenWRT's
# keyring repository (fetched from GitHub, not from the download server).

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OWRT_VER="${OWRT_VER:-25.12.5}"
TARGET="${TARGET:-ramips/mt76x8}"
PROFILE="${PROFILE:-glinet_gl-mt300n-v2}"
ARCH="${ARCH:-mipsle}"
GOMIPS="${GOMIPS:-softfloat}"
IB_DIR="${IB_DIR:-$HOME/mistui-ib}"

# mistui's DEPENDS (package/mistui/Makefile), plus what LuCI used to pull in
# and mistd relies on: rpcd + rpcd-mod-iwinfo provide `ubus call iwinfo
# scan` (the uplink scan). LuCI and uhttpd are not in the default package
# set, so leaving them out needs no removals.
PACKAGES="${PACKAGES:-wireguard-tools kmod-wireguard kmod-nf-conntrack-netlink ca-bundle rpcd rpcd-mod-iwinfo}"

BASE="https://downloads.openwrt.org/releases/$OWRT_VER/targets/$TARGET"
IB_TAR="openwrt-imagebuilder-$OWRT_VER-${TARGET%/*}-${TARGET#*/}.Linux-x86_64.tar.zst"
DL="$IB_DIR/dl"
IB="$IB_DIR/ib-$OWRT_VER-${TARGET//\//-}"

mkdir -p "$DL"

verify_sums() {
	(cd "$DL" && python3 -I - <<-'EOF'
	import base64, sys
	from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
	sig = base64.b64decode(open("sha256sums.sig").read().splitlines()[1])
	pub = base64.b64decode(open("usign.pub").read().splitlines()[1])
	if sig[:2] != b"Ed" or pub[:2] != b"Ed" or sig[2:10] != pub[2:10]:
	    sys.exit("sha256sums.sig: key id does not match usign.pub")
	Ed25519PublicKey.from_public_bytes(pub[10:42]).verify(
	    sig[10:74], open("sha256sums", "rb").read())
	print(">> sha256sums signature OK (usign key %s)" % pub[2:10].hex())
	EOF
	)
}

fetch_ib() {
	(
		cd "$DL"
		curl -fsS -o sha256sums "$BASE/sha256sums"
		curl -fsS -o sha256sums.sig "$BASE/sha256sums.sig"
		local kid
		kid="$(tail -1 sha256sums.sig | base64 -d | head -c 10 | tail -c 8 | od -An -tx1 | tr -d ' \n')"
		curl -fsS -o usign.pub "https://raw.githubusercontent.com/openwrt/keyring/master/usign/$kid"
	)
	verify_sums
	[ -s "$DL/$IB_TAR" ] || curl -fsS --max-time 1200 -o "$DL/$IB_TAR" "$BASE/$IB_TAR"
	# Always verify, including a cached tarball.
	(cd "$DL" && grep " \*$IB_TAR\$" sha256sums | sed 's/ \*/  /' | sha256sum -c --quiet)
	echo ">> $IB_TAR verified"
	if [ ! -f "$IB/Makefile" ]; then
		rm -rf "$IB" && mkdir -p "$IB"
		tar --zstd -xf "$DL/$IB_TAR" -C "$IB" --strip-components=1
	fi
}

stage_files() {
	FILES_DIR="$IB_DIR/files"
	rm -rf "$FILES_DIR" && mkdir -p "$FILES_DIR/usr/bin"
	OUT="$IB_DIR/bin" ARCH="$ARCH" GOMIPS="$GOMIPS" "$ROOT/scripts/dev-deploy.sh" >/dev/null
	install -m 0755 "$IB_DIR/bin/mistd" "$FILES_DIR/usr/bin/mistd"
	cp -a "$ROOT/package/mistui/files/." "$FILES_DIR/"
	# Files that replace ones OpenWRT's base-files owns (the serial
	# console's login.sh), so they can't ship in the mistui package: image
	# only. Not a settings file, so a keep-settings update can't carry the
	# old one forward.
	cp -a "$ROOT/scripts/image-files/." "$FILES_DIR/"
}

fetch_ib
stage_files
echo ">> building $PROFILE image ($OWRT_VER) with: $PACKAGES"
rm -rf "$IB_DIR/out"
make -C "$IB" image PROFILE="$PROFILE" PACKAGES="$PACKAGES" \
	FILES="$FILES_DIR" BIN_DIR="$IB_DIR/out" >"$IB_DIR/build.log" 2>&1 ||
	{ tail -30 "$IB_DIR/build.log" >&2; echo "!! build failed; full log: $IB_DIR/build.log" >&2; exit 1; }
ls -l "$IB_DIR"/out/*sysupgrade.bin
(cd "$IB_DIR/out" && sha256sum *sysupgrade.bin)
