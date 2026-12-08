#!/bin/sh
# Run a browser test against a host-built mistd with no VM and no root.
#
#   scripts/ns-smoke.sh [script.mjs] [screenshot-dir]
#
# With no script, runs every scripts/ui/*-flow.mjs, each against a fresh
# router in its own namespaces.
#
# Everything happens inside private user, network and PID namespaces:
# mistd binds the real ports 80 and 443 on a loopback only this test sees,
# the browser gets a throwaway HOME (so its own certificate store, never
# yours), and when the test ends every process in it ends too. Needs
# unprivileged user namespaces, Node, Playwright (a global install found
# via NODE_PATH is fine) and its Chromium, plus certutil and openssl.
#
# Host mistd has no OpenWRT underneath (no uci, ubus or radios), so this
# covers what doesn't need one: the trust page, certificates, sign-in.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
out=$(realpath -m "${2:-ns-smoke-out}")

if [ -z "${1:-}" ] && [ "${NS_SMOKE_INNER:-}" != 1 ]; then
	rc=0
	for f in "$here"/scripts/ui/*-flow.mjs; do
		echo "== $(basename "$f")"
		"$0" "$f" "$out" || rc=1
	done
	exit $rc
fi
script=$(realpath "$1")

if [ "${NS_SMOKE_INNER:-}" != 1 ]; then
	work=$(mktemp -d)
	trap 'rm -rf "$work"' EXIT
	(cd "$here" && go build -o "$work/mistd" ./cmd/mistd)
	mkdir -p "$out"
	NS_SMOKE_INNER=1 WORK="$work" OUT="$out" \
		PLAYWRIGHT_BROWSERS_PATH="${PLAYWRIGHT_BROWSERS_PATH:-$HOME/.cache/ms-playwright}" \
		unshare --user --map-root-user --net --pid --fork "$0" "$script" "$out"
	exit
fi

ip link set lo up
export HOME="$WORK/home"
mkdir -p "$HOME"
exec node "$script"
