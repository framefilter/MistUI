#!/usr/bin/env bash
# A disposable OpenWRT VM for testing MistUI without a router.
#
# Runs the official OpenWRT "malta/le" build under QEMU. Malta is a MIPS
# 24Kc little-endian board, the same ISA as the Mango's MT7628, so the very
# same mipsle mistd binary runs here. It is stock OpenWRT (squashfs +
# overlay, fw4, netifd, dnsmasq, apk), with two simulated Wi-Fi radios
# (mac80211_hwsim): radio0 is MistUI's, radio1 plays an open "HotelGuest"
# network for the uplink to find.
#
#   scripts/dev-vm.sh up        download/verify image, boot, provision (first run)
#   scripts/dev-vm.sh deploy    build mistd + install the package files, as an image would
#   scripts/dev-vm.sh ssh [cmd] shell / command in the VM
#   scripts/dev-vm.sh down      stop the VM (disk kept)
#   scripts/dev-vm.sh reset     stop and discard the disk (next `up` is a fresh flash)
#
# The UI is then at https://mist.lan/ on this host: QEMU forwards
# 127.0.0.1:443 to the VM. Map the name in the browser (Chromium:
# --host-resolver-rules="MAP mist.lan 127.0.0.1") or in /etc/hosts.
#
# Differences from a real Mango worth remembering: no switch/DSA, no real
# radio, no flash partitions (mtd), and LuCI/uhttpd are present in the
# stock image (stopped and disabled here rather than composed out).

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VM_DIR="${VM_DIR:-$HOME/mistui-vm}"
OWRT_VER="${OWRT_VER:-25.12.5}"
FEED_PORT="${FEED_PORT:-8099}"
SSH_PORT="${SSH_PORT:-2222}"
UI_PORT="${UI_PORT:-443}"
MEM="${MEM:-256}"

BASE="https://downloads.openwrt.org/releases/$OWRT_VER/targets/malta/le"
KERNEL="openwrt-$OWRT_VER-malta-le-vmlinux.elf"
ROOTFS="openwrt-$OWRT_VER-malta-le-rootfs-squashfs.img.gz"
SOCK="$VM_DIR/serial.sock"
KEY="$VM_DIR/ssh/id_ed25519"

SSH=(ssh -i "$KEY" -p "$SSH_PORT" -o StrictHostKeyChecking=no
	-o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 root@127.0.0.1)

vmsh() { python3 -I "$ROOT/scripts/vm/vmsh.py" --sock "$SOCK" "$@"; }
running() { [ -f "$VM_DIR/qemu.pid" ] && kill -0 "$(cat "$VM_DIR/qemu.pid")" 2>/dev/null; }
stop_vm() {
	running || return 1
	kill "$(cat "$VM_DIR/qemu.pid")"
	while running; do sleep 0.2; done
}

fetch_image() {
	mkdir -p "$VM_DIR/img"
	cd "$VM_DIR/img"
	for f in sha256sums "$KERNEL" "$ROOTFS"; do
		[ -s "$f" ] || curl -fsS --max-time 600 -o "$f" "$BASE/$f"
	done
	# Always verify, including cached files.
	grep -E " \*?($KERNEL|$ROOTFS)\$" sha256sums | sed 's/ \*/  /' | sha256sum -c --quiet
	cd - >/dev/null
}

start_feed_proxy() {
	curl -fsS -o /dev/null "http://127.0.0.1:$FEED_PORT/health" 2>/dev/null && return
	nohup python3 -I "$ROOT/scripts/vm/feed-proxy.py" --port "$FEED_PORT" \
		--cache "$VM_DIR/feed-cache" >"$VM_DIR/feed-proxy.log" 2>&1 &
	local i
	for i in $(seq 20); do
		curl -fsS -o /dev/null "http://127.0.0.1:$FEED_PORT/health" 2>/dev/null && return
		sleep 0.5
	done
	echo "!! feed proxy did not start; see $VM_DIR/feed-proxy.log" >&2
	exit 1
}

boot() {
	local fresh=0
	if [ ! -f "$VM_DIR/disk.img" ]; then
		gunzip -c "$VM_DIR/img/$ROOTFS" >"$VM_DIR/disk.img"
		truncate -s 128M "$VM_DIR/disk.img" # room for the overlay
		fresh=1
	fi
	rm -f "$SOCK"
	# nic0 → eth0 → br-lan (192.168.1.1); nic1 → eth1 → wan (DHCP from
	# QEMU, 10.0.2.15; 10.0.2.2 is this host, where the feed proxy listens).
	nohup qemu-system-mipsel -M malta -m "$MEM" -nographic -monitor none \
		-kernel "$VM_DIR/img/$KERNEL" -append "root=/dev/sda console=ttyS0" \
		-drive file="$VM_DIR/disk.img",format=raw \
		-serial unix:"$SOCK",server=on,wait=off \
		-nic user,model=pcnet,net=192.168.1.0/24,host=192.168.1.2,hostfwd=tcp:127.0.0.1:"$SSH_PORT"-192.168.1.1:22,hostfwd=tcp:127.0.0.1:"$UI_PORT"-192.168.1.1:443 \
		-nic user,model=pcnet \
		>"$VM_DIR/qemu.log" 2>&1 &
	echo $! >"$VM_DIR/qemu.pid"
	echo ">> booting (emulated MIPS: a minute or two)"
	vmsh --wait 300 'dmesg -n 1; true' >/dev/null
	[ "$fresh" = 0 ] || provision
	echo ">> up — ssh: scripts/dev-vm.sh ssh; UI after deploy: https://mist.lan/"
}

provision() {
	echo ">> first boot: ssh key, wan, feeds, packages, radios"
	mkdir -p "$VM_DIR/ssh"
	[ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -f "$KEY"
	vmsh "echo '$(cat "$KEY.pub")' >/etc/dropbear/authorized_keys; chmod 600 /etc/dropbear/authorized_keys"
	# The console comes up before dropbear does.
	local i
	for i in $(seq 60); do "${SSH[@]}" true 2>/dev/null && break; sleep 2; done
	"${SSH[@]}" "sh -s" <<-EOF
		set -e
		uci batch <<-UCI
			set network.wan=interface
			set network.wan.device=eth1
			set network.wan.proto=dhcp
			commit network
		UCI
		/etc/init.d/network reload
		sed -i 's#https://downloads.openwrt.org#http://10.0.2.2:$FEED_PORT#' /etc/apk/repositories.d/distfeeds.list
		# A cold feed-proxy cache can make apk's fetch time out on the big
		# indexes; retry until every repository is available.
		for i in 1 2 3 4 5; do
			apk update >/tmp/apk-update.log 2>&1 || true
			grep -q unavailable /tmp/apk-update.log || break
			sleep 3
		done
		tail -1 /tmp/apk-update.log
		# mistui's DEPENDS (package/mistui/Makefile) + wireless for the radios.
		apk add wireguard-tools kmod-wireguard kmod-nf-conntrack-netlink ca-bundle \
			kmod-mac80211-hwsim wpad-basic-mbedtls iwinfo >/dev/null
		sleep 3
		wifi config >/dev/null 2>&1 || true
		uci batch <<-UCI
			set wireless.radio0.band=2g
			set wireless.radio0.channel=6
			set wireless.radio0.htmode=HT20
			set wireless.radio0.country=US
			set wireless.radio1.band=2g
			set wireless.radio1.channel=6
			set wireless.radio1.htmode=HT20
			set wireless.radio1.country=US
			set wireless.radio1.disabled=0
			delete wireless.default_radio1
			set wireless.hotel=wifi-iface
			set wireless.hotel.device=radio1
			set wireless.hotel.mode=ap
			set wireless.hotel.ssid=HotelGuest
			set wireless.hotel.encryption=none
			set wireless.hotel.network=hotel
			set network.hotel=interface
			set network.hotel.proto=static
			set network.hotel.ipaddr=10.77.0.1/24
			set dhcp.hotel=dhcp
			set dhcp.hotel.interface=hotel
			set dhcp.hotel.start=100
			set dhcp.hotel.limit=50
			set dhcp.hotel.leasetime=1h
			commit dhcp
			set firewall.hotel=zone
			set firewall.hotel.name=hotel
			add_list firewall.hotel.network=hotel
			set firewall.hotel.input=ACCEPT
			set firewall.hotel.output=ACCEPT
			set firewall.hotel.forward=REJECT
			commit firewall
			commit wireless
			commit network
		UCI
		# restart, not reload: netifd loads protocol handlers only when it
		# starts, and wireguard.sh arrived after it did (an image has it
		# built in). Without this, proto wireguard reads as none.
		/etc/init.d/network restart
		/etc/init.d/firewall reload >/dev/null 2>&1
	EOF
}

deploy() {
	running || { echo "VM not running: scripts/dev-vm.sh up" >&2; exit 1; }
	OUT="$VM_DIR/bin" "$ROOT/scripts/dev-deploy.sh" >/dev/null
	echo ">> installing mistd + package files (as the image would)"
	# LuCI/uhttpd hold :443 in the stock image; the product image composes
	# them out (DESIGN §8) — here we just stop them.
	"${SSH[@]}" '/etc/init.d/uhttpd stop 2>/dev/null; /etc/init.d/uhttpd disable 2>/dev/null
		/etc/init.d/mistd stop 2>/dev/null; killall mistd 2>/dev/null; sleep 1
		cat >/usr/bin/mistd && chmod +x /usr/bin/mistd' <"$VM_DIR/bin/mistd"
	# --owner/--group: root on the device. Without them root's tar keeps this
	# machine's uid, and /etc, /lib and the init script end up user-owned.
	(cd "$ROOT/package/mistui/files" && tar --owner=0 --group=0 --numeric-owner -cf - .) |
		"${SSH[@]}" 'tar xf - -C / && sh /etc/uci-defaults/99-mistui && rm -f /etc/uci-defaults/99-mistui'
	# The product turns SSH off (99-mistui); this is a dev VM, and every
	# step here runs over SSH. Keep it on, key-only, as an owner turning it
	# on from MistUI would — the VM's key is already authorized.
	"${SSH[@]}" 'uci set dropbear.main.enable=1 && uci commit dropbear'
	# dnsmasq restarts after the config change; give it time to come back.
	"${SSH[@]}" 'for i in $(seq 20); do pgrep mistd >/dev/null && pgrep dnsmasq >/dev/null && exit 0; sleep 1; done; exit 1' ||
		{ echo "!! mistd or dnsmasq not running; see: scripts/dev-vm.sh ssh logread" >&2; exit 1; }
	# The process is up before its TLS listener is: wait for the API itself.
	local i
	for i in $(seq 30); do
		curl -fsSk --noproxy '*' --resolve "mist.lan:$UI_PORT:127.0.0.1" -o /dev/null \
			"https://mist.lan:$UI_PORT/api/health" 2>/dev/null && break
		sleep 1
	done
	echo ">> deployed — https://mist.lan/ (map mist.lan to 127.0.0.1)"
}

case "${1:-}" in
up)
	running && { echo ">> already running"; exit 0; }
	mkdir -p "$VM_DIR"
	fetch_image
	start_feed_proxy
	boot
	;;
deploy) deploy ;;
ssh) shift; exec "${SSH[@]}" "$@" ;;
down)
	stop_vm && echo ">> stopped" || echo ">> not running"
	;;
reset)
	stop_vm || true
	rm -f "$VM_DIR/disk.img" && echo ">> disk discarded; next 'up' is a fresh flash"
	;;
*) sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
