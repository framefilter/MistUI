// Package vpn controls a WireGuard tunnel the OpenWRT way: the parsed
// config is written as UCI (proto wireguard, netifd-managed) and the
// tunnel is driven with ifup/ifdown. wg-quick is only the *import format*
// (config.go) — the tool itself needs bash and doesn't exist on OpenWRT.
package vpn

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/framefilter/mistui/internal/netcfg"
	"github.com/framefilter/mistui/internal/run"
)

// Iface is the managed UCI interface (and kernel device) name. The peer
// section type wireguard_<iface> is derived from it, per netifd convention.
const Iface = "wg0"

// Connector imports a WireGuard config, brings the tunnel up or down, and
// controls the kill switch.
type Connector interface {
	Import(ctx context.Context, cfg *Config) error
	Up(ctx context.Context, iface string) error
	Down(ctx context.Context, iface string) error
	Status(ctx context.Context) (string, error)
	Tunnel(ctx context.Context) (Tunnel, error)
	SetKillSwitch(ctx context.Context, enabled bool) error
	KillSwitch(ctx context.Context) (bool, error)
}

// UCIConnector is the router implementation.
type UCIConnector struct {
	run run.Runner
	// flushCT empties the conntrack table after the kill switch engages
	// (see SetKillSwitch). Nil in tests injected via WithRunner.
	flushCT func() error
}

// NewUCIConnector returns the production connector.
func NewUCIConnector() UCIConnector {
	return UCIConnector{run: run.Exec{}, flushCT: netcfg.FlushConntrack}
}

// NewUCIConnectorWithRunner is the test seam.
func NewUCIConnectorWithRunner(r run.Runner) UCIConnector { return UCIConnector{run: r} }

// Import replaces the wg0 UCI config with cfg and registers the interface
// with netifd (auto=0: the tunnel comes up only when the user connects).
// The private key lands in /etc/config/network — root-only UCI state, the
// same place OpenWRT keeps Wi-Fi credentials — and nowhere else.
func (c UCIConnector) Import(ctx context.Context, cfg *Config) error {
	peerType := "wireguard_" + Iface

	cmds := [][]string{
		// Clear any previous import (idempotent re-import).
		{"sh", "-c", fmt.Sprintf("while uci -q delete network.@%s[0]; do :; done", peerType)},
		{"sh", "-c", fmt.Sprintf("uci -q delete network.%s || true", Iface)},
		{"uci", "set", fmt.Sprintf("network.%s=interface", Iface)},
		{"uci", "set", fmt.Sprintf("network.%s.proto=wireguard", Iface)},
		{"uci", "set", fmt.Sprintf("network.%s.auto=0", Iface)},
		{"uci", "set", fmt.Sprintf("network.%s.private_key=%s", Iface, cfg.PrivateKey)},
	}
	for _, a := range cfg.Addresses {
		cmds = append(cmds, []string{"uci", "add_list", fmt.Sprintf("network.%s.addresses=%s", Iface, a)})
	}
	for _, d := range cfg.DNS {
		cmds = append(cmds, []string{"uci", "add_list", fmt.Sprintf("network.%s.dns=%s", Iface, d)})
	}
	if cfg.MTU != "" {
		cmds = append(cmds, []string{"uci", "set", fmt.Sprintf("network.%s.mtu=%s", Iface, cfg.MTU)})
	}

	for _, p := range cfg.Peers {
		cmds = append(cmds, []string{"uci", "add", "network", peerType})
		set := func(k, v string) {
			cmds = append(cmds, []string{"uci", "set", fmt.Sprintf("network.@%s[-1].%s=%s", peerType, k, v)})
		}
		set("public_key", p.PublicKey)
		if p.PresharedKey != "" {
			set("preshared_key", p.PresharedKey)
		}
		for _, a := range p.AllowedIPs {
			cmds = append(cmds, []string{"uci", "add_list", fmt.Sprintf("network.@%s[-1].allowed_ips=%s", peerType, a)})
		}
		// Route what the peer carries; with 0.0.0.0/0 that is the kill-
		// switch-less "route everything through the tunnel" default.
		set("route_allowed_ips", "1")
		if p.EndpointHost != "" {
			set("endpoint_host", p.EndpointHost)
			set("endpoint_port", p.EndpointPort)
		}
		// A keepalive keeps the hotel's NAT mapping open, and keeps
		// handshakes current so Tunnel can tell a live tunnel from a dead
		// one. A config that sets one (0 included) is left as written.
		switch {
		case p.PersistentKeepalive != "":
			set("persistent_keepalive", p.PersistentKeepalive)
		case p.EndpointHost != "":
			set("persistent_keepalive", DefaultKeepalive)
		}
	}

	cmds = append(cmds,
		[]string{"uci", "commit", "network"},
		// wg0 lives in its own 'vpn' zone (masq + mtu_fix) with a standing
		// lan→vpn forwarding. The kill switch then has exactly one lever:
		// the lan→wan forwarding (see SetKillSwitch) — tunnel traffic is
		// always allowed, direct WAN is what gets revoked.
		[]string{"sh", "-c", fmt.Sprintf(
			`uci show firewall | grep -q "\.name='vpn'" || { `+
				`uci add firewall zone >/dev/null; `+
				`uci set firewall.@zone[-1].name=vpn; `+
				`uci add_list firewall.@zone[-1].network=%s; `+
				`uci set firewall.@zone[-1].input=REJECT; `+
				`uci set firewall.@zone[-1].output=ACCEPT; `+
				`uci set firewall.@zone[-1].forward=REJECT; `+
				`uci set firewall.@zone[-1].masq=1; `+
				`uci set firewall.@zone[-1].mtu_fix=1; `+
				`uci add firewall forwarding >/dev/null; `+
				`uci set firewall.@forwarding[-1].src=lan; `+
				`uci set firewall.@forwarding[-1].dest=vpn; `+
				`uci commit firewall; }`, Iface)},
		// Let netifd learn the interface; auto=0 keeps it down until Up().
		[]string{"/etc/init.d/network", "reload"},
	)

	for _, argv := range cmds {
		if _, err := c.run.Run(ctx, argv[0], argv[1:]...); err != nil {
			return err
		}
	}
	return nil
}

// Up starts the tunnel via netifd.
func (c UCIConnector) Up(ctx context.Context, iface string) error {
	_, err := c.run.Run(ctx, "ifup", iface)
	return err
}

// Down stops the tunnel via netifd.
func (c UCIConnector) Down(ctx context.Context, iface string) error {
	_, err := c.run.Run(ctx, "ifdown", iface)
	return err
}

// Status returns `wg show <iface>` output; an error (interface absent)
// simply means the tunnel is down.
func (c UCIConnector) Status(ctx context.Context) (string, error) {
	return c.run.Run(ctx, "wg", "show", Iface)
}

// DefaultKeepalive (seconds) is set on a peer whose config names none.
const DefaultKeepalive = "25"

// HandshakeFresh is how recent the last handshake must be for the tunnel
// to count as connected. WireGuard renegotiates a session every 2 minutes
// while packets flow, and the keepalive keeps packets flowing, so a
// working tunnel's last handshake is never much older than that. A config
// that turned the keepalive off can read as stale while idle.
const HandshakeFresh = 3 * time.Minute

// Tunnel is whether the tunnel is carrying traffic, not just configured.
// An interface that exists says only that netifd accepted it: on a network
// that blocks WireGuard it exists, never handshakes, and carries nothing.
type Tunnel struct {
	Up        bool      // the interface exists
	Handshake time.Time // the latest handshake with any peer; zero if none
}

// Connected reports a recent handshake.
func (t Tunnel) Connected(now time.Time) bool {
	return t.Up && !t.Handshake.IsZero() && now.Sub(t.Handshake) < HandshakeFresh
}

// Tunnel reads `wg show <iface> latest-handshakes` ("<peer key>\t<unix
// time>" per peer, 0 for never). An error means the interface is absent:
// the tunnel is down.
func (c UCIConnector) Tunnel(ctx context.Context) (Tunnel, error) {
	out, err := c.run.Run(ctx, "wg", "show", Iface, "latest-handshakes")
	if err != nil {
		return Tunnel{}, nil
	}
	t := Tunnel{Up: true}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		n, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil || n <= 0 {
			continue
		}
		if h := time.Unix(n, 0); h.After(t.Handshake) {
			t.Handshake = h
		}
	}
	return t, nil
}
