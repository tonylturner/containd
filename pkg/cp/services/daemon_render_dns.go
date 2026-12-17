// SPDX-License-Identifier: Apache-2.0
package services

import (
	"fmt"
	"strings"

	"github.com/tonylturner/containd/pkg/cp/config"
)

func renderDnsmasq(cfg config.DNSConfig) string {
	var b strings.Builder
	// Do not switch users or write a pidfile: containd owns this process.
	// Use dual-stack wildcard sockets so the reply source follows the destination,
	// including addresses attached later. interface=* disables local-service
	// restrictions; firewall zones govern admission for both address families.
	// No DHCP, TFTP, RA or DNSSEC options are emitted.
	b.WriteString("keep-in-foreground\nuser=\npid-file=\nlog-facility=-\ninterface=*\nno-hosts\n")
	fmt.Fprintf(&b, "port=%d\n", firstNonZero(cfg.ListenPort, 53))
	if cfg.CacheEntries > 0 {
		fmt.Fprintf(&b, "cache-size=%d\n", cfg.CacheEntries)
	}
	if len(cfg.UpstreamServers) > 0 {
		b.WriteString("no-resolv\n")
		for _, upstream := range cfg.UpstreamServers {
			fmt.Fprintf(&b, "server=%s\n", strings.Replace(upstream, "@", "#", 1))
		}
	}
	return b.String()
}
