// SPDX-License-Identifier: Apache-2.0
package services

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/tonylturner/containd/pkg/common/protection"
	"github.com/tonylturner/containd/pkg/cp/config"
	"golang.org/x/net/dns/dnsmessage"
)

func dnsCounterServer(t *testing.T) (int, func(), *atomic.Bool) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var invalid atomic.Bool
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, peer, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			var msg dnsmessage.Message
			if msg.Unpack(buf[:n]) != nil || len(msg.Questions) != 1 {
				continue
			}
			q := msg.Questions[0]
			msg.Response = true
			value := "150"
			if invalid.Load() {
				value = "invalid"
			}
			msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class}, Body: &dnsmessage.TXTResource{TXT: []string{value}}}}
			wire, err := msg.Pack()
			if err == nil {
				_, _ = conn.WriteToUDP(wire, peer)
			}
		}
	}()
	stop := func() { _ = conn.Close(); <-done }
	t.Cleanup(stop)
	return conn.LocalAddr().(*net.UDPAddr).Port, stop, &invalid
}

func TestRenderDnsmasq(t *testing.T) {
	cfg := config.DNSConfig{ListenPort: 5353, CacheEntries: 512, UpstreamServers: []string{"1.1.1.1", "192.0.2.1@5354", "2001:db8::1", "2001:db8::2@54"}}
	out := renderDnsmasq(cfg)
	for _, want := range []string{"port=5353\n", "cache-size=512\n", "no-resolv\n", "server=1.1.1.1\n", "server=192.0.2.1#5354\n", "server=2001:db8::1\n", "server=2001:db8::2#54\n", "user=\n", "pid-file=\n", "log-facility=-\n", "keep-in-foreground\n", "interface=*\n"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %s", want, out)
		}
	}
	defaults := renderDnsmasq(config.DNSConfig{})
	if !strings.Contains(defaults, "port=53\n") {
		t.Fatalf("missing default DNS port: %s", defaults)
	}
	for name, rendered := range map[string]string{"defaults": defaults, "configured": out} {
		if !strings.Contains(rendered, "\ninterface=*\n") {
			t.Fatalf("%s missing all-interface selector: %s", name, rendered)
		}
		for _, forbidden := range []string{"bind-interfaces", "bind-dynamic", "listen-address=", "local-service"} {
			if strings.Contains(rendered, forbidden) {
				t.Fatalf("%s restricts wildcard DNS with %q: %s", name, forbidden, rendered)
			}
		}
	}
	for _, forbidden := range []string{"no-resolv", "server=", "cache-size=", "dhcp-", "enable-tftp", "enable-ra", "dnssec"} {
		if strings.Contains(defaults, forbidden) {
			t.Fatalf("unexpected %q in defaults: %s", forbidden, defaults)
		}
	}
}

func TestDNSListenerStatsAndHealth(t *testing.T) {
	port, stop, invalid := dnsCounterServer(t)
	ctx := context.Background()
	m := &Manager{DNS: NewDNSManager(t.TempDir())}
	m.DNS.DnsmasqPath = managedDaemonScript(t)
	t.Cleanup(func() { _ = m.DNS.stopLocked() })
	cfg := config.DNSConfig{Enabled: true, ListenPort: port}
	if err := m.DNS.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	pid := m.DNS.Status()["pid"]
	cfg.CacheEntries = 200
	if err := m.DNS.Apply(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if m.DNS.Status()["pid"] == pid {
		t.Fatal("configuration change did not restart")
	}
	m.DNS.pollStatsOnce(ctx)
	stats := m.DNS.Status()["stats"].(map[string]int64)
	if stats["hits"] != 150 || stats["misses"] != 150 || stats["cachesize"] != 150 {
		t.Fatal(stats)
	}
	if _, live := m.ownerRuntime(protection.SubsystemDNS, true); !live {
		t.Fatal("answering process not live")
	}
	invalid.Store(true)
	if _, live := m.ownerRuntime(protection.SubsystemDNS, true); live {
		t.Fatal("invalid reply proved readiness")
	}
	m.DNS.pollStatsOnce(ctx)
	if m.DNS.Status()["stats_error"] == "" {
		t.Fatal("stats error swallowed")
	}
	stop()
	if _, live := m.ownerRuntime(protection.SubsystemDNS, true); live {
		t.Fatal("living process with silent listener proved readiness")
	}
}

func TestDNSStatsDoNotEmitQueryCounts(t *testing.T) {
	port, _, _ := dnsCounterServer(t)
	m := NewDNSManager(t.TempDir())
	m.lastCfg.ListenPort, m.running = port, true
	m.OnEvent = func(kind string, attrs map[string]any) {
		t.Fatalf("raw cache counters fabricated event %s: %v", kind, attrs)
	}
	for range 3 {
		m.pollStatsOnce(context.Background())
		stats := m.Status()["stats"].(map[string]int64)
		if stats["hits"] != 150 || stats["misses"] != 150 || stats["cachesize"] != 150 {
			t.Fatalf("raw cache counters not exposed: %v", stats)
		}
	}
}
