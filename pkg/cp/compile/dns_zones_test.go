// SPDX-License-Identifier: Apache-2.0
package compile

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/tonylturner/containd/pkg/common/mgmtpath"
	"github.com/tonylturner/containd/pkg/cp/config"
	"github.com/tonylturner/containd/pkg/dp/enforce"
	"github.com/tonylturner/containd/pkg/dp/rules"
)

func TestDNSZoneSnapshotToNFT(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		for _, port := range []int{0, 1053} {
			for _, zone := range []string{"", "ot cell é", "empty"} {
				t.Run(fmt.Sprintf("enabled=%v/port=%d/zone=%s", enabled, port, zone), func(t *testing.T) {
					cfg := config.DefaultConfig()
					cfg.Zones = []config.Zone{{Name: "ot cell é"}, {Name: "other"}, {Name: "empty"}}
					cfg.Interfaces = []config.Interface{
						{Name: "cell1", Zone: "ot cell é"}, {Name: "cell2", Zone: "ot cell é"},
						{Name: "outside", Zone: "other"},
					}
					cfg.Services.DNS = config.DNSConfig{Enabled: enabled, ListenPort: port}
					if zone != "" {
						cfg.Services.DNS.ListenZones = []string{zone}
					}
					snap, err := CompileSnapshot(cfg)
					if err != nil {
						t.Fatal(err)
					}
					var management []rules.LocalServiceRule
					dnsCount := 0
					for _, local := range snap.LocalInput {
						if strings.HasPrefix(local.ID, "auto-allow-dns-") {
							dnsCount++
							if local.Zone != zone {
								t.Fatalf("wrong selector: %+v", local)
							}
						} else {
							management = append(management, local)
						}
					}
					if want := map[bool]int{true: 2, false: 0}[enabled]; dnsCount != want {
						t.Fatalf("DNS rules=%d want=%d", dnsCount, want)
					}
					if len(management) == 0 || !reflect.DeepEqual(management, ManagementLocalInput(cfg)) {
						t.Fatalf("management changed: %+v", management)
					}
					compiler := enforce.NewCompiler()
					compiler.ManagementReservation = &mgmtpath.Reservation{
						Device: "mgmt0", Local: netip.MustParsePrefix("192.0.2.1/24"),
						Sources: []netip.Addr{netip.MustParseAddr("192.0.2.10")}, Port: 18080,
					}
					nft, err := compiler.CompileFirewall(&snap)
					if err != nil {
						t.Fatal(err)
					}
					effectivePort := port
					if effectivePort == 0 {
						effectivePort = 53
					}
					for _, proto := range []string{"udp", "tcp"} {
						suffix := fmt.Sprintf("%s dport %d accept;", proto, effectivePort)
						var lines []string
						for _, line := range strings.Split(nft, "\n") {
							if strings.HasSuffix(strings.TrimSpace(line), suffix) {
								lines = append(lines, strings.TrimSpace(line))
							}
						}
						if !enabled || zone == "empty" {
							if len(lines) != 0 {
								t.Fatalf("unexpected DNS admission: %v", lines)
							}
							continue
						}
						want := suffix
						if zone != "" {
							want = "iifname @zone_" + hex.EncodeToString([]byte(zone)) + " " + suffix
						}
						if !reflect.DeepEqual(lines, []string{want}) {
							t.Fatalf("family-neutral DNS allow=%v want=%s", lines, want)
						}
					}
					if !strings.Contains(nft, `elements = { "cell1", "cell2" }`) {
						t.Fatal("multi-device zone not preserved", nft)
					}
					for _, early := range []string{
						`iifname "lo" accept;`,
						"ct state { established, related } accept;",
						`iifname "mgmt0" ip saddr { 192.0.2.10 } ip daddr 192.0.2.1 tcp dport 18080 accept;`,
					} {
						if !strings.Contains(nft, early) {
							t.Fatalf("lost early input exception %s", early)
						}
					}
				})
			}
		}
	}
}
