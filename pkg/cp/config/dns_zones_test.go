// SPDX-License-Identifier: Apache-2.0
package config

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

func TestDNSListenZoneValidation(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		for _, name := range []string{"lan", "LAN", "unknown", "", " \t", " lan", "ot cell é"} {
			cfg := DefaultConfig()
			cfg.Zones = append(cfg.Zones, Zone{Name: "ot cell é"})
			cfg.Services.DNS = DNSConfig{Enabled: enabled, ListenZones: []string{name}}
			err := cfg.Validate()
			valid := name == "lan" || name == "ot cell é"
			if (err == nil) != valid {
				t.Fatalf("enabled=%v zone=%q: %v", enabled, name, err)
			}
			if !valid && (!strings.Contains(err.Error(), "services.dns.listenZones") ||
				!strings.Contains(err.Error(), "zone") ||
				!strings.Contains(err.Error(), "select a configured zone")) {
				t.Fatalf("missing repair guidance: %v", err)
			}
		}
	}
	// Runtime preflight has no zone inventory and must not acquire one.
	if err := validateDNSService(DNSConfig{ListenZones: []string{"not in inventory"}}); err != nil {
		t.Fatal("service-only validation required inventory", err)
	}
	if err := validateDNSService(DNSConfig{ListenZones: []string{" \t"}}); err == nil {
		t.Fatal("service-only validation accepted blank")
	}
	if err := DefaultConfig().Validate(); err != nil {
		t.Fatal("empty scope changed", err)
	}
}

func TestDNSListenZoneStoredFaultAndRepair(t *testing.T) {
	s := candidateStore(t)
	ctx := context.Background()
	cfg, err := s.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Services.DNS = DNSConfig{Enabled: true, ListenZones: []string{"legacy-missing"}}
	installStoredFault(t, s, cfg)
	s = reopenSnapshotStore(t, s)
	desired, err := s.Load(ctx)
	if err != nil || !reflect.DeepEqual(desired.Services.DNS, cfg.Services.DNS) {
		t.Fatalf("legacy desired state lost: %v", err)
	}
	effective, faults, err := Effective(desired, nil)
	if err != nil || len(faults) != 1 || faults[0].Service != ServiceDNS || effective.Services.DNS.Enabled {
		t.Fatalf("DNS not independently quarantined: %v %+v", err, faults)
	}
	if !desired.Services.DNS.Enabled {
		t.Fatal("projection mutated desired DNS")
	}
	if err := testMutateCandidate(s, ctx, func(c *Config) error { c.Description = "unrelated repair"; return nil }); err != nil {
		t.Fatal("carried fault blocked unrelated repair", err)
	}
	if err := testMutateCandidate(s, ctx, func(c *Config) error { c.Services.DNS.ListenZones = []string{"another-missing"}; return nil }); err == nil {
		t.Fatal("changed fault accepted")
	}
	if err := testMutateCandidate(s, ctx, func(c *Config) error { c.Services.DNS.ListenZones = nil; return nil }); err != nil {
		t.Fatal("clearing bad reference failed", err)
	}
}

func TestDNSZoneRemovalMatchesProxyReference(t *testing.T) {
	for _, service := range []string{ServiceDNS, ServiceProxy} {
		for _, rename := range []bool{false, true} {
			base := DefaultConfig()
			base.Zones = append(base.Zones, Zone{Name: "spare"})
			if service == ServiceDNS {
				base.Services.DNS.ListenZones = []string{"spare"}
			} else {
				base.Services.Proxy.Forward.ListenZones = []string{"spare"}
			}
			next := cloneConfigForPersist(base)
			next.Zones = append([]Zone(nil), base.Zones...)
			if rename {
				next.Zones[len(next.Zones)-1].Name = "renamed"
			} else {
				next.Zones = next.Zones[:len(next.Zones)-1]
			}
			if err := CheckWrite(base, next, nil); err == nil {
				t.Fatalf("%s rename=%v accepted new reference fault", service, rename)
			}
			next.Services.DNS.ListenZones = nil
			next.Services.Proxy.Forward.ListenZones = nil
			if err := CheckWrite(base, next, nil); err != nil {
				t.Fatal("cleared reference blocked zone change", err)
			}
		}
	}
}
