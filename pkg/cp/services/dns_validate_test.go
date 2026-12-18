// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 containd Authors

package services

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/tonylturner/containd/pkg/cp/config"
)

func TestDNSManagerValidate(t *testing.T) {
	mgr := NewDNSManager(t.TempDir())
	mgr.DnsmasqPath = ""

	tests := []struct {
		name    string
		cfg     config.DNSConfig
		wantErr string
	}{
		{
			name: "disabled config allowed",
			cfg:  config.DNSConfig{},
		},
		{
			name: "invalid listen port",
			cfg: config.DNSConfig{
				Enabled:    true,
				ListenPort: 70000,
			},
			wantErr: "dns listenPort invalid",
		},
		{
			name: "empty upstream rejected",
			cfg: config.DNSConfig{
				Enabled:         true,
				ListenPort:      53,
				UpstreamServers: []string{"1.1.1.1", "   "},
			},
			wantErr: "dns upstreamServers:",
		},
		{
			name: "valid config without validator binary",
			cfg: config.DNSConfig{
				Enabled:         true,
				ListenPort:      5353,
				CacheEntries:    32,
				UpstreamServers: []string{"1.1.1.1", "8.8.8.8"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := mgr.Validate(context.Background(), tt.cfg)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate() unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Validate() error = %v, want substring %q", err, tt.wantErr)
			}
		})
	}
}

func TestDNSManagerInventoryFreeScope(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		for _, name := range []string{"not in inventory é", "", " \t"} {
			mgr := NewDNSManager(t.TempDir())
			mgr.DnsmasqPath, mgr.Supervise = "", false
			cfg := config.DNSConfig{Enabled: enabled, ListenZones: []string{name}}
			for _, method := range []struct {
				name string
				call func(context.Context, config.DNSConfig) error
			}{{"Validate", mgr.Validate}, {"Apply", mgr.Apply}} {
				err := method.call(context.Background(), cfg)
				if name == "not in inventory é" {
					if err != nil {
						t.Fatalf("%s enabled=%v required inventory: %v", method.name, enabled, err)
					}
				} else if err == nil || !strings.Contains(err.Error(), "services.dns.listenZones") {
					t.Fatalf("%s accepted blank %q: %v", method.name, name, err)
				}
			}
			if name == "not in inventory é" && !reflect.DeepEqual(cfg.ListenZones, mgr.Current().ListenZones) {
				t.Fatal("runtime preflight cleared desired scope")
			}
		}
	}
}
