// SPDX-License-Identifier: Apache-2.0
package config

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const legacyDNSExport = `{"schema_version":"0.1.11","firewall":{"defaultAction":"DENY"},"services":{"dns":{"enabled":true,"listenPort":5353,"cacheSizeMB":64,"upstreamServers":["1.1.1.1"]}}}`

func assertDNSUpgrade(t *testing.T, cfg *Config) {
	t.Helper()
	if cfg.SchemaVersion != SchemaVersionCurrent || cfg.Services.DNS.CacheEntries != 0 ||
		cfg.Services.DNS.ListenPort != 5353 || !cfg.Services.DNS.Enabled ||
		!reflect.DeepEqual(cfg.Services.DNS.UpstreamServers, []string{"1.1.1.1"}) {
		t.Fatalf("incorrect upgrade: %+v", cfg)
	}
	raw, err := json.Marshal(cfg)
	if err != nil || strings.Contains(string(raw), "cacheSizeMB") {
		t.Fatalf("retired cache field survived: %s %v", raw, err)
	}
}

func TestDNSCacheImportMigration(t *testing.T) {
	ctx := context.Background()
	cfg, err := DecodeRequestConfig([]byte(legacyDNSExport), RequestConfigImport)
	if err != nil {
		t.Fatal(err)
	}
	if err := UpgradeInPlace(cfg); err != nil {
		t.Fatal(err)
	}
	assertDNSUpgrade(t, cfg)
	rec := cfg.dnsCacheMigration
	if rec == nil || rec.DroppedMB != 64 || rec.SchemaBefore != "0.1.11" || rec.SchemaAfter != "0.1.12" {
		t.Fatal("discarded value not recorded", rec)
	}
	if err := UpgradeInPlace(cfg); err != nil || cfg.dnsCacheMigration != rec {
		t.Fatal("migration not idempotent", err)
	}
	s := candidateStore(t)
	if err := testSaveCandidate(s, ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if err := testCommit(s, ctx); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	assertDNSUpgrade(t, got)
	records, err := s.DNSCacheMigrations(ctx)
	if err != nil || len(records) != 1 || records[0].Bank != configKeyCandidate {
		t.Fatal("import evidence lost", records, err)
	}
}

func TestDNSCacheStoreBanksMigration(t *testing.T) {
	ctx := context.Background()
	s := candidateStore(t)
	for _, bank := range []string{configKeyRunning, configKeyCandidate, configKeyPrevious} {
		if _, err := s.db.Exec(`REPLACE INTO configs (key,data,updated_at) VALUES (?,?,0)`, bank, legacyDNSExport); err != nil {
			t.Fatal(err)
		}
	}
	markLegacyIdentity(t, s)
	s = reopenSnapshotStore(t, s)
	for _, bank := range []string{configKeyRunning, configKeyCandidate, configKeyPrevious} {
		cfg, err := readKindUnupgradedFrom(ctx, s.db, bank, true)
		if err != nil {
			t.Fatal(err)
		}
		assertDNSUpgrade(t, cfg)
	}
	records, err := s.DNSCacheMigrations(ctx)
	if err != nil || len(records) != 3 {
		t.Fatal("missing bank evidence", records, err)
	}
	before := resetConfigRows(t, s)
	s = reopenSnapshotStore(t, s)
	if !reflect.DeepEqual(before, resetConfigRows(t, s)) {
		t.Fatal("reopen repeated migration")
	}
	if err := testRollback(s, ctx); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	assertDNSUpgrade(t, got)
}

func TestDNSCacheEntryBounds(t *testing.T) {
	for _, n := range []int{-1, 0, 10000, 10001} {
		err := ValidateServiceConfigs(&Config{Services: ServicesConfig{DNS: DNSConfig{CacheEntries: n}}})
		if (err != nil) != (n < 0 || n > 10000) {
			t.Fatalf("cacheEntries=%d: %v", n, err)
		}
	}
}
