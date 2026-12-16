// SPDX-License-Identifier: Apache-2.0
package config

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

const dnsCacheMigrationKey = "dns_cache_migration_0112"

// DNSCacheMigration records the discarded MB value without pretending that
// memory size has an equivalent number of dnsmasq cache entries.
type DNSCacheMigration struct {
	ID           uint64    `json:"id"`
	Timestamp    time.Time `json:"timestamp"`
	Bank         string    `json:"bank"`
	SchemaBefore string    `json:"schemaBefore"`
	SchemaAfter  string    `json:"schemaAfter"`
	DroppedMB    int       `json:"droppedCacheSizeMB"`
}

func beforeDNSCache(schema string) bool {
	v, err := parseSemver(schema)
	return schema == "" || err == nil && compareSemver(v, semver{minor: 1, patch: 12}) < 0
}

// Capture retired fields at the same decode boundary as legacy interface
// devices. They never enter the current public DNS model or exported JSON.
func readLegacyDNSCache(raw []byte, cfg *Config) error {
	if !beforeDNSCache(cfg.SchemaVersion) {
		return nil
	}
	var legacy struct {
		Services struct {
			DNS struct {
				MB *int `json:"cacheSizeMB"`
			} `json:"dns"`
		} `json:"services"`
	}
	if err := json.Unmarshal(raw, &legacy); err != nil {
		return err
	}
	cfg.legacyDNSCacheMB = legacy.Services.DNS.MB
	return nil
}

func upgradeDNSCache(cfg *Config, schema string) {
	if cfg.legacyDNSCacheMB == nil {
		return
	}
	now := time.Now().UTC()
	cfg.dnsCacheMigration = &DNSCacheMigration{ID: uint64(now.UnixNano()), Timestamp: now,
		SchemaBefore: schema, SchemaAfter: "0.1.12", DroppedMB: *cfg.legacyDNSCacheMB}
	cfg.legacyDNSCacheMB = nil
}

func readDNSCacheMigrations(ctx context.Context, db configReader) ([]DNSCacheMigration, error) {
	var raw string
	err := db.QueryRowContext(ctx, `SELECT data FROM configs WHERE key = ?`, dnsCacheMigrationKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var records []DNSCacheMigration
	err = json.Unmarshal([]byte(raw), &records)
	return records, err
}

func (s *SQLiteStore) DNSCacheMigrations(ctx context.Context) ([]DNSCacheMigration, error) {
	return readDNSCacheMigrations(ctx, s.db)
}

func persistDNSCacheMigrationTx(ctx context.Context, tx *sql.Tx, bank string, rec *DNSCacheMigration) error {
	if rec == nil {
		return nil
	}
	records, err := readDNSCacheMigrations(ctx, tx)
	if err != nil {
		return err
	}
	for _, old := range records {
		if old.ID == rec.ID && old.Bank == bank {
			return nil
		}
	}
	detached := *rec
	detached.Bank = bank
	records = append(records, detached)
	blob, err := json.Marshal(records)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `REPLACE INTO configs (key,data,updated_at) VALUES (?,?,?)`, dnsCacheMigrationKey, string(blob), rec.Timestamp.Unix())
	return err
}
