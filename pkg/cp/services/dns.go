// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 containd Authors

package services

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	commonlog "github.com/tonylturner/containd/pkg/common/logging"
	"github.com/tonylturner/containd/pkg/cp/config"
	"go.uber.org/zap"
)

// DNSManager renders and supervises the embedded, forwarding-only dnsmasq resolver.
type DNSManager struct {
	BaseDir     string
	Supervise   bool
	DnsmasqPath string
	OnEvent     func(kind string, attrs map[string]any)

	applyMu    sync.Mutex
	mu         sync.Mutex
	lastCfg    config.DNSConfig
	lastRender time.Time
	lastError  string
	lastStart  time.Time
	lastStop   time.Time
	lastExit   string

	cmd     *exec.Cmd
	done    <-chan struct{}
	running bool

	statsCancel context.CancelFunc
	statsError  string
	lastStats   map[string]int64
	log         *zap.SugaredLogger
}

func NewDNSManager(baseDir string) *DNSManager {
	if baseDir == "" {
		baseDir = os.Getenv("CONTAIND_SERVICES_DIR")
	}
	if baseDir == "" {
		baseDir = defaultServicesDir
	}
	supervise := true
	if v := strings.TrimSpace(os.Getenv("CONTAIND_SUPERVISE_DNS")); v != "" && v != "1" && !strings.EqualFold(v, "true") {
		supervise = false
	}

	dnsmasqPath, _ := detectBinary([]string{
		strings.TrimSpace(os.Getenv("CONTAIND_DNSMASQ_PATH")),
		"/usr/sbin/dnsmasq",
		"/usr/bin/dnsmasq",
	})
	return &DNSManager{BaseDir: baseDir, Supervise: supervise, DnsmasqPath: dnsmasqPath,
		lastStats: map[string]int64{}, log: newDNSLogger()}
}

func newDNSLogger() *zap.SugaredLogger {
	return commonlog.NewServiceWithOptions("dns", "dns", commonlog.Options{
		FilePath: "/data/logs/dns.log",
		JSON:     true,
		Level:    "info",
	})
}

func (m *DNSManager) Apply(ctx context.Context, cfg config.DNSConfig) error {
	if err := checkDNSConfig(cfg); err != nil {
		return err
	}
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	if err := os.MkdirAll(m.BaseDir, 0o755); err != nil {
		return err
	}
	path := filepath.Join(m.BaseDir, "dnsmasq.conf")
	if !cfg.Enabled {
		if err := m.stopLocked(); err != nil {
			return err
		}
		m.emit("service.dns.disabled", map[string]any{})
		_ = os.Remove(path)
		m.mu.Lock()
		m.lastCfg = cfg
		m.lastRender = time.Now().UTC()
		m.lastError = ""
		m.mu.Unlock()
		return nil
	}
	if m.Supervise && m.DnsmasqPath == "" {
		m.log.Warnw("dnsmasq binary not found; skipping enable", "path", m.DnsmasqPath)
		return fmt.Errorf("dnsmasq binary not found; set CONTAIND_DNSMASQ_PATH or install dnsmasq")
	}

	m.mu.Lock()
	sameDaemonConfig := renderDnsmasq(m.lastCfg) == renderDnsmasq(cfg)
	daemonRunning := m.running && processLive(m.cmd, m.done)
	m.mu.Unlock()
	if err := publishDaemonFiles(ctx, daemonFile{path: path, body: []byte(renderDnsmasq(cfg)), check: m.checkConfig}); err != nil {
		return serviceConfigError(config.ServiceDNS, err)
	}
	m.mu.Lock()
	m.lastCfg = cfg
	m.lastRender = time.Now().UTC()
	m.lastError = ""
	m.mu.Unlock()

	if m.Supervise && m.DnsmasqPath != "" {
		if !sameDaemonConfig || !daemonRunning {
			if err := m.startOrRestart(path); err != nil {
				m.mu.Lock()
				m.lastError = err.Error()
				m.mu.Unlock()
				m.emit("service.dns.start_failed", map[string]any{"error": err.Error(), "error_count": 1})
				return err
			}
		}
		if err := m.waitListener(ctx, cfg.ListenPort); err != nil {
			m.mu.Lock()
			m.lastError = err.Error()
			m.mu.Unlock()
			return err
		}
		m.startStatsPoller()
	}

	return nil
}

func (m *DNSManager) Validate(ctx context.Context, cfg config.DNSConfig) error {
	if err := checkDNSConfig(cfg); err != nil {
		return err
	}
	if !cfg.Enabled {
		return nil
	}
	dir, err := os.MkdirTemp("", "containd-dnsmasq-validate-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	return serviceConfigError(config.ServiceDNS, publishDaemonFiles(ctx, daemonFile{path: filepath.Join(dir, "dnsmasq.conf"), body: []byte(renderDnsmasq(cfg)), check: m.checkConfig}))
}

func (m *DNSManager) checkConfig(ctx context.Context, path string) error {
	return checkDaemon(ctx, m.DnsmasqPath, "--test", "--conf-file="+path)
}

func checkDNSConfig(cfg config.DNSConfig) error {
	// The store checks membership; runtime managers have no zone inventory.
	for _, name := range cfg.ListenZones {
		if err := config.ValidateDNSListenZone(name); err != nil {
			return serviceConfigError(config.ServiceDNS, err)
		}
	}
	structural := cfg
	structural.ListenZones = nil
	return validateDaemonService(config.ServicesConfig{DNS: structural})
}

func (m *DNSManager) Current() config.DNSConfig {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastCfg
}

func (m *DNSManager) Status() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfgPath := filepath.Join(m.BaseDir, "dnsmasq.conf")
	stats := make(map[string]int64, len(m.lastStats))
	for k, v := range m.lastStats {
		stats[k] = v
	}
	return map[string]any{
		"stats":                stats,
		"stats_error":          m.statsError,
		"enabled":              m.lastCfg.Enabled,
		"listen_port":          firstNonZero(m.lastCfg.ListenPort, 53),
		"configured_upstreams": len(m.lastCfg.UpstreamServers),
		"last_render":          formatMaybe(m.lastRender),
		"last_error":           m.lastError,
		"installed":            m.DnsmasqPath != "",
		"binary_path":          m.DnsmasqPath,
		"supervise":            m.Supervise,
		"running":              m.running,
		"pid":                  pidOrZero(m.cmd),
		"last_start":           formatMaybe(m.lastStart),
		"last_stop":            formatMaybe(m.lastStop),
		"last_exit":            m.lastExit,
		"config_path":          cfgPath,
		"note":                 "dnsmasq is supervised only when the binary is embedded and supervision is enabled.",
	}
}

func (m *DNSManager) startOrRestart(configPath string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.running && m.cmd != nil && m.cmd.Process != nil {
		if err := m.stopLockedNoLock(); err != nil {
			return err
		}
	}

	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	cmd := exec.Command(m.DnsmasqPath, "--conf-file="+configPath)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	m.cmd = cmd
	done := make(chan struct{})
	m.done = done
	m.running = true
	m.lastStats = map[string]int64{}
	m.statsError = ""
	m.lastStart = time.Now().UTC()
	m.lastExit = ""
	go m.emit("service.dns.started", map[string]any{"pid": cmd.Process.Pid, "config": configPath, "count": 1})

	go func() {
		err := cmd.Wait()
		close(done)
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.cmd != cmd {
			return
		}
		m.running = false
		if m.statsCancel != nil {
			m.statsCancel()
			m.statsCancel = nil
		}
		m.lastStop = time.Now().UTC()
		if err != nil {
			m.lastExit = err.Error()
		} else {
			m.lastExit = "exited"
		}
		exit := m.lastExit
		pid := 0
		if cmd.Process != nil {
			pid = cmd.Process.Pid
		}
		go m.emit("service.dns.exited", map[string]any{"pid": pid, "exit": exit, "error_count": 1})
	}()

	return nil
}

func (m *DNSManager) stopLocked() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stopLockedNoLock()
}

func (m *DNSManager) stopLockedNoLock() error {
	if m.statsCancel != nil {
		m.statsCancel()
		m.statsCancel = nil
	}
	if !m.running || m.cmd == nil || m.cmd.Process == nil {
		m.running = false
		m.cmd = nil
		return nil
	}

	if err := stopManagedProcess(m.cmd.Process, m.done); err != nil {
		m.lastError = err.Error()
		return err
	}
	go m.emit("service.dns.stopped", map[string]any{"pid": m.cmd.Process.Pid, "count": 1})
	m.running = false
	m.cmd = nil
	m.lastStop = time.Now().UTC()
	m.lastExit = "stopped"
	return nil
}

func (m *DNSManager) emit(kind string, attrs map[string]any) {
	if m == nil || m.OnEvent == nil {
		return
	}
	if attrs == nil {
		attrs = map[string]any{}
	}
	m.OnEvent(kind, attrs)
}
