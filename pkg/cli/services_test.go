// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 containd Authors

package cli

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestShowServicesStatusUnavailable(t *testing.T) {
	t.Parallel()

	client := &mockHTTPClient{
		resp: &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(bytes.NewBufferString(`{"status":"unavailable"}`)),
		},
	}
	api := &API{BaseURL: "http://localhost:8080", Client: client}

	var buf bytes.Buffer
	if err := showServicesStatus(api)(context.Background(), &buf, nil); err != nil {
		t.Fatalf("showServicesStatus: %v", err)
	}
	if !strings.Contains(buf.String(), "services status: unavailable") {
		t.Fatalf("unexpected services status output: %q", buf.String())
	}
}

func TestShowServicesDNSProcessState(t *testing.T) {
	for _, state := range []struct{ running, want string }{
		{"false", "stopped"},
		{"true", "running"},
	} {
		client := &mockHTTPClient{resp: &http.Response{StatusCode: http.StatusOK,
			Body: io.NopCloser(strings.NewReader(`{"dns":{"enabled":true,"running":` + state.running + `}}`))}}
		var out bytes.Buffer
		if err := showServicesStatus(&API{BaseURL: "http://localhost", Client: client})(context.Background(), &out, nil); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), state.want) {
			t.Fatalf("DNS running=%s: %s", state.running, out.String())
		}
	}
}

func TestShowServicesStatusDetailedTable(t *testing.T) {
	t.Parallel()

	body := bytes.NewBufferString(`{
	  "syslog": {"configured_forwarders": 2, "format": "json", "protos": ["udp", "tcp"]},
	  "proxy": {
	    "forward_enabled": "true",
	    "reverse_enabled": true,
	    "envoy_running": true,
	    "nginx_running": false,
	    "envoy_path": "/usr/bin/envoy"
	  },
	  "dns": {"enabled": "yes", "configured_upstreams": 3, "listen_port": 53},
	  "ntp": {"enabled": true, "servers_count": 2},
	  "clamav": {"enabled": true}
	}`)
	client := &mockHTTPClient{
		resp: &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(body),
		},
	}
	api := &API{BaseURL: "http://localhost:8080", Client: client}

	var buf bytes.Buffer
	if err := showServicesStatus(api)(context.Background(), &buf, nil); err != nil {
		t.Fatalf("showServicesStatus: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"SERVICE",
		"syslog",
		"forwarders=2 format=json proto=udp,tcp",
		"envoy-forward",
		"path=/usr/bin/envoy",
		"nginx-reverse",
		"dns",
		"port=53 upstreams=3",
		"ntp",
		"servers=2",
		"clamav",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in services output: %q", want, out)
		}
	}
}

func TestShowSyslogConfigEmptyForwardersAndDefaultProto(t *testing.T) {
	t.Parallel()

	client := &dispatchHTTPClient{
		t: t,
		handlers: map[string]func(*http.Request) (*http.Response, error){
			"GET /api/v1/services/syslog": func(req *http.Request) (*http.Response, error) {
				return jsonHTTPResponse(http.StatusOK, map[string]any{
					"format":     "rfc5424",
					"forwarders": []map[string]any{},
				}, nil), nil
			},
		},
	}
	api := &API{BaseURL: "http://localhost:8080", Client: client}

	var empty bytes.Buffer
	if err := showSyslogConfig(api)(context.Background(), &empty, nil); err != nil {
		t.Fatalf("showSyslogConfig(empty): %v", err)
	}
	if !strings.Contains(empty.String(), "forwarders: (none)") {
		t.Fatalf("unexpected empty syslog config output: %q", empty.String())
	}

	client.handlers["GET /api/v1/services/syslog"] = func(req *http.Request) (*http.Response, error) {
		return jsonHTTPResponse(http.StatusOK, map[string]any{
			"format": "json",
			"forwarders": []map[string]any{
				{"address": "192.0.2.9", "port": 514},
			},
		}, nil), nil
	}

	var withDefaultProto bytes.Buffer
	if err := showSyslogConfig(api)(context.Background(), &withDefaultProto, nil); err != nil {
		t.Fatalf("showSyslogConfig(default proto): %v", err)
	}
	if !strings.Contains(withDefaultProto.String(), "192.0.2.9:514 proto=udp") {
		t.Fatalf("unexpected syslog config output: %q", withDefaultProto.String())
	}
}

func TestShowDHCPConfigAndLeases(t *testing.T) {
	t.Parallel()

	client := &dispatchHTTPClient{
		t: t,
		handlers: map[string]func(*http.Request) (*http.Response, error){
			"GET /api/v1/services/dhcp": func(req *http.Request) (*http.Response, error) {
				return jsonHTTPResponse(http.StatusOK, map[string]any{
					"enabled":      true,
					"listenIfaces": "lan1,lan2",
					"pools": []map[string]any{
						{"iface": "lan1", "start": "10.0.0.10", "end": "10.0.0.99"},
					},
					"reservations": []map[string]any{
						{"iface": "lan1", "mac": "AA:BB:CC:DD:EE:FF", "ip": "10.0.0.20"},
					},
				}, nil), nil
			},
			"GET /api/v1/dhcp/leases": func(req *http.Request) (*http.Response, error) {
				return jsonHTTPResponse(http.StatusOK, map[string]any{
					"leases": []map[string]any{
						{
							"iface":     "lan1",
							"mac":       "aa:bb:cc:dd:ee:ff",
							"ip":        "10.0.0.20",
							"expiresAt": "2026-03-13T18:00:00Z",
							"hostname":  "student-plc",
						},
					},
				}, nil), nil
			},
		},
	}
	api := &API{BaseURL: "http://localhost:8080", Client: client}

	var cfg bytes.Buffer
	if err := showDHCPConfig(api)(context.Background(), &cfg, nil); err != nil {
		t.Fatalf("showDHCPConfig: %v", err)
	}
	cfgOut := cfg.String()
	for _, want := range []string{
		"DHCP configuration",
		"enabled: true",
		"listenIfaces: lan1,lan2",
		"1) lan1 10.0.0.10-10.0.0.99",
		"1) lan1 aa:bb:cc:dd:ee:ff -> 10.0.0.20",
	} {
		if !strings.Contains(cfgOut, want) {
			t.Fatalf("missing %q in DHCP config output: %q", want, cfgOut)
		}
	}

	var leases bytes.Buffer
	if err := showDHCPLeases(api)(context.Background(), &leases, nil); err != nil {
		t.Fatalf("showDHCPLeases: %v", err)
	}
	if !strings.Contains(leases.String(), "student-plc") || !strings.Contains(leases.String(), "10.0.0.20") {
		t.Fatalf("unexpected DHCP leases output: %q", leases.String())
	}

	client.handlers["GET /api/v1/dhcp/leases"] = func(req *http.Request) (*http.Response, error) {
		return jsonHTTPResponse(http.StatusOK, map[string]any{"leases": []map[string]any{}}, nil), nil
	}

	var empty bytes.Buffer
	if err := showDHCPLeases(api)(context.Background(), &empty, nil); err != nil {
		t.Fatalf("showDHCPLeases(empty): %v", err)
	}
	if !strings.Contains(empty.String(), "No leases.") {
		t.Fatalf("unexpected empty DHCP leases output: %q", empty.String())
	}
}

func TestServiceFormattingHelpers(t *testing.T) {
	t.Parallel()

	if !boolAny("1") || !boolAny("true") || !boolAny("yes") {
		t.Fatal("expected truthy string values to be accepted")
	}
	if boolAny("no") || boolAny(123) {
		t.Fatal("expected non-bool, non-truthy values to be false")
	}
	if got := pathDetail("/usr/bin/envoy"); got != "path=/usr/bin/envoy" {
		t.Fatalf("unexpected pathDetail: %q", got)
	}
	if got := pathDetail(nil); got != "" {
		t.Fatalf("expected empty path detail, got %q", got)
	}
}

func TestShowSyslogStatusAuditForwarding(t *testing.T) {
	t.Parallel()

	status := map[string]any{
		"configured_forwarders": 2, "format": "rfc5424", "protos": []string{"udp", "tcp"},
		"sent_total": 7, "failed_total": 0, "last_batch": 3, "batch_limit": 500,
		"audit": map[string]any{
			"enabled": true, "sent_total": 40, "failed_total": 2, "last_error": "dial tcp 192.0.2.9:514: connection refused",
			"last_flush": "2026-10-26T12:00:00Z", "backlog": 5,
			"forwarders": []map[string]any{
				{"forwarder": "udp://192.0.2.8:514", "last_id": 41, "backlog": 0, "last_error": "", "last_sent": "2026-10-26T12:00:00Z"},
				{"forwarder": "tcp://192.0.2.9:514", "last_id": 36, "backlog": 5, "last_error": "dial tcp 192.0.2.9:514: connection refused", "last_sent": ""},
			},
		},
	}
	client := &dispatchHTTPClient{
		t: t,
		handlers: map[string]func(*http.Request) (*http.Response, error){
			"GET /api/v1/services/status": func(req *http.Request) (*http.Response, error) {
				return jsonHTTPResponse(http.StatusOK, map[string]any{"syslog": status}, nil), nil
			},
		},
	}
	api := &API{BaseURL: "http://localhost:8080", Client: client}

	var buf bytes.Buffer
	if err := showSyslogStatus(api)(context.Background(), &buf, nil); err != nil {
		t.Fatalf("showSyslogStatus: %v", err)
	}
	want := `Syslog status
  forwarders: 2
  format: rfc5424
  protos: udp,tcp
  sent_total: 7
  failed_total: 0
  last_batch: 3 (limit 500)
  telemetry: progress unknown
  audit: enabled
    sent_total: 40
    failed_total: 2
    backlog: 5
    last_flush: 2026-10-26T12:00:00Z
    last_error: dial tcp 192.0.2.9:514: connection refused
    1) udp://192.0.2.8:514 last_id=41 backlog=0 last_sent=2026-10-26T12:00:00Z
    2) tcp://192.0.2.9:514 last_id=36 backlog=5 last_sent=never
       last_error: dial tcp 192.0.2.9:514: connection refused
`
	if buf.String() != want {
		t.Fatalf("syslog status output:\n%s\nwant:\n%s", buf.String(), want)
	}

	status["audit"] = map[string]any{"enabled": false, "backlog": 0, "forwarders": []map[string]any{}}
	buf.Reset()
	if err := showSyslogStatus(api)(context.Background(), &buf, nil); err != nil {
		t.Fatalf("showSyslogStatus: %v", err)
	}
	if !strings.HasSuffix(buf.String(), "  audit: disabled\n") {
		t.Fatalf("syslog status without an audit log:\n%s", buf.String())
	}
}
