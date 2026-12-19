// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tonylturner/containd/pkg/cp/config"
)

func TestDNSZoneAPIValidation(t *testing.T) {
	for _, zones := range [][]string{nil, {"lan"}, {"LAN"}, {"missing"}, {" \t"}} {
		m := &mockStore{cfg: config.DefaultConfig()}
		s := NewServer(m, nil)
		body, err := json.Marshal(config.DNSConfig{Enabled: true, ListenZones: zones})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		req := authedRequest(http.MethodPost, "/api/v1/services/dns", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		serveWithConfigRevision(t, s, rec, req)
		valid := len(zones) == 0 || zones[0] == "lan"
		if valid {
			if rec.Code != http.StatusOK {
				t.Fatalf("zones=%q status=%d: %s", zones, rec.Code, rec.Body.String())
			}
		} else {
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "services.dns.listenZones") {
				t.Fatalf("zones=%q status=%d: %s", zones, rec.Code, rec.Body.String())
			}
			if len(m.cfg.Services.DNS.ListenZones) != 0 {
				t.Fatal("invalid scope persisted")
			}
		}
	}
}
