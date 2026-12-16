// SPDX-License-Identifier: Apache-2.0
package services

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func (m *DNSManager) waitListener(ctx context.Context, port int) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for {
		if _, err := dnsStat(ctx, port, "cachesize"); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("DNS listener not ready: %w", ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// dnsStat queries dnsmasq's built-in CHAOS TXT counters, not an upstream.
// A reply proves that this listener is answering even without Internet access.
func dnsStat(ctx context.Context, port int, counter string) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return 0, err
	}
	name, err := dnsmessage.NewName(counter + ".bind.")
	if err != nil {
		return 0, err
	}
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:])},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeTXT, Class: dnsmessage.Class(3)}},
	}
	wire, err := query.Pack()
	if err != nil {
		return 0, err
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(firstNonZero(port, 53))))
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return 0, err
	}
	if _, err := conn.Write(wire); err != nil {
		return 0, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return 0, err
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(buf[:n]); err != nil {
		return 0, err
	}
	if reply.ID != query.ID || !reply.Response || reply.Truncated || reply.RCode != dnsmessage.RCodeSuccess ||
		len(reply.Questions) != 1 || reply.Questions[0] != query.Questions[0] {
		return 0, fmt.Errorf("invalid DNS counter response")
	}
	for _, answer := range reply.Answers {
		txt, ok := answer.Body.(*dnsmessage.TXTResource)
		if !ok || answer.Header.Name != name || answer.Header.Class != dnsmessage.Class(3) || len(txt.TXT) != 1 {
			continue
		}
		value, err := strconv.ParseInt(txt.TXT[0], 10, 64)
		if err == nil && value >= 0 {
			return value, nil
		}
	}
	return 0, fmt.Errorf("DNS counter %s missing or invalid", counter)
}

func (m *DNSManager) startStatsPoller() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.statsCancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.statsCancel = cancel
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			m.pollStatsOnce(ctx)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

func (m *DNSManager) pollStatsOnce(ctx context.Context) {
	m.mu.Lock()
	port, cmd := m.lastCfg.ListenPort, m.cmd
	m.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	stats := map[string]int64{}
	var queryErr error
	for _, counter := range []string{"cachesize", "insertions", "evictions", "hits", "misses"} {
		value, err := dnsStat(ctx, port, counter)
		if err != nil {
			queryErr = err
			break
		}
		stats[counter] = value
	}
	m.mu.Lock()
	if m.cmd != cmd || !m.running {
		m.mu.Unlock()
		return
	}
	if queryErr != nil {
		m.statsError = queryErr.Error()
		m.mu.Unlock()
		return
	}
	// CHAOS requests themselves increment hits. These raw counters cannot
	// distinguish clients from our probes, so do not infer query events.
	m.lastStats, m.statsError = stats, ""
	m.mu.Unlock()
}
