// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 containd Authors

package engine

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tonylturner/containd/pkg/dp/capture"
	"github.com/tonylturner/containd/pkg/dp/conntrack"
	"github.com/tonylturner/containd/pkg/dp/dpi"
	"github.com/tonylturner/containd/pkg/dp/enforce"
	"github.com/tonylturner/containd/pkg/dp/events"
	"github.com/tonylturner/containd/pkg/dp/flow"
	"github.com/tonylturner/containd/pkg/dp/rules"
	"github.com/tonylturner/containd/pkg/dp/session"
)

const (
	testClient = "172.31.0.5"
	testServer = "172.30.0.4"
	ackPsh     = capture.TCPFlagACK | 0x08
)

type blockRecorder struct {
	mu    sync.Mutex
	flows []string
}

func (b *blockRecorder) BlockHostTemp(context.Context, net.IP, time.Duration) error { return nil }

func (b *blockRecorder) BlockFlowTemp(_ context.Context, src, dst net.IP, proto, dport string, _ time.Duration) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.flows = append(b.flows, src.String()+">"+dst.String()+"/"+proto+":"+dport)
	return nil
}

func (b *blockRecorder) blocked() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.flows...)
}

// Run the B asynchronous block worker without starting live capture.
func startBlockWorker(t *testing.T, e *Engine) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); e.hooks.blocks.run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
}

func (b *blockRecorder) blockedAfter(e *Engine) []string {
	done := make(chan struct{})
	if !e.hooks.blocks.submit(func() { close(done) }) {
		panic("block worker full")
	}
	<-done
	return b.blocked()
}

func segment(fromServer bool, seq uint32, flags capture.TCPFlags, payload []byte) capture.Packet {
	return connSegment(fromServer, 41000, 502, seq, flags, payload)
}

// connSegment builds a segment of the testClient:clientPort ->
// testServer:serverPort connection, sent by the server when fromServer.
func connSegment(fromServer bool, clientPort, serverPort uint16, seq uint32, flags capture.TCPFlags, payload []byte) capture.Packet {
	if flags&capture.TCPFlagSYN != 0 {
		seq--
	}
	pkt := capture.Packet{
		Timestamp: time.Now().UTC(),
		Interface: "eth1",
		SrcIP:     net.ParseIP(testClient),
		DstIP:     net.ParseIP(testServer),
		SrcPort:   clientPort,
		DstPort:   serverPort,
		Proto:     6,
		Transport: "tcp",
		Payload:   payload,
		TCP:       capture.TCPMeta{Valid: true, Seq: seq, Flags: capture.TCPFlags(flags)},
	}
	if fromServer {
		pkt.Interface = "eth0"
		pkt.SrcIP, pkt.DstIP = pkt.DstIP, pkt.SrcIP
		pkt.SrcPort, pkt.DstPort = pkt.DstPort, pkt.SrcPort
	}
	pkt.Queue = policyQueue(net.ParseIP(testClient), net.ParseIP(testServer), clientPort, serverPort, fromServer)
	markHandshake(&pkt)
	return pkt
}

// markHandshake gives a SYN or SYN-ACK the mark nft sets on a queued
// handshake segment (enforce.HandshakeMark); tests of a SYN sent into an
// established connection clear it.
func markHandshake(pkt *capture.Packet) {
	if pkt.TCP.Flags&capture.TCPFlagSYN != 0 {
		pkt.HasMark, pkt.Mark = true, enforce.HandshakeMark
	}
}

func newOrientationEngine(t *testing.T) *Engine {
	t.Helper()
	e, err := New(Config{Capture: capture.Config{Interfaces: []string{"eth0", "eth1"}}})
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	return e
}

func TestTrackFlowOrientsReplies(t *testing.T) {
	cases := []struct {
		name    string
		packets []capture.Packet
	}{
		{"handshake", []capture.Packet{
			segment(false, 100, capture.TCPFlagSYN, nil),
			segment(true, 500, capture.TCPFlagSYN|capture.TCPFlagACK, nil),
		}},
		// The SYN-ACK alone proves the server side, even when it is the
		// first packet the engine sees.
		{"syn-ack first", []capture.Packet{
			segment(true, 500, capture.TCPFlagSYN|capture.TCPFlagACK, nil),
			segment(false, 100, capture.TCPFlagACK, nil),
		}},
		{"mid-stream, opener first", []capture.Packet{
			segment(false, 100, ackPsh, modbusADU(1, 3, 0, 2)),
			segment(true, 500, ackPsh, nil),
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newOrientationEngine(t)
			var client, server *flow.State
			for _, p := range tc.packets {
				st := e.trackFlow(p, time.Now())
				if p.SrcIP.String() == testClient {
					client = st
				} else {
					server = st
				}
			}
			if client.Key.Dir != flow.DirForward || server.Key.Dir != flow.DirReverse {
				t.Fatalf("client dir=%d server dir=%d, want forward/reverse", client.Key.Dir, server.Key.Dir)
			}
			if again := e.trackFlow(segment(true, 500, ackPsh, nil), time.Now()); again != server {
				t.Fatal("reply direction did not reuse its state")
			}
			if len(e.flows) != 2 {
				t.Fatalf("flows = %d, want 2", len(e.flows))
			}
		})
	}
}

func TestTrackFlowHandshakeReorients(t *testing.T) {
	e := newOrientationEngine(t)
	// Unknown ports still use first-seen orientation until a handshake.
	packet := func(server bool, seq uint32, flags capture.TCPFlags) capture.Packet {
		return connSegment(server, 41000, 9999, seq, flags, nil)
	}
	if st := e.trackFlow(packet(true, 500, ackPsh), time.Now()); st.Key.Dir != flow.DirForward {
		t.Fatalf("first-seen dir = %d, want forward", st.Key.Dir)
	}
	e.trackFlow(packet(false, 100, capture.TCPFlagACK), time.Now())
	// A new connection on the tuple corrects the orientation.
	if st := e.trackFlow(packet(false, 1000, capture.TCPFlagSYN), time.Now()); st.Key.Dir != flow.DirForward {
		t.Fatalf("SYN sender dir = %d, want forward", st.Key.Dir)
	}
	if st := e.trackFlow(packet(true, 5000, ackPsh), time.Now()); st.Key.Dir != flow.DirReverse {
		t.Fatalf("server dir after SYN = %d, want reverse", st.Key.Dir)
	}
	if len(e.flows) != 2 {
		t.Fatalf("flows = %d, want 2", len(e.flows))
	}
}

func TestReplyEvaluatedWithConnectionOrientation(t *testing.T) {
	e := newOrientationEngine(t)
	e.trackFlow(segment(false, 100, capture.TCPFlagSYN, nil), time.Now())
	reply := segment(true, 500, ackPsh, nil)
	state := e.trackFlow(reply, time.Now())
	pkt := &dpi.ParsedPacket{Proto: "tcp", SrcPort: reply.SrcPort, DstPort: reply.DstPort}

	if got := servicePort(state, pkt); got != 502 {
		t.Fatalf("servicePort(reply) = %d, want 502", got)
	}
	ev := dpi.Event{Proto: "modbus", Kind: "request", Attributes: map[string]any{"function_code": uint8(3)}}
	ctx := singleEvalContext(t, nil, state, pkt, ev, "lan", "wan")
	if ctx.SrcIP.String() != testClient || ctx.DstIP.String() != testServer || ctx.Port != "502" || ctx.SrcZone != "lan" || ctx.DstZone != "wan" {
		t.Fatalf("reply context = %+v, want %s -> %s:502 lan->wan", ctx, testClient, testServer)
	}
	if ctx.ICS.Direction != "response" {
		t.Fatalf("ICS direction = %q, want response for a message from the server", ctx.ICS.Direction)
	}
}

// TestPersistentModbusUnderDefaultDeny mirrors the smoke policy: default
// DENY, an allow for FC3 reads and a deny for FC6 writes from the client
// to the server, enforce mode. Read replies must not be blocked; the write
// must drop without a host/service block. Its echoed reply is then denied
// by the retired session, without re-parsing or a second rule hit.
func TestPersistentModbusUnderDefaultDeny(t *testing.T) {
	up := &blockRecorder{}
	e, err := New(Config{
		Capture:       capture.Config{Interfaces: []string{"eth0", "eth1"}},
		Enforce:       EnforceConfig{ClearMark: noPolicyMarks, Enabled: true, Updater: up},
		DPIEnabled:    true,
		DPIMode:       "enforce",
		ResetInjector: &session.Fake{},
	})
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	e.sessions.ctDelete = func(context.Context, conntrack.DeleteRequest) error { return nil }
	match := rules.Entry{
		Sources:      []string{testClient + "/32"},
		Destinations: []string{testServer + "/32"},
		Protocols:    []rules.Protocol{{Name: "tcp", Port: "502"}},
		Log:          true,
	}
	read, write := match, match
	read.ID, read.Action = "read", rules.ActionAllow
	read.ICS = rules.ICSPredicate{Protocol: "modbus", FunctionCode: []uint8{3}, ReadOnly: true}
	write.ID, write.Action = "write-deny", rules.ActionDeny
	write.ICS = rules.ICSPredicate{Protocol: "modbus", FunctionCode: []uint8{6}, WriteOnly: true}
	// IDS on (the shipped default config) inspects every flow, replies
	// included.
	startBlockWorker(t, e)
	e.LoadRules(rules.Snapshot{
		Default:  rules.ActionDeny,
		Firewall: []rules.Entry{read, write},
		IDS:      rules.IDSConfig{Enabled: true},
	})

	readReq, readResp := modbusADU(10, 3, 0, 2), []byte{0, 10, 0, 0, 0, 7, 1, 3, 4, 0, 0, 0, 1}
	inlineHandshake(t, e, 41000, 502)
	sendInline(e, segment(false, 100, ackPsh, readReq))
	sendInline(e, segment(true, 500, ackPsh, readResp))
	if got := up.blockedAfter(e); len(got) != 0 {
		t.Fatalf("allowed read or its reply was blocked: %v", got)
	}

	write6 := modbusADU(11, 6, 1, 0x1234)
	if d := sendInline(e, segment(false, 112, ackPsh, write6)); d.Action != capture.Drop {
		t.Fatalf("write = %+v, want Drop", d)
	}
	if got := up.blockedAfter(e); len(got) != 0 {
		t.Fatalf("DPI blocks after write = %v, want none", got)
	}
	if d := sendInline(e, segment(true, 513, ackPsh, write6)); d.Action != capture.Drop {
		t.Fatalf("write reply = %+v, want Drop", d)
	}
	if got := up.blockedAfter(e); len(got) != 0 {
		t.Fatalf("DPI blocks after reply = %v, want none", got)
	}
	if got := ruleHits(e, "write-deny"); got != 1 {
		t.Fatalf("write-deny rule hits = %d, want one before session retirement", got)
	}

	// Event wire fields stay as captured: the reply reads server -> client.
	var replies int
	for _, ev := range e.Events().List(0) {
		if ev.Proto == "modbus" && ev.SrcIP == testServer {
			replies++
			if ev.DstIP != testClient || ev.SrcPort != 502 || ev.DstPort != 41000 {
				t.Fatalf("reply event wire fields = %+v", ev)
			}
		}
		if ev.Kind == "firewall.rule.hit" && strings.HasPrefix(ev.SrcIP, "172.30.") {
			t.Fatalf("rule hit evaluated with the reply orientation: %+v", ev)
		}
	}
	if replies != 1 {
		t.Fatalf("decoded reply events = %d, want the allowed reply only", replies)
	}
}

// TestReplyInspectedByServicePort checks that a rule constraining the
// server port also steers the reply direction through DPI.
func TestReplyInspectedByServicePort(t *testing.T) {
	e := newModbusInspectEngine(t)
	e.handlePacket(segment(false, 100, capture.TCPFlagSYN, nil))
	e.handlePacket(segment(true, 500, ackPsh, []byte{0, 10, 0, 0, 0, 7, 1, 3, 4, 0, 0, 0, 1}))
	if got := modbusEventsOldestFirst(e); len(got) != 1 || got[0].SrcIP != testServer {
		t.Fatalf("reply events = %+v, want one from %s", got, testServer)
	}
}

func TestModbusResponseDirectionRule(t *testing.T) {
	e := newModbusInspectEngine(t)
	e.LoadRules(rules.Snapshot{Default: rules.ActionDeny, IDS: rules.IDSConfig{Enabled: true}, Firewall: []rules.Entry{{
		ID: "response-only", Action: rules.ActionAllow, Log: true,
		Protocols: []rules.Protocol{{Name: "tcp", Port: "502"}},
		ICS:       rules.ICSPredicate{Protocol: "modbus", Mode: "enforce", Direction: "response", FunctionCode: []uint8{3}},
	}}})
	e.handlePacket(segment(false, 100, capture.TCPFlagSYN, nil))
	e.handlePacket(segment(false, 100, ackPsh, modbusADU(1, 3, 0, 1)))
	if got := ruleHits(e, "response-only"); got != 0 {
		t.Fatalf("request matched response rule: %d", got)
	}
	e.handlePacket(segment(true, 500, ackPsh, []byte{0, 1, 0, 0, 0, 5, 1, 3, 2, 0, 42}))
	if got := ruleHits(e, "response-only"); got != 1 {
		t.Fatalf("response rule hits=%d", got)
	}
	replies := modbusEventsOldestFirst(e)
	var decoded []events.Event
	for _, ev := range replies {
		if ev.Kind == "request" || ev.Kind == "response" {
			decoded = append(decoded, ev)
		}
	}
	if len(decoded) != 2 || decoded[1].Kind != "response" {
		t.Fatalf("decoded events=%+v", decoded)
	}
}

func TestTrackFlowICSServiceReplyFirst(t *testing.T) {
	for _, tc := range []struct {
		proto uint8
		port  uint16
	}{{6, 502}, {6, 20000}, {6, 44818}, {6, 2404}, {17, 2222}} {
		e := newOrientationEngine(t)
		reply := connSegment(true, 41000, tc.port, 500, ackPsh, nil)
		reply.Proto = tc.proto
		st := e.trackFlow(reply, time.Now())
		if st.Key.Dir != flow.DirReverse {
			t.Fatalf("%d/%d first reply dir=%d", tc.proto, tc.port, st.Key.Dir)
		}
		request := connSegment(false, 41000, tc.port, 100, ackPsh, nil)
		request.Proto = tc.proto
		if st := e.trackFlow(request, time.Now()); st.Key.Dir != flow.DirForward {
			t.Fatalf("%d/%d request dir=%d", tc.proto, tc.port, st.Key.Dir)
		}
	}
}

func TestTrackFlowHandshakeOverridesServicePort(t *testing.T) {
	e := newOrientationEngine(t)
	// An opener bound to a service port is still the client.
	p := connSegment(true, 41000, 502, 100, capture.TCPFlagSYN, nil)
	if st := e.trackFlow(p, time.Now()); st.Key.Dir != flow.DirForward {
		t.Fatal("port overrode SYN")
	}
	p.SrcIP, p.DstIP = p.DstIP, p.SrcIP
	p.SrcPort, p.DstPort = p.DstPort, p.SrcPort
	p.TCP.Flags = ackPsh
	if st := e.trackFlow(p, time.Now()); st.Key.Dir != flow.DirReverse {
		t.Fatal("port overrode existing handshake")
	}
}
