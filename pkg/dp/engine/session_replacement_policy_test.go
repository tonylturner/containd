// SPDX-License-Identifier: Apache-2.0
package engine

import (
	"testing"

	"github.com/tonylturner/containd/pkg/dp/capture"
	"github.com/tonylturner/containd/pkg/dp/rules"
)

func TestReplacementPolicyModeChange(t *testing.T) {
	for _, p := range runtimePairCases() {
		t.Run(p.protocol, func(t *testing.T) {
			snapshot := func(mode string) rules.Snapshot {
				return rules.Snapshot{Default: rules.ActionAllow, DPIMode: mode,
					Firewall: []rules.Entry{runtimePairRule(p, mode)}}
			}
			e := runtimePairEngine(t, snapshot("enforce"), true)
			inlineHandshake(t, e, 41000, p.port)
			reply := runtimePairPacket(p, true, 500, p.reply)
			if d := e.HandlePacket(reply); d.Action != capture.Drop {
				t.Fatal("unpaired reply did not abort parent", d)
			}
			e.hooks.onVerdict(reply.Token, capture.VerdictDrop, nil)
			drainResetWorker(t, e)
			parent := runtimePairOwner(t, e, p)
			e.LoadRules(snapshot("monitor"))
			syn := connSegment(false, 41000, p.port, 1000, capture.TCPFlagSYN, nil)
			if d := sendInline(e, syn); d.Action != capture.Repeat {
				t.Fatal("monitor replacement SYN", d)
			}
			pending := parent.next
			if pending == nil || pending.mode != "monitor" {
				t.Fatal("missing monitor proposal")
			}
			e.LoadRules(snapshot("enforce"))
			ack := connSegment(true, 41000, p.port, 2000, capture.TCPFlagSYN|capture.TCPFlagACK, nil)
			ack.TCP.Ack = 1000
			sendInline(e, ack)
			if d := e.HandlePacket(runtimePairPacket(p, true, 2000, p.reply)); d.Action != capture.Drop {
				t.Errorf("stale monitor incarnation admitted an unpaired reply: %+v", d)
			}
			if parent.next != nil || pending.tokenLease != nil {
				t.Error("mode change retained the pending incarnation or its credits")
			}
			if runtimePairOwner(t, e, p) != parent || parent.state != sessionAborted {
				t.Error("invalidated proposal displaced the tombstone")
			}
			// A new SYN under the current envelope can still reconnect.
			syn = connSegment(false, 41000, p.port, 3000, capture.TCPFlagSYN, nil)
			ack = connSegment(true, 41000, p.port, 4000, capture.TCPFlagSYN|capture.TCPFlagACK, nil)
			ack.TCP.Ack = 3000
			for _, pkt := range []capture.Packet{syn, ack} {
				if d := sendInline(e, pkt); d.Action != capture.Repeat {
					t.Fatal("fresh enforce handshake", d)
				}
			}
			if d := e.HandlePacket(runtimePairPacket(p, true, 4000, p.reply)); d.Action != capture.Drop {
				t.Fatal("fresh enforce incarnation admitted an unpaired reply", d)
			}
		})
	}
}
