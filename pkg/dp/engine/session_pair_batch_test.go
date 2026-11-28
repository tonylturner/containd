// SPDX-License-Identifier: Apache-2.0
package engine

import (
	"encoding/binary"
	"testing"

	"github.com/tonylturner/containd/pkg/dp/capture"
	"github.com/tonylturner/containd/pkg/dp/rules"
)

func pairBatchWires(p runtimePairCase) (requests, replies [][]byte) {
	switch p.protocol {
	case "modbus":
		second := append([]byte(nil), p.reply...)
		binary.BigEndian.PutUint16(second[:2], 2)
		return [][]byte{p.request, modbusADU(2, 3, 0, 2)}, [][]byte{second, p.reply}
	case "dnp3":
		first, last := append([]byte(nil), p.reply...), append([]byte(nil), p.reply...)
		first[11], last[11] = 0x81, 0x42 // FIR/seq1, FIN/seq2
		last[10] = 0xc1                  // next complete transport segment
		for _, wire := range [][]byte{first, last} {
			binary.LittleEndian.PutUint16(wire[15:], dnp3CRC(wire[10:15]))
		}
		return [][]byte{p.request}, [][]byte{first, last}
	default:
		return [][]byte{p.request}, [][]byte{p.reply, apdu(46, 10, 1, 101, 2)}
	}
}

func TestPairingCoalescedReplyStages(t *testing.T) {
	for _, p := range runtimePairCases() {
		for _, layout := range []string{"separate", "coalesced", "partial-tail", "invalid-tail"} {
			t.Run(p.protocol+"/"+layout, func(t *testing.T) {
				e := runtimePairEngine(t, rules.Snapshot{Default: rules.ActionDeny, DPIMode: "enforce",
					Firewall: []rules.Entry{runtimePairRule(p, "enforce")}}, true)
				inlineHandshake(t, e, 41000, p.port)
				requests, replies := pairBatchWires(p)
				if d := e.HandlePacket(runtimePairPacket(p, false, 100, concatFrames(requests...))); d.Action != capture.Repeat {
					t.Fatal("requests", d)
				}
				packets := [][]byte{concatFrames(replies...)}
				switch layout {
				case "separate":
					packets = replies
				case "partial-tail":
					packets = [][]byte{concatFrames(replies[0], replies[1][:3]), replies[1][3:]}
				case "invalid-tail":
					packets[0] = concatFrames(packets[0], replies[1])
				}
				seq := uint32(500)
				var held capture.Token
				for i, wire := range packets {
					pkt := runtimePairPacket(p, true, seq, wire)
					d := e.HandlePacket(pkt)
					seq += uint32(len(wire))
					if layout == "invalid-tail" {
						if d.Action != capture.Drop || len(d.Resolved) != 0 || e.sessions.pairingTotal != 0 {
							t.Fatalf("invalid sibling released a valid prefix: %+v", d)
						}
						return
					}
					if layout == "partial-tail" && i == 0 {
						if d.Action != capture.Hold || e.sessions.pairingTotal != len(requests) {
							t.Fatalf("incomplete batch committed authority: %+v", d)
						}
						held = pkt.Token
						continue
					}
					if d.Action != capture.Repeat {
						t.Fatalf("reply stages: %+v", d)
					}
					if held.Inline() {
						if len(d.Resolved) != 1 || d.Resolved[0].Token != held || d.Resolved[0].Verdict != capture.VerdictRepeat {
							t.Fatalf("held prefix not released atomically: %+v", d)
						}
						e.hooks.onVerdict(held, capture.VerdictRepeat, nil)
					}
					e.hooks.onVerdict(pkt.Token, capture.VerdictRepeat, nil)
				}
				if e.sessions.pairingTotal != 0 {
					t.Fatal("completed replies retained grants")
				}
			})
		}
	}
}
