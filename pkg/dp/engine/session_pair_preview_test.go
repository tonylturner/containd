// SPDX-License-Identifier: Apache-2.0
package engine

import (
	"testing"

	"github.com/tonylturner/containd/pkg/dp/dpi"
	"github.com/tonylturner/containd/pkg/dp/ics/dnp3"
	"github.com/tonylturner/containd/pkg/dp/ics/iec104"
	"github.com/tonylturner/containd/pkg/dp/rules"
)

func pairBatchUnits(protocol string) (requests, replies []dpi.DecodedFrame) {
	switch protocol {
	case "modbus":
		a, b := pairRead(1), pairRead(2)
		return []dpi.DecodedFrame{pairMB(a), pairMB(b)},
			[]dpi.DecodedFrame{pairMB(pairMBReply(b)), pairMB(pairMBReply(a))}
	case "dnp3":
		q := dnp3.PairShape{Link: dnp3.LinkProvenance{Source: 1, Destination: 2, Master: true},
			FunctionCode: 1, Sequence: 1, FIR: true, FIN: true,
			Objects: []dnp3.ObjectHeader{{Group: 60, Variation: 1, Addressing: "all",
				HasCount: true, HasVariation: true, HasQualifier: true, Qualifier: 6}}}
		r := dnp3.PairShape{Link: dnp3.LinkProvenance{Source: 2, Destination: 1},
			FunctionCode: 129, Sequence: 1, FIR: true}
		last := r
		last.Sequence, last.FIR, last.FIN = 2, false, true
		return []dpi.DecodedFrame{pairDN(q)}, []dpi.DecodedFrame{pairDN(r), pairDN(last)}
	default:
		q := iec104.PairShape{Format: "I", TypeID: 46, Cause: 6, CA: 1,
			Objects: []iec104.Object{{IOA: 101, ValueBits: 2}}}
		confirm, term := q, q
		confirm.Cause, term.Cause = 7, 10
		return []dpi.DecodedFrame{pairIE(q)}, []dpi.DecodedFrame{pairIE(confirm), pairIE(term)}
	}
}

func TestPairingBatchPreparationRollback(t *testing.T) {
	for _, p := range runtimePairCases() {
		for _, invalid := range []bool{false, true} {
			name := "valid"
			if invalid {
				name = "invalid-last"
			}
			t.Run(p.protocol+"/"+name, func(t *testing.T) {
				e := runtimePairEngine(t, rules.Snapshot{Default: rules.ActionDeny, DPIMode: "enforce",
					Firewall: []rules.Entry{runtimePairRule(p, "enforce")}}, true)
				inlineHandshake(t, e, 41000, p.port)
				tab := e.sessions
				tab.mu.Lock()
				defer tab.mu.Unlock()
				s := runtimePairOwner(t, e, p)
				now := tab.now()
				requests, replies := pairBatchUnits(p.protocol)
				for _, f := range requests {
					if why := s.pairing.apply(f, dpi.ClientToServer, requestPermit{}, now); why != pairOK {
						t.Fatal("seed request", why)
					}
				}
				before := e.budget.Status().InUse
				if invalid {
					replies = append(replies, replies[len(replies)-1])
				}
				d := s.dirs[sessionDirSrv]
				for i := range replies {
					replies[i].Start, replies[i].End = int64(i), int64(i+1)
					d.frames = append(d.frames, sessionFrame{start: int64(i), end: int64(i + 1), covered: true})
				}
				why := tab.prepareUnitsLocked(s, sessionDirSrv, replies, now, &sessionResult{})
				want := pairOK
				if invalid {
					want = pairUnpaired
				}
				if why != want {
					t.Fatalf("prepare=%s, want %s", why, want)
				}
				if tab.pairingTotal != len(requests) {
					t.Fatal("preparation published grant removal")
				}
				if _, why := s.pairing.inspect(replies[0], dpi.ServerToClient, now); why != pairOK {
					t.Fatal("preparation consumed or advanced the first reply", why)
				}
				if p.protocol != "modbus" {
					if _, why := s.pairing.inspect(replies[1], dpi.ServerToClient, now); why != pairMismatch {
						t.Fatal("preparation published a stage transition", why)
					}
				}
				// Operation retention is owned by the frame records, not
				// the journal. Removing it must restore exact budget usage.
				for i := range d.frames {
					d.frames[i].releaseOperation()
				}
				if e.budget.Status().InUse != before {
					t.Fatal("preparation leaked speculative leases", e.budget.Status())
				}
			})
		}
	}
}
