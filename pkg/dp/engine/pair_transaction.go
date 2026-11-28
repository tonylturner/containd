// SPDX-License-Identifier: Apache-2.0
package engine

import (
	"slices"
	"time"

	"github.com/tonylturner/containd/pkg/dp/dpi"
	"github.com/tonylturner/containd/pkg/dp/limits"
	"github.com/tonylturner/containd/pkg/dp/rules"
)

// Operations are owned by existing physical frame records. They publish no
// grant state until the gate releases every carrying token under the session lock.
type pairOperation struct {
	frame    dpi.DecodedFrame
	dir      dpi.StreamDir
	permit   requestPermit
	nonAdmit bool
}
type pairJournal[K protocolPairKey, S any] struct {
	created, removed               []*pairGrant[K, S]
	evicted                        int
	storageCreated, storageRemoved []*limits.Lease
}

func releasePairGrant[K protocolPairKey, S any](g *pairGrant[K, S]) {
	g.lease.Release()
	if g.contextLease != nil {
		g.contextLease.Release()
	}
}
func (b *pairLedger[K, S]) retain(f dpi.DecodedFrame, dir dpi.StreamDir) (dpi.DecodedFrame, *limits.Lease, pairReason) {
	_, _, shape, why := b.adapter.Classify(f, dir)
	if why != pairOK {
		return dpi.DecodedFrame{}, nil, why
	}
	lease, ok := b.resources.Budget.Reserve(b.class(), limits.CategoryPairing, 256+b.adapter.Charge(shape)+int64(len(f.Coverage))*16)
	if !ok {
		return dpi.DecodedFrame{}, nil, stateLimit
	}
	return dpi.DecodedFrame{Start: f.Start, End: f.End, Coverage: slices.Clone(f.Coverage), Unit: b.adapter.Unit(b.adapter.Copy(shape))}, lease, pairOK
}

// A bounded undo journal covers the complete release plan, not a second ledger
// or a pending grant phase. No credit is refunded until commit; a failed plan
// restores cursors, grants, markers and accounting before any token is released.
func (b *pairLedger[K, S]) transact(ops []pairOperation, now time.Time) pairReason {
	if len(ops) == 0 {
		return pairOK
	}
	return b.transaction(len(ops), true, func() pairReason {
		for _, op := range ops {
			if why := applyPairOperation(b, op, now); why != pairOK {
				return why
			}
		}
		return pairOK
	})
}

// Preview uses the commit journal itself, always rolling it back. Later units
// can see earlier stage transitions without publishing grants or refunding any
// existing leases before the physical packet gate's commit point.
func (b *pairLedger[K, S]) preview(n int, prepare func() pairReason) pairReason {
	return b.transaction(n, false, prepare)
}

func applyPairOperation(b sessionPairing, op pairOperation, now time.Time) pairReason {
	if op.nonAdmit {
		class, reason := b.inspect(op.frame, op.dir, now)
		if class == rules.ClassSolicited {
			return reason
		}
		return pairOK
	}
	return b.apply(op.frame, op.dir, op.permit, now)
}

func (b *pairLedger[K, S]) transaction(operations int, commit bool, run func() pairReason) pairReason {
	n := int64(len(b.grants)+len(b.markers)+operations+1) * 256
	credit, ok := b.resources.Budget.Reserve(b.class(), limits.CategoryPairing, n)
	if !ok {
		return stateLimit
	}
	defer credit.Release()
	originalBacking := b.grants
	original := slices.Clone(originalBacking)
	states := make([]pairProgress, len(original))
	for i, g := range original {
		states[i] = g.State
	}
	markerBacking := b.markers
	markers := slices.Clone(markerBacking)
	oldLease := b.markerLease
	oldGrantLease, oldLost := b.grantLease, b.storageLost
	total := 0
	if b.total != nil {
		total = *b.total
	}
	journal := &pairJournal[K, S]{created: make([]*pairGrant[K, S], 0, operations), removed: make([]*pairGrant[K, S], 0, operations+len(original))}
	b.journal = journal
	why := run()
	b.journal = nil
	if commit && why == pairOK {
		for _, lease := range journal.storageRemoved {
			lease.Release()
		}
		for _, g := range journal.removed {
			releasePairGrant(g)
		}
		for range journal.evicted {
			b.resources.Ledger.Record(limits.TableInspection, limits.ReasonEvicted, limits.Mode(b.mode()))
		}
		return pairOK
	}
	for _, g := range journal.created {
		releasePairGrant(g)
	}
	for _, lease := range journal.storageCreated {
		lease.Release()
	}
	// Restore the retained, already charged backing stores, not the transient
	// snapshot whose reservation is refunded on return.
	clear(b.grants)
	b.grants = originalBacking
	copy(b.grants, original)
	for i, g := range original {
		g.State = states[i]
	}
	b.markers = markerBacking
	copy(b.markers, markers)
	b.markerLease = oldLease
	b.grantLease, b.storageLost = oldGrantLease, oldLost
	if b.total != nil {
		*b.total = total
	}
	return why
}
