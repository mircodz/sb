package main

import (
	"net/netip"
	"time"

	"github.com/cilium/ebpf"
)

// flowPoller periodically walks the BPF `flows` map and emits `flow-update`
// snapshots for connections whose byte counts changed since the last tick.
// This gives visibility into long-lived connections (e.g. a persistent API
// socket) that would otherwise stay silent until they close.
type flowPoller struct {
	m    *ebpf.Map
	out  *jsonOut
	last map[uint64][2]uint64 // flow_id -> {tx, rx} last emitted
}

func newFlowPoller(m *ebpf.Map, out *jsonOut) *flowPoller {
	return &flowPoller{m: m, out: out, last: map[uint64][2]uint64{}}
}

// tick iterates the map once and emits changed flows. Cumulative totals are
// emitted (loss-tolerant); consumers can diff for a rate. Unchanged flows are
// skipped to keep the stream meaningful.
func (p *flowPoller) tick() {
	var key uint64
	var f netmonFlow
	seen := map[uint64]struct{}{}

	it := p.m.Iterate()
	for it.Next(&key, &f) {
		seen[f.FlowId] = struct{}{}
		prev, ok := p.last[f.FlowId]
		if ok && prev[0] == f.Tx && prev[1] == f.Rx {
			continue // no change since last tick
		}
		p.last[f.FlowId] = [2]uint64{f.Tx, f.Rx}

		p.out.emit(map[string]any{
			"type": "flow-update",
			"flow": f.FlowId,
			"tgid": f.Tgid,
			"dst":  flowIP(f),
			"port": f.Dport,
			"tx":   f.Tx,
			"rx":   f.Rx,
			"comm": cInt8(f.Comm[:]),
		})
	}

	// Drop bookkeeping for flows that have disappeared (closed) so the map
	// doesn't grow unbounded over a long session.
	for id := range p.last {
		if _, ok := seen[id]; !ok {
			delete(p.last, id)
		}
	}
}

func (p *flowPoller) run(interval time.Duration, stop <-chan struct{}) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			p.tick() // final snapshot before shutdown
			return
		case <-t.C:
			p.tick()
		}
	}
}

func flowIP(f netmonFlow) string {
	switch f.Family {
	case 2:
		return netip.AddrFrom4([4]byte(f.Daddr[:4])).String()
	case 10:
		return netip.AddrFrom16([16]byte(f.Daddr)).String()
	default:
		return "?"
	}
}

// cInt8 renders a NUL-terminated [16]int8 comm field as a string.
func cInt8(b []int8) string {
	buf := make([]byte, 0, len(b))
	for _, c := range b {
		if c == 0 {
			break
		}
		buf = append(buf, byte(c))
	}
	return string(buf)
}
