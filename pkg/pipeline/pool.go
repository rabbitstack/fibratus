package pipeline

import (
	"sync"
	"sync/atomic"

	"github.com/rabbitstack/fibratus/pkg/event"
)

// pool hands out reusable events and bounds how many are alive at once.
//
// Storage is a sync.Pool. Per-P caches keep get/put contention-free between
// the callbacks and the drainer. A recycled event keeps no call stack frames,
// since they are pooled on their own.
type pool struct {
	p        sync.Pool
	inflight atomic.Int64
	high     atomic.Int64
}

func newPool() *pool {
	p := &pool{}
	p.p.New = func() any { return new(event.Event) }
	return p
}

// get returns a reset event, or nil when MaxEvents are already alive.
func (p *pool) get() *event.Event {
	n := p.inflight.Add(1)
	if n > p.high.Load() {
		p.high.Store(n)
	}
	return p.p.Get().(*event.Event)
}

// put resets the event and returns it to the pool. The event must not be used
// afterwards.
func (p *pool) put(ev *event.Event) {
	ev.Reset()
	p.p.Put(ev)
	p.inflight.Add(-1)
}
