/*
 * Copyright 2026 by Nedim Sabic Sabic
 * https://www.fibratus.io
 * All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package rules

import (
	"expvar"
	"fmt"
	"sync"
	"time"

	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	log "github.com/sirupsen/logrus"
)

// maxChains bounds the in-progress chains of a sequence. The sequences that
// join the steps by bound fields can't tell the chains apart by a key, so a
// busy first step would otherwise grow the ladder until the maxspan elapses.
// The oldest chain is evicted to make room for the new one.
const maxChains = 8192

// indexMinChains is the number of the chains that wait in a stage before they
// are indexed by the value of the bound field. The few chains are cheaper to scan.
const indexMinChains = 16

// staleExits is the number of the stale entries the exit index tolerates before
// it is rebuilt from the live chains. The entries of the chains that ended for
// another reason are removed only when the process exits.
const staleExits = 4096

// chainEvictions counts the chains evicted because the ladder was full.
var chainEvictions = expvar.NewInt("rules.sequence.chains.evicted")

// SequenceStepFunc is a pre-compiled sequence per-step callback. It
// receives an event and advances the lookup ladder if the event
// matches. It returns true if the event advanced the ladder.
type SequenceStepFunc func(*event.Event, *eval.Context) bool

// SequenceStep is the compiled sequence step. Besides the callback, it
// keeps the step the evaluator compiled, which knows the expression, the join
// link and the bound fields of the step.
type SequenceStep struct {
	fn   SequenceStepFunc
	step *eval.Step
}

// SequenceChain carries the accumulated events for one in-progress
// sequence match keyed by a link. It moves through the lookups
// ladder stage by stage until all steps are satisfied.
type SequenceChain struct {
	events []*event.Event

	// id uniquely identifies the chain. It is preserved when
	// the chain advances, so the exit index can find it
	id uint64

	// link is the join value the chain is stored under in the ladder
	link chainKey

	// stage is the index of the step that consumes the chain next
	stage int

	// links is the position of the chain in the ordered list of the stage it waits in
	links chainLinks

	// ext is allocated only for the chains that need it, so the chains of the
	// steps without bound fields stay small
	ext *chainExt
}

// chainKey is the key the chain is stored under in the stage. It is the link
// of the events, or the identifier of the chain, if the chains can't be joined
// by a link. The zero key is shared by all the chains of the unlinked sequence.
type chainKey struct {
	link eval.LinkKey
	id   uint64
}

// chainLinks connects the chain to its neighbours in a list.
type chainLinks struct{ prev, next *SequenceChain }

// chainExt holds what the chain of a step with bound fields needs.
type chainExt struct {
	// bound are the bound values of the step the chain waits for. They are
	// evaluated when the chain is first tried, and are kept as the events don't change.
	bound []any
	// links is the position of the chain in the list of its key
	links chainLinks
	// key is the join key the chain is filed under, if filed is set
	key   any
	state eval.KeyState
	filed bool
}

// extension returns the extension of the chain, which is allocated on first use.
func (c *SequenceChain) extension() *chainExt {
	if c.ext == nil {
		c.ext = new(chainExt)
	}
	return c.ext
}

// chainList keeps the chains ordered by their identifiers, the oldest first. A
// chain is a member of the list of the stage (slot 0), and of the list of the key it
// is indexed by (slot 1), so each list uses its own links.
type chainList struct {
	slot       int
	head, tail *SequenceChain
}

// add inserts the chain. It usually is the newest one, but a chain that
// advances from the previous stage can be older than those already waiting.
func (l *chainList) add(c *SequenceChain) {
	p := l.tail
	for p != nil && p.id > c.id {
		p = l.links(p).prev
	}
	lk := l.links(c)
	lk.prev = p
	if p == nil {
		lk.next = l.head
		l.head = c
	} else {
		lk.next = l.links(p).next
		l.links(p).next = c
	}
	if lk.next == nil {
		l.tail = c
	} else {
		l.links(lk.next).prev = c
	}
}

func (l *chainList) remove(c *SequenceChain) {
	lk := l.links(c)
	if lk.prev == nil {
		l.head = lk.next
	} else {
		l.links(lk.prev).next = lk.next
	}
	if lk.next == nil {
		l.tail = lk.prev
	} else {
		l.links(lk.next).prev = lk.prev
	}
	*lk = chainLinks{}
}

// next returns the chain that follows the given one.
func (l *chainList) next(c *SequenceChain) *SequenceChain { return l.links(c).next }

func (l *chainList) links(c *SequenceChain) *chainLinks {
	if l.slot == 0 {
		return &c.links
	}
	return &c.ext.links
}

// sequenceStage holds the chains that wait for the step of the stage. They are
// indexed by the join key, and also kept in the order of their identifiers
// (oldest first), so the steps without a key can walk them without sorting.
//
// If the step compares a field of the event with a bound field for equality,
// the chains are also filed under the value of the bound field, so the event only
// has to be tried against the chains that share the value with it.
type sequenceStage struct {
	chains map[chainKey]*SequenceChain
	all    chainList
	// buckets are the chains indexed by the value of the bound field. The lists
	// are stored by value, so a bucket doesn't allocate.
	buckets map[any]chainList
	// indexed is set once the stage holds enough chains for the index to pay off
	indexed bool
	// scan counts the chains whose value can't be indexed. If there are any,
	// the lookup has to try all of the chains.
	scan int
}

func newSequenceStage() sequenceStage {
	return sequenceStage{chains: make(map[chainKey]*SequenceChain), buckets: make(map[any]chainList)}
}

func (st *sequenceStage) len() int { return len(st.chains) }

// add stores the chain. The key is the value the chain is indexed by, if the
// step supports it. A chain without a value never matches the equality, so it
// is not filed anywhere, and it leaves the stage when its deadline elapses.
func (st *sequenceStage) add(c *SequenceChain, key any, state eval.KeyState) {
	st.chains[c.link] = c
	st.all.add(c)
	st.file(c, key, state)
}

// file indexes the chain by the key.
func (st *sequenceStage) file(c *SequenceChain, key any, state eval.KeyState) {
	if state == eval.KeyNever {
		return
	}
	ext := c.extension()
	ext.key, ext.state, ext.filed = key, state, true
	switch state {
	case eval.KeyScan:
		st.scan++
	case eval.KeyOK:
		b, ok := st.buckets[key]
		if !ok {
			b.slot = 1
		}
		b.add(c)
		st.buckets[key] = b
	}
}

// remove forgets the chain if it is stored in the stage.
func (st *sequenceStage) remove(c *SequenceChain) {
	if st.chains[c.link] != c {
		return
	}
	delete(st.chains, c.link)
	st.all.remove(c)
	if c.ext == nil || !c.ext.filed {
		return
	}
	switch c.ext.state {
	case eval.KeyScan:
		st.scan--
	case eval.KeyOK:
		b := st.buckets[c.ext.key]
		b.remove(c)
		if b.head == nil {
			delete(st.buckets, c.ext.key)
		} else {
			st.buckets[c.ext.key] = b
		}
	}
	c.ext.filed = false
}

// Advance returns a new chain with the copy of the event appended at the next
// stage slot. The new chain inherits the identity and the join key of the
// original chain.
func (c *SequenceChain) Advance(clone *event.Event) *SequenceChain {
	next := make([]*event.Event, len(c.events)+1)
	copy(next, c.events)
	next[len(c.events)] = clone
	return &SequenceChain{events: next, id: c.id, link: c.link, stage: c.stage}
}

// SequenceEvaluator evaluates the sequence rules. It is produced at compile
// time from the sequence expression, and holds one compiled SequenceStep for
// every step of the sequence. The ladder keeps a map for each stage, i.e.
// lookups[i] maps the join key to the chain waiting for the step i to match.
// A chain seeded by the first step is stored in lookups[1], and moves one
// stage up each time the step of the stage matches, until the last step
// completes the match. All mutable state is owned here.
//
// Steps that reference the events of the previous steps through bound fields
// (e.g. $e1.ps.sid) can't be joined by a single key. They scan the chains
// that wait in the stage, oldest first, and pick the first chain for which
// the bound condition holds.
//
// If the sequence has the maxspan, the chain is dropped once the deadline
// elapses, counted from the timestamp of the first event of the chain.
type SequenceEvaluator struct {
	mu sync.Mutex

	prog *eval.Program

	// steps holds one compiled step per sequence step. They are stored
	// in the reverse order and called in that order, so a single event
	// cannot advance a chain through multiple stages in one call.
	steps   []SequenceStep
	maxSpan time.Duration
	lookups []sequenceStage

	// live indexes the chains that wait in the ladder by their identifier
	live   map[uint64]*SequenceChain
	nextID uint64
	// exits indexes the identifiers of the chains by the process whose exit
	// ends them, so the exit doesn't have to scan all the chains. exitRefs is
	// the number of the identifiers in the index.
	exits    map[uint32][]uint64
	exitRefs int
	// unique indicates that chains can't be joined by a key, so
	// each chain is stored under its own identifier
	unique bool

	// events are the events of the match completed by the last step
	events []*event.Event

	// evicting is set after the first eviction, so it is logged only once
	evicting bool
}

// MakeSequenceEvaluator creates the evaluator for the sequence rule.
func MakeSequenceEvaluator(prog *eval.Program) (ConditionEvaluator, error) {
	compiled := prog.GetSequence()
	if compiled == nil {
		return nil, fmt.Errorf("the expression of %s is not a sequence", prog.ID)
	}
	depth := compiled.Len()

	seq := &SequenceEvaluator{
		prog:    prog,
		steps:   make([]SequenceStep, depth),
		maxSpan: compiled.MaxSpan(),
		lookups: make([]sequenceStage, depth),
		live:    make(map[uint64]*SequenceChain),
		exits:   make(map[uint32][]uint64),
		unique:  compiled.Unique(),
	}
	for i := range seq.lookups {
		seq.lookups[i] = newSequenceStage()
	}

	// compile in reverse so one event can't advance multiple stages in one pass
	for pos := depth - 1; pos >= 0; pos-- {
		pos := pos // capture
		step := SequenceStep{step: compiled.Step(pos)}
		step.fn = func(e *event.Event, evalCtx *eval.Context) bool {
			evts := seq.advance(pos, e, evalCtx)
			if evts == nil {
				return false
			}
			seq.events = evts
			return true
		}
		seq.steps[depth-1-pos] = step
	}

	return seq, nil
}

// Evaluate feeds the event to the sequence. It returns the events of all
// steps if the event completes the sequence.
func (s *SequenceEvaluator) Evaluate(e *event.Event, evalCtx *eval.Context) ([]*event.Event, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.sweep(e.Timestamp)

	// the steps are stored from the last to the first one
	for _, step := range s.steps {
		step.fn(e, evalCtx)
	}

	if s.events != nil {
		evts := s.events
		s.events = nil // reset for next match
		return evts, true
	}

	return nil, false
}

// advance tries to advance the ladder with the event on the given step.
// It returns the events of the matched sequence if the last step completes it.
func (s *SequenceEvaluator) advance(pos int, e *event.Event, evalCtx *eval.Context) []*event.Event {
	step := s.steps[len(s.steps)-1-pos].step

	if pos == 0 {
		if !step.Eval(e, evalCtx) {
			return nil
		}
		if len(s.live) >= maxChains {
			s.evictOldest()
		}
		c := &SequenceChain{id: s.newID(), stage: 1, events: []*event.Event{evalCtx.Clone(e)}}
		switch {
		case step.HasLink():
			c.link.link = step.LinkID(e, evalCtx)
		case s.unique:
			c.link.id = c.id
		}
		// all events of the unlinked sequence share the zero key, so one chain
		s.live[c.id] = c
		s.trackExit(c, e)
		s.put(1, c)
		return nil
	}

	stage := &s.lookups[pos]
	if stage.len() == 0 {
		return nil
	}

	c := s.match(step, stage, e, evalCtx)
	if c == nil {
		return nil
	}

	stage.remove(c)
	next := c.Advance(evalCtx.Clone(e))
	if pos == len(s.steps)-1 {
		// the chain is completed here, so all events that
		// participated in the match are returned
		s.retire(next)
		return next.events
	}
	next.stage = pos + 1
	s.live[next.id] = next
	s.trackExit(next, e)
	s.put(next.stage, next)

	return nil
}

// match finds the chain waiting in the stage that the event advances. The
// chains are tried oldest first.
func (s *SequenceEvaluator) match(step *eval.Step, stage *sequenceStage, e *event.Event, evalCtx *eval.Context) *SequenceChain {
	// the conjuncts that don't reference the chain are evaluated once, so the event
	// that fails them doesn't have to be tried against every pending chain
	if step.HasBound() {
		if !step.Accepts(e, evalCtx) {
			return nil
		}
	} else if !step.Eval(e, evalCtx) {
		return nil
	}

	if step.HasLink() {
		c, ok := stage.chains[chainKey{link: step.LinkID(e, evalCtx)}]
		if ok && s.tryChain(step, c, e, evalCtx) {
			return c
		}
		return nil
	}

	list := &stage.all
	// the chains with the other value of the bound field can't be advanced
	if step.Indexed() && stage.indexed && stage.scan == 0 {
		switch key, state := step.EventKey(e, evalCtx); state {
		case eval.KeyNever:
			return nil
		case eval.KeyOK:
			bucket, ok := stage.buckets[key]
			if !ok {
				return nil
			}
			list = &bucket
		}
	}
	for c := list.head; c != nil; {
		next := list.next(c) // the chain is unlinked if the deadline passed
		if s.tryChain(step, c, e, evalCtx) {
			return c
		}
		c = next
	}
	return nil
}

// tryChain tells if the event advances the chain. The chain is dropped if the
// event arrived after the deadline.
func (s *SequenceEvaluator) tryChain(step *eval.Step, c *SequenceChain, e *event.Event, evalCtx *eval.Context) bool {
	if s.maxSpan > 0 && e.Timestamp-c.events[0].Timestamp > int64(s.maxSpan) {
		s.drop(c)
		return false
	}
	// The event whose callstack never arrives is delivered a few seconds late. It must
	// not follow the events that happened after it, or the rule matches a backward chain.
	if e.Timestamp < c.events[len(c.events)-1].Timestamp {
		return false
	}
	if !step.HasBound() {
		return true
	}
	ext := c.extension()
	if ext.bound == nil {
		ext.bound = step.BoundValues(c.events)
	}
	return step.EvalChain(e, ext.bound, evalCtx)
}

func (s *SequenceEvaluator) newID() uint64 {
	s.nextID++
	return s.nextID
}

// put stores the chain in the stage. A more recent chain
// supersedes the stale chain with the same join key.
func (s *SequenceEvaluator) put(stage int, c *SequenceChain) {
	if prev, ok := s.lookups[stage].chains[c.link]; ok && prev != c {
		s.drop(prev)
	}
	// the chains of the step that isn't indexed aren't filed under a key
	var key any
	state := eval.KeyNever
	st := &s.lookups[stage]
	if step := s.steps[len(s.steps)-1-stage].step; step.Indexed() {
		if !st.indexed && st.len() >= indexMinChains {
			s.buildIndex(st, step)
		}
		if st.indexed {
			key, state = step.ChainKey(c.events)
		}
	}
	st.add(c, key, state)
}

// buildIndex files the chains that are already waiting in the stage.
func (s *SequenceEvaluator) buildIndex(st *sequenceStage, step *eval.Step) {
	for c := st.all.head; c != nil; c = st.all.next(c) {
		key, state := step.ChainKey(c.events)
		st.file(c, key, state)
	}
	st.indexed = true
}

// retire forgets about the chain.
func (s *SequenceEvaluator) retire(c *SequenceChain) {
	delete(s.live, c.id)
}

// drop removes the chain from whichever stage it currently occupies.
func (s *SequenceEvaluator) drop(c *SequenceChain) {
	if s.live[c.id] != c {
		return
	}
	s.retire(c)
	s.lookups[c.stage].remove(c)
}

// evictOldest drops the oldest chain of the ladder to make room for a new one.
func (s *SequenceEvaluator) evictOldest() {
	var oldest *SequenceChain
	for i := range s.lookups {
		if h := s.lookups[i].all.head; h != nil && (oldest == nil || h.id < oldest.id) {
			oldest = h
		}
	}
	if oldest == nil {
		return
	}
	s.drop(oldest)
	chainEvictions.Add(1)
	if !s.evicting {
		s.evicting = true
		log.Warnf("sequence [%s] has %d in-progress chains. Evicting the oldest chains", s.prog.ID, maxChains)
	}
}

// Sweep drops the chains whose maxspan deadline elapsed by the time, given in
// UNIX nanoseconds.
func (s *SequenceEvaluator) Sweep(now int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweep(now)
}

// sweep drops the expired chains from the head of each stage. The chains of
// a stage are ordered by their identifiers, which follow the timestamps of the
// first events as long as the events arrive in order. A chain that is left
// behind by an event released out of order is dropped once it is tried.
func (s *SequenceEvaluator) sweep(now int64) {
	if s.maxSpan <= 0 {
		return
	}
	for i := 1; i < len(s.lookups); i++ {
		st := &s.lookups[i]
		for c := st.all.head; c != nil && now-c.events[0].Timestamp > int64(s.maxSpan); c = st.all.head {
			s.drop(c)
		}
	}
}

// Expire drops the chains of the process the event terminates.
func (s *SequenceEvaluator) Expire(evt *event.Event) {
	if !evt.IsTerminateProcess() {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	pid := evt.Params.GetPid()
	ids, ok := s.exits[pid]
	if !ok {
		return
	}
	delete(s.exits, pid)
	s.exitRefs -= len(ids)
	for _, id := range ids {
		if c, ok := s.live[id]; ok && s.endsWithExit(c, pid) {
			s.drop(c)
		}
	}
}

// endsWithExit tells if the exit of the process ends the chain.
func (s *SequenceEvaluator) endsWithExit(c *SequenceChain, pid uint32) bool {
	// Files and other artifacts stay after their process is gone, so the chain
	// joined on them can still complete. Chains without a link end with the exit.
	if next := s.steps[len(s.steps)-1-c.stage].step; next.HasLink() && !next.LinksProcess() {
		return false
	}
	for _, e := range c.events {
		if exitPID(e) == pid && !s.outlivesExit(c, e) {
			return true
		}
	}
	return false
}

// trackExit files the chain under the process whose exit ends it because of
// the event. The index is rebuilt once the entries of the chains that are gone
// pile up.
func (s *SequenceEvaluator) trackExit(c *SequenceChain, e *event.Event) {
	pid := exitPID(e)
	s.exits[pid] = append(s.exits[pid], c.id)
	s.exitRefs++
	if s.exitRefs <= len(s.steps)*len(s.live)+staleExits {
		return
	}
	clear(s.exits)
	s.exitRefs = 0
	for id, c := range s.live {
		for _, e := range c.events {
			pid := exitPID(e)
			s.exits[pid] = append(s.exits[pid], id)
			s.exitRefs++
		}
	}
}

// Len returns the number of in-progress chains.
func (s *SequenceEvaluator) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for i := range s.lookups {
		n += s.lookups[i].len()
	}
	return n
}
