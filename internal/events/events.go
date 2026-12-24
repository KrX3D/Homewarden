// Package events fans server-side changes out to open browser tabs over
// Server-Sent Events, so device states update live without polling.
package events

import "sync"

// Event is one message; Type becomes the SSE event name.
type Event struct {
	Type string `json:"type"`
	Data any    `json:"data"`
}

// Broker distributes events to subscribers.
type Broker struct {
	mu   sync.Mutex
	subs map[chan Event]struct{}
}

// New returns an empty broker.
func New() *Broker { return &Broker{subs: map[chan Event]struct{}{}} }

// Publish sends an event to every subscriber. Slow subscribers miss events rather than
// blocking the publisher; the UI reloads on reconnect anyway.
func (b *Broker) Publish(typ string, data any) {
	if b == nil {
		return
	}
	ev := Event{Type: typ, Data: data}
	b.mu.Lock()
	defer b.mu.Unlock()
	for ch := range b.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

// Subscribe returns a channel of all events. Call Unsubscribe when done. Whoever passes
// events on to users must filter them (api.streamEvents).
func (b *Broker) Subscribe() chan Event {
	ch := make(chan Event, 64)
	b.mu.Lock()
	b.subs[ch] = struct{}{}
	b.mu.Unlock()
	return ch
}

// Unsubscribe stops a channel from Subscribe.
func (b *Broker) Unsubscribe(ch chan Event) {
	b.mu.Lock()
	delete(b.subs, ch)
	b.mu.Unlock()
}
