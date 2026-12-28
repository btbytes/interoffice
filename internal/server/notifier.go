package server

import "sync"

const AnyChannel int64 = -1

// Notifier broadcasts lightweight in-memory wakeups per channel and globally (AnyChannel).
// Hints only: callers always re-query SQLite after waking.
type Notifier struct {
	mu      sync.Mutex
	waiters map[int64]map[chan struct{}]struct{}
}

func NewNotifier() *Notifier {
	return &Notifier{
		waiters: make(map[int64]map[chan struct{}]struct{}),
	}
}

func (n *Notifier) Register(channelID int64) chan struct{} {
	ch := make(chan struct{})
	n.mu.Lock()
	set := n.waiters[channelID]
	if set == nil {
		set = make(map[chan struct{}]struct{})
		n.waiters[channelID] = set
	}
	set[ch] = struct{}{}
	n.mu.Unlock()
	return ch
}

func (n *Notifier) Unregister(channelID int64, ch chan struct{}) {
	n.mu.Lock()
	if set, ok := n.waiters[channelID]; ok {
		delete(set, ch)
		if len(set) == 0 {
			delete(n.waiters, channelID)
		}
	}
	n.mu.Unlock()
}

func (n *Notifier) Notify(channelID int64) {
	n.mu.Lock()
	set := n.waiters[channelID]
	delete(n.waiters, channelID)
	n.mu.Unlock()
	for ch := range set {
		close(ch)
	}
}

func (n *Notifier) WakeAll() {
	n.mu.Lock()
	all := n.waiters
	n.waiters = make(map[int64]map[chan struct{}]struct{})
	n.mu.Unlock()
	for _, set := range all {
		for ch := range set {
			close(ch)
		}
	}
}
