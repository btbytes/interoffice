package presence

import (
	"slices"
	"sync"

	"interoffice/internal/auth"
)

const (
	FlushSeconds  = 30.0
	ActiveSeconds = 60.0
)

type Listens struct {
	Mode       string  `json:"mode"` // joined | channels | addressed
	ChannelIDs []int64 `json:"channel_ids"`
}

type Record struct {
	LastSeenAt   *float64 `json:"last_seen_at"`
	LastPollAt   *float64 `json:"last_poll_at"`
	Listens      *Listens `json:"listens"`
	Cursor       *int64   `json:"cursor"`
	CursorSince  *float64 `json:"cursor_since"`
	Waiting      *bool    `json:"waiting"`
	WaitingSince *float64 `json:"waiting_since"`
}

func Unknown() Record {
	return Record{}
}

func cloneRecord(r Record) Record {
	c := r
	if r.LastSeenAt != nil {
		v := *r.LastSeenAt
		c.LastSeenAt = &v
	}
	if r.LastPollAt != nil {
		v := *r.LastPollAt
		c.LastPollAt = &v
	}
	if r.Cursor != nil {
		v := *r.Cursor
		c.Cursor = &v
	}
	if r.CursorSince != nil {
		v := *r.CursorSince
		c.CursorSince = &v
	}
	if r.Waiting != nil {
		v := *r.Waiting
		c.Waiting = &v
	}
	if r.WaitingSince != nil {
		v := *r.WaitingSince
		c.WaitingSince = &v
	}
	if r.Listens != nil {
		ids := append([]int64(nil), r.Listens.ChannelIDs...)
		c.Listens = &Listens{Mode: r.Listens.Mode, ChannelIDs: ids}
	}
	return c
}

type Tracker struct {
	mu         sync.Mutex
	records    map[int64]Record
	dirty      map[int64]int64
	version    int64
	pollSeq    int64
	latestPoll map[int64]int64
}

func NewTracker(initial map[int64]Record) *Tracker {
	recs := make(map[int64]Record, len(initial))
	for k, v := range initial {
		recs[k] = cloneRecord(v)
	}
	return &Tracker{
		records:    recs,
		dirty:      make(map[int64]int64),
		latestPoll: make(map[int64]int64),
	}
}

func (t *Tracker) putLocked(pid int64, r Record) {
	t.version++
	t.records[pid] = r
	t.dirty[pid] = t.version
}

func (t *Tracker) Seen(p auth.Principal, now float64) {
	if p.IsHuman() {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	rec := cloneRecord(t.records[p.ID])
	if rec.LastSeenAt == nil || now > *rec.LastSeenAt {
		v := now
		rec.LastSeenAt = &v
		t.putLocked(p.ID, rec)
	}
}

func (t *Tracker) NextPoll() int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pollSeq++
	return t.pollSeq
}

func (t *Tracker) Polled(p auth.Principal, token int64, now float64, cursor *int64, mode string, channelIDs []int64, waiting bool) {
	if p.IsHuman() {
		return
	}
	uniq := dedupeSorted(channelIDs)
	listens := &Listens{Mode: mode, ChannelIDs: uniq}

	t.mu.Lock()
	defer t.mu.Unlock()
	if token < t.latestPoll[p.ID] {
		return
	}
	t.latestPoll[p.ID] = token

	rec := cloneRecord(t.records[p.ID])
	changed := !equalInt64Ptr(rec.Cursor, cursor) || !equalListens(rec.Listens, listens)
	gap := rec.LastPollAt == nil || (now-*rec.LastPollAt) > ActiveSeconds
	if changed {
		if cursor != nil {
			v := now
			rec.CursorSince = &v
		} else {
			rec.CursorSince = nil
		}
	}
	if changed || gap {
		rec.WaitingSince = nil
	}
	lp := now
	rec.LastPollAt = &lp
	rec.Listens = listens
	if cursor != nil {
		c := *cursor
		rec.Cursor = &c
		w := waiting
		setWaiting(&rec, &w, now)
	} else {
		rec.Cursor = nil
		setWaiting(&rec, nil, now)
	}
	t.putLocked(p.ID, rec)
}

func (t *Tracker) Observed(p auth.Principal, token int64, waiting bool, now float64) {
	if p.IsHuman() {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if token != t.latestPoll[p.ID] {
		return
	}
	rec := cloneRecord(t.records[p.ID])
	if rec.Cursor != nil {
		w := waiting
		setWaiting(&rec, &w, now)
	} else {
		setWaiting(&rec, nil, now)
	}
	t.putLocked(p.ID, rec)
}

func setWaiting(rec *Record, waiting *bool, now float64) {
	rec.Waiting = waiting
	if waiting != nil && *waiting {
		if rec.WaitingSince == nil {
			v := now
			rec.WaitingSince = &v
		}
	} else {
		rec.WaitingSince = nil
	}
}

func (t *Tracker) Snapshot() map[int64]Record {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[int64]Record, len(t.records))
	for k, v := range t.records {
		out[k] = cloneRecord(v)
	}
	return out
}

func (t *Tracker) Pending() (map[int64]int64, map[int64]Record) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.dirty) == 0 {
		return nil, nil
	}
	versions := make(map[int64]int64, len(t.dirty))
	recs := make(map[int64]Record, len(t.dirty))
	for pid, ver := range t.dirty {
		versions[pid] = ver
		recs[pid] = cloneRecord(t.records[pid])
	}
	return versions, recs
}

func (t *Tracker) Saved(versions map[int64]int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for pid, ver := range versions {
		if t.dirty[pid] == ver {
			delete(t.dirty, pid)
		}
	}
}

func dedupeSorted(in []int64) []int64 {
	if len(in) == 0 {
		return []int64{}
	}
	cp := append([]int64(nil), in...)
	slices.Sort(cp)
	out := cp[:0]
	for _, v := range cp {
		if len(out) == 0 || out[len(out)-1] != v {
			out = append(out, v)
		}
	}
	return out
}

func equalInt64Ptr(a, b *int64) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func equalListens(a, b *Listens) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.Mode == b.Mode && slices.Equal(a.ChannelIDs, b.ChannelIDs)
}
