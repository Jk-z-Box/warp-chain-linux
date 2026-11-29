package logbus

import (
	"fmt"
	"sync"
	"time"
)

type Entry struct {
	Timestamp int64  `json:"timestamp"`
	Source    string `json:"source"` // core | usque | singbox | scanner
	Level     string `json:"level"`  // info | warn | error
	Message   string `json:"message"`
}

type Bus struct {
	mu      sync.RWMutex
	ring    []Entry
	maxSize int
	subs    map[chan Entry]struct{}
}

func New(maxSize int) *Bus {
	if maxSize <= 0 {
		maxSize = 500
	}
	return &Bus{
		ring:    make([]Entry, 0, maxSize),
		maxSize: maxSize,
		subs:    make(map[chan Entry]struct{}),
	}
}

func (b *Bus) Log(source, level, msg string) {
	e := Entry{
		Timestamp: time.Now().UnixMilli(),
		Source:    source,
		Level:     level,
		Message:   msg,
	}
	b.mu.Lock()
	if len(b.ring) >= b.maxSize {
		copy(b.ring, b.ring[1:])
		b.ring[len(b.ring)-1] = e
	} else {
		b.ring = append(b.ring, e)
	}
	for ch := range b.subs {
		select {
		case ch <- e:
		default:
		}
	}
	b.mu.Unlock()
}

func (b *Bus) Infof(source, format string, args ...any) {
	b.Log(source, "info", fmt.Sprintf(format, args...))
}

func (b *Bus) Warnf(source, format string, args ...any) {
	b.Log(source, "warn", fmt.Sprintf(format, args...))
}

func (b *Bus) Errorf(source, format string, args ...any) {
	b.Log(source, "error", fmt.Sprintf(format, args...))
}

func (b *Bus) Recent(source string, limit int) []Entry {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if limit <= 0 || limit > len(b.ring) {
		limit = len(b.ring)
	}
	out := make([]Entry, 0, limit)
	for i := len(b.ring) - 1; i >= 0 && len(out) < limit; i-- {
		if source != "" && source != "all" && b.ring[i].Source != source {
			continue
		}
		out = append(out, b.ring[i])
	}
	// reverse to chronological order
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func (b *Bus) Subscribe() (<-chan Entry, func()) {
	ch := make(chan Entry, 64)
	b.mu.Lock()
	b.subs[ch] = struct{}{}
	b.mu.Unlock()
	return ch, func() {
		b.mu.Lock()
		delete(b.subs, ch)
		close(ch)
		b.mu.Unlock()
	}
}
