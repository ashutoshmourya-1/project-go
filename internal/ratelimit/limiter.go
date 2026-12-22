package ratelimit

import (
	"sync"
	"sync/atomic"
	"time"
)

type entry struct {
	tat atomic.Int64
}

type Limiter struct {
	interwal int64
	window   int64
	entries  sync.Map

	now func() int64
}

func New(rate float64, capacity int64) *Limiter {
	if rate <= 0 || capacity < 1 {
		panic("ratelimit: rate must be > 0 and capacity >= 1")
	}
	interwal := int64(float64(time.Second) / rate)
	start := time.Now()
	return &Limiter{
		interwal: interwal,
		window:   interwal * capacity,
		now:      func() int64 { return int64(time.Since(start)) },
	}
}

func (l *Limiter) get(client string) *entry {
	e, _ := l.entries.LoadOrStore(client, &entry{})
	return e.(*entry)
}

func (l *Limiter) Allow(client string) (bool, time.Duration) {
	now := l.now()
	e := l.get(client)
	for {
		tat := e.tat.Load()
		newTat := max(tat, now) + l.interwal
		allow := newTat - l.window

		if allow > now {
			return false, time.Duration(allow - now)
		}
		if e.tat.CompareAndSwap(tat, newTat) {
			return true, 0
		}
	}
}
