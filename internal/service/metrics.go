package service

import "sync/atomic"

type Metrics struct {
	Tokenized   atomic.Uint64
	Detokenized atomic.Uint64
	Failures    atomic.Uint64
}

func (m *Metrics) Snapshot() map[string]uint64 {
	return map[string]uint64{"tokenized": m.Tokenized.Load(), "detokenized": m.Detokenized.Load(), "failures": m.Failures.Load()}
}
