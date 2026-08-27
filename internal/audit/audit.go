package audit

import (
	"encoding/json"
	"sync"
	"time"
)

type Event struct {
	ID, Action, TenantID, NamespaceID, Actor, Purpose, Resource string
	Success                                                     bool
	At                                                          time.Time
	Metadata                                                    map[string]string
	Signature                                                   string
}
type Logger struct {
	Mu     sync.RWMutex
	events []Event
}

func New() *Logger { return &Logger{events: make([]Event, 0, 128)} }
func (l *Logger) Append(e Event) {
	l.Mu.Lock()
	defer l.Mu.Unlock()
	if e.At.IsZero() {
		e.At = time.Now().UTC()
	}
	e.Metadata = clone(e.Metadata)
	l.events = append(l.events, e)
}
func (l *Logger) List() []Event {
	l.Mu.RLock()
	defer l.Mu.RUnlock()
	o := make([]Event, len(l.events))
	copy(o, l.events)
	return o
}
func (l *Logger) JSON() []byte { b, _ := json.Marshal(l.List()); return b }
func clone(m map[string]string) map[string]string {
	o := map[string]string{}
	for k, v := range m {
		o[k] = v
	}
	return o
}
