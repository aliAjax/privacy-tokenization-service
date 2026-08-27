package batch

import (
	"bufio"
	"context"
	"io"
	"strings"
)

func ReadLines(ctx context.Context, r io.Reader, chunk int, fn func([]Item) error) error {
	if chunk < 1 {
		chunk = 100
	}
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 4096), 1<<20)
	items := make([]Item, 0, chunk)
	for s.Scan() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		v := strings.TrimSpace(s.Text())
		if v == "" {
			continue
		}
		items = append(items, Item{Value: v, IdempotencyKey: "line-" + v})
		if len(items) >= chunk {
			if e := fn(items); e != nil {
				return e
			}
			items = nil
		}
	}
	if e := s.Err(); e != nil {
		return e
	}
	if len(items) > 0 {
		return fn(items)
	}
	return nil
}
func Retry(attempts int, fn func() error) error {
	if attempts < 1 {
		attempts = 1
	}
	var e error
	for i := 0; i < attempts; i++ {
		if e = fn(); e == nil {
			return nil
		}
	}
	return e
}
