package batch

import (
	"context"
	"example.com/privacy-tokenization-service/internal/domain"
	"example.com/privacy-tokenization-service/internal/service"
	"sync"
	"time"
)

type Item struct{ Value, IdempotencyKey string }
type Result struct {
	Index int
	Token service.TokenizeResponse
	Err   error
}
type Processor struct {
	Svc     *service.Service
	Workers int
}

func (p *Processor) Run(ctx context.Context, ns, policy, actor, purpose string, items []Item) []Result {
	workers := p.Workers
	if workers < 1 {
		workers = 1
	}
	jobs := make(chan int)
	out := make(chan Result, len(items))
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				select {
				case <-ctx.Done():
					return
				default:
					r, e := p.Svc.Tokenize(ctx, service.TokenizeRequest{NamespaceID: ns, PolicyID: policy, Value: items[i].Value, IdempotencyKey: items[i].IdempotencyKey, Actor: actor, Purpose: purpose})
					out <- Result{Index: i, Token: r, Err: e}
				}
			}
		}()
	}
	go func() {
		p.dispatch(ctx, jobs, len(items))
		close(jobs)
		wg.Wait()
		close(out)
	}()
	res := make([]Result, 0, len(items))
	for r := range out {
		res = append(res, r)
	}
	return res
}

func (p *Processor) dispatch(_ context.Context, jobs chan<- int, count int) {
	for i := 0; i < count; i++ {
		jobs <- i
	}
}

func Summarize(results []Result) domain.BatchJob {
	j := domain.BatchJob{Status: "completed", Total: len(results), UpdatedAt: time.Now().UTC()}
	for _, r := range results {
		j.Processed++
		if r.Err != nil {
			j.Failed++
			j.Errors = append(j.Errors, r.Err.Error())
		} else {
			j.Succeeded++
		}
	}
	return j
}
