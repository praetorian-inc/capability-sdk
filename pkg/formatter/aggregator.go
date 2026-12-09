package formatter

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
)

type FormatterAggregator struct {
	formatter Formatter
	findings  chan Finding
	wg        sync.WaitGroup

	closed atomic.Bool
	mu     sync.Mutex
	err    error
}

func NewAggregator(f Formatter, bufferSize int) *FormatterAggregator {
	if bufferSize <= 0 {
		bufferSize = 100
	}

	a := &FormatterAggregator{
		formatter: f,
		findings:  make(chan Finding, bufferSize),
	}

	a.wg.Add(1)
	go a.worker()

	return a
}

func (a *FormatterAggregator) worker() {
	defer a.wg.Done()

	for finding := range a.findings {
		if err := a.formatter.Format(context.Background(), finding); err != nil {
			a.mu.Lock()
			if a.err == nil {
				a.err = err
			}
			a.mu.Unlock()
		}
	}
}

func (a *FormatterAggregator) Submit(ctx context.Context, f Finding) error {
	if a.closed.Load() {
		return ErrAggregatorClosed
	}

	select {
	case a.findings <- f:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	default:
		if a.closed.Load() {
			return ErrAggregatorClosed
		}
		select {
		case a.findings <- f:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (a *FormatterAggregator) Close() error {
	a.closed.Store(true)
	close(a.findings)
	a.wg.Wait()

	a.mu.Lock()
	defer a.mu.Unlock()
	return a.err
}

func (a *FormatterAggregator) Err() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.err
}

var ErrAggregatorClosed = fmt.Errorf("aggregator is closed")
