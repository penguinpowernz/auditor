package auditor

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Options configures a [Tailer].
type Options struct {
	// FlushTimeout is how long to wait after the first record of an event
	// arrives before flushing the event group, even if more records might
	// still be coming. The kernel writes all records for an event in a single
	// writev(2) call so they almost always arrive together; 50ms is generous.
	// Lower values reduce latency. Higher values are safer on very slow disks.
	// Default: 50ms.
	FlushTimeout time.Duration

	// PollInterval is how often to check the file for new data.
	// Default: 100ms.
	PollInterval time.Duration

	// SeekToEnd, if true, starts reading from the current end of the file
	// (equivalent to tail -f) rather than from the beginning.
	// Use this for live monitoring; leave false to process historical logs.
	SeekToEnd bool

	// SubscriberBuffer is the capacity of each subscriber's event channel.
	// If a slow subscriber fills its buffer, events are dropped for that
	// subscriber only — other subscribers are unaffected.
	// Default: 64.
	SubscriberBuffer int
}

func (o *Options) applyDefaults() {
	if o.FlushTimeout == 0 {
		o.FlushTimeout = 50 * time.Millisecond
	}
	if o.PollInterval == 0 {
		o.PollInterval = 100 * time.Millisecond
	}
	if o.SubscriberBuffer == 0 {
		o.SubscriberBuffer = 64
	}
}

// subscriber is one registered consumer of events.
type subscriber struct {
	ch chan *Event
}

// Tailer tails an audit log file and broadcasts each complete [Event] to all
// registered subscribers concurrently. Subscribers are independent: a slow
// subscriber cannot block or starve others.
//
// Use [Tailer.Subscribe] to obtain a channel before calling [Tailer.Run].
// It is safe to call Subscribe from multiple goroutines at any time.
type Tailer struct {
	opts  Options
	path  string
	errCh chan error

	mu          sync.RWMutex // protects subscribers
	subscribers []*subscriber
}

// NewTailer creates a Tailer for the given audit log path.
func NewTailer(path string, opts Options) *Tailer {
	opts.applyDefaults()
	return &Tailer{
		path:  path,
		opts:  opts,
		errCh: make(chan error, 1),
	}
}

// Subscribe registers a new subscriber and returns its event channel.
// Every subscriber receives every event independently.
//
// The returned channel is closed when [Tailer.Run] exits (either because the
// context was cancelled or a fatal error occurred).
//
// Subscribe is safe to call concurrently from multiple goroutines and may be
// called before or after Run starts.
func (t *Tailer) Subscribe() <-chan *Event {
	sub := &subscriber{
		ch: make(chan *Event, t.opts.SubscriberBuffer),
	}
	t.mu.Lock()
	t.subscribers = append(t.subscribers, sub)
	t.mu.Unlock()
	return sub.ch
}

// Errors returns a channel that receives the first fatal read error.
// After an error is sent, all subscriber channels are closed.
func (t *Tailer) Errors() <-chan error {
	return t.errCh
}

// broadcast sends ev to every subscriber. Each send is non-blocking: if a
// subscriber's buffer is full the event is dropped for that subscriber only.
// This ensures one slow consumer cannot stall the entire pipeline.
func (t *Tailer) broadcast(ev *Event) {
	t.mu.RLock()
	subs := t.subscribers
	t.mu.RUnlock()
	for _, sub := range subs {
		select {
		case sub.ch <- ev:
		default:
			// Subscriber buffer full — drop rather than block.
		}
	}
}

// closeAll closes every subscriber's channel, signalling end-of-stream.
func (t *Tailer) closeAll() {
	t.mu.RLock()
	subs := t.subscribers
	t.mu.RUnlock()
	for _, sub := range subs {
		close(sub.ch)
	}
}

// Run tails the audit log, groups records into Events by event ID, and
// broadcasts each complete Event to all subscribers. It blocks until ctx is
// cancelled or a fatal error occurs.
//
// Call this in a dedicated goroutine:
//
//	go tailer.Run(ctx)
func (t *Tailer) Run(ctx context.Context) {
	defer t.closeAll()
	defer close(t.errCh)

	f, err := os.Open(t.path)
	if err != nil {
		t.errCh <- fmt.Errorf("open %s: %w", t.path, err)
		return
	}
	defer f.Close()

	if t.opts.SeekToEnd {
		if _, err := f.Seek(0, io.SeekEnd); err != nil {
			t.errCh <- fmt.Errorf("seek to end: %w", err)
			return
		}
	}

	// pending groups incoming records by event ID until the flush deadline.
	pending := make(map[uint64]*Event)
	// deadlines maps event ID → time at which it should be flushed regardless
	// of whether more records might still be coming.
	deadlines := make(map[uint64]time.Time)

	reader := bufio.NewReader(f)
	pollTicker := time.NewTicker(t.opts.PollInterval)
	defer pollTicker.Stop()

	for {
		// ── Drain all lines currently available in the file ──────────────────
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				if err == io.EOF {
					// Hit EOF — no more data available right now.
					// Process any partial line we got before EOF.
					if len(line) > 0 && strings.TrimSpace(line) != "" {
						if rec, parseErr := parseLine(line); parseErr == nil {
							ev, exists := pending[rec.EventID]
							if !exists {
								ev = &Event{
									ID:        rec.EventID,
									Timestamp: rec.Timestamp,
								}
								pending[rec.EventID] = ev
								deadlines[rec.EventID] = time.Now().Add(t.opts.FlushTimeout)
							}
							ev.Records = append(ev.Records, rec)
						}
					}
					break // Exit inner loop, will wait for next poll
				}
				// Real error, not just EOF
				t.errCh <- fmt.Errorf("read: %w", err)
				return
			}

			// Got a complete line
			line = strings.TrimSuffix(line, "\n")
			if strings.TrimSpace(line) == "" {
				continue
			}

			rec, err := parseLine(line)
			if err != nil {
				// Skip malformed lines — partial writes during log rotation
				// are normal. Not a fatal condition.
				continue
			}

			ev, exists := pending[rec.EventID]
			if !exists {
				ev = &Event{
					ID:        rec.EventID,
					Timestamp: rec.Timestamp,
				}
				pending[rec.EventID] = ev
				deadlines[rec.EventID] = time.Now().Add(t.opts.FlushTimeout)
			}
			ev.Records = append(ev.Records, rec)
		}

		// ── Flush events whose deadline has expired ──────────────────────────
		now := time.Now()
		for id, deadline := range deadlines {
			if now.After(deadline) {
				t.broadcast(pending[id])
				delete(pending, id)
				delete(deadlines, id)
			}
		}

		// ── Wait for next poll or cancellation ───────────────────────────────
		select {
		case <-ctx.Done():
			// Flush remaining buffered events before exiting.
			for _, ev := range pending {
				t.broadcast(ev)
			}
			return
		case <-pollTicker.C:
		}
	}
}
