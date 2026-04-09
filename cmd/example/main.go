// Example: tail /var/log/audit/audit.log with multiple subscribers and a filter.
//
// Usage:
//
//	go run ./cmd/example -f /var/log/audit/audit.log
//	go run ./cmd/example -f /var/log/audit/audit.log -seek-end
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/penguinpowernz/auditor"
)

func main() {
	path    := flag.String("f", "/var/log/audit/audit.log", "audit log path")
	seekEnd := flag.Bool("seek-end", false, "start from end of file (live tail)")
	flush   := flag.Duration("flush", 50*time.Millisecond, "event flush timeout")
	flag.Parse()

	t := auditor.NewTailer(*path, auditor.Options{
		FlushTimeout: *flush,
		PollInterval: 100 * time.Millisecond,
		SeekToEnd:    *seekEnd,
	})

	// Subscriber 1: receives every event — raw dump.
	allEvents := t.Subscribe()

	// Subscriber 2: filtered — only root openat calls touching /etc/.
	etcByRoot := t.Subscribe()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	go t.Run(ctx)

	// Apply a filter to subscriber 2's channel.
	// Filters are AND-combined: both conditions must be true within the event.
	rootEtcMatches := auditor.NewFilter().
		Where(auditor.FieldFilter{
			RecordType: auditor.RecordTypeSyscall,
			Field:      "euid",
			Pattern:    "0",
		}).
		Where(auditor.FieldFilter{
			RecordType: auditor.RecordTypePath,
			Field:      "name",
			Pattern:    "/etc/*",
		}).
		Apply(etcByRoot)

	// Fan the two streams into goroutines.
	go func() {
		for ev := range allEvents {
			printEvent(ev)
		}
	}()

	go func() {
		for m := range rootEtcMatches {
			// Use strongly-typed models to access fields
			syscallRecs := m.Event.RecordsByType(auditor.RecordTypeSyscall)
			if len(syscallRecs) > 0 {
				model := syscallRecs[0].EventModel().(auditor.SyscallModel)
				fmt.Printf("ROOT→/etc/ match in event %d: UID=%s PID=%s Exe=%s\n",
					m.Event.ID, model.UID(), model.PID(), model.Exe())
			} else {
				fmt.Printf("ROOT→/etc/ match in event %d  (matched record: %s)\n",
					m.Event.ID, m.MatchedRecord.Type)
			}
		}
	}()

	<-ctx.Done()
}

func printEvent(ev *auditor.Event) {
	fmt.Printf("══ Event %-8d  %s  (%d records)\n",
		ev.ID, ev.Timestamp.Format("15:04:05.000"), len(ev.Records))
	for _, rec := range ev.Records {
		fmt.Printf("   ├─ [%s]\n", rec.Type)
		for k, v := range rec.Fields {
			doc := auditor.FieldDoc[k]
			if doc != "" {
				fmt.Printf("   │    %-20s = %-30s  // %s\n", k, v, doc[:min(60, len(doc))])
			} else {
				fmt.Printf("   │    %-20s = %s\n", k, v)
			}
		}
	}
	fmt.Println()
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
