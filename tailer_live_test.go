package auditor

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"
)

// TestTailerContinuesAfterEOF verifies that the tailer continues reading
// events that are appended to the file after it initially hits EOF.
func TestTailerContinuesAfterEOF(t *testing.T) {
	// Create a temp file with initial events
	f, err := os.CreateTemp("", "audit-live-*.log")
	if err != nil {
		t.Fatal(err)
	}
	path := f.Name()
	defer os.Remove(path)

	// Write initial events (event 100 and 101)
	initialLines := []string{
		`type=SYSCALL msg=audit(1775279564.837:100): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7ffd12345678 a2=0 a3=0 items=1 ppid=1 pid=100 auid=1000 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=pts0 ses=1 comm="test" exe="/usr/bin/test" key=(null)`,
		`type=SYSCALL msg=audit(1775279564.838:101): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7ffd12345679 a2=0 a3=0 items=1 ppid=1 pid=101 auid=1000 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=pts0 ses=1 comm="test" exe="/usr/bin/test" key=(null)`,
	}
	for _, line := range initialLines {
		fmt.Fprintln(f, line)
	}
	f.Close()

	// Start tailer from beginning
	tailer := NewTailer(path, Options{
		FlushTimeout: 50 * time.Millisecond,
		PollInterval: 50 * time.Millisecond, // faster polling for test
		SeekToEnd:    false,
	})

	events := tailer.Subscribe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go tailer.Run(ctx)

	// Collect initial events with timeout
	collected := make(map[uint64]*Event)
	timeout := time.After(500 * time.Millisecond)

collectInitial:
	for {
		select {
		case ev := <-events:
			collected[ev.ID] = ev
			if len(collected) == 2 {
				break collectInitial
			}
		case <-timeout:
			t.Fatalf("timeout waiting for initial events, got %d", len(collected))
		}
	}

	if _, ok := collected[100]; !ok {
		t.Error("Did not receive event 100")
	}
	if _, ok := collected[101]; !ok {
		t.Error("Did not receive event 101")
	}

	// Now append new events after a brief pause (simulating live log writing)
	time.Sleep(100 * time.Millisecond)

	f, err = os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	newLines := []string{
		`type=SYSCALL msg=audit(1775279565.100:102): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7ffd12345680 a2=0 a3=0 items=1 ppid=1 pid=102 auid=1000 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=pts0 ses=1 comm="test" exe="/usr/bin/test" key=(null)`,
		`type=SYSCALL msg=audit(1775279565.101:103): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7ffd12345681 a2=0 a3=0 items=1 ppid=1 pid=103 auid=1000 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=pts0 ses=1 comm="test" exe="/usr/bin/test" key=(null)`,
	}
	for _, line := range newLines {
		fmt.Fprintln(f, line)
	}
	f.Close()

	// Wait for new events
	timeout = time.After(1 * time.Second)

collectNew:
	for {
		select {
		case ev := <-events:
			collected[ev.ID] = ev
			if len(collected) == 4 {
				break collectNew
			}
		case <-timeout:
			t.Fatalf("timeout waiting for appended events, got %d total", len(collected))
		}
	}

	if _, ok := collected[102]; !ok {
		t.Error("Did not receive event 102 after append")
	}
	if _, ok := collected[103]; !ok {
		t.Error("Did not receive event 103 after append")
	}

	t.Logf("Successfully received all 4 events: %v", func() []uint64 {
		ids := make([]uint64, 0, len(collected))
		for id := range collected {
			ids = append(ids, id)
		}
		return ids
	}())
}

// TestTailerSeekToEndLiveTail verifies SeekToEnd mode only processes new events
func TestTailerSeekToEndLiveTail(t *testing.T) {
	// Create a temp file with existing events
	f, err := os.CreateTemp("", "audit-seek-*.log")
	if err != nil {
		t.Fatal(err)
	}
	path := f.Name()
	defer os.Remove(path)

	// Write events that should be skipped
	existingLines := []string{
		`type=SYSCALL msg=audit(1775279564.837:200): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7ffd12345678 a2=0 a3=0 items=1 ppid=1 pid=200 auid=1000 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=pts0 ses=1 comm="old" exe="/usr/bin/old" key=(null)`,
	}
	for _, line := range existingLines {
		fmt.Fprintln(f, line)
	}
	f.Close()

	// Start tailer with SeekToEnd
	tailer := NewTailer(path, Options{
		FlushTimeout: 50 * time.Millisecond,
		PollInterval: 50 * time.Millisecond,
		SeekToEnd:    true,
	})

	events := tailer.Subscribe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go tailer.Run(ctx)

	// Give it time to seek and start polling
	time.Sleep(100 * time.Millisecond)

	// Append new event
	f, err = os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	newLine := `type=SYSCALL msg=audit(1775279565.100:201): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7ffd12345679 a2=0 a3=0 items=1 ppid=1 pid=201 auid=1000 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=pts0 ses=1 comm="new" exe="/usr/bin/new" key=(null)`
	fmt.Fprintln(f, newLine)
	f.Close()

	// Wait for the new event
	timeout := time.After(1 * time.Second)
	select {
	case ev := <-events:
		if ev.ID != 201 {
			t.Errorf("Expected event 201, got %d", ev.ID)
		}
		t.Logf("Correctly received only new event 201")
	case <-timeout:
		t.Fatal("timeout waiting for new event with SeekToEnd")
	}

	// Verify we didn't get event 200
	select {
	case ev := <-events:
		if ev.ID == 200 {
			t.Error("SeekToEnd mode should not have read event 200")
		}
	case <-time.After(200 * time.Millisecond):
		// Expected - no more events
	}
}
