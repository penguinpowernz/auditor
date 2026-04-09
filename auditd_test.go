package auditor

import (
	"context"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"
)

// Representative audit log lines. Events:
//   329877 — PROCTITLE (hex-encoded argv)
//   329878 — ANOM_ABEND (workrave crash)
//   329879 — SYSCALL + CWD + PATH (apport reads /etc/passwd)
var sampleLines = []string{
	`type=PROCTITLE msg=audit(1775279564.837:329877): proctitle=2F7573722F62696E2F707974686F6E33002F7573722F73686172652F6170706F72742F6170706F7274002D7032383530313339002D733131002D6330002D6431002D5032383530313339002D7531303030002D6731303030002D4633002D2D00217573722162696E21776F726B72617665`,
	`type=ANOM_ABEND msg=audit(1775279565.249:329878): auid=1000 uid=1000 gid=1000 ses=5 subj=unconfined pid=2850162 comm="workrave" exe="/usr/bin/workrave" sig=11 res=1 AUID="robert" UID="robert" GID="robert"`,
	`type=SYSCALL msg=audit(1775279565.259:329879): arch=c000003e syscall=257 success=yes exit=1 a0=ffffff9c a1=73d87b1cf320 a2=80000 a3=0 items=1 ppid=2 pid=2850168 auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 comm="apport" exe="/usr/bin/python3.12" subj=unconfined key="fb-file-500" ARCH=x86_64 SYSCALL=openat AUID="unset" UID="root" GID="root" EUID="root" SUID="root" FSUID="root" EGID="root" SGID="root" FSGID="root"`,
	`type=CWD msg=audit(1775279565.259:329879): cwd="/"`,
	`type=PATH msg=audit(1775279565.259:329879): item=0 name="/etc/passwd" inode=8915725 dev=103:03 mode=0100644 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0 OUID="root" OGID="root"`,
}

func writeTempLog(t *testing.T, lines []string) string {
	t.Helper()
	f, err := os.CreateTemp("", "audit-*.log")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(f.Name()) })
	for _, l := range lines {
		fmt.Fprintln(f, l)
	}
	f.Close()
	return f.Name()
}

func collectEvents(t *testing.T, ch <-chan *Event, timeout time.Duration) map[uint64]*Event {
	t.Helper()
	result := make(map[uint64]*Event)
	deadline := time.After(timeout)
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				return result
			}
			result[ev.ID] = ev
		case <-deadline:
			return result
		}
	}
}

// ── Parser unit tests ────────────────────────────────────────────────────────

func TestParseLineProctitle(t *testing.T) {
	rec, err := parseLine(sampleLines[0])
	if err != nil {
		t.Fatalf("parseLine: %v", err)
	}
	if rec.Type != RecordTypeProctitle {
		t.Errorf("type: got %q want %q", rec.Type, RecordTypeProctitle)
	}
	if rec.EventID != 329877 {
		t.Errorf("eventID: got %d want 329877", rec.EventID)
	}
	pt, ok := rec.Fields["proctitle"]
	if !ok {
		t.Fatal("proctitle field missing")
	}
	const wantPrefix = "/usr/bin/python3"
	if len(pt) < len(wantPrefix) || pt[:len(wantPrefix)] != wantPrefix {
		t.Errorf("proctitle bad prefix, got: %q", pt)
	}
}

func TestParseLineAnomAbend(t *testing.T) {
	rec, err := parseLine(sampleLines[1])
	if err != nil {
		t.Fatalf("parseLine: %v", err)
	}
	if rec.Type != RecordTypeAnomAbend {
		t.Errorf("type: got %q want %q", rec.Type, RecordTypeAnomAbend)
	}
	if rec.EventID != 329878 {
		t.Errorf("eventID: got %d want 329878", rec.EventID)
	}
	for k, want := range map[string]string{
		"auid": "1000", "sig": "11", "comm": "workrave",
		"exe": "/usr/bin/workrave", "res": "1",
	} {
		if got := rec.Fields[k]; got != want {
			t.Errorf("field %q: got %q want %q", k, got, want)
		}
	}
}

func TestParseLineSyscall(t *testing.T) {
	rec, err := parseLine(sampleLines[2])
	if err != nil {
		t.Fatalf("parseLine: %v", err)
	}
	if rec.Type != RecordTypeSyscall {
		t.Errorf("type: got %q want SYSCALL", rec.Type)
	}
	for k, want := range map[string]string{
		"arch": "c000003e", "syscall": "257", "success": "yes",
		"exit": "1", "uid": "0", "euid": "0",
		"comm": "apport", "key": "fb-file-500",
	} {
		if got := rec.Fields[k]; got != want {
			t.Errorf("field %q: got %q want %q", k, got, want)
		}
	}
}

func TestParseLinePath(t *testing.T) {
	rec, err := parseLine(sampleLines[4])
	if err != nil {
		t.Fatalf("parseLine: %v", err)
	}
	if rec.Fields["name"] != "/etc/passwd" {
		t.Errorf("name: got %q", rec.Fields["name"])
	}
	if rec.Fields["nametype"] != "NORMAL" {
		t.Errorf("nametype: got %q", rec.Fields["nametype"])
	}
}

// ── Tailer integration tests ─────────────────────────────────────────────────

func TestTailerGroupsEventsByID(t *testing.T) {
	path := writeTempLog(t, sampleLines)
	tailer := NewTailer(path, Options{
		FlushTimeout: 20 * time.Millisecond,
		PollInterval: 10 * time.Millisecond,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	sub := tailer.Subscribe()
	go tailer.Run(ctx)

	events := collectEvents(t, sub, 400*time.Millisecond)
	cancel()

	ev879, ok := events[329879]
	if !ok {
		t.Fatal("missing event 329879")
	}
	if len(ev879.Records) != 3 {
		t.Errorf("event 329879: want 3 records, got %d", len(ev879.Records))
	}
	cwd, ok := ev879.Field(RecordTypeCWD, "cwd")
	if !ok || cwd != "/" {
		t.Errorf("cwd: got %q ok=%v", cwd, ok)
	}
}

func TestTailerMultipleSubscribersAllReceiveAllEvents(t *testing.T) {
	path := writeTempLog(t, sampleLines)
	tailer := NewTailer(path, Options{
		FlushTimeout: 20 * time.Millisecond,
		PollInterval: 10 * time.Millisecond,
	})

	const n = 5
	subs := make([]<-chan *Event, n)
	for i := range subs {
		subs[i] = tailer.Subscribe()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go tailer.Run(ctx)

	var wg sync.WaitGroup
	results := make([]map[uint64]*Event, n)
	for i, sub := range subs {
		i, sub := i, sub
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = collectEvents(t, sub, 400*time.Millisecond)
		}()
	}
	wg.Wait()
	cancel()

	for i, events := range results {
		if len(events) != 3 {
			t.Errorf("subscriber %d: got %d events want 3", i, len(events))
		}
		for _, id := range []uint64{329877, 329878, 329879} {
			if _, ok := events[id]; !ok {
				t.Errorf("subscriber %d: missing event %d", i, id)
			}
		}
	}
}

func TestTailerSlowSubscriberDoesNotBlockFast(t *testing.T) {
	path := writeTempLog(t, sampleLines)
	tailer := NewTailer(path, Options{
		FlushTimeout:     20 * time.Millisecond,
		PollInterval:     10 * time.Millisecond,
		SubscriberBuffer: 1,
	})

	fast := tailer.Subscribe()
	_ = tailer.Subscribe() // registered but never read

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go tailer.Run(ctx)

	events := collectEvents(t, fast, 400*time.Millisecond)
	cancel()

	if len(events) == 0 {
		t.Error("fast subscriber received no events despite slow subscriber being present")
	}
}

// ── Filter tests ─────────────────────────────────────────────────────────────

func buildTestEvents(t *testing.T) []*Event {
	t.Helper()
	pending := make(map[uint64]*Event)
	for _, line := range sampleLines {
		rec, err := parseLine(line)
		if err != nil {
			t.Fatalf("parseLine: %v", err)
		}
		ev, ok := pending[rec.EventID]
		if !ok {
			ev = &Event{ID: rec.EventID, Timestamp: rec.Timestamp}
			pending[rec.EventID] = ev
		}
		ev.Records = append(ev.Records, rec)
	}
	var out []*Event
	for _, ev := range pending {
		out = append(out, ev)
	}
	return out
}

func makeEventChan(events []*Event) <-chan *Event {
	ch := make(chan *Event, len(events))
	for _, ev := range events {
		ch <- ev
	}
	close(ch)
	return ch
}

func drainMatches(ch <-chan FilterMatch) []FilterMatch {
	var out []FilterMatch
	for m := range ch {
		out = append(out, m)
	}
	return out
}

func TestFilterMatchesSyscallByExe(t *testing.T) {
	ch := makeEventChan(buildTestEvents(t))
	matches := drainMatches(NewFilter().Where(FieldFilter{
		RecordType: RecordTypeSyscall, Field: "exe", Pattern: "/usr/bin/python*",
	}).Apply(ch))
	if len(matches) != 1 {
		t.Fatalf("want 1 match, got %d", len(matches))
	}
	if matches[0].Event.ID != 329879 {
		t.Errorf("wrong event: got %d want 329879", matches[0].Event.ID)
	}
}

func TestFilterMatchesPathByName(t *testing.T) {
	ch := makeEventChan(buildTestEvents(t))
	matches := drainMatches(NewFilter().Where(FieldFilter{
		RecordType: RecordTypePath, Field: "name", Pattern: "/etc/*",
	}).Apply(ch))
	if len(matches) != 1 {
		t.Fatalf("want 1 match, got %d", len(matches))
	}
}

func TestFilterANDCombinationSameType(t *testing.T) {
	ch := makeEventChan(buildTestEvents(t))
	matches := drainMatches(NewFilter().
		Where(FieldFilter{RecordType: RecordTypeSyscall, Field: "euid", Pattern: "0"}).
		Where(FieldFilter{RecordType: RecordTypeSyscall, Field: "exe", Pattern: "/usr/bin/python*"}).
		Apply(ch))
	if len(matches) != 1 {
		t.Fatalf("want 1 match, got %d", len(matches))
	}
}

func TestFilterCrossTypeAND(t *testing.T) {
	ch := makeEventChan(buildTestEvents(t))
	matches := drainMatches(NewFilter().
		Where(FieldFilter{RecordType: RecordTypeSyscall, Field: "euid", Pattern: "0"}).
		Where(FieldFilter{RecordType: RecordTypePath, Field: "name", Pattern: "/etc/passwd"}).
		Apply(ch))
	if len(matches) != 1 {
		t.Fatalf("want 1 cross-type match, got %d", len(matches))
	}
}

func TestFilterNoMatchWhenPatternFails(t *testing.T) {
	ch := makeEventChan(buildTestEvents(t))
	matches := drainMatches(NewFilter().Where(FieldFilter{
		RecordType: RecordTypeSyscall, Field: "euid", Pattern: "9999",
	}).Apply(ch))
	if len(matches) != 0 {
		t.Errorf("want 0 matches, got %d", len(matches))
	}
}

func TestFilterOnlyOneMatchPerEvent(t *testing.T) {
	ch := makeEventChan(buildTestEvents(t))
	matches := drainMatches(NewFilter().Where(FieldFilter{
		RecordType: RecordTypePath, Field: "nametype", Pattern: "NORMAL",
	}).Apply(ch))
	seen := make(map[uint64]int)
	for _, m := range matches {
		seen[m.Event.ID]++
	}
	for id, count := range seen {
		if count > 1 {
			t.Errorf("event %d: got %d matches, want at most 1", id, count)
		}
	}
}

func TestFilterEmptyPassesAll(t *testing.T) {
	events := buildTestEvents(t)
	ch := makeEventChan(events)
	matches := drainMatches(NewFilter().Apply(ch))
	if len(matches) != len(events) {
		t.Errorf("empty filter: got %d matches, want %d", len(matches), len(events))
	}
}

func TestFilterGlobWildcard(t *testing.T) {
	ch := makeEventChan(buildTestEvents(t))
	matches := drainMatches(NewFilter().Where(FieldFilter{
		RecordType: RecordTypeSyscall, Field: "comm", Pattern: "*",
	}).Apply(ch))
	if len(matches) == 0 {
		t.Error("glob * should match any comm value")
	}
}

// ── Hex decode tests ─────────────────────────────────────────────────────────

func TestDecodeHexArgv(t *testing.T) {
	got, err := decodeHexArgv("68656c6c6f00776f726c6400")
	if err != nil {
		t.Fatal(err)
	}
	if got != "hello world" {
		t.Errorf("got %q", got)
	}
}

func TestDecodeHexArgvOddLength(t *testing.T) {
	if _, err := decodeHexArgv("abc"); err == nil {
		t.Error("expected error for odd-length hex")
	}
}

func TestIsHexString(t *testing.T) {
	cases := []struct {
		s    string
		want bool
	}{
		{"2F7573722F", true},
		{"abcdef0123456789", true},
		{"ABCDEF", true},
		{"xyz", false},
		{"abc", false},
		{"", false},
		{"key=value", false},
	}
	for _, c := range cases {
		if got := isHexString(c.s); got != c.want {
			t.Errorf("isHexString(%q) = %v, want %v", c.s, got, c.want)
		}
	}
}
