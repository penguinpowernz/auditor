// Example: demonstrates using strongly-typed event models instead of raw field maps.
//
// Usage:
//
//	go run ./cmd/example-models -f /var/log/audit/audit.log
//	go run ./cmd/example-models -f /var/log/audit/audit.log -seek-end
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
	flag.Parse()

	t := auditor.NewTailer(*path, auditor.Options{
		FlushTimeout: 50 * time.Millisecond,
		PollInterval: 100 * time.Millisecond,
		SeekToEnd:    *seekEnd,
	})

	events := t.Subscribe()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	go t.Run(ctx)

	// Process events using strongly-typed models
	for ev := range events {
		processEvent(ev)
	}
}

func processEvent(ev *auditor.Event) {
	fmt.Printf("\n══ Event %-8d  %s\n", ev.ID, ev.Timestamp.Format("15:04:05.000"))

	for _, rec := range ev.Records {
		switch rec.Type {
		case auditor.RecordTypeSyscall:
			processSyscall(rec)
		case auditor.RecordTypePath:
			processPath(rec)
		case auditor.RecordTypeCWD:
			processCWD(rec)
		case auditor.RecordTypeExecve:
			processExecve(rec)
		case auditor.RecordTypeProctitle:
			processProctitle(rec)
		default:
			// For unknown types, use GenericModel
			processGeneric(rec)
		}
	}
}

func processSyscall(rec *auditor.Record) {
	// Get strongly-typed model for SYSCALL
	model := rec.EventModel().(auditor.SyscallModel)

	fmt.Printf("   ├─ [SYSCALL]\n")
	fmt.Printf("   │    User:    UID=%s EUID=%s GID=%s EGID=%s\n",
		model.UID(), model.EUID(), model.GID(), model.EGID())
	fmt.Printf("   │    Process: PID=%s PPID=%s Exe=%s Comm=%s\n",
		model.PID(), model.PPID(), model.Exe(), model.Comm())
	fmt.Printf("   │    Syscall: %s (arch=%s) Success=%s\n",
		model.Syscall(), model.Arch(), model.Success())

	// Can also use interface types
	var userGetter auditor.UserGetter = model
	fmt.Printf("   │    Via UserGetter: UID=%s EUID=%s\n",
		userGetter.UID(), userGetter.EUID())
}

func processPath(rec *auditor.Record) {
	// Get strongly-typed model for PATH
	model := rec.EventModel().(auditor.PathModel)

	fmt.Printf("   ├─ [PATH]\n")
	fmt.Printf("   │    Path:  %s (type=%s)\n", model.Name(), model.Nametype())
	fmt.Printf("   │    Inode: %s Mode=%s Owner=%s:%s\n",
		model.Inode(), model.Mode(), model.OUID(), model.OGID())

	// Can use PathGetter interface
	var pathGetter auditor.PathGetter = model
	fmt.Printf("   │    Via PathGetter: Name=%s\n", pathGetter.Name())
}

func processCWD(rec *auditor.Record) {
	model := rec.EventModel().(auditor.CWDModel)
	fmt.Printf("   ├─ [CWD] %s\n", model.CWD())
}

func processExecve(rec *auditor.Record) {
	model := rec.EventModel().(auditor.ExecveModel)

	args := model.Args()
	fmt.Printf("   ├─ [EXECVE] argc=%s\n", model.Argc())
	fmt.Printf("   │    Command: %v\n", args)

	// Can also access individual args
	if len(args) > 0 {
		fmt.Printf("   │    First arg (a0): %s\n", model.Arg(0))
	}
}

func processProctitle(rec *auditor.Record) {
	model := rec.EventModel().(auditor.ProcTitleModel)
	fmt.Printf("   ├─ [PROCTITLE] %s\n", model.Proctitle())
}

func processGeneric(rec *auditor.Record) {
	// For record types without specific models, use GenericModel
	model := rec.EventModel().(auditor.GenericModel)

	fmt.Printf("   ├─ [%s]\n", rec.Type)

	// Access individual fields
	for key := range model.Fields() {
		val := model.Field(key)
		fmt.Printf("   │    %-20s = %s\n", key, val)
	}
}
