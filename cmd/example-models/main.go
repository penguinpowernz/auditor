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
		case auditor.RecordTypeAVC:
			processAVC(rec)
		case auditor.RecordTypeSockaddr:
			processSockaddr(rec)
		case auditor.RecordTypeUserAuth:
			processUserAuth(rec)
		case auditor.RecordTypeUserAcct:
			processUserAcct(rec)
		case auditor.RecordTypeUserLogin:
			processUserLogin(rec)
		case auditor.RecordTypeUserCmd:
			processUserCmd(rec)
		case auditor.RecordTypeAnomAbend:
			processAnomAbend(rec)
		case auditor.RecordTypeTTY:
			processTTY(rec)
		case auditor.RecordTypeConfigChange:
			processConfigChange(rec)
		case auditor.RecordTypeDaemonStart, auditor.RecordTypeDaemonEnd:
			processDaemon(rec)
		case auditor.RecordTypeSystemBoot, auditor.RecordTypeSystemShutdown:
			processSystemEvent(rec)
		case auditor.RecordTypeServiceStart, auditor.RecordTypeServiceStop:
			processService(rec)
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

func processAVC(rec *auditor.Record) {
	model := rec.EventModel().(auditor.AVCModel)
	fmt.Printf("   ├─ [AVC] SELinux Access Decision\n")
	fmt.Printf("   │    Process:  PID=%s Comm=%s\n", model.PID(), model.Comm())
	fmt.Printf("   │    Source:   %s\n", model.Scontext())
	fmt.Printf("   │    Target:   %s\n", model.Tcontext())
	fmt.Printf("   │    Class:    %s\n", model.Tclass())
	if model.Denied() != "" {
		fmt.Printf("   │    Denied:   %s\n", model.Denied())
	}
	if model.Granted() != "" {
		fmt.Printf("   │    Granted:  %s\n", model.Granted())
	}
}

func processSockaddr(rec *auditor.Record) {
	model := rec.EventModel().(auditor.SockadrModel)
	fmt.Printf("   ├─ [SOCKADDR] %s\n", model.Saddr())
}

func processUserAuth(rec *auditor.Record) {
	model := rec.EventModel().(auditor.UserAuthModel)
	fmt.Printf("   ├─ [USER_AUTH]\n")
	fmt.Printf("   │    Account:  %s (UID=%s)\n", model.ACCT(), model.UID())
	fmt.Printf("   │    Exe:      %s\n", model.Exe())
	fmt.Printf("   │    From:     %s@%s\n", model.Terminal(), model.Hostname())
	fmt.Printf("   │    Result:   %s\n", model.Res())
}

func processUserAcct(rec *auditor.Record) {
	model := rec.EventModel().(auditor.UserAcctModel)
	fmt.Printf("   ├─ [USER_ACCT]\n")
	fmt.Printf("   │    Account:  %s (UID=%s)\n", model.ACCT(), model.UID())
	fmt.Printf("   │    Exe:      %s\n", model.Exe())
	fmt.Printf("   │    Result:   %s\n", model.Res())
}

func processUserLogin(rec *auditor.Record) {
	model := rec.EventModel().(auditor.UserLoginModel)
	fmt.Printf("   ├─ [USER_LOGIN]\n")
	fmt.Printf("   │    User:     UID=%s (Session=%s)\n", model.UID(), model.SES())
	fmt.Printf("   │    Process:  PID=%s Exe=%s\n", model.PID(), model.Exe())
	fmt.Printf("   │    From:     %s@%s\n", model.Terminal(), model.Hostname())
	fmt.Printf("   │    Result:   %s\n", model.Res())
}

func processUserCmd(rec *auditor.Record) {
	model := rec.EventModel().(auditor.UserCmdModel)
	fmt.Printf("   ├─ [USER_CMD]\n")
	fmt.Printf("   │    User:     UID=%s (Session=%s)\n", model.UID(), model.SES())
	fmt.Printf("   │    Process:  PID=%s Comm=%s\n", model.PID(), model.Comm())
	fmt.Printf("   │    Command:  %s\n", model.Cmd())
	fmt.Printf("   │    Result:   %s\n", model.Res())
}

func processAnomAbend(rec *auditor.Record) {
	model := rec.EventModel().(auditor.AnomAbendModel)
	fmt.Printf("   ├─ [ANOM_ABEND] Process Crash\n")
	fmt.Printf("   │    Process:  PID=%s Comm=%s\n", model.PID(), model.Comm())
	fmt.Printf("   │    Exe:      %s\n", model.Exe())
	fmt.Printf("   │    User:     UID=%s (Session=%s)\n", model.UID(), model.SES())
	fmt.Printf("   │    Signal:   %s\n", model.Sig())
	fmt.Printf("   │    Result:   %s\n", model.Res())
}

func processTTY(rec *auditor.Record) {
	model := rec.EventModel().(auditor.TTYModel)
	fmt.Printf("   ├─ [TTY]\n")
	fmt.Printf("   │    Process:  PID=%s Comm=%s\n", model.PID(), model.Comm())
	fmt.Printf("   │    User:     UID=%s\n", model.UID())
	fmt.Printf("   │    Data:     %s\n", model.Data())
}

func processConfigChange(rec *auditor.Record) {
	model := rec.EventModel().(auditor.ConfigChangeModel)
	fmt.Printf("   ├─ [CONFIG_CHANGE]\n")
	fmt.Printf("   │    User:     AUID=%s UID=%s\n", model.Auid(), model.UID())
	fmt.Printf("   │    Op:       %s\n", model.Op())
	fmt.Printf("   │    Key:      %s\n", model.Key())
	fmt.Printf("   │    Result:   %s\n", model.Res())
}

func processDaemon(rec *auditor.Record) {
	model := rec.EventModel().(auditor.DaemonModel)
	fmt.Printf("   ├─ [%s]\n", rec.Type)
	fmt.Printf("   │    User:     AUID=%s\n", model.Auid())
	fmt.Printf("   │    Process:  PID=%s\n", model.PID())
	fmt.Printf("   │    Subject:  %s\n", model.Subj())
	fmt.Printf("   │    Result:   %s\n", model.Res())
}

func processSystemEvent(rec *auditor.Record) {
	model := rec.EventModel().(auditor.SystemEventModel)
	fmt.Printf("   ├─ [%s]\n", rec.Type)
	fmt.Printf("   │    Hostname: %s\n", model.Hostname())
	fmt.Printf("   │    Address:  %s\n", model.Addr())
	fmt.Printf("   │    Terminal: %s\n", model.Terminal())
	fmt.Printf("   │    Result:   %s\n", model.Res())
}

func processService(rec *auditor.Record) {
	model := rec.EventModel().(auditor.ServiceModel)
	fmt.Printf("   ├─ [%s]\n", rec.Type)
	fmt.Printf("   │    User:     UID=%s\n", model.UID())
	fmt.Printf("   │    Process:  PID=%s Comm=%s\n", model.PID(), model.Comm())
	fmt.Printf("   │    Unit:     %s\n", model.Unit())
	fmt.Printf("   │    Result:   %s\n", model.Res())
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
