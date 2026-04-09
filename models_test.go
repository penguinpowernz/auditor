package auditor

import (
	"testing"
	"time"
)

func TestSyscallModel(t *testing.T) {
	rec := &Record{
		Type:      RecordTypeSyscall,
		EventID:   12345,
		Timestamp: time.Now(),
		Fields: map[string]string{
			"uid":     "1000",
			"gid":     "1000",
			"euid":    "0",
			"egid":    "0",
			"pid":     "12345",
			"ppid":    "12344",
			"exe":     "/usr/bin/ls",
			"comm":    "ls",
			"syscall": "257",
			"arch":    "c000003e",
			"success": "yes",
		},
	}

	model := rec.EventModel().(SyscallModel)

	if got := model.UID(); got != "1000" {
		t.Errorf("UID() = %q, want %q", got, "1000")
	}
	if got := model.GID(); got != "1000" {
		t.Errorf("GID() = %q, want %q", got, "1000")
	}
	if got := model.EUID(); got != "0" {
		t.Errorf("EUID() = %q, want %q", got, "0")
	}
	if got := model.PID(); got != "12345" {
		t.Errorf("PID() = %q, want %q", got, "12345")
	}
	if got := model.Exe(); got != "/usr/bin/ls" {
		t.Errorf("Exe() = %q, want %q", got, "/usr/bin/ls")
	}
	if got := model.Syscall(); got != "257" {
		t.Errorf("Syscall() = %q, want %q", got, "257")
	}
}

func TestPathModel(t *testing.T) {
	rec := &Record{
		Type:      RecordTypePath,
		EventID:   12345,
		Timestamp: time.Now(),
		Fields: map[string]string{
			"name":     "/etc/passwd",
			"nametype": "NORMAL",
			"item":     "0",
			"inode":    "8915725",
			"mode":     "0100644",
			"ouid":     "0",
			"ogid":     "0",
		},
	}

	model := rec.EventModel().(PathModel)

	if got := model.Name(); got != "/etc/passwd" {
		t.Errorf("Name() = %q, want %q", got, "/etc/passwd")
	}
	if got := model.Nametype(); got != "NORMAL" {
		t.Errorf("Nametype() = %q, want %q", got, "NORMAL")
	}
	if got := model.OUID(); got != "0" {
		t.Errorf("OUID() = %q, want %q", got, "0")
	}
	if got := model.Mode(); got != "0100644" {
		t.Errorf("Mode() = %q, want %q", got, "0100644")
	}
}

func TestCWDModel(t *testing.T) {
	rec := &Record{
		Type:      RecordTypeCWD,
		EventID:   12345,
		Timestamp: time.Now(),
		Fields: map[string]string{
			"cwd": "/home/user",
		},
	}

	model := rec.EventModel().(CWDModel)

	if got := model.CWD(); got != "/home/user" {
		t.Errorf("CWD() = %q, want %q", got, "/home/user")
	}
}

func TestExecveModel(t *testing.T) {
	rec := &Record{
		Type:      RecordTypeExecve,
		EventID:   12345,
		Timestamp: time.Now(),
		Fields: map[string]string{
			"argc": "3",
			"a0":   "ls",
			"a1":   "-la",
			"a2":   "/tmp",
		},
	}

	model := rec.EventModel().(ExecveModel)

	if got := model.Argc(); got != "3" {
		t.Errorf("Argc() = %q, want %q", got, "3")
	}
	if got := model.Arg(0); got != "ls" {
		t.Errorf("Arg(0) = %q, want %q", got, "ls")
	}
	if got := model.Arg(1); got != "-la" {
		t.Errorf("Arg(1) = %q, want %q", got, "-la")
	}
	if got := model.Arg(2); got != "/tmp" {
		t.Errorf("Arg(2) = %q, want %q", got, "/tmp")
	}
	if got := model.Arg(3); got != "" {
		t.Errorf("Arg(3) = %q, want %q", got, "")
	}

	args := model.Args()
	want := []string{"ls", "-la", "/tmp"}
	if len(args) != len(want) {
		t.Fatalf("Args() returned %d args, want %d", len(args), len(want))
	}
	for i := range args {
		if args[i] != want[i] {
			t.Errorf("Args()[%d] = %q, want %q", i, args[i], want[i])
		}
	}
}

func TestExecveModelManyArgs(t *testing.T) {
	// Test with more than 10 arguments to verify a10, a11, etc. work
	rec := &Record{
		Type:      RecordTypeExecve,
		EventID:   12345,
		Timestamp: time.Now(),
		Fields: map[string]string{
			"a0":  "cmd",
			"a1":  "arg1",
			"a2":  "arg2",
			"a3":  "arg3",
			"a4":  "arg4",
			"a5":  "arg5",
			"a6":  "arg6",
			"a7":  "arg7",
			"a8":  "arg8",
			"a9":  "arg9",
			"a10": "arg10",
			"a11": "arg11",
			"a12": "arg12",
		},
	}

	model := rec.EventModel().(ExecveModel)

	if got := model.Arg(10); got != "arg10" {
		t.Errorf("Arg(10) = %q, want %q", got, "arg10")
	}
	if got := model.Arg(11); got != "arg11" {
		t.Errorf("Arg(11) = %q, want %q", got, "arg11")
	}
	if got := model.Arg(12); got != "arg12" {
		t.Errorf("Arg(12) = %q, want %q", got, "arg12")
	}

	args := model.Args()
	if len(args) != 13 {
		t.Fatalf("Args() returned %d args, want 13", len(args))
	}
	if args[10] != "arg10" {
		t.Errorf("Args()[10] = %q, want %q", args[10], "arg10")
	}
}

func TestProctitleModel(t *testing.T) {
	rec := &Record{
		Type:      RecordTypeProctitle,
		EventID:   12345,
		Timestamp: time.Now(),
		Fields: map[string]string{
			"proctitle": "/usr/bin/python3 /usr/share/apport/apport",
		},
	}

	model := rec.EventModel().(ProcTitleModel)

	if got := model.Proctitle(); got != "/usr/bin/python3 /usr/share/apport/apport" {
		t.Errorf("Proctitle() = %q, want %q", got, "/usr/bin/python3 /usr/share/apport/apport")
	}
}

func TestGenericModel(t *testing.T) {
	rec := &Record{
		Type:      RecordType("CUSTOM_TYPE"),
		EventID:   12345,
		Timestamp: time.Now(),
		Fields: map[string]string{
			"field1": "value1",
			"field2": "value2",
		},
	}

	model := rec.EventModel().(GenericModel)

	if got := model.Field("field1"); got != "value1" {
		t.Errorf("Field(%q) = %q, want %q", "field1", got, "value1")
	}
	if got := model.Field("nonexistent"); got != "" {
		t.Errorf("Field(%q) = %q, want %q", "nonexistent", got, "")
	}

	fields := model.Fields()
	if len(fields) != 2 {
		t.Errorf("Fields() returned %d fields, want 2", len(fields))
	}
	if fields["field1"] != "value1" {
		t.Errorf("Fields()[%q] = %q, want %q", "field1", fields["field1"], "value1")
	}

	// Verify it's a copy, not the original map
	fields["field3"] = "value3"
	if model.Field("field3") != "" {
		t.Error("Modifying Fields() result affected the underlying record")
	}
}

func TestUserGetterInterface(t *testing.T) {
	rec := &Record{
		Type:      RecordTypeSyscall,
		EventID:   12345,
		Timestamp: time.Now(),
		Fields: map[string]string{
			"uid":  "1000",
			"gid":  "1000",
			"euid": "0",
			"egid": "0",
		},
	}

	// Test that SyscallModel implements UserGetter
	var userGetter UserGetter = rec.EventModel().(SyscallModel)

	if got := userGetter.UID(); got != "1000" {
		t.Errorf("UID() = %q, want %q", got, "1000")
	}
	if got := userGetter.EUID(); got != "0" {
		t.Errorf("EUID() = %q, want %q", got, "0")
	}
}

func TestProcessGetterInterface(t *testing.T) {
	rec := &Record{
		Type:      RecordTypeSyscall,
		EventID:   12345,
		Timestamp: time.Now(),
		Fields: map[string]string{
			"pid":  "12345",
			"ppid": "1",
			"exe":  "/bin/bash",
			"comm": "bash",
		},
	}

	// Test that SyscallModel implements ProcessGetter
	var procGetter ProcessGetter = rec.EventModel().(SyscallModel)

	if got := procGetter.PID(); got != "12345" {
		t.Errorf("PID() = %q, want %q", got, "12345")
	}
	if got := procGetter.Exe(); got != "/bin/bash" {
		t.Errorf("Exe() = %q, want %q", got, "/bin/bash")
	}
}

func TestPathGetterInterface(t *testing.T) {
	rec := &Record{
		Type:      RecordTypePath,
		EventID:   12345,
		Timestamp: time.Now(),
		Fields: map[string]string{
			"name":     "/etc/passwd",
			"nametype": "NORMAL",
		},
	}

	// Test that PathModel implements PathGetter
	var pathGetter PathGetter = rec.EventModel().(PathModel)

	if got := pathGetter.Name(); got != "/etc/passwd" {
		t.Errorf("Name() = %q, want %q", got, "/etc/passwd")
	}
	if got := pathGetter.Nametype(); got != "NORMAL" {
		t.Errorf("Nametype() = %q, want %q", got, "NORMAL")
	}
}

func TestAnomAbendModel(t *testing.T) {
	rec := &Record{
		Type:      RecordTypeAnomAbend,
		EventID:   329878,
		Timestamp: time.Now(),
		Fields: map[string]string{
			"auid": "1000",
			"uid":  "1000",
			"gid":  "1000",
			"ses":  "5",
			"pid":  "2850162",
			"comm": "workrave",
			"exe":  "/usr/bin/workrave",
			"sig":  "11",
			"res":  "1",
		},
	}

	model := rec.EventModel().(AnomAbendModel)

	if got := model.UID(); got != "1000" {
		t.Errorf("UID() = %q, want %q", got, "1000")
	}
	if got := model.PID(); got != "2850162" {
		t.Errorf("PID() = %q, want %q", got, "2850162")
	}
	if got := model.Comm(); got != "workrave" {
		t.Errorf("Comm() = %q, want %q", got, "workrave")
	}
	if got := model.Exe(); got != "/usr/bin/workrave" {
		t.Errorf("Exe() = %q, want %q", got, "/usr/bin/workrave")
	}
	if got := model.Sig(); got != "11" {
		t.Errorf("Sig() = %q, want %q", got, "11")
	}
	if got := model.Res(); got != "1" {
		t.Errorf("Res() = %q, want %q", got, "1")
	}
}

func TestAVCModel(t *testing.T) {
	rec := &Record{
		Type:      RecordTypeAVC,
		EventID:   12345,
		Timestamp: time.Now(),
		Fields: map[string]string{
			"scontext": "system_u:system_r:httpd_t:s0",
			"tcontext": "system_u:object_r:httpd_sys_content_t:s0",
			"tclass":   "file",
			"perms":    "read",
			"pid":      "1234",
			"comm":     "httpd",
			"denied":   "write",
		},
	}

	model := rec.EventModel().(AVCModel)

	if got := model.Scontext(); got != "system_u:system_r:httpd_t:s0" {
		t.Errorf("Scontext() = %q, want %q", got, "system_u:system_r:httpd_t:s0")
	}
	if got := model.Tclass(); got != "file" {
		t.Errorf("Tclass() = %q, want %q", got, "file")
	}
	if got := model.Comm(); got != "httpd" {
		t.Errorf("Comm() = %q, want %q", got, "httpd")
	}
}

func TestSockadrModel(t *testing.T) {
	rec := &Record{
		Type:      RecordTypeSockaddr,
		EventID:   12345,
		Timestamp: time.Now(),
		Fields: map[string]string{
			"saddr": "02001F907F0000010000000000000000",
		},
	}

	model := rec.EventModel().(SockadrModel)

	if got := model.Saddr(); got != "02001F907F0000010000000000000000" {
		t.Errorf("Saddr() = %q, want %q", got, "02001F907F0000010000000000000000")
	}
}

func TestUserAuthModel(t *testing.T) {
	rec := &Record{
		Type:      RecordTypeUserAuth,
		EventID:   12345,
		Timestamp: time.Now(),
		Fields: map[string]string{
			"uid":      "1000",
			"acct":     "user",
			"exe":      "/usr/bin/sudo",
			"hostname": "localhost",
			"addr":     "192.168.1.100",
			"terminal": "pts/0",
			"res":      "success",
		},
	}

	model := rec.EventModel().(UserAuthModel)

	if got := model.UID(); got != "1000" {
		t.Errorf("UID() = %q, want %q", got, "1000")
	}
	if got := model.ACCT(); got != "user" {
		t.Errorf("ACCT() = %q, want %q", got, "user")
	}
	if got := model.Exe(); got != "/usr/bin/sudo" {
		t.Errorf("Exe() = %q, want %q", got, "/usr/bin/sudo")
	}
	if got := model.Res(); got != "success" {
		t.Errorf("Res() = %q, want %q", got, "success")
	}
}

func TestUserCmdModel(t *testing.T) {
	rec := &Record{
		Type:      RecordTypeUserCmd,
		EventID:   12345,
		Timestamp: time.Now(),
		Fields: map[string]string{
			"uid":  "1000",
			"pid":  "12345",
			"exe":  "/usr/bin/sudo",
			"comm": "sudo",
			"cmd":  "apt-get update",
			"res":  "success",
		},
	}

	model := rec.EventModel().(UserCmdModel)

	if got := model.UID(); got != "1000" {
		t.Errorf("UID() = %q, want %q", got, "1000")
	}
	if got := model.PID(); got != "12345" {
		t.Errorf("PID() = %q, want %q", got, "12345")
	}
	if got := model.Cmd(); got != "apt-get update" {
		t.Errorf("Cmd() = %q, want %q", got, "apt-get update")
	}
}

func TestTTYModel(t *testing.T) {
	rec := &Record{
		Type:      RecordTypeTTY,
		EventID:   12345,
		Timestamp: time.Now(),
		Fields: map[string]string{
			"uid":  "0",
			"pid":  "1234",
			"comm": "bash",
			"data": "ls -la",
		},
	}

	model := rec.EventModel().(TTYModel)

	if got := model.UID(); got != "0" {
		t.Errorf("UID() = %q, want %q", got, "0")
	}
	if got := model.Data(); got != "ls -la" {
		t.Errorf("Data() = %q, want %q", got, "ls -la")
	}
}

func TestConfigChangeModel(t *testing.T) {
	rec := &Record{
		Type:      RecordTypeConfigChange,
		EventID:   12345,
		Timestamp: time.Now(),
		Fields: map[string]string{
			"auid": "1000",
			"op":   "add_rule",
			"key":  "sshd_config",
			"list": "4",
			"res":  "1",
		},
	}

	model := rec.EventModel().(ConfigChangeModel)

	if got := model.Auid(); got != "1000" {
		t.Errorf("Auid() = %q, want %q", got, "1000")
	}
	if got := model.Op(); got != "add_rule" {
		t.Errorf("Op() = %q, want %q", got, "add_rule")
	}
	if got := model.Key(); got != "sshd_config" {
		t.Errorf("Key() = %q, want %q", got, "sshd_config")
	}
}

func TestDaemonModel(t *testing.T) {
	rec := &Record{
		Type:      RecordTypeDaemonStart,
		EventID:   12345,
		Timestamp: time.Now(),
		Fields: map[string]string{
			"auid": "0",
			"pid":  "1",
			"subj": "system_u:system_r:auditd_t:s0",
			"res":  "success",
		},
	}

	model := rec.EventModel().(DaemonModel)

	if got := model.Auid(); got != "0" {
		t.Errorf("Auid() = %q, want %q", got, "0")
	}
	if got := model.PID(); got != "1" {
		t.Errorf("PID() = %q, want %q", got, "1")
	}
	if got := model.Res(); got != "success" {
		t.Errorf("Res() = %q, want %q", got, "success")
	}
}

func TestSystemEventModel(t *testing.T) {
	rec := &Record{
		Type:      RecordTypeSystemBoot,
		EventID:   12345,
		Timestamp: time.Now(),
		Fields: map[string]string{
			"hostname": "server1",
			"addr":     "192.168.1.10",
			"terminal": "tty1",
			"res":      "success",
		},
	}

	model := rec.EventModel().(SystemEventModel)

	if got := model.Hostname(); got != "server1" {
		t.Errorf("Hostname() = %q, want %q", got, "server1")
	}
	if got := model.Res(); got != "success" {
		t.Errorf("Res() = %q, want %q", got, "success")
	}
}

func TestServiceModel(t *testing.T) {
	rec := &Record{
		Type:      RecordTypeServiceStart,
		EventID:   12345,
		Timestamp: time.Now(),
		Fields: map[string]string{
			"uid":  "0",
			"pid":  "1234",
			"comm": "systemd",
			"exe":  "/usr/lib/systemd/systemd",
			"unit": "nginx.service",
			"res":  "success",
		},
	}

	model := rec.EventModel().(ServiceModel)

	if got := model.UID(); got != "0" {
		t.Errorf("UID() = %q, want %q", got, "0")
	}
	if got := model.Unit(); got != "nginx.service" {
		t.Errorf("Unit() = %q, want %q", got, "nginx.service")
	}
	if got := model.Res(); got != "success" {
		t.Errorf("Res() = %q, want %q", got, "success")
	}
}
