package auditor

import "fmt"

// EventModel returns a strongly-typed interface for accessing this record's
// fields. The returned type depends on the record type:
//
//   - RecordTypeSyscall → SyscallModel
//   - RecordTypePath → PathModel
//   - RecordTypeCWD → CWDModel
//   - RecordTypeExecve → ExecveModel
//   - RecordTypeProcTitle → ProcTitleModel
//   - RecordTypeAVC → AVCModel
//   - RecordTypeSockaddr → SockadrModel
//   - RecordTypeUserAuth → UserAuthModel
//   - RecordTypeUserAcct → UserAcctModel
//   - RecordTypeUserLogin → UserLoginModel
//   - RecordTypeUserCmd → UserCmdModel
//   - RecordTypeAnomAbend → AnomAbendModel
//   - RecordTypeTTY → TTYModel
//   - RecordTypeConfigChange → ConfigChangeModel
//   - RecordTypeDaemonStart/End → DaemonModel
//   - RecordTypeSystemBoot/Shutdown → SystemEventModel
//   - RecordTypeServiceStart/Stop → ServiceModel
//   - others → GenericModel
//
// Type-assert to the specific model interface or use the common interfaces
// (UserGetter, ProcessGetter, PathGetter) that work across multiple types.
//
// Example:
//
//	if rec.Type == RecordTypeSyscall {
//	    model := rec.EventModel().(SyscallModel)
//	    fmt.Printf("UID=%s, Exe=%s\n", model.UID(), model.Exe())
//	}
func (r *Record) EventModel() interface{} {
	switch r.Type {
	case RecordTypeSyscall:
		return &syscallModel{r}
	case RecordTypePath:
		return &pathModel{r}
	case RecordTypeCWD:
		return &cwdModel{r}
	case RecordTypeExecve:
		return &execveModel{r}
	case RecordTypeProctitle:
		return &procTitleModel{r}
	case RecordTypeAVC:
		return &avcModel{r}
	case RecordTypeSockaddr:
		return &sockaddrModel{r}
	case RecordTypeUserAuth:
		return &userAuthModel{r}
	case RecordTypeUserAcct:
		return &userAcctModel{r}
	case RecordTypeUserLogin:
		return &userLoginModel{r}
	case RecordTypeUserCmd:
		return &userCmdModel{r}
	case RecordTypeAnomAbend:
		return &anomAbendModel{r}
	case RecordTypeTTY:
		return &ttyModel{r}
	case RecordTypeConfigChange:
		return &configChangeModel{r}
	case RecordTypeDaemonStart:
		return &daemonStartModel{r}
	case RecordTypeDaemonEnd:
		return &daemonEndModel{r}
	case RecordTypeSystemBoot:
		return &systemBootModel{r}
	case RecordTypeSystemShutdown:
		return &systemShutdownModel{r}
	case RecordTypeServiceStart:
		return &serviceModel{r}
	case RecordTypeServiceStop:
		return &serviceModel{r}
	default:
		return &genericModel{r}
	}
}

// ────────────────────────────────────────────────────────────────────────────
// Common interfaces for field groups
// ────────────────────────────────────────────────────────────────────────────

// UserGetter provides access to user/group identity fields.
// Implemented by SyscallModel and any other record types with uid/gid fields.
type UserGetter interface {
	UID() string
	GID() string
	EUID() string
	EGID() string
	SUID() string
	SGID() string
	FSUID() string
	FSGID() string
}

// ProcessGetter provides access to process-related fields.
// Implemented by SyscallModel.
type ProcessGetter interface {
	PID() string
	PPID() string
	Exe() string
	Comm() string
}

// PathGetter provides access to filesystem path fields.
// Implemented by PathModel.
type PathGetter interface {
	Name() string
	Nametype() string
}

// SessionGetter provides access to session and TTY fields.
// Implemented by SyscallModel.
type SessionGetter interface {
	SES() string
	TTY() string
}

// ────────────────────────────────────────────────────────────────────────────
// Specific model interfaces
// ────────────────────────────────────────────────────────────────────────────

// SyscallModel provides strongly-typed access to SYSCALL record fields.
type SyscallModel interface {
	UserGetter
	ProcessGetter
	SessionGetter

	Syscall() string
	Arch() string
	Success() string
	Exit() string
	A0() string
	A1() string
	A2() string
	A3() string
	Items() string
	Key() string
}

// PathModel provides strongly-typed access to PATH record fields.
type PathModel interface {
	PathGetter

	Item() string
	Inode() string
	Dev() string
	Mode() string
	OUID() string
	OGID() string
	RDEV() string
	Objtype() string
	Cap_fp() string
	Cap_fi() string
	Cap_fe() string
	Cap_fver() string
}

// CWDModel provides access to CWD record fields.
type CWDModel interface {
	CWD() string
}

// ExecveModel provides access to EXECVE record fields (command arguments).
type ExecveModel interface {
	// Argc returns the argument count if present, otherwise "".
	Argc() string
	// Arg returns the nth argument (a0, a1, a2, ...).
	// Returns "" if the argument doesn't exist.
	Arg(n int) string
	// Args returns all arguments as a slice by iterating a0, a1, a2... until
	// an argument is not found.
	Args() []string
}

// ProcTitleModel provides access to PROCTITLE record fields.
type ProcTitleModel interface {
	Proctitle() string
}

// GenericModel provides access to any record's fields via the raw map.
// Use this for record types that don't have a specific model.
type GenericModel interface {
	Field(key string) string
	Fields() map[string]string
}

// AVCModel provides access to SELinux Access Vector Cache (AVC) record fields.
type AVCModel interface {
	Scontext() string   // Source security context
	Tcontext() string   // Target security context
	Tclass() string     // Target class
	Perms() string      // Permissions requested
	PID() string        // Process ID
	Comm() string       // Command name
	Path() string       // Path if present
	Dev() string        // Device
	Ino() string        // Inode
	Denied() string     // Denied permissions
	Granted() string    // Granted permissions
}

// SockadrModel provides access to SOCKADDR record fields.
type SockadrModel interface {
	Saddr() string // Socket address
}

// UserAuthModel provides access to user authentication record fields.
type UserAuthModel interface {
	UserGetter
	SessionGetter

	ACCT() string        // Account name
	Exe() string         // Executable
	Hostname() string    // Hostname
	Addr() string        // Address
	Terminal() string    // Terminal
	Res() string         // Result (success/failed)
}

// UserAcctModel provides access to user account record fields.
type UserAcctModel interface {
	UserGetter
	SessionGetter

	ACCT() string        // Account name
	Exe() string         // Executable
	Hostname() string    // Hostname
	Addr() string        // Address
	Terminal() string    // Terminal
	Res() string         // Result
}

// UserLoginModel provides access to user login record fields.
type UserLoginModel interface {
	UserGetter
	SessionGetter

	PID() string         // Process ID
	Exe() string         // Executable
	Hostname() string    // Hostname
	Addr() string        // Address
	Terminal() string    // Terminal
	Res() string         // Result
}

// UserCmdModel provides access to user command record fields.
type UserCmdModel interface {
	UserGetter
	SessionGetter

	PID() string         // Process ID
	Exe() string         // Executable
	Comm() string        // Command
	Cmd() string         // Full command line
	Terminal() string    // Terminal
	Res() string         // Result
}

// AnomAbendModel provides access to abnormal process termination record fields.
type AnomAbendModel interface {
	UserGetter
	SessionGetter

	PID() string         // Process ID
	Comm() string        // Command
	Exe() string         // Executable
	Sig() string         // Signal number
	Res() string         // Result
}

// TTYModel provides access to TTY record fields (TTY input).
type TTYModel interface {
	UserGetter
	SessionGetter

	PID() string         // Process ID
	Comm() string        // Command
	Data() string        // TTY data
}

// ConfigChangeModel provides access to audit config change record fields.
type ConfigChangeModel interface {
	UserGetter
	SessionGetter

	Auid() string        // Audit user ID
	Op() string          // Operation
	Key() string         // Key
	ListNum() string     // List number
	Res() string         // Result
}

// DaemonModel provides access to daemon lifecycle record fields.
type DaemonModel interface {
	Auid() string        // Audit user ID
	PID() string         // Process ID
	Subj() string        // Subject (SELinux context)
	Res() string         // Result
}

// SystemEventModel provides access to system boot/shutdown record fields.
type SystemEventModel interface {
	Hostname() string    // Hostname
	Addr() string        // Address
	Terminal() string    // Terminal
	Res() string         // Result
}

// ServiceModel provides access to service start/stop record fields.
type ServiceModel interface {
	UserGetter
	SessionGetter

	PID() string         // Process ID
	Comm() string        // Command
	Exe() string         // Executable
	Hostname() string    // Hostname
	Addr() string        // Address
	Terminal() string    // Terminal
	Unit() string        // Systemd unit name
	Res() string         // Result
}

// ────────────────────────────────────────────────────────────────────────────
// Model implementations
// ────────────────────────────────────────────────────────────────────────────

type syscallModel struct{ *Record }

func (m *syscallModel) UID() string     { return m.Fields["uid"] }
func (m *syscallModel) GID() string     { return m.Fields["gid"] }
func (m *syscallModel) EUID() string    { return m.Fields["euid"] }
func (m *syscallModel) EGID() string    { return m.Fields["egid"] }
func (m *syscallModel) SUID() string    { return m.Fields["suid"] }
func (m *syscallModel) SGID() string    { return m.Fields["sgid"] }
func (m *syscallModel) FSUID() string   { return m.Fields["fsuid"] }
func (m *syscallModel) FSGID() string   { return m.Fields["fsgid"] }
func (m *syscallModel) PID() string     { return m.Fields["pid"] }
func (m *syscallModel) PPID() string    { return m.Fields["ppid"] }
func (m *syscallModel) Exe() string     { return m.Fields["exe"] }
func (m *syscallModel) Comm() string    { return m.Fields["comm"] }
func (m *syscallModel) SES() string     { return m.Fields["ses"] }
func (m *syscallModel) TTY() string     { return m.Fields["tty"] }
func (m *syscallModel) Syscall() string { return m.Fields["syscall"] }
func (m *syscallModel) Arch() string    { return m.Fields["arch"] }
func (m *syscallModel) Success() string { return m.Fields["success"] }
func (m *syscallModel) Exit() string    { return m.Fields["exit"] }
func (m *syscallModel) A0() string      { return m.Fields["a0"] }
func (m *syscallModel) A1() string      { return m.Fields["a1"] }
func (m *syscallModel) A2() string      { return m.Fields["a2"] }
func (m *syscallModel) A3() string      { return m.Fields["a3"] }
func (m *syscallModel) Items() string   { return m.Fields["items"] }
func (m *syscallModel) Key() string     { return m.Fields["key"] }

type pathModel struct{ *Record }

func (m *pathModel) Name() string     { return m.Fields["name"] }
func (m *pathModel) Nametype() string { return m.Fields["nametype"] }
func (m *pathModel) Item() string     { return m.Fields["item"] }
func (m *pathModel) Inode() string    { return m.Fields["inode"] }
func (m *pathModel) Dev() string      { return m.Fields["dev"] }
func (m *pathModel) Mode() string     { return m.Fields["mode"] }
func (m *pathModel) OUID() string     { return m.Fields["ouid"] }
func (m *pathModel) OGID() string     { return m.Fields["ogid"] }
func (m *pathModel) RDEV() string     { return m.Fields["rdev"] }
func (m *pathModel) Objtype() string  { return m.Fields["objtype"] }
func (m *pathModel) Cap_fp() string   { return m.Fields["cap_fp"] }
func (m *pathModel) Cap_fi() string   { return m.Fields["cap_fi"] }
func (m *pathModel) Cap_fe() string   { return m.Fields["cap_fe"] }
func (m *pathModel) Cap_fver() string { return m.Fields["cap_fver"] }

type cwdModel struct{ *Record }

func (m *cwdModel) CWD() string { return m.Fields["cwd"] }

type execveModel struct{ *Record }

func (m *execveModel) Argc() string { return m.Fields["argc"] }

func (m *execveModel) Arg(n int) string {
	if n < 0 {
		return ""
	}
	var key string
	if n < 10 {
		key = "a" + string(rune('0'+n))
	} else {
		// For n >= 10, format as a10, a11, etc.
		key = fmt.Sprintf("a%d", n)
	}
	return m.Fields[key]
}

func (m *execveModel) Args() []string {
	var args []string
	for i := 0; ; i++ {
		var key string
		if i < 10 {
			key = "a" + string(rune('0'+i))
		} else {
			key = fmt.Sprintf("a%d", i)
		}
		val, ok := m.Fields[key]
		if !ok {
			break
		}
		args = append(args, val)
	}
	return args
}

type procTitleModel struct{ *Record }

func (m *procTitleModel) Proctitle() string { return m.Fields["proctitle"] }

type genericModel struct{ *Record }

func (m *genericModel) Field(key string) string { return m.Record.Fields[key] }
func (m *genericModel) Fields() map[string]string {
	// Return a copy to prevent external modification
	cp := make(map[string]string, len(m.Record.Fields))
	for k, v := range m.Record.Fields {
		cp[k] = v
	}
	return cp
}

type avcModel struct{ *Record }

func (m *avcModel) Scontext() string { return m.Fields["scontext"] }
func (m *avcModel) Tcontext() string { return m.Fields["tcontext"] }
func (m *avcModel) Tclass() string   { return m.Fields["tclass"] }
func (m *avcModel) Perms() string    { return m.Fields["perms"] }
func (m *avcModel) PID() string      { return m.Fields["pid"] }
func (m *avcModel) Comm() string     { return m.Fields["comm"] }
func (m *avcModel) Path() string     { return m.Fields["path"] }
func (m *avcModel) Dev() string      { return m.Fields["dev"] }
func (m *avcModel) Ino() string      { return m.Fields["ino"] }
func (m *avcModel) Denied() string   { return m.Fields["denied"] }
func (m *avcModel) Granted() string  { return m.Fields["granted"] }

type sockaddrModel struct{ *Record }

func (m *sockaddrModel) Saddr() string { return m.Fields["saddr"] }

type userAuthModel struct{ *Record }

func (m *userAuthModel) UID() string      { return m.Fields["uid"] }
func (m *userAuthModel) GID() string      { return m.Fields["gid"] }
func (m *userAuthModel) EUID() string     { return m.Fields["euid"] }
func (m *userAuthModel) EGID() string     { return m.Fields["egid"] }
func (m *userAuthModel) SUID() string     { return m.Fields["suid"] }
func (m *userAuthModel) SGID() string     { return m.Fields["sgid"] }
func (m *userAuthModel) FSUID() string    { return m.Fields["fsuid"] }
func (m *userAuthModel) FSGID() string    { return m.Fields["fsgid"] }
func (m *userAuthModel) SES() string      { return m.Fields["ses"] }
func (m *userAuthModel) TTY() string      { return m.Fields["tty"] }
func (m *userAuthModel) ACCT() string     { return m.Fields["acct"] }
func (m *userAuthModel) Exe() string      { return m.Fields["exe"] }
func (m *userAuthModel) Hostname() string { return m.Fields["hostname"] }
func (m *userAuthModel) Addr() string     { return m.Fields["addr"] }
func (m *userAuthModel) Terminal() string { return m.Fields["terminal"] }
func (m *userAuthModel) Res() string      { return m.Fields["res"] }

type userAcctModel struct{ *Record }

func (m *userAcctModel) UID() string      { return m.Fields["uid"] }
func (m *userAcctModel) GID() string      { return m.Fields["gid"] }
func (m *userAcctModel) EUID() string     { return m.Fields["euid"] }
func (m *userAcctModel) EGID() string     { return m.Fields["egid"] }
func (m *userAcctModel) SUID() string     { return m.Fields["suid"] }
func (m *userAcctModel) SGID() string     { return m.Fields["sgid"] }
func (m *userAcctModel) FSUID() string    { return m.Fields["fsuid"] }
func (m *userAcctModel) FSGID() string    { return m.Fields["fsgid"] }
func (m *userAcctModel) SES() string      { return m.Fields["ses"] }
func (m *userAcctModel) TTY() string      { return m.Fields["tty"] }
func (m *userAcctModel) ACCT() string     { return m.Fields["acct"] }
func (m *userAcctModel) Exe() string      { return m.Fields["exe"] }
func (m *userAcctModel) Hostname() string { return m.Fields["hostname"] }
func (m *userAcctModel) Addr() string     { return m.Fields["addr"] }
func (m *userAcctModel) Terminal() string { return m.Fields["terminal"] }
func (m *userAcctModel) Res() string      { return m.Fields["res"] }

type userLoginModel struct{ *Record }

func (m *userLoginModel) UID() string      { return m.Fields["uid"] }
func (m *userLoginModel) GID() string      { return m.Fields["gid"] }
func (m *userLoginModel) EUID() string     { return m.Fields["euid"] }
func (m *userLoginModel) EGID() string     { return m.Fields["egid"] }
func (m *userLoginModel) SUID() string     { return m.Fields["suid"] }
func (m *userLoginModel) SGID() string     { return m.Fields["sgid"] }
func (m *userLoginModel) FSUID() string    { return m.Fields["fsuid"] }
func (m *userLoginModel) FSGID() string    { return m.Fields["fsgid"] }
func (m *userLoginModel) SES() string      { return m.Fields["ses"] }
func (m *userLoginModel) TTY() string      { return m.Fields["tty"] }
func (m *userLoginModel) PID() string      { return m.Fields["pid"] }
func (m *userLoginModel) Exe() string      { return m.Fields["exe"] }
func (m *userLoginModel) Hostname() string { return m.Fields["hostname"] }
func (m *userLoginModel) Addr() string     { return m.Fields["addr"] }
func (m *userLoginModel) Terminal() string { return m.Fields["terminal"] }
func (m *userLoginModel) Res() string      { return m.Fields["res"] }

type userCmdModel struct{ *Record }

func (m *userCmdModel) UID() string      { return m.Fields["uid"] }
func (m *userCmdModel) GID() string      { return m.Fields["gid"] }
func (m *userCmdModel) EUID() string     { return m.Fields["euid"] }
func (m *userCmdModel) EGID() string     { return m.Fields["egid"] }
func (m *userCmdModel) SUID() string     { return m.Fields["suid"] }
func (m *userCmdModel) SGID() string     { return m.Fields["sgid"] }
func (m *userCmdModel) FSUID() string    { return m.Fields["fsuid"] }
func (m *userCmdModel) FSGID() string    { return m.Fields["fsgid"] }
func (m *userCmdModel) SES() string      { return m.Fields["ses"] }
func (m *userCmdModel) TTY() string      { return m.Fields["tty"] }
func (m *userCmdModel) PID() string      { return m.Fields["pid"] }
func (m *userCmdModel) Exe() string      { return m.Fields["exe"] }
func (m *userCmdModel) Comm() string     { return m.Fields["comm"] }
func (m *userCmdModel) Cmd() string      { return m.Fields["cmd"] }
func (m *userCmdModel) Terminal() string { return m.Fields["terminal"] }
func (m *userCmdModel) Res() string      { return m.Fields["res"] }

type anomAbendModel struct{ *Record }

func (m *anomAbendModel) UID() string   { return m.Fields["uid"] }
func (m *anomAbendModel) GID() string   { return m.Fields["gid"] }
func (m *anomAbendModel) EUID() string  { return m.Fields["euid"] }
func (m *anomAbendModel) EGID() string  { return m.Fields["egid"] }
func (m *anomAbendModel) SUID() string  { return m.Fields["suid"] }
func (m *anomAbendModel) SGID() string  { return m.Fields["sgid"] }
func (m *anomAbendModel) FSUID() string { return m.Fields["fsuid"] }
func (m *anomAbendModel) FSGID() string { return m.Fields["fsgid"] }
func (m *anomAbendModel) SES() string   { return m.Fields["ses"] }
func (m *anomAbendModel) TTY() string   { return m.Fields["tty"] }
func (m *anomAbendModel) PID() string   { return m.Fields["pid"] }
func (m *anomAbendModel) Comm() string  { return m.Fields["comm"] }
func (m *anomAbendModel) Exe() string   { return m.Fields["exe"] }
func (m *anomAbendModel) Sig() string   { return m.Fields["sig"] }
func (m *anomAbendModel) Res() string   { return m.Fields["res"] }

type ttyModel struct{ *Record }

func (m *ttyModel) UID() string   { return m.Fields["uid"] }
func (m *ttyModel) GID() string   { return m.Fields["gid"] }
func (m *ttyModel) EUID() string  { return m.Fields["euid"] }
func (m *ttyModel) EGID() string  { return m.Fields["egid"] }
func (m *ttyModel) SUID() string  { return m.Fields["suid"] }
func (m *ttyModel) SGID() string  { return m.Fields["sgid"] }
func (m *ttyModel) FSUID() string { return m.Fields["fsuid"] }
func (m *ttyModel) FSGID() string { return m.Fields["fsgid"] }
func (m *ttyModel) SES() string   { return m.Fields["ses"] }
func (m *ttyModel) TTY() string   { return m.Fields["tty"] }
func (m *ttyModel) PID() string   { return m.Fields["pid"] }
func (m *ttyModel) Comm() string  { return m.Fields["comm"] }
func (m *ttyModel) Data() string  { return m.Fields["data"] }

type configChangeModel struct{ *Record }

func (m *configChangeModel) UID() string     { return m.Fields["uid"] }
func (m *configChangeModel) GID() string     { return m.Fields["gid"] }
func (m *configChangeModel) EUID() string    { return m.Fields["euid"] }
func (m *configChangeModel) EGID() string    { return m.Fields["egid"] }
func (m *configChangeModel) SUID() string    { return m.Fields["suid"] }
func (m *configChangeModel) SGID() string    { return m.Fields["sgid"] }
func (m *configChangeModel) FSUID() string   { return m.Fields["fsuid"] }
func (m *configChangeModel) FSGID() string   { return m.Fields["fsgid"] }
func (m *configChangeModel) SES() string     { return m.Fields["ses"] }
func (m *configChangeModel) TTY() string     { return m.Fields["tty"] }
func (m *configChangeModel) Auid() string    { return m.Fields["auid"] }
func (m *configChangeModel) Op() string      { return m.Fields["op"] }
func (m *configChangeModel) Key() string     { return m.Fields["key"] }
func (m *configChangeModel) ListNum() string { return m.Fields["list"] }
func (m *configChangeModel) Res() string     { return m.Fields["res"] }

type daemonStartModel struct{ *Record }

func (m *daemonStartModel) Auid() string { return m.Fields["auid"] }
func (m *daemonStartModel) PID() string  { return m.Fields["pid"] }
func (m *daemonStartModel) Subj() string { return m.Fields["subj"] }
func (m *daemonStartModel) Res() string  { return m.Fields["res"] }

type daemonEndModel struct{ *Record }

func (m *daemonEndModel) Auid() string { return m.Fields["auid"] }
func (m *daemonEndModel) PID() string  { return m.Fields["pid"] }
func (m *daemonEndModel) Subj() string { return m.Fields["subj"] }
func (m *daemonEndModel) Res() string  { return m.Fields["res"] }

type systemBootModel struct{ *Record }

func (m *systemBootModel) Hostname() string { return m.Fields["hostname"] }
func (m *systemBootModel) Addr() string     { return m.Fields["addr"] }
func (m *systemBootModel) Terminal() string { return m.Fields["terminal"] }
func (m *systemBootModel) Res() string      { return m.Fields["res"] }

type systemShutdownModel struct{ *Record }

func (m *systemShutdownModel) Hostname() string { return m.Fields["hostname"] }
func (m *systemShutdownModel) Addr() string     { return m.Fields["addr"] }
func (m *systemShutdownModel) Terminal() string { return m.Fields["terminal"] }
func (m *systemShutdownModel) Res() string      { return m.Fields["res"] }

type serviceModel struct{ *Record }

func (m *serviceModel) UID() string      { return m.Fields["uid"] }
func (m *serviceModel) GID() string      { return m.Fields["gid"] }
func (m *serviceModel) EUID() string     { return m.Fields["euid"] }
func (m *serviceModel) EGID() string     { return m.Fields["egid"] }
func (m *serviceModel) SUID() string     { return m.Fields["suid"] }
func (m *serviceModel) SGID() string     { return m.Fields["sgid"] }
func (m *serviceModel) FSUID() string    { return m.Fields["fsuid"] }
func (m *serviceModel) FSGID() string    { return m.Fields["fsgid"] }
func (m *serviceModel) SES() string      { return m.Fields["ses"] }
func (m *serviceModel) TTY() string      { return m.Fields["tty"] }
func (m *serviceModel) PID() string      { return m.Fields["pid"] }
func (m *serviceModel) Comm() string     { return m.Fields["comm"] }
func (m *serviceModel) Exe() string      { return m.Fields["exe"] }
func (m *serviceModel) Hostname() string { return m.Fields["hostname"] }
func (m *serviceModel) Addr() string     { return m.Fields["addr"] }
func (m *serviceModel) Terminal() string { return m.Fields["terminal"] }
func (m *serviceModel) Unit() string     { return m.Fields["unit"] }
func (m *serviceModel) Res() string      { return m.Fields["res"] }
