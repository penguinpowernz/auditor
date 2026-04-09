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
