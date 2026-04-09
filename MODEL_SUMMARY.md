# Audit Record Models - Summary

This document summarizes the strongly-typed models now available for Linux audit records.

## Supported Record Types

The auditor package now provides dedicated models for 18+ audit record types, covering:

### Core System Call Records
- **SYSCALL** → `SyscallModel`
  - User/Group IDs: UID(), GID(), EUID(), EGID(), SUID(), SGID(), FSUID(), FSGID()
  - Process info: PID(), PPID(), Exe(), Comm()
  - Session: SES(), TTY()
  - Syscall details: Syscall(), Arch(), Success(), Exit()
  - Arguments: A0(), A1(), A2(), A3()
  - Other: Items(), Key()

- **PATH** → `PathModel`
  - Path info: Name(), Nametype(), Item()
  - File details: Inode(), Dev(), Mode(), RDEV(), Objtype()
  - Ownership: OUID(), OGID()
  - Capabilities: Cap_fp(), Cap_fi(), Cap_fe(), Cap_fver()

- **CWD** → `CWDModel`
  - Current working directory: CWD()

- **EXECVE** → `ExecveModel`
  - Command arguments: Args(), Arg(n), Argc()

- **PROCTITLE** → `ProcTitleModel`
  - Process title: Proctitle()

### User Authentication & Authorization
- **USER_AUTH** → `UserAuthModel`
  - Account: ACCT(), UID(), GID()
  - Location: Hostname(), Addr(), Terminal()
  - Process: Exe()
  - Result: Res()
  - Session: SES(), TTY()

- **USER_ACCT** → `UserAcctModel`
  - Same fields as UserAuthModel

- **USER_LOGIN** → `UserLoginModel`
  - User info: UID(), GID()
  - Process: PID(), Exe()
  - Location: Hostname(), Addr(), Terminal()
  - Session: SES(), TTY()
  - Result: Res()

- **USER_CMD** → `UserCmdModel`
  - User: UID(), GID()
  - Process: PID(), Exe(), Comm()
  - Command: Cmd()
  - Terminal: Terminal()
  - Session: SES(), TTY()
  - Result: Res()

### Security & SELinux
- **AVC** → `AVCModel`
  - Security contexts: Scontext(), Tcontext()
  - Access control: Tclass(), Perms(), Denied(), Granted()
  - Process: PID(), Comm()
  - Target: Path(), Dev(), Ino()

### Network & IPC
- **SOCKADDR** → `SockadrModel`
  - Socket address: Saddr()

### System Events & Anomalies
- **ANOM_ABEND** → `AnomAbendModel`
  - Process crash information
  - User: UID(), GID()
  - Process: PID(), Comm(), Exe()
  - Signal: Sig()
  - Session: SES(), TTY()
  - Result: Res()

- **TTY** → `TTYModel`
  - TTY input logging
  - User: UID(), GID()
  - Process: PID(), Comm()
  - Data: Data()
  - Session: SES(), TTY()

- **CONFIG_CHANGE** → `ConfigChangeModel`
  - Audit configuration changes
  - User: Auid(), UID(), GID()
  - Operation: Op(), Key(), ListNum()
  - Session: SES(), TTY()
  - Result: Res()

### Daemon & System Lifecycle
- **DAEMON_START** / **DAEMON_END** → `DaemonModel`
  - Daemon lifecycle events
  - User: Auid()
  - Process: PID()
  - Security: Subj()
  - Result: Res()

- **SYSTEM_BOOT** / **SYSTEM_SHUTDOWN** → `SystemEventModel`
  - System startup/shutdown
  - System: Hostname(), Addr()
  - Terminal: Terminal()
  - Result: Res()

- **SERVICE_START** / **SERVICE_STOP** → `ServiceModel`
  - Systemd service management
  - User: UID(), GID()
  - Process: PID(), Comm(), Exe()
  - Location: Hostname(), Addr(), Terminal()
  - Service: Unit()
  - Session: SES(), TTY()
  - Result: Res()

### Generic Fallback
- **All other types** → `GenericModel`
  - Raw field access: Field(key), Fields()

## Common Interfaces

Models implement common interfaces for shared functionality:

- **UserGetter**: UID(), GID(), EUID(), EGID(), SUID(), SGID(), FSUID(), FSGID()
  - Implemented by: SyscallModel, UserAuthModel, UserAcctModel, UserLoginModel, UserCmdModel, AnomAbendModel, TTYModel, ConfigChangeModel, ServiceModel

- **ProcessGetter**: PID(), PPID(), Exe(), Comm()
  - Implemented by: SyscallModel

- **PathGetter**: Name(), Nametype()
  - Implemented by: PathModel

- **SessionGetter**: SES(), TTY()
  - Implemented by: SyscallModel, UserAuthModel, UserAcctModel, UserLoginModel, UserCmdModel, AnomAbendModel, TTYModel, ConfigChangeModel, ServiceModel

## Usage Examples

### Basic Usage
```go
for _, rec := range event.Records {
    switch rec.Type {
    case auditor.RecordTypeSyscall:
        model := rec.EventModel().(auditor.SyscallModel)
        fmt.Printf("User %s ran %s (PID %s)\n", 
            model.UID(), model.Exe(), model.PID())
    
    case auditor.RecordTypeAVC:
        model := rec.EventModel().(auditor.AVCModel)
        fmt.Printf("SELinux: %s tried to %s on %s\n",
            model.Comm(), model.Denied(), model.Tclass())
    
    case auditor.RecordTypeAnomAbend:
        model := rec.EventModel().(auditor.AnomAbendModel)
        fmt.Printf("Process %s crashed with signal %s\n",
            model.Comm(), model.Sig())
    }
}
```

### Using Common Interfaces
```go
// Process any record with user information
func processUserRecord(rec *auditor.Record) {
    if model, ok := rec.EventModel().(auditor.UserGetter); ok {
        fmt.Printf("UID=%s EUID=%s\n", model.UID(), model.EUID())
    }
}
```

### Fallback to Generic
```go
// Handle unknown record types
model := rec.EventModel().(auditor.GenericModel)
for key, val := range model.Fields() {
    fmt.Printf("%s=%s\n", key, val)
}
```

## Test Coverage

All models have comprehensive test coverage in `models_test.go`:
- Individual model tests for each type
- Interface implementation tests
- Field accessor tests
- Edge case handling

Run tests with:
```bash
go test -v -run Model
```

## Backward Compatibility

- All existing code using `Record.Fields` map continues to work
- The `EventModel()` method is additive
- No breaking changes to the public API
- Generic model provides access to any field not in the typed interface
