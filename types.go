// Package auditor reads and parses Linux audit log files, grouping individual
// records into complete Events by their kernel-assigned event ID.
//
// Multiple concurrent subscribers are supported via [Tailer.Subscribe].
// Each subscriber receives every event independently via its own channel.
// Events are filtered with [Filter], which applies AND-combined glob patterns
// across any record fields.
package auditor

import (
	"time"
)

// RecordType is the audit record type token that appears as type=XXX at the
// start of every line in the audit log.
type RecordType string

const (
	// ── Kernel event records (1300–1399) ────────────────────────────────────────
	// These are emitted directly by the kernel for syscall and related activity.

	// RecordTypeSyscall is emitted for every intercepted system call.
	// It is the primary record type — almost all audit rules produce one.
	RecordTypeSyscall RecordType = "SYSCALL"

	// RecordTypePath is emitted alongside SYSCALL for every filesystem path
	// involved in the call (source, destination, parent directory, etc.).
	// A single SYSCALL can produce multiple PATH records (item=0, item=1…).
	RecordTypePath RecordType = "PATH"

	// RecordTypeIPC records inter-process communication object access.
	RecordTypeIPC RecordType = "IPC"

	// RecordTypeSocketcall records the arguments to a socket syscall.
	RecordTypeSocketcall RecordType = "SOCKETCALL"

	// RecordTypeConfigChange records a change to the audit system configuration.
	RecordTypeConfigChange RecordType = "CONFIG_CHANGE"

	// RecordTypeSockaddr records the socket address copied as a syscall argument.
	RecordTypeSockaddr RecordType = "SOCKADDR"

	// RecordTypeCWD records the working directory of the process at the time
	// of the syscall. Combined with a relative PATH it gives the full location.
	RecordTypeCWD RecordType = "CWD"

	// RecordTypeExecve records the arguments passed to an execve syscall.
	// Supplements SYSCALL — argv[0] onward appear as a0, a1, … fields.
	RecordTypeExecve RecordType = "EXECVE"

	// RecordTypeIPCSetPerm records an IPC object permission change.
	RecordTypeIPCSetPerm RecordType = "IPC_SET_PERM"

	// RecordTypeMQOpen records a POSIX message queue open operation.
	RecordTypeMQOpen RecordType = "MQ_OPEN"

	// RecordTypeMQSendrecv records a POSIX message queue send or receive.
	RecordTypeMQSendrecv RecordType = "MQ_SENDRECV"

	// RecordTypeMQNotify records a POSIX message queue notification change.
	RecordTypeMQNotify RecordType = "MQ_NOTIFY"

	// RecordTypeMQGetsetattr records a POSIX message queue attribute get/set.
	RecordTypeMQGetsetattr RecordType = "MQ_GETSETATTR"

	// RecordTypeKernelOther records miscellaneous kernel events not covered
	// by a more specific type.
	RecordTypeKernelOther RecordType = "KERNEL_OTHER"

	// RecordTypeFDPair records a pair of file descriptors created by pipe(2)
	// or socketpair(2).
	RecordTypeFDPair RecordType = "FD_PAIR"

	// RecordTypeObjPid records the target process ID for signal or ptrace
	// operations.
	RecordTypeObjPid RecordType = "OBJ_PID"

	// RecordTypeTTY records TTY input sent to an administrative process.
	RecordTypeTTY RecordType = "TTY"

	// RecordTypeEOE marks the end of a multi-record event. Written by auditd,
	// not the kernel. Use it to detect complete event boundaries in raw streams.
	RecordTypeEOE RecordType = "EOE"

	// RecordTypeBprmFcaps records the file capabilities evaluated when a new
	// program image is loaded via execve.
	RecordTypeBprmFcaps RecordType = "BPRM_FCAPS"

	// RecordTypeCapset records a capability set change on a process.
	RecordTypeCapset RecordType = "CAPSET"

	// RecordTypeMmap records a memory-map operation (mmap2 syscall).
	RecordTypeMmap RecordType = "MMAP"

	// RecordTypeNetfilterPkt records a packet traversing a netfilter hook
	// (e.g. iptables DROP/ACCEPT decisions).
	RecordTypeNetfilterPkt RecordType = "NETFILTER_PKT"

	// RecordTypeNetfilterCfg records a netfilter/iptables/nftables configuration
	// change (rule add/delete/flush).
	RecordTypeNetfilterCfg RecordType = "NETFILTER_CFG"

	// RecordTypeSeccomp records a seccomp filter event — a syscall was allowed,
	// killed, or trapped by a seccomp BPF filter.
	RecordTypeSeccomp RecordType = "SECCOMP"

	// RecordTypeProctitle records the full command line (argv) of the process,
	// hex-encoded because argv can contain arbitrary bytes. This package
	// automatically decodes it; null separators between arguments become spaces.
	RecordTypeProctitle RecordType = "PROCTITLE"

	// RecordTypeFeatureChange records a change to a kernel audit feature flag.
	RecordTypeFeatureChange RecordType = "FEATURE_CHANGE"

	// RecordTypeReplace records an auditd daemon replacement/restart event.
	RecordTypeReplace RecordType = "REPLACE"

	// RecordTypeKernModule records a kernel module load or unload event.
	RecordTypeKernModule RecordType = "KERN_MODULE"

	// RecordTypeFanotify records a fanotify file-access notification event.
	RecordTypeFanotify RecordType = "FANOTIFY"

	// RecordTypeBPF records a BPF program load or unload (kernel ≥ 5.0).
	RecordTypeBPF RecordType = "BPF"

	// RecordTypeEventListener records a process joining or leaving the audit
	// multicast socket (kernel ≥ 5.0).
	RecordTypeEventListener RecordType = "EVENT_LISTENER"

	// RecordTypeUringop records an io_uring operation (kernel ≥ 5.0).
	RecordTypeUringop RecordType = "URINGOP"

	// RecordTypeOpenat2 records the open_how flags argument to openat2(2)
	// (kernel ≥ 5.0).
	RecordTypeOpenat2 RecordType = "OPENAT2"

	// RecordTypeDMCtrl records a Device Mapper target control operation.
	RecordTypeDMCtrl RecordType = "DM_CTRL"

	// RecordTypeDMEvent records a Device Mapper event.
	RecordTypeDMEvent RecordType = "DM_EVENT"

	// ── Kernel crypto records (1600–1699) ────────────────────────────────────────

	// RecordTypeCryptoTestUser is emitted for crypto self-test results.
	RecordTypeCryptoTestUser RecordType = "CRYPTO_TEST_USER"

	// RecordTypeCryptoParamChange records a cryptographic parameter change.
	RecordTypeCryptoParamChange RecordType = "CRYPTO_PARAM_CHANGE_USER"

	// RecordTypeCryptoLogin records a login as a crypto officer.
	RecordTypeCryptoLogin RecordType = "CRYPTO_LOGIN"

	// RecordTypeCryptoLogout records a logout from a crypto officer session.
	RecordTypeCryptoLogout RecordType = "CRYPTO_LOGOUT"

	// RecordTypeCryptoKey records a crypto key creation, deletion, or negotiation.
	RecordTypeCryptoKey RecordType = "CRYPTO_KEY_USER"

	// RecordTypeCryptoFailure records a crypto operation failure (decrypt,
	// encrypt, or random number generation).
	RecordTypeCryptoFailure RecordType = "CRYPTO_FAILURE_USER"

	// RecordTypeCryptoReplay records a detected cryptographic replay attack.
	RecordTypeCryptoReplay RecordType = "CRYPTO_REPLAY_USER"

	// RecordTypeCryptoSession records TLS session establishment parameters.
	RecordTypeCryptoSession RecordType = "CRYPTO_SESSION"

	// RecordTypeCryptoIKESA records IKE Security Association parameters.
	RecordTypeCryptoIKESA RecordType = "CRYPTO_IKE_SA"

	// RecordTypeCryptoIPsecSA records IPsec Security Association parameters.
	RecordTypeCryptoIPsecSA RecordType = "CRYPTO_IPSEC_SA"

	// ── Kernel anomaly records (1700–1799) ───────────────────────────────────────

	// RecordTypeAnomPromiscuous records detection of a network interface being
	// placed into promiscuous mode.
	RecordTypeAnomPromiscuous RecordType = "ANOM_PROMISCUOUS"

	// RecordTypeAnomAbend is written when a process terminates abnormally
	// (e.g. signal 11 SIGSEGV, signal 6 SIGABRT). The process is already dead
	// when this record is written.
	RecordTypeAnomAbend RecordType = "ANOM_ABEND"

	// RecordTypeAnomCreat records a suspicious file creation (kernel ≥ 5.0).
	RecordTypeAnomCreat RecordType = "ANOM_CREAT"

	// ── SELinux / MAC records (1400–1499) ────────────────────────────────────────

	// RecordTypeAVC records a SELinux Access Vector Cache decision (grant or
	// deny). This is the primary SELinux enforcement record.
	RecordTypeAVC RecordType = "AVC"

	// RecordTypeSelinuxErr records a SELinux internal error.
	RecordTypeSelinuxErr RecordType = "SELINUX_ERR"

	// RecordTypeAVCPath records the filesystem path associated with an AVC event.
	RecordTypeAVCPath RecordType = "AVC_PATH"

	// RecordTypeMacPolicyLoad records a MAC policy file being loaded.
	RecordTypeMacPolicyLoad RecordType = "MAC_POLICY_LOAD"

	// RecordTypeMacStatus records a MAC enforcement status change
	// (enforcing ↔ permissive).
	RecordTypeMacStatus RecordType = "MAC_STATUS"

	// RecordTypeMacConfigChange records a change to MAC configuration.
	RecordTypeMacConfigChange RecordType = "MAC_CONFIG_CHANGE"

	// RecordTypeMacUnlblAllow records a MAC unlabeled traffic allowance change.
	RecordTypeMacUnlblAllow RecordType = "MAC_UNLBL_ALLOW"

	// RecordTypeMacCIPSOv4Add records a CIPSO IPv4 mapping being added.
	RecordTypeMacCIPSOv4Add RecordType = "MAC_CIPSOV4_ADD"

	// RecordTypeMacCIPSOv4Del records a CIPSO IPv4 mapping being deleted.
	RecordTypeMacCIPSOv4Del RecordType = "MAC_CIPSOV4_DEL"

	// RecordTypeMacMapAdd records a MAC network address mapping being added.
	RecordTypeMacMapAdd RecordType = "MAC_MAP_ADD"

	// RecordTypeMacMapDel records a MAC network address mapping being deleted.
	RecordTypeMacMapDel RecordType = "MAC_MAP_DEL"

	// RecordTypeMacIPsecAddSA records an IPsec Security Association being added
	// to the MAC policy.
	RecordTypeMacIPsecAddSA RecordType = "MAC_IPSEC_ADDSA"

	// RecordTypeMacIPsecDelSA records an IPsec Security Association being
	// deleted from the MAC policy.
	RecordTypeMacIPsecDelSA RecordType = "MAC_IPSEC_DELSA"

	// RecordTypeMacIPsecAddSPD records an IPsec Security Policy Database entry
	// being added.
	RecordTypeMacIPsecAddSPD RecordType = "MAC_IPSEC_ADDSPD"

	// RecordTypeMacIPsecDelSPD records an IPsec Security Policy Database entry
	// being deleted.
	RecordTypeMacIPsecDelSPD RecordType = "MAC_IPSEC_DELSPD"

	// RecordTypeMacIPsecEvent records a generic IPsec event.
	RecordTypeMacIPsecEvent RecordType = "MAC_IPSEC_EVENT"

	// RecordTypeMacUnlblStcAdd records a static unlabeled network address being
	// added to the MAC policy.
	RecordTypeMacUnlblStcAdd RecordType = "MAC_UNLBL_STCADD"

	// RecordTypeMacUnlblStcDel records a static unlabeled network address being
	// deleted from the MAC policy.
	RecordTypeMacUnlblStcDel RecordType = "MAC_UNLBL_STCDEL"

	// ── AppArmor records (1500–1599) ─────────────────────────────────────────────

	// RecordTypeAppArmorAudit records an AppArmor audit-mode event.
	RecordTypeAppArmorAudit RecordType = "APPARMOR_AUDIT"

	// RecordTypeAppArmorAllowed records an AppArmor access that was allowed.
	RecordTypeAppArmorAllowed RecordType = "APPARMOR_ALLOWED"

	// RecordTypeAppArmorDenied records an AppArmor access that was denied.
	RecordTypeAppArmorDenied RecordType = "APPARMOR_DENIED"

	// RecordTypeAppArmorHint records an AppArmor hint (informational, not
	// enforced).
	RecordTypeAppArmorHint RecordType = "APPARMOR_HINT"

	// RecordTypeAppArmorStatus records an AppArmor policy status change.
	RecordTypeAppArmorStatus RecordType = "APPARMOR_STATUS"

	// RecordTypeAppArmorError records an AppArmor internal error.
	RecordTypeAppArmorError RecordType = "APPARMOR_ERROR"

	// RecordTypeAppArmorKill records an AppArmor-initiated process kill.
	RecordTypeAppArmorKill RecordType = "APPARMOR_KILL"

	// ── Integrity records (1800–1899) ────────────────────────────────────────────

	// RecordTypeIntegrityData records an IMA/EVM data integrity verification
	// result.
	RecordTypeIntegrityData RecordType = "INTEGRITY_DATA"

	// RecordTypeIntegrityMetadata records an IMA/EVM metadata integrity
	// verification result.
	RecordTypeIntegrityMetadata RecordType = "INTEGRITY_METADATA"

	// RecordTypeIntegrityStatus records the IMA/EVM enable status.
	RecordTypeIntegrityStatus RecordType = "INTEGRITY_STATUS"

	// RecordTypeIntegrityHash records an IMA/EVM hash value.
	RecordTypeIntegrityHash RecordType = "INTEGRITY_HASH"

	// RecordTypeIntegrityPCR records a TPM PCR invalidation message.
	RecordTypeIntegrityPCR RecordType = "INTEGRITY_PCR"

	// RecordTypeIntegrityRule records an IMA/EVM policy rule.
	RecordTypeIntegrityRule RecordType = "INTEGRITY_RULE"

	// RecordTypeIntegrityEVMXattr records a new EVM-covered extended attribute.
	RecordTypeIntegrityEVMXattr RecordType = "INTEGRITY_EVM_XATTR"

	// RecordTypeIntegrityPolicyRule records an integrity policy rule evaluation.
	RecordTypeIntegrityPolicyRule RecordType = "INTEGRITY_POLICY_RULE"

	// ── User-space trusted application records (1100–1199) ───────────────────────
	// These are generated by PAM, sudo, sshd, and other privileged user-space
	// daemons via the audit API rather than directly by the kernel.

	// RecordTypeUserAuth records a user authentication attempt (PAM).
	RecordTypeUserAuth RecordType = "USER_AUTH"

	// RecordTypeUserAcct records a user authorization (account access check).
	RecordTypeUserAcct RecordType = "USER_ACCT"

	// RecordTypeUserMgmt records a user account attribute change.
	RecordTypeUserMgmt RecordType = "USER_MGMT"

	// RecordTypeCredAcq records user credentials being acquired (e.g. PAM
	// session open).
	RecordTypeCredAcq RecordType = "CRED_ACQ"

	// RecordTypeCredDisp records user credentials being disposed (e.g. PAM
	// session close).
	RecordTypeCredDisp RecordType = "CRED_DISP"

	// RecordTypeUserStart records the start of a user session.
	RecordTypeUserStart RecordType = "USER_START"

	// RecordTypeUserEnd records the end of a user session.
	RecordTypeUserEnd RecordType = "USER_END"

	// RecordTypeUserAVC records a user-space SELinux AVC message.
	RecordTypeUserAVC RecordType = "USER_AVC"

	// RecordTypeUserChauthtok records a user password or PIN change.
	RecordTypeUserChauthtok RecordType = "USER_CHAUTHTOK"

	// RecordTypeUserErr records a user account state error.
	RecordTypeUserErr RecordType = "USER_ERR"

	// RecordTypeCredRefr records user credentials being refreshed.
	RecordTypeCredRefr RecordType = "CRED_REFR"

	// RecordTypeUsysConfig records a user-space system configuration change.
	RecordTypeUsysConfig RecordType = "USYS_CONFIG"

	// RecordTypeUserLogin records a successful user login.
	RecordTypeUserLogin RecordType = "USER_LOGIN"

	// RecordTypeUserLogout records a user logout.
	RecordTypeUserLogout RecordType = "USER_LOGOUT"

	// RecordTypeAddUser records a user account being added (useradd).
	RecordTypeAddUser RecordType = "ADD_USER"

	// RecordTypeDelUser records a user account being deleted (userdel).
	RecordTypeDelUser RecordType = "DEL_USER"

	// RecordTypeAddGroup records a group account being added (groupadd).
	RecordTypeAddGroup RecordType = "ADD_GROUP"

	// RecordTypeDelGroup records a group account being deleted (groupdel).
	RecordTypeDelGroup RecordType = "DEL_GROUP"

	// RecordTypeDACCheck records the result of a user-space DAC check.
	RecordTypeDACCheck RecordType = "DAC_CHECK"

	// RecordTypeChgrpID records a user-space group ID change.
	RecordTypeChgrpID RecordType = "CHGRP_ID"

	// RecordTypeTrustedApp records a free-form message from a trusted application.
	RecordTypeTrustedApp RecordType = "TRUSTED_APP"

	// RecordTypeUserSelinuxErr records a SELinux error from user space.
	RecordTypeUserSelinuxErr RecordType = "USER_SELINUX_ERR"

	// RecordTypeUserCmd records a shell command run via sudo or su.
	RecordTypeUserCmd RecordType = "USER_CMD"

	// RecordTypeUserTTY records non-ICANON TTY input meaning.
	RecordTypeUserTTY RecordType = "USER_TTY"

	// RecordTypeChUserID records supplemental data for a user ID change.
	RecordTypeChUserID RecordType = "CHUSER_ID"

	// RecordTypeGrpAuth records authentication against a group password.
	RecordTypeGrpAuth RecordType = "GRP_AUTH"

	// RecordTypeSystemBoot records a system boot event.
	RecordTypeSystemBoot RecordType = "SYSTEM_BOOT"

	// RecordTypeSystemShutdown records a system shutdown event.
	RecordTypeSystemShutdown RecordType = "SYSTEM_SHUTDOWN"

	// RecordTypeSystemRunlevel records a system runlevel change.
	RecordTypeSystemRunlevel RecordType = "SYSTEM_RUNLEVEL"

	// RecordTypeServiceStart records a service (daemon) start.
	RecordTypeServiceStart RecordType = "SERVICE_START"

	// RecordTypeServiceStop records a service (daemon) stop.
	RecordTypeServiceStop RecordType = "SERVICE_STOP"

	// RecordTypeGrpMgmt records a group account attribute modification.
	RecordTypeGrpMgmt RecordType = "GRP_MGMT"

	// RecordTypeGrpChauthtok records a group password or PIN change.
	RecordTypeGrpChauthtok RecordType = "GRP_CHAUTHTOK"

	// RecordTypeMacCheck records the result of a user-space MAC decision check.
	RecordTypeMacCheck RecordType = "MAC_CHECK"

	// RecordTypeAcctLock records a user account being locked by an administrator.
	RecordTypeAcctLock RecordType = "ACCT_LOCK"

	// RecordTypeAcctUnlock records a user account being unlocked by an
	// administrator.
	RecordTypeAcctUnlock RecordType = "ACCT_UNLOCK"

	// RecordTypeUserDevice records a user-space hotplug device change.
	RecordTypeUserDevice RecordType = "USER_DEVICE"

	// RecordTypeSoftwareUpdate records a software package update event.
	RecordTypeSoftwareUpdate RecordType = "SOFTWARE_UPDATE"

	// ── Auditd daemon records (1200–1299) ────────────────────────────────────────

	// RecordTypeDaemonStart records the auditd daemon starting.
	RecordTypeDaemonStart RecordType = "DAEMON_START"

	// RecordTypeDaemonEnd records the auditd daemon stopping cleanly.
	RecordTypeDaemonEnd RecordType = "DAEMON_END"

	// RecordTypeDaemonAbort records the auditd daemon aborting abnormally.
	RecordTypeDaemonAbort RecordType = "DAEMON_ABORT"

	// RecordTypeDaemonConfig records an auditd configuration change.
	RecordTypeDaemonConfig RecordType = "DAEMON_CONFIG"

	// RecordTypeDaemonReconfig records auditd being asked to re-read its config.
	RecordTypeDaemonReconfig RecordType = "DAEMON_RECONFIG"

	// RecordTypeDaemonRotate records auditd being asked to rotate its log files.
	RecordTypeDaemonRotate RecordType = "DAEMON_ROTATE"

	// RecordTypeDaemonResume records auditd being asked to resume logging after
	// a pause.
	RecordTypeDaemonResume RecordType = "DAEMON_RESUME"

	// RecordTypeDaemonAccept records auditd accepting a remote connection.
	RecordTypeDaemonAccept RecordType = "DAEMON_ACCEPT"

	// RecordTypeDaemonClose records auditd closing a remote connection.
	RecordTypeDaemonClose RecordType = "DAEMON_CLOSE"

	// RecordTypeDaemonErr records an auditd internal error.
	RecordTypeDaemonErr RecordType = "DAEMON_ERR"

	// ── User-space anomaly records (2100–2199) ───────────────────────────────────

	// RecordTypeAnomLoginFailures records the failed-login limit being reached.
	RecordTypeAnomLoginFailures RecordType = "ANOM_LOGIN_FAILURES"

	// RecordTypeAnomLoginTime records a login attempted at a prohibited time.
	RecordTypeAnomLoginTime RecordType = "ANOM_LOGIN_TIME"

	// RecordTypeAnomLoginSessions records the maximum concurrent session limit
	// being reached.
	RecordTypeAnomLoginSessions RecordType = "ANOM_LOGIN_SESSIONS"

	// RecordTypeAnomLoginAcct records a login attempted to a watched account.
	RecordTypeAnomLoginAcct RecordType = "ANOM_LOGIN_ACCT"

	// RecordTypeAnomLoginLocation records a login attempted from a forbidden
	// location.
	RecordTypeAnomLoginLocation RecordType = "ANOM_LOGIN_LOCATION"

	// RecordTypeAnomMaxDAC records the maximum DAC failure count being reached.
	RecordTypeAnomMaxDAC RecordType = "ANOM_MAX_DAC"

	// RecordTypeAnomMaxMAC records the maximum MAC failure count being reached.
	RecordTypeAnomMaxMAC RecordType = "ANOM_MAX_MAC"

	// RecordTypeAnomAmtuFail records an AMTU (Abstract Machine Test Utility)
	// failure.
	RecordTypeAnomAmtuFail RecordType = "ANOM_AMTU_FAIL"

	// RecordTypeAnomRbacFail records an RBAC self-test failure.
	RecordTypeAnomRbacFail RecordType = "ANOM_RBAC_FAIL"

	// RecordTypeAnomRbacIntegrityFail records an RBAC file integrity failure.
	RecordTypeAnomRbacIntegrityFail RecordType = "ANOM_RBAC_INTEGRITY_FAIL"

	// RecordTypeAnomCryptoFail records a crypto system self-test failure.
	RecordTypeAnomCryptoFail RecordType = "ANOM_CRYPTO_FAIL"

	// RecordTypeAnomAccessFS records an anomalous access to a file or directory.
	RecordTypeAnomAccessFS RecordType = "ANOM_ACCESS_FS"

	// RecordTypeAnomExec records an anomalous file execution.
	RecordTypeAnomExec RecordType = "ANOM_EXEC"

	// RecordTypeAnomMkExec records a file being made executable anomalously.
	RecordTypeAnomMkExec RecordType = "ANOM_MK_EXEC"

	// RecordTypeAnomAddAcct records an anomalous account addition.
	RecordTypeAnomAddAcct RecordType = "ANOM_ADD_ACCT"

	// RecordTypeAnomDelAcct records an anomalous account deletion.
	RecordTypeAnomDelAcct RecordType = "ANOM_DEL_ACCT"

	// RecordTypeAnomModAcct records an anomalous account modification.
	RecordTypeAnomModAcct RecordType = "ANOM_MOD_ACCT"

	// RecordTypeAnomRootTrans records a user becoming root anomalously.
	RecordTypeAnomRootTrans RecordType = "ANOM_ROOT_TRANS"

	// RecordTypeAnomLoginService records an anomalous service account login.
	RecordTypeAnomLoginService RecordType = "ANOM_LOGIN_SERVICE"

	// RecordTypeAnomLoginRoot records an anomalous root login attempt.
	RecordTypeAnomLoginRoot RecordType = "ANOM_LOGIN_ROOT"

	// RecordTypeAnomOriginFailures records too many failed logins from an origin.
	RecordTypeAnomOriginFailures RecordType = "ANOM_ORIGIN_FAILURES"

	// RecordTypeAnomSession records a bad user session.
	RecordTypeAnomSession RecordType = "ANOM_SESSION"

	// ── User-space response records (2200–2299) ──────────────────────────────────

	// RecordTypeRespAnomaly records an anomaly that was not acted upon.
	RecordTypeRespAnomaly RecordType = "RESP_ANOMALY"

	// RecordTypeRespAlert records an alert email being sent.
	RecordTypeRespAlert RecordType = "RESP_ALERT"

	// RecordTypeRespKillProc records a process being killed in response to an
	// anomaly.
	RecordTypeRespKillProc RecordType = "RESP_KILL_PROC"

	// RecordTypeRespTermAccess records a session being terminated in response to
	// an anomaly.
	RecordTypeRespTermAccess RecordType = "RESP_TERM_ACCESS"

	// RecordTypeRespAcctRemote records an account being locked out of remote
	// access.
	RecordTypeRespAcctRemote RecordType = "RESP_ACCT_REMOTE"

	// RecordTypeRespAcctLockTimed records an account being locked for a time
	// period.
	RecordTypeRespAcctLockTimed RecordType = "RESP_ACCT_LOCK_TIMED"

	// RecordTypeRespAcctUnlockTimed records an account being unlocked after a
	// timed lock.
	RecordTypeRespAcctUnlockTimed RecordType = "RESP_ACCT_UNLOCK_TIMED"

	// RecordTypeRespAcctLock records an account being locked.
	RecordTypeRespAcctLock RecordType = "RESP_ACCT_LOCK"

	// RecordTypeRespTermLock records a terminal being locked.
	RecordTypeRespTermLock RecordType = "RESP_TERM_LOCK"

	// RecordTypeRespSEBool records a SELinux boolean being set in response to an
	// anomaly.
	RecordTypeRespSEBool RecordType = "RESP_SEBOOL"

	// RecordTypeRespExec records a script being executed in response to an
	// anomaly.
	RecordTypeRespExec RecordType = "RESP_EXEC"

	// RecordTypeRespSingle records the system being taken to single-user mode.
	RecordTypeRespSingle RecordType = "RESP_SINGLE"

	// RecordTypeRespHalt records the system being halted in response to an
	// anomaly.
	RecordTypeRespHalt RecordType = "RESP_HALT"

	// RecordTypeRespOriginBlock records an IP address being blocked by iptables.
	RecordTypeRespOriginBlock RecordType = "RESP_ORIGIN_BLOCK"

	// RecordTypeRespOriginBlockTimed records an IP address being blocked for a
	// timed period.
	RecordTypeRespOriginBlockTimed RecordType = "RESP_ORIGIN_BLOCK_TIMED"

	// RecordTypeRespOriginUnblockTimed records an IP address being unblocked
	// after a timed block.
	RecordTypeRespOriginUnblockTimed RecordType = "RESP_ORIGIN_UNBLOCK_TIMED"

	// ── User-space LSPP / role records (2300–2399) ───────────────────────────────

	// RecordTypeUserRoleChange records a user changing to a new SELinux role.
	RecordTypeUserRoleChange RecordType = "USER_ROLE_CHANGE"

	// RecordTypeRoleAssign records an administrator assigning a user to a role.
	RecordTypeRoleAssign RecordType = "ROLE_ASSIGN"

	// RecordTypeRoleRemove records an administrator removing a user from a role.
	RecordTypeRoleRemove RecordType = "ROLE_REMOVE"

	// RecordTypeLabelOverride records an administrator overriding an object label.
	RecordTypeLabelOverride RecordType = "LABEL_OVERRIDE"

	// RecordTypeLabelLevelChange records an object's sensitivity level being
	// changed.
	RecordTypeLabelLevelChange RecordType = "LABEL_LEVEL_CHANGE"

	// RecordTypeUserLabeledExport records an object being exported with a label.
	RecordTypeUserLabeledExport RecordType = "USER_LABELED_EXPORT"

	// RecordTypeUserUnlabeledExport records an object being exported without a
	// label.
	RecordTypeUserUnlabeledExport RecordType = "USER_UNLABELED_EXPORT"

	// RecordTypeDevAlloc records a device being allocated to a user/session.
	RecordTypeDevAlloc RecordType = "DEV_ALLOC"

	// RecordTypeDevDealloc records a device being deallocated.
	RecordTypeDevDealloc RecordType = "DEV_DEALLOC"

	// RecordTypeFSRelabel records a filesystem being relabeled.
	RecordTypeFSRelabel RecordType = "FS_RELABEL"

	// RecordTypeUserMacPolicyLoad records a user-space daemon loading a MAC
	// policy.
	RecordTypeUserMacPolicyLoad RecordType = "USER_MAC_POLICY_LOAD"

	// RecordTypeRoleModify records an administrator modifying a role definition.
	RecordTypeRoleModify RecordType = "ROLE_MODIFY"

	// RecordTypeUserMacConfigChange records a change to a MAC policy made from
	// user space.
	RecordTypeUserMacConfigChange RecordType = "USER_MAC_CONFIG_CHANGE"

	// RecordTypeUserMacStatus records a user-space MAC enforcement status change.
	RecordTypeUserMacStatus RecordType = "USER_MAC_STATUS"

	// ── Virtualisation records (2500–2599) ───────────────────────────────────────

	// RecordTypeVirtControl records a VM or container start, pause, or stop.
	RecordTypeVirtControl RecordType = "VIRT_CONTROL"

	// RecordTypeVirtResource records a resource being assigned to a VM or
	// container.
	RecordTypeVirtResource RecordType = "VIRT_RESOURCE"

	// RecordTypeVirtMachineID records the binding of a label to a VM or
	// container.
	RecordTypeVirtMachineID RecordType = "VIRT_MACHINE_ID"

	// RecordTypeVirtIntegrityCheck records the result of a guest integrity check.
	RecordTypeVirtIntegrityCheck RecordType = "VIRT_INTEGRITY_CHECK"

	// RecordTypeVirtCreate records the creation of a guest disk image.
	RecordTypeVirtCreate RecordType = "VIRT_CREATE"

	// RecordTypeVirtDestroy records the destruction of a guest disk image.
	RecordTypeVirtDestroy RecordType = "VIRT_DESTROY"

	// RecordTypeVirtMigrateIn records inbound guest migration information.
	RecordTypeVirtMigrateIn RecordType = "VIRT_MIGRATE_IN"

	// RecordTypeVirtMigrateOut records outbound guest migration information.
	RecordTypeVirtMigrateOut RecordType = "VIRT_MIGRATE_OUT"

	// ── Kernel (unclassified) ────────────────────────────────────────────────────

	// RecordTypeKernel is used for unclassified kernel audit messages.
	RecordTypeKernel RecordType = "KERNEL"

	// RecordTypeUnknown is used internally when the type= token is not one of
	// the recognised constants above. The raw type string is still preserved in
	// Record.Type so nothing is lost.
	RecordTypeUnknown RecordType = "UNKNOWN"
)

// Record is a single parsed line from the audit log.
// Every line in /var/log/audit/audit.log corresponds to exactly one Record.
// Multiple Records sharing the same EventID form a complete [Event].
type Record struct {
	// Type is the record type from the type= token (SYSCALL, PATH, CWD, …).
	Type RecordType

	// Timestamp is the kernel-assigned time of the event, parsed from the
	// msg=audit(seconds.millis:id) header. All records in the same event share
	// the same timestamp.
	Timestamp time.Time

	// EventID is the kernel-assigned event serial number from the
	// msg=audit(ts:ID) header. It is the primary grouping key: all records
	// belonging to one atomic audit event carry the same ID.
	EventID uint64

	// Fields holds every key=value pair from the record body, with values
	// already unquoted. Documented per-field below in the FieldDoc map.
	// Keys match exactly what auditd writes (lowercase: "uid", "exe", etc.)
	// except for the decoded human-readable duplicates that auditd appends in
	// uppercase (e.g. UID="root") — those are stored with their uppercase keys.
	Fields map[string]string

	// Raw is the original unmodified line as read from the log file.
	// Useful for forwarding, re-parsing, or debugging.
	Raw string
}

// Event is a complete audit event — a group of [Record]s that share the same
// kernel-assigned EventID. The kernel writes all records for one event in a
// single writev(2) call, but buffering and log rotation can spread them across
// multiple reads, so [Tailer] collects them with a short flush timeout.
type Event struct {
	// ID is the kernel event serial number — the number after the colon in
	// msg=audit(timestamp:ID). Unique within a boot, not across reboots.
	ID uint64

	// Timestamp is taken from the first record seen for this event.
	Timestamp time.Time

	// Records contains all the individual log lines that belong to this event,
	// in the order they were read from the file.
	Records []*Record
}

// RecordsByType returns all records of the given type within the event.
// A single event can contain multiple PATH records (one per filesystem object
// touched), so this returns a slice rather than a single value.
func (e *Event) RecordsByType(t RecordType) []*Record {
	var out []*Record
	for _, r := range e.Records {
		if r.Type == t {
			out = append(out, r)
		}
	}
	return out
}

// FirstRecord returns the first record of the given type, or nil if none exists.
func (e *Event) FirstRecord(t RecordType) *Record {
	for _, r := range e.Records {
		if r.Type == t {
			return r
		}
	}
	return nil
}

// Field searches all records of the given type and returns the value of the
// first one that contains key. The second return value is false if no record
// of that type has that key.
//
// Example: ev.Field(RecordTypePath, "name") → "/etc/passwd", true
func (e *Event) Field(recordType RecordType, key string) (string, bool) {
	for _, r := range e.Records {
		if r.Type == recordType {
			if v, ok := r.Fields[key]; ok {
				return v, true
			}
		}
	}
	return "", false
}

// FieldDoc maps audit field names to human-readable documentation strings.
// Sourced from the linux-audit field-dictionary and kernel documentation.
// Intended for tooling and display purposes, not runtime logic.
var FieldDoc = map[string]string{

	// ── Identity & Session ───────────────────────────────────────────────────────

	// auid (Audit UID) is the UID of the user who originally authenticated to
	// the system at login time. Written once by PAM and immutable — not even
	// root, sudo, or su can change it. If a user sudo'd to root and did something
	// harmful, uid=0 but auid still shows the original login UID.
	// 4294967295 (0xFFFFFFFF) means "unset" — typical for kernel daemons.
	"auid": "Login user ID: set at login time by PAM, immutable across su/sudo. 4294967295=unset (kernel daemon).",

	// uid / gid are the real UID/GID of the process. Can be changed by root or
	// setuid binaries. Less reliable than auid for attribution.
	"uid": "Real UID of the process. Less reliable than auid for attribution.",
	"gid": "Real GID of the process.",

	// euid / egid are what the kernel checks for permission decisions.
	// uid=1000 but euid=0 means privilege escalation — highly suspicious.
	"euid": "Effective UID: used for permission checks. Differs from uid during setuid or privilege escalation.",
	"egid": "Effective GID: used for permission checks. See euid.",

	// suid / sgid are saved copies of euid/egid. Allow a process to temporarily
	// drop privileges and restore them. suid=0 with euid!=0 means root can be
	// regained.
	"suid": "Saved UID: allows temporary privilege drop with later restore. suid=0 with euid!=0 means root can be regained.",
	"sgid": "Saved GID: see suid.",

	// fsuid / fsgid are used exclusively for filesystem access checks.
	// Almost always matches euid/egid. A discrepancy is unusual and worth
	// investigating.
	"fsuid": "Filesystem UID: used for filesystem access checks. Normally matches euid; discrepancy is unusual.",
	"fsgid": "Filesystem GID: see fsuid.",

	// ses groups all processes from a single login session.
	// 4294967295 = no session (daemon). Use ausearch -s <ses> for a timeline.
	"ses": "Session ID: groups all processes from one login. 4294967295=no session. Use with ausearch -s.",

	// oauid is the audit UID of the object (target) process.
	"oauid": "Object's login user ID (target process auid).",

	// sauid is the sent (source) login user ID in user-space messages.
	"sauid": "Sent login user ID: source auid in user-space messages.",

	// old-auid / old-ses record the previous values before a change.
	"old-auid": "Previous auid value before a session change.",
	"old-ses":  "Previous session ID before a session change.",

	// id is the user ID of the account during account-change events.
	"id": "User ID of the account being changed.",

	// acct is the account name (string form) for the user being acted on.
	"acct": "Account name of the user being acted upon.",

	// user is the account name submitted for authentication.
	"user": "Account name submitted for authentication.",

	// grp is the group name being acted upon.
	"grp": "Group name being acted upon.",

	// ── Process ──────────────────────────────────────────────────────────────────

	// pid is the process ID. Use to correlate SYSCALL records with PROCTITLE and
	// to inspect /proc/<pid>/ if the process is still alive.
	"pid": "Process ID. Correlate with PROCTITLE records or inspect /proc/<pid>/ on live systems.",

	// ppid tells you what spawned the process. ppid=2=kthreadd (kernel),
	// ppid=1=init. Unexpected ppid can indicate process hiding (malware often
	// re-parents to ppid=1 or ppid=2).
	"ppid": "Parent process ID. ppid=2=kernel, ppid=1=init. Unexpected ppid can indicate process hiding.",

	// comm is the process name from kernel task_struct, max 15 chars.
	// NOT reliable — a process can change its own comm via prctl(PR_SET_NAME).
	// Always cross-reference with exe.
	"comm": "Process name (max 15 chars). Unreliable alone — can be spoofed via prctl. Cross-check with exe.",

	// exe is the full path to the executable read from /proc/<pid>/exe.
	// For interpreted scripts, exe shows the interpreter. If comm="bash" but
	// exe="/tmp/.x", something is very wrong.
	"exe": "Full path to the executable. For scripts, shows the interpreter. Discrepancy with comm basename is a red flag.",

	// tty is the controlling terminal. "(none)" = background daemon.
	"tty": "Controlling terminal. (none)=background daemon. Suspicious for normally-interactive tools.",

	// terminal is the terminal name the user is running programs on.
	"terminal": "Terminal name the user is running programs on.",

	// subj is the SELinux/AppArmor context of the process. "unconfined" means
	// no MAC policy is being enforced — worth investigating on hardened systems.
	"subj": "SELinux/AppArmor label. 'unconfined'=no MAC enforced. Confined services showing unconfined is suspicious.",

	// ocomm is the command-line name of the object (target) process.
	"ocomm": "Object process's command line name.",

	// opid is the object (target) process ID for signal/ptrace operations.
	"opid": "Object (target) process ID.",

	// oses is the object (target) process's session ID.
	"oses": "Object process's session ID.",

	// spid is the sending process ID in user-space messages.
	"spid": "Sending process ID in user-space messages.",

	// vm-pid is the process ID of the virtual machine process.
	"vm-pid": "VM's process ID.",

	// nlnk-pid is the PID of the netlink packet sender.
	"nlnk-pid": "PID of the netlink packet sender.",

	// ── Syscall ───────────────────────────────────────────────────────────────────

	// arch encodes the CPU architecture. c000003e=x86_64. 32-bit syscalls on a
	// 64-bit kernel (e.g. 40000003) can be used to bypass 64-bit seccomp filters.
	"arch": "CPU architecture of the syscall. c000003e=x86_64. 32-bit syscalls on 64-bit kernel can bypass seccomp filters.",

	// syscall is the raw syscall number (arch-dependent).
	// 257=openat, 2=open, 59=execve, 56=clone. Decoded name at end of line.
	"syscall": "Raw syscall number. Decoded as SYSCALL=name at end of line. Meaning is arch-dependent.",

	// success indicates whether the syscall succeeded. Failed calls are often
	// more interesting: repeated EACCES = probing; failed execve = blocked binary.
	"success": "Whether the syscall succeeded. Failed calls are often more interesting — look for repeated failures.",

	// exit is the syscall return value. Positive = fd or success code. Negative
	// errno on failure: -13=EACCES, -2=ENOENT, -1=EPERM.
	"exit": "Syscall return value. Positive=success (fd number for open). Negative errno on failure (-13=EACCES, -2=ENOENT).",

	// errno is the error code of the audited operation (user-space events).
	"errno": "Error code of the audited operation (user-space events).",

	// a0–a3 are the first four raw syscall arguments in hex.
	"a0": "Syscall arg 0 (hex). For openat: AT_FDCWD (0xffffff9c)=relative to cwd. Interpretation is syscall-specific.",
	"a1": "Syscall arg 1 (hex). For openat: pointer to filename — decoded into PATH record's name= field.",
	"a2": "Syscall arg 2 (hex). For openat: open flags bitmask (0x80000=O_LARGEFILE, 0x2=O_RDWR).",
	"a3": "Syscall arg 3 (hex). For openat: file creation mode (irrelevant unless O_CREAT set in a2).",

	// items is the count of PATH records that follow this SYSCALL.
	// rename=2, most opens=1, no filesystem involvement=0.
	"items": "Number of PATH records following this SYSCALL. rename=2, most opens=1.",

	// key is the label from the audit rule that triggered this event.
	"key": "Audit rule label. Use meaningful names to identify which rule fired. Filter with ausearch -k.",

	// compat indicates whether this is a 32-bit compat syscall on a 64-bit kernel.
	"compat": "Non-zero if this is a 32-bit compat syscall on a 64-bit kernel.",

	// per is the Linux personality flags set on the process.
	"per": "Linux personality flags (hex). Affects syscall behaviour and ABI emulation.",

	// ── EXECVE record fields ──────────────────────────────────────────────────────

	// argc is the count of arguments passed to execve.
	"argc": "Number of arguments to the execve syscall.",

	// ── PATH record fields ────────────────────────────────────────────────────────

	// item is the index of this PATH record within the event (0-based).
	"item": "Index of this PATH record within the event (0-based). Matches items= in SYSCALL.",

	// name is the filesystem path accessed as passed to the syscall. May be
	// relative — combine with CWD.
	"name": "Filesystem path accessed. May be relative — combine with CWD record for the full path.",

	// inode survives renames; changes on delete+replace — critical for detecting
	// file substitution attacks.
	"inode": "Inode number. Survives renames; changes on delete+replace. Critical for detecting file substitution attacks.",

	// dev is the block device (major:minor). Distinguishes files on overlays,
	// containers, and removable media even when the path looks identical.
	"dev": "Block device (major:minor). Distinguishes files on overlays, containers, and removable media.",

	// mode is the full file mode (type bits + permissions). 0100777 on a new
	// /tmp file is highly suspicious.
	"mode": "Full file mode (octal): type bits + permissions. 0100777 on a new /tmp file is suspicious.",

	// ouid / ogid are the file owner UID/GID. Mismatch with fsuid on a
	// successful write warrants investigation.
	"ouid": "File owner UID. Mismatch with fsuid on a successful write warrants investigation.",
	"ogid": "File owner GID.",

	// rdev is the device identifier for special files (block/char devices).
	"rdev": "Device identifier for special files only (major:minor).",

	// nametype describes the kind of path operation.
	// NORMAL=existing, CREATE=new file, DELETE=deleted, PARENT=parent dir.
	"nametype": "Path operation type: NORMAL=existing, CREATE=new, DELETE=deleted, PARENT=parent dir. CREATE/DELETE on sensitive paths = alert.",

	// parent is the inode number of the parent directory.
	"parent": "Inode number of the parent directory.",

	// inode_uid / inode_gid are the UID/GID of the inode's owner.
	"inode_uid": "User ID of the inode's owner.",
	"inode_gid": "Group ID of the inode's owner.",

	// obj is the LSPP object context string (SELinux label on the file).
	"obj": "LSPP/SELinux object context string of the file.",

	// ── File capability fields (PATH / BPRM_FCAPS) ───────────────────────────────

	// cap_fp / cap_fi / cap_fe are file capability sets in xattrs. Non-zero
	// cap_fp on an unexpected file (especially in /tmp) = privilege escalation
	// risk.
	"cap_fp":      "File permitted capabilities (xattr). Non-zero on unexpected files (esp. /tmp) = privilege escalation risk.",
	"cap_fi":      "File inheritable capabilities (xattr).",
	"cap_fe":      "File effective capability bit (xattr). If set, permitted caps are automatically effective on exec.",
	"cap_fver":    "File capability version number.",
	"cap_frootid": "User namespace root UID for file capabilities.",

	// ── Process capability fields (CAPSET / BPRM_FCAPS) ─────────────────────────

	// cap_pp / cap_pi / cap_pe / cap_pa are the process capability sets.
	"cap_pp": "Process permitted capability map.",
	"cap_pi": "Process inherited capability map.",
	"cap_pe": "Process effective capability map.",
	"cap_pa": "Process ambient capability map.",

	// old_pp / old_pi / old_pe / old_pa are the previous process capability sets
	// before a capset() call.
	"old_pp": "Previous process permitted capability map.",
	"old_pi": "Previous process inherited capability map.",
	"old_pe": "Previous process effective capability map.",
	"old_pa": "Previous process ambient capability map.",

	// new_pe / new_pi / new_pp are deprecated aliases for new process capability
	// maps.
	"new_pe": "New process effective capability map (deprecated alias).",
	"new_pi": "New process inherited capability map (deprecated alias).",
	"new_pp": "New process permitted capability map (deprecated alias).",

	// capability is the numeric POSIX capability involved in the operation.
	"capability": "POSIX capability number involved in the operation.",

	// fe / fi / fp / fver are short aliases for file capability fields used
	// in some BPRM_FCAPS records.
	"fe":   "File effective capability bit (short form, see cap_fe).",
	"fi":   "File inherited capability map (short form, see cap_fi).",
	"fp":   "File permitted capability map (short form, see cap_fp).",
	"fver": "File capability version number (short form, see cap_fver).",

	// ── MMAP record fields ────────────────────────────────────────────────────────

	// flags is the mmap flags bitmask.
	"flags": "mmap syscall flags bitmask.",

	// fd is the file descriptor passed to mmap.
	"fd": "File descriptor number (e.g. passed to mmap or used in pipe/socketpair).",

	// ── Network fields ────────────────────────────────────────────────────────────

	// addr is the remote address the user is connecting from.
	"addr": "Remote address the user is connecting from.",

	// hostname is the hostname the user is connecting from.
	"hostname": "Hostname the user is connecting from.",

	// daddr / dport are the remote (destination) IP address and port.
	"daddr": "Remote/destination IP address.",
	"dport": "Remote/destination port number.",

	// laddr / lport are the local address and port.
	"laddr": "Local network address.",
	"lport": "Local network port.",

	// sport is the local (source) port in some network records.
	"sport": "Local source port number.",

	// rport is the remote port in crypto/TLS session records.
	"rport": "Remote port number.",

	// fam is the socket address family string.
	"fam": "Socket address family (e.g. 'ipv4', 'ipv6', 'local').",

	// saddr is the raw struct sockaddr, encoded.
	"saddr": "Raw socket address structure (encoded).",

	// proto is the network protocol number.
	"proto": "Network protocol number.",

	// family is the netfilter protocol family.
	"family": "Netfilter protocol family number.",

	// hook is the netfilter hook the packet came from.
	"hook": "Netfilter hook that packet came from.",

	// action is the netfilter packet disposition (ACCEPT, DROP, etc.).
	"action": "Netfilter packet disposition (ACCEPT, DROP, etc.).",

	// table is the netfilter table name (filter, nat, mangle, etc.).
	"table": "Netfilter table name (filter, nat, mangle, etc.).",

	// entries is the number of entries in the netfilter table.
	"entries": "Number of entries in the netfilter table.",

	// inif / outif are the in/out interface numbers for netfilter.
	"inif":  "Netfilter in-interface number.",
	"outif": "Netfilter out-interface number.",

	// dmac / smac are the remote and local MAC addresses.
	"dmac": "Remote (destination) MAC address.",
	"smac": "Local (source) MAC address.",

	// macproto is the Ethernet packet type ID (EtherType).
	"macproto": "Ethernet packet type ID (EtherType).",

	// ipid is the IP datagram fragment identifier.
	"ipid": "IP datagram fragment identifier.",

	// icmp_type is the ICMP message type.
	"icmp_type": "ICMP message type number.",

	// nlnk-fam / nlnk-grp are the netlink protocol and group numbers.
	"nlnk-fam": "Netlink protocol number.",
	"nlnk-grp": "Netlink group number.",

	// ipx-net is the IPX network number.
	"ipx-net": "IPX network number.",

	// ── SELinux / MAC fields ──────────────────────────────────────────────────────

	// scontext / tcontext are the subject and target SELinux context strings.
	"scontext": "Subject's SELinux context string.",
	"tcontext": "Target/object's SELinux context string.",

	// seuser / role / range are the SELinux user, role, and sensitivity range.
	"seuser": "SELinux user account.",
	"role":   "SELinux role.",
	"range":  "SELinux sensitivity range.",

	// seresult is the AVC decision: "granted" or "denied".
	"seresult": "SELinux AVC decision: 'granted' or 'denied'.",

	// seperm is the SELinux permission being decided on.
	"seperm": "SELinux permission being decided on.",

	// seperms is the set of SELinux permissions in use.
	"seperms": "SELinux permissions in use.",

	// tclass is the SELinux target object class.
	"tclass": "SELinux target object classification.",

	// bool is the name of the SELinux boolean being toggled.
	"bool": "Name of the SELinux boolean being changed.",

	// val is the new value of a SELinux boolean (0/1).
	"val": "New value of the SELinux boolean (0=off, 1=on).",

	// old_val is the current value of the SELinux boolean before a change.
	"old_val": "Current value of the SELinux boolean before the change.",

	// permissive indicates SELinux is in permissive (log-only) mode.
	"permissive": "Non-zero if SELinux is in permissive mode (access logged but not blocked).",

	// enforcing is the new MAC enforcement status.
	"enforcing": "New MAC enforcement status (1=enforcing, 0=permissive).",

	// old_enforcing is the previous enforcement status.
	"old_enforcing": "Old MAC enforcement status before the change.",

	// img-ctx is the VM disk image context string.
	"img-ctx": "VM disk image context string.",

	// vm-ctx is the VM's security context string.
	"vm-ctx": "VM's security context string.",

	// invalid_context is an invalid SELinux context that was rejected.
	"invalid_context": "Invalid SELinux context that was rejected.",

	// default-context is the default MAC context for a session.
	"default-context": "Default MAC context assigned at session start.",

	// selected-context is the new MAC context assigned to the session.
	"selected-context": "New MAC context assigned to the session.",

	// obj_uid / obj_gid are the UID/GID of the object in MAC events.
	"obj_uid": "User ID of the object in MAC events.",
	"obj_gid": "Group ID of the object in MAC events.",

	// ── AppArmor fields ───────────────────────────────────────────────────────────

	// apparmor is the AppArmor event information string.
	"apparmor": "AppArmor event information string.",

	// ── ANOM_ABEND / signal fields ────────────────────────────────────────────────

	// sig is the signal that killed the process.
	// 11=SIGSEGV, 6=SIGABRT, 4=SIGILL, 7=SIGBUS.
	"sig": "Signal that killed the process. 11=SIGSEGV, 6=SIGABRT, 4=SIGILL, 7=SIGBUS.",

	// sigev_signo is the signal number in message-queue notification records.
	"sigev_signo": "Signal number in POSIX MQ notification records.",

	// res is the result of the operation (success/fail or 1/0).
	"res": "Result of the audited operation. 1=abnormal/fail, success/failure string in user-space records.",

	// result is an alternative spelling of res used in some user-space records.
	"result": "Result of the audited operation (alternative spelling of res).",

	// ── CWD record fields ─────────────────────────────────────────────────────────

	// cwd is the current working directory of the process.
	"cwd": "Current working directory of the process at the time of the syscall.",

	// ── PROCTITLE record fields ───────────────────────────────────────────────────

	// proctitle is the full process command line, hex-encoded by the kernel.
	// This package automatically decodes it; null bytes become spaces.
	"proctitle": "Full process command line (argv). Hex-encoded by kernel; this package decodes it automatically.",

	// ── TTY record fields ─────────────────────────────────────────────────────────

	// data is the TTY text captured from an administrative process.
	"data": "TTY text captured from an administrative process.",

	// ── File and directory fields ─────────────────────────────────────────────────

	// file is the file name in some records.
	"file": "File name.",

	// path is the filesystem path name.
	"path": "Filesystem path name.",

	// dir is the directory name.
	"dir": "Directory name.",

	// watch is the file name in a watch record.
	"watch": "File name in a watch record.",

	// perm is the file permission being used (r/w/x/a bitmask).
	"perm": "File permission being used (r=read, w=write, x=execute, a=attribute).",

	// perm_mask is the permission mask that triggered a watch event.
	"perm_mask": "File permission mask that triggered a watch event.",

	// acl is the access mode of a resource assigned to a VM.
	"acl": "Access mode of the resource assigned to the VM.",

	// oflag is the flags passed to an open syscall.
	"oflag": "Open syscall flags.",

	// ioctlcmd is the request argument to ioctl(2).
	"ioctlcmd": "The request argument (ioctl command number) passed to ioctl(2).",

	// ── IPC fields ────────────────────────────────────────────────────────────────

	// iuid / igid are the IPC object's owner UID/GID.
	"iuid": "IPC object's owner user ID.",
	"igid": "IPC object's owner group ID.",

	// qbytes is the IPC object's quantity of bytes (hex).
	"qbytes": "IPC object's quantity of bytes.",

	// nargs is the number of arguments to a socket call.
	"nargs": "Number of arguments to a socket call.",

	// ── Audit configuration fields ────────────────────────────────────────────────

	// audit_enabled is the audit system enable/disable status.
	"audit_enabled": "Audit system enable/disable status (0=disabled, 1=enabled, 2=immutable).",

	// audit_failure is the audit system failure mode.
	"audit_failure": "Audit system failure mode (0=silent, 1=printk, 2=panic).",

	// audit_backlog_limit is the audit backlog queue size.
	"audit_backlog_limit": "Audit backlog queue size.",

	// audit_backlog_wait_time is the time to wait when the backlog is full.
	"audit_backlog_wait_time": "Audit backlog wait time (jiffies).",

	// list is the audit filter list number.
	"list": "Audit filter list number.",

	// op is the operation being performed that is audited.
	"op": "The operation being performed.",

	// old / new are the previous and new values in feature/configuration changes.
	"old": "Previous value before a configuration or feature change.",
	"new": "New value being set in a configuration or feature change.",

	// old_lock / new_lock are the previous and new values of a feature lock.
	"old_lock": "Previous value of the audit feature lock.",
	"new_lock": "New value of the audit feature lock.",

	// feature is the kernel audit feature being changed.
	"feature": "Kernel audit feature being changed.",

	// kernel is the kernel version string.
	"kernel": "Kernel version number.",

	// ver is the auditd daemon version number.
	"ver": "Auditd daemon version number.",

	// format is the audit log format.
	"format": "Audit log format.",

	// state is the resulting state of the audit daemon after a configuration
	// change.
	"state": "Audit daemon configuration resulting state.",

	// seqno is an event sequence number.
	"seqno": "Event sequence number.",

	// ── User / account management fields ─────────────────────────────────────────

	// new_gid is the new group ID being assigned.
	"new_gid": "New group ID being assigned.",

	// ── Virtualisation fields ─────────────────────────────────────────────────────

	// vm is the virtual machine name.
	"vm": "Virtual machine name.",

	// virt is the kind of virtualisation being referenced.
	"virt": "Kind of virtualisation being referenced (kvm, xen, lxc, etc.).",

	// model is the security model in use for virtualisation.
	"model": "Security model used for the VM.",

	// resrc is the resource being assigned to the VM.
	"resrc": "Resource being assigned to the VM.",

	// uuid is a UUID (used in VM and crypto records).
	"uuid": "UUID associated with the resource or VM.",

	// bus is the subsystem bus a VM resource belongs to.
	"bus": "Subsystem bus name for a VM resource.",

	// class is the resource class assigned to the VM.
	"class": "Resource class assigned to the VM.",

	// category is the resource category assigned to the VM.
	"category": "Resource category assigned to the VM.",

	// new-disk / old-disk are the disk being added/removed to/from a VM.
	"new-disk": "Disk being added to the VM.",
	"old-disk": "Disk being removed from the VM.",

	// new-fs / old-fs are the filesystem being added/removed.
	"new-fs": "Filesystem being added to the VM.",
	"old-fs": "Filesystem being removed from the VM.",

	// new-net / old-net are the MAC address being assigned/removed.
	"new-net": "MAC address being assigned to the VM.",
	"old-net": "Present MAC address assigned to the VM.",

	// new-chardev / old-chardev are character devices added/removed.
	"new-chardev": "New character device being assigned to the VM.",
	"old-chardev": "Present character device assigned to the VM.",

	// new-mem / old-mem are the memory size in KB.
	"new-mem": "New amount of VM memory (KB).",
	"old-mem": "Present amount of VM memory (KB).",

	// new-vcpu / old-vcpu are the number of virtual CPU cores.
	"new-vcpu": "New number of virtual CPU cores.",
	"old-vcpu": "Present number of virtual CPU cores.",

	// new-rng / old-rng are RNG device names.
	"new-rng": "Device name of RNG being added to the VM.",
	"old-rng": "Device name of RNG being removed from the VM.",

	// img-ctx is the VM disk image context string (duplicate key, also MAC).
	// vm-ctx / img-ctx documented above.

	// ── TTY audit fields ──────────────────────────────────────────────────────────

	// new-enabled / old-enabled are the new/old TTY audit enabled setting.
	"new-enabled": "New TTY audit enabled setting.",
	"old-enabled": "Previous TTY audit enabled setting.",

	// new-log_passwd / old-log_passwd control TTY password logging.
	"new-log_passwd": "New value for TTY password logging.",
	"old-log_passwd": "Previous value for TTY password logging.",

	// ── Crypto / TLS fields ───────────────────────────────────────────────────────

	// cipher is the crypto cipher algorithm selected.
	"cipher": "Crypto cipher algorithm selected.",

	// mac is the crypto MAC algorithm selected.
	"mac": "Crypto MAC algorithm selected.",

	// pfs is the perfect forward secrecy method.
	"pfs": "Perfect forward secrecy method.",

	// direction is the direction of the crypto operation (encode/decode).
	"direction": "Direction of the crypto operation (encode/decode).",

	// kind is the role in the crypto operation (server/client).
	"kind": "Role in the crypto operation (server or client).",

	// ksize is the key size for the crypto operation.
	"ksize": "Key size for the crypto operation (bits).",

	// fp (in crypto context) is the key fingerprint.
	// (Same key as the file capability short form — context determines meaning.)

	// ── Run level / service fields ────────────────────────────────────────────────

	// new-level / old-level are the new and previous system run levels.
	"new-level": "New system run level.",
	"old-level": "Previous system run level.",

	// unit is the systemd unit name.
	"unit": "Systemd unit name.",

	// ── SELinux role / range fields ───────────────────────────────────────────────

	// new-role / old-role are the new and previous SELinux roles.
	"new-role": "New SELinux role being assigned.",
	"old-role": "Previous SELinux role.",

	// new-seuser / old-seuser are the new and previous SELinux user mappings.
	"new-seuser": "New SELinux user mapping.",
	"old-seuser": "Previous SELinux user mapping.",

	// new-range / old-range are the new and previous SELinux sensitivity ranges.
	"new-range": "New SELinux sensitivity range.",
	"old-range": "Previous SELinux sensitivity range.",

	// ── Miscellaneous ─────────────────────────────────────────────────────────────

	// msg is the audit message payload (timestamp and event ID header).
	"msg": "Audit message payload — contains the timestamp and event ID header.",

	// reason is a human-readable text string explaining the action.
	"reason": "Human-readable reason for the action.",

	// cmd is the command being executed (sudo/su records).
	"cmd": "Command being executed (e.g. in USER_CMD records for sudo).",

	// added / removed / changed are file counts in integrity scan results.
	"added":   "Number of new files detected in an integrity scan.",
	"removed": "Number of deleted files detected in an integrity scan.",
	"changed": "Number of changed files detected in an integrity scan.",

	// device is the device name.
	"device": "Device name.",

	// maj / minor are the device major and minor numbers.
	"maj":   "Device major number.",
	"major": "Device major number (long form).",
	"minor": "Device minor number.",

	// len is a generic length field.
	"len": "Length value.",

	// old_prom is the network promiscuity flag before a change.
	"old_prom": "Network promiscuity flag before the change.",

	// prom is the current network promiscuity flag.
	"prom": "Network promiscuity flag (non-zero = promiscuous mode).",

	// code is the seccomp action code.
	"code": "Seccomp action code (hex).",

	// ino is an alternate field name for inode number.
	"ino": "Inode number (alternate spelling of inode).",

	// banners are the banners printed on pages (printing subsystem).
	"banners": "Banners used on printed pages.",

	// ip is the network address of a printer.
	"ip": "Network address of a printer.",

	// printer is the printer name.
	"printer": "Printer name.",

	// uri is the URI pointing to a printer.
	"uri": "URI pointing to a printer.",

	// net is the network MAC address in some records.
	"net": "Network MAC address.",

	// grantors is the list of PAM modules that approved the action.
	"grantors": "PAM modules that approved this action.",
}
