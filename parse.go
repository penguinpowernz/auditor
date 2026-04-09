package auditor

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// parseLine parses a single audit log line into a [Record].
//
// Every line follows the format:
//
//	type=TYPE msg=audit(seconds.millis:eventid): key=value key="quoted" ...
//
// Values can be plain tokens, double-quoted strings, or hex-encoded blobs
// (used by PROCTITLE for argv). This function handles all three forms and
// automatically decodes hex-encoded proctitle values.
func parseLine(line string) (*Record, error) {
	rec := &Record{
		Raw:    line,
		Fields: make(map[string]string),
	}

	// ── type= ────────────────────────────────────────────────────────────────
	typeVal, rest, ok := cutField(line, "type=")
	if !ok {
		return nil, fmt.Errorf("missing type= in %q", line)
	}
	rec.Type = RecordType(typeVal)

	// ── msg=audit(ts.ms:eventid): ────────────────────────────────────────────
	msgVal, rest, ok := cutField(rest, "msg=audit(")
	if !ok {
		return nil, fmt.Errorf("missing msg=audit( in %q", line)
	}
	// msgVal now holds everything from after "msg=audit(" up to the next space,
	// which includes the closing ")" and anything before the first space.
	// We need the closing paren to extract the timestamp:eventid token.
	closeIdx := strings.Index(msgVal, ")")
	if closeIdx < 0 {
		return nil, fmt.Errorf("malformed msg field in %q", line)
	}
	tsAndID := msgVal[:closeIdx]

	// rest currently starts at the char after the space following msgVal.
	// msgVal consumed everything up to the first space after "msg=audit(...",
	// which means rest begins with the key=value body of the record.
	// The audit format is: msg=audit(ts:id): key=val ...
	// cutField stops at the space after the closing ")", so rest starts at
	// "key=val ...". We just need to strip a leading "): " if present (the
	// closing paren and colon are part of the msg token in some formats).
	body := strings.TrimPrefix(rest, "): ")
	body = strings.TrimPrefix(body, "):")

	// ── Parse timestamp and event ID from "seconds.millis:eventid" ───────────
	dotIdx := strings.LastIndex(tsAndID, ".")
	colonIdx := strings.LastIndex(tsAndID, ":")
	if dotIdx < 0 || colonIdx < 0 || colonIdx <= dotIdx {
		return nil, fmt.Errorf("malformed timestamp in %q", line)
	}

	sec, err := strconv.ParseInt(tsAndID[:dotIdx], 10, 64)
	if err != nil {
		return nil, fmt.Errorf("bad seconds in %q: %w", line, err)
	}
	ms, err := strconv.ParseInt(tsAndID[dotIdx+1:colonIdx], 10, 64)
	if err != nil {
		return nil, fmt.Errorf("bad milliseconds in %q: %w", line, err)
	}
	rec.Timestamp = time.Unix(sec, ms*int64(time.Millisecond))

	eventID, err := strconv.ParseUint(tsAndID[colonIdx+1:], 10, 64)
	if err != nil {
		return nil, fmt.Errorf("bad event ID in %q: %w", line, err)
	}
	rec.EventID = eventID

	// ── key=value body ────────────────────────────────────────────────────────
	parseKV(body, rec.Fields)

	return rec, nil
}

// cutField locates prefix in s and returns:
//
//	(space-delimited token after prefix, remainder after that token, found)
func cutField(s, prefix string) (string, string, bool) {
	idx := strings.Index(s, prefix)
	if idx < 0 {
		return "", s, false
	}
	after := s[idx+len(prefix):]
	end := strings.IndexByte(after, ' ')
	if end < 0 {
		return after, "", true
	}
	return after[:end], after[end+1:], true
}

// parseKV parses the key=value body of an audit record into dst.
//
// Three value forms are handled:
//   - plain:  key=value       (no spaces, no quotes)
//   - quoted: key="val ue"    (double-quoted, may contain spaces)
//   - hex:    key=2F7573722F  (uppercase or lowercase hex, proctitle only)
func parseKV(body string, dst map[string]string) {
	s := strings.TrimSpace(body)
	for len(s) > 0 {
		eqIdx := strings.IndexByte(s, '=')
		if eqIdx < 0 {
			break
		}
		key := strings.TrimSpace(s[:eqIdx])
		s = s[eqIdx+1:]

		var val string
		if len(s) == 0 {
			dst[key] = ""
			break
		}

		if s[0] == '"' {
			// Quoted value.
			end := strings.IndexByte(s[1:], '"')
			if end < 0 {
				val = s[1:] // unterminated — take rest
				s = ""
			} else {
				val = s[1 : end+1]
				s = strings.TrimLeft(s[end+2:], " ")
			}
		} else {
			// Unquoted — ends at next space.
			end := strings.IndexByte(s, ' ')
			if end < 0 {
				val = s
				s = ""
			} else {
				val = s[:end]
				s = strings.TrimLeft(s[end+1:], " ")
			}
		}

		// Proctitle stores argv as a hex blob of null-delimited strings.
		// Decode it so callers get a human-readable command line.
		if key == "proctitle" && isHexString(val) {
			if decoded, err := decodeHexArgv(val); err == nil {
				val = decoded
			}
		}

		dst[key] = val
	}
}

// isHexString returns true if s is a non-empty, even-length string consisting
// entirely of hex digits — the format auditd uses for proctitle encoding.
func isHexString(s string) bool {
	if len(s) == 0 || len(s)%2 != 0 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// decodeHexArgv decodes a hex-encoded auditd proctitle string.
// The kernel stores argv as null-delimited bytes; we replace null bytes with
// spaces to produce a human-readable command line.
func decodeHexArgv(s string) (string, error) {
	if len(s)%2 != 0 {
		return "", fmt.Errorf("odd hex length")
	}
	b := make([]byte, len(s)/2)
	for i := 0; i < len(s); i += 2 {
		hi := hexVal(s[i])
		lo := hexVal(s[i+1])
		if hi < 0 || lo < 0 {
			return "", fmt.Errorf("invalid hex char at pos %d", i)
		}
		b[i/2] = byte(hi<<4 | lo)
	}
	result := strings.TrimRight(string(b), "\x00")
	result = strings.ReplaceAll(result, "\x00", " ")
	return result, nil
}

func hexVal(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}
