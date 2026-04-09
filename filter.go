package auditor

import (
	"path/filepath"
)

// FieldFilter is a single glob pattern applied to a specific record type and
// field. A record matches if it is of the specified type AND the named field's
// value matches the glob pattern.
//
// Glob syntax follows [path/filepath.Match]:
//
//	*      matches any sequence of non-separator characters
//	?      matches any single non-separator character
//	[abc]  matches any character in the set
//
// Examples:
//
//	{RecordType: RecordTypeSyscall, Field: "exe",  Pattern: "/usr/bin/*"}
//	{RecordType: RecordTypePath,    Field: "name", Pattern: "/etc/*"}
//	{RecordType: RecordTypeSyscall, Field: "uid",  Pattern: "0"}
type FieldFilter struct {
	// RecordType is the type of record this filter applies to.
	// Use one of the RecordType* constants (RecordTypeSyscall, RecordTypePath…).
	RecordType RecordType

	// Field is the key to look up in Record.Fields (e.g. "exe", "name", "uid").
	Field string

	// Pattern is a glob pattern matched against the field's value.
	// An empty pattern matches nothing. Use "*" to match any value.
	Pattern string
}

// matches returns true if rec is of the right type and the field value matches
// the glob pattern.
func (f FieldFilter) matches(rec *Record) bool {
	if rec.Type != f.RecordType {
		return false
	}
	val, ok := rec.Fields[f.Field]
	if !ok {
		return false
	}
	matched, err := filepath.Match(f.Pattern, val)
	if err != nil {
		// filepath.Match only returns an error for a malformed pattern.
		// Treat a bad pattern as non-matching rather than panicking.
		return false
	}
	return matched
}

// FilterMatch is the value delivered on the channel returned by [Filter.Apply].
// It carries both the complete event group and the specific record within it
// that satisfied all filter criteria.
//
// Only one FilterMatch is emitted per Event, even if multiple records within
// that event would individually satisfy the filters. The first matching record
// is used.
type FilterMatch struct {
	// Event is the complete event group that contained the matching record.
	// All sibling records (SYSCALL, PATH, CWD, PROCTITLE, …) are available here.
	Event *Event

	// MatchedRecord is the specific record within Event whose fields satisfied
	// every FieldFilter. Use Event to access the full context.
	MatchedRecord *Record
}

// Filter applies AND-combined [FieldFilter] criteria to an event stream.
// An event passes only if at least one of its records satisfies ALL filters
// simultaneously (i.e. a single record must match every criterion).
//
// Only the first matching record per event is reported — you will never receive
// two FilterMatch values for the same Event.
//
// Build a Filter with [NewFilter] and add criteria with [Filter.Where].
// Apply it to a subscriber channel with [Filter.Apply].
//
// Example — find every file open on /etc/ by root:
//
//	f := auditd.NewFilter().
//	    Where(auditd.FieldFilter{RecordType: auditd.RecordTypeSyscall, Field: "euid",    Pattern: "0"}).
//	    Where(auditd.FieldFilter{RecordType: auditd.RecordTypeSyscall, Field: "syscall", Pattern: "257"}).
//	    Where(auditd.FieldFilter{RecordType: auditd.RecordTypePath,    Field: "name",    Pattern: "/etc/*"})
//
// Note: because each FieldFilter specifies its own RecordType, filters on
// different record types are evaluated independently per record — a SYSCALL
// filter only matches against SYSCALL records, a PATH filter only against PATH
// records. For an event to pass ALL filters, it needs at least one record that
// satisfies each filter (which may be the same record or different records —
// see matchEvent for the precise logic).
type Filter struct {
	criteria []FieldFilter
}

// NewFilter creates an empty Filter. Add criteria with [Filter.Where].
func NewFilter() *Filter {
	return &Filter{}
}

// Where adds a FieldFilter criterion and returns the Filter for chaining.
// All criteria are AND-combined: an event must satisfy every criterion to pass.
func (f *Filter) Where(ff FieldFilter) *Filter {
	f.criteria = append(f.criteria, ff)
	return f
}

// Apply reads events from in, applies the filter, and writes [FilterMatch]
// values to the returned channel. The output channel is closed when in is
// closed. Apply runs in its own goroutine; the caller does not need to.
//
// The returned channel has the same buffer size as the input channel (minimum 1).
func (f *Filter) Apply(in <-chan *Event) <-chan FilterMatch {
	bufSize := cap(in)
	if bufSize < 1 {
		bufSize = 1
	}
	out := make(chan FilterMatch, bufSize)

	// Snapshot criteria so the goroutine has its own copy and the Filter can be
	// safely modified by the caller after Apply is called (though that is not
	// recommended).
	criteria := make([]FieldFilter, len(f.criteria))
	copy(criteria, f.criteria)

	go func() {
		defer close(out)
		for ev := range in {
			if rec := matchEvent(ev, criteria); rec != nil {
				out <- FilterMatch{Event: ev, MatchedRecord: rec}
			}
		}
	}()

	return out
}

// matchEvent checks whether ev satisfies all criteria and returns the first
// record that makes the overall match true, or nil if the event does not pass.
//
// Strategy: group criteria by record type, then for each record in the event
// check whether it satisfies all criteria whose RecordType matches that record.
// We consider the event to pass when, for every criterion, at least one record
// in the event satisfies it — AND we can find a single record that satisfies
// all criteria that share its record type.
//
// In practice most useful filters target a single record type (e.g. all on
// SYSCALL, or all on PATH), in which case the first record of that type that
// matches all relevant criteria is returned.
//
// For cross-type filters (e.g. SYSCALL.euid=0 AND PATH.name=/etc/*), the
// function verifies that each criterion is satisfied by at least one record,
// then returns the first record that satisfies its own type's criteria.
func matchEvent(ev *Event, criteria []FieldFilter) *Record {
	if len(criteria) == 0 {
		// No criteria: pass-through, return first record as the nominal match.
		if len(ev.Records) > 0 {
			return ev.Records[0]
		}
		return nil
	}

	// Group criteria by record type.
	byType := make(map[RecordType][]FieldFilter)
	for _, c := range criteria {
		byType[c.RecordType] = append(byType[c.RecordType], c)
	}

	// For each required record type, check that at least one record of that
	// type satisfies ALL criteria for that type.
	satisfiedTypes := make(map[RecordType]bool)
	var firstMatch *Record

	for _, rec := range ev.Records {
		typeCriteria, relevant := byType[rec.Type]
		if !relevant {
			continue
		}
		if satisfiedTypes[rec.Type] {
			// Already found a matching record for this type — skip.
			continue
		}
		if recordSatisfiesAll(rec, typeCriteria) {
			satisfiedTypes[rec.Type] = true
			if firstMatch == nil {
				firstMatch = rec
			}
		}
	}

	// The event passes only if every required type has at least one
	// satisfying record.
	if len(satisfiedTypes) != len(byType) {
		return nil
	}

	return firstMatch
}

// recordSatisfiesAll returns true if rec matches every criterion in fs.
// All criteria in fs must have the same RecordType as rec (callers ensure this).
func recordSatisfiesAll(rec *Record, fs []FieldFilter) bool {
	for _, f := range fs {
		if !f.matches(rec) {
			return false
		}
	}
	return true
}
